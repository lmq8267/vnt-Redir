use crate::channel::socket::LocalInterface;
use anyhow::Context;
use dns_parser::{Builder, Packet, QueryClass, QueryType, RData, ResponseCode};
use http_req::request::{RedirectPolicy, Request};
use http_req::uri::Uri;
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::str::FromStr;
use std::time::Duration;
use std::{io, thread};

thread_local! {
    static HISTORY: RefCell<HashMap<SocketAddr,usize>> = RefCell::new(HashMap::new());
}

// 短链重定向请求的超时限制：网络慢时 3 秒不够，同时需避免连接/读写沿用 60 秒默认值阻塞重连线程
const REDIRECT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// 保留一个地址使用记录，使用过的地址后续不再选中，直到地址全使用过
pub fn address_choose(addrs: Vec<SocketAddr>) -> anyhow::Result<SocketAddr> {
    HISTORY.with(|history| {
        let mut available = Vec::new();
        for x in &addrs {
            let num = history.borrow().get(x).map_or(0, |v| *v);
            if num < 3 {
                available.push(*x);
            }
        }
        if available.is_empty() {
            available = addrs;
            history.borrow_mut().clear();
        }
        let addr = address_choose0(available)?;
        history
            .borrow_mut()
            .entry(addr)
            .and_modify(|v| {
                *v += 1;
            })
            .or_insert(1);
        Ok(addr)
    })
}

/// 后续实现选择延迟最低的可用地址，需要服务端配合
/// 现在是选择第一个地址，优先ipv6
fn address_choose0(addrs: Vec<SocketAddr>) -> anyhow::Result<SocketAddr> {
    let v4: Vec<SocketAddr> = addrs.iter().filter(|v| v.is_ipv4()).copied().collect();
    let v6: Vec<SocketAddr> = addrs.iter().filter(|v| v.is_ipv6()).copied().collect();
    let check_addr = |addrs: &Vec<SocketAddr>| -> anyhow::Result<SocketAddr> {
        let mut err = Vec::new();
        if !addrs.is_empty() {
            let udp = if addrs[0].is_ipv6() {
                UdpSocket::bind("[::]:0")?
            } else {
                UdpSocket::bind("0.0.0.0:0")?
            };
            for addr in addrs {
                if let Err(e) = udp.connect(addr) {
                    err.push((*addr, e));
                } else {
                    return Ok(*addr);
                }
            }
        }
        Err(anyhow::anyhow!("Unable to connect to address {:?}", err))
    };
    if v6.is_empty() {
        return check_addr(&v4);
    }
    if v4.is_empty() {
        return check_addr(&v6);
    }
    match check_addr(&v6) {
        Ok(addr) => Ok(addr),
        Err(e1) => match check_addr(&v4) {
            Ok(addr) => Ok(addr),
            Err(e2) => Err(anyhow::anyhow!("{} , {}", e1, e2)),
        },
    }
}

pub fn dns_query_all(
    domain: &str,
    mut name_servers: Vec<String>,
    default_interface: &LocalInterface,
) -> anyhow::Result<Vec<SocketAddr>> {
    let mut current_domain = domain.to_string(); // 引入可变变量存储当前域名
    match SocketAddr::from_str(&current_domain) {
        Ok(addr) => Ok(vec![addr]),
        Err(_) => {
            // 重定向判断 http:
            let current_domain_lower = current_domain.to_lowercase();
            // 重定向判断 http:/https:，同时兼容 http:// 和 http:host/path 两种写法；保留路径大小写
            let redirect_url = if current_domain_lower.starts_with("https://") {
                Some(current_domain.clone())
            } else if current_domain_lower.starts_with("http://") {
                Some(current_domain.clone())
            } else if current_domain_lower.starts_with("https:") {
                Some(format!("https://{}", &current_domain["https:".len()..]))
            } else if current_domain_lower.starts_with("http:") {
                Some(format!("http://{}", &current_domain["http:".len()..]))
            } else {
                None
            };

            // 执行重定向检查
            if let Some(url) = redirect_url {
                if let Some(redirected_url) = check_for_redirect(&url)? {
                    // 去掉 URL 开头的协议部分
                    let final_domain = remove_http_prefix(&redirected_url);
                    println!("Server Address: {}", final_domain);

                    // 检查是否为 IP 和端口组合
                    if let Ok(socket_addr) = SocketAddr::from_str(&final_domain) {
                        // 如果是 IP 和端口格式，直接返回结果
                        return Ok(vec![socket_addr]);
                    } else {
                        // 如果不是 IP 和端口格式，则更新为重定向地址
                        current_domain = final_domain;
                    }
                } else {
                    return Err(anyhow::anyhow!("重定向地址未返回有效服务端地址 {:?}", url));
                }
            }
            let txt_domain = current_domain
                .to_lowercase()
                .strip_prefix("txt:")
                .map(|v| v.to_string());
            if name_servers.is_empty() {
                if txt_domain.is_some() {
                    name_servers.push("223.5.5.5:53".into());
                    name_servers.push("119.29.29.29:53".into());
                    name_servers.push("114.114.114.114:53".into());
                } else {
                    return Ok(current_domain
                        .to_socket_addrs()
                        .with_context(|| format!("DNS query failed {:?}", current_domain))?
                        .collect());
                }
            }

            let mut err: Option<anyhow::Error> = None;
            for name_server in name_servers {
                if let Some(domain) = txt_domain.as_ref() {
                    match txt_dns(domain, name_server, default_interface) {
                        Ok(addr) => {
                            if !addr.is_empty() {
                                println!("TXT: {:?}", addr);
                                return Ok(addr);
                            }
                        }
                        Err(e) => {
                            if let Some(err) = &mut err {
                                *err = anyhow::anyhow!("{} {}", err, e);
                            } else {
                                err.replace(anyhow::anyhow!("{}", e));
                            }
                        }
                    }
                    continue;
                }

                let end_index = current_domain
                    .rfind(':')
                    .with_context(|| format!("{:?} not port", current_domain))?;
                let host = &current_domain[..end_index];
                let port = u16::from_str(&current_domain[end_index + 1..])
                    .with_context(|| format!("{:?} not port", current_domain))?;
                let th1 = {
                    let host = host.to_string();
                    let name_server = name_server.clone();
                    let default_interface = default_interface.clone();
                    thread::spawn(move || a_dns(host, name_server, &default_interface))
                };
                let th2 = {
                    let host = host.to_string();
                    let name_server = name_server.clone();
                    let default_interface = default_interface.clone();
                    thread::spawn(move || aaaa_dns(host, name_server, &default_interface))
                };
                let mut addr = Vec::new();
                match th1.join().unwrap() {
                    Ok(rs) => {
                        for ip in rs {
                            addr.push(SocketAddr::new(ip.into(), port));
                        }
                    }
                    Err(e) => {
                        err.replace(anyhow::anyhow!("{}", e));
                    }
                }
                match th2.join().unwrap() {
                    Ok(rs) => {
                        for ip in rs {
                            addr.push(SocketAddr::new(ip.into(), port));
                        }
                    }
                    Err(e) => {
                        if addr.is_empty() {
                            if let Some(err) = &mut err {
                                *err = anyhow::anyhow!("{},{}", err, e);
                            } else {
                                err.replace(anyhow::anyhow!("{}", e));
                            }
                            continue;
                        }
                    }
                }
                if addr.is_empty() {
                    continue;
                }
                return Ok(addr);
            }
            if let Some(e) = err {
                Err(e)
            } else {
                Err(anyhow::anyhow!("DNS query failed {:?}", current_domain))
            }
        }
    }
}

fn parse_host_port(addr: &str) -> bool {
    // 处理 IPv6 地址（格式为 [::1]:8080）
    if addr.starts_with('[') {
        if let Some(idx) = addr.rfind(']') {
            if let Some(port_idx) = addr[idx + 1..].find(':') {
                let port = &addr[idx + 1 + port_idx + 1..]; // 提取端口部分
                return !port.is_empty() && port.chars().all(|c| c.is_numeric());
            }
        }
    } else {
        // 处理 IPv4 和普通域名（格式为 example.com:443 或 192.168.1.1:8080）
        if let Some((_host, port)) = addr.rsplit_once(':') {
            return !port.is_empty() && port.chars().all(|c| c.is_numeric());
        }
    }
    false
}

fn check_for_redirect(domain: &String) -> anyhow::Result<Option<String>> {
    // 确保域名有 http:// 或 https:// 前缀
    let mut url = if domain.starts_with("http://") || domain.starts_with("https://") {
        domain.clone()
    } else {
        format!("http://{}", domain)
    };

    let mut count = 0; // 重定向次数计数器
    let mut last_redirect_url: Option<String> = None; // 记录最后一个重定向的 URL

    loop {
        count += 1;
        if count > 3 {
            println!("重定向次数超过 3 次，跳过");
            return Ok(last_redirect_url);
        }

        // 解析 URL
        let uri = match Uri::try_from(url.as_str()) {
            Ok(u) => u,
            Err(e) => {
                if let Some(last) = last_redirect_url {
                    // println!("解析重定向目标失败 {:?}: {}，使用上一次结果", url, e);
                    return Ok(Some(last));
                }
                return Err(anyhow::anyhow!("解析地址失败 {:?}: {}", url, e));
            }
        };

        let mut response_body = Vec::new();

        // 发送 HTTP 请求
        let response = match Request::new(&uri)
            .connect_timeout(Some(REDIRECT_REQUEST_TIMEOUT))
            .read_timeout(Some(REDIRECT_REQUEST_TIMEOUT))
            .write_timeout(Some(REDIRECT_REQUEST_TIMEOUT))
            .timeout(REDIRECT_REQUEST_TIMEOUT)
            .redirect_policy(RedirectPolicy::Limit(0))
            .send(&mut response_body)
        {
            Ok(resp) => {
                println!("HTTP Status Code: {}", resp.status_code());
                resp
            }
            Err(e) => {
                if let Some(last) = last_redirect_url {
                    // println!("重定向目标请求失败 {:?}: {}，使用上一次结果", url, e);
                    return Ok(Some(last));
                }
                return Err(anyhow::anyhow!("HTTP请求失败 {:?}: {}", url, e));
            }
        };

        let body_str = String::from_utf8_lossy(&response_body);
        let cleaned_body = body_str.replace('\n', "").replace('\r', "");
        println!("Response Body: {}", cleaned_body);
        // 处理 3XX 重定向
        if response.status_code().is_redirect() {
            let location = response
                .headers()
                .get("Location")
                .or_else(|| response.headers().get("location"))
                .map(|v| v.to_string());
            if let Some(location) = location {
                let next_url = resolve_redirect_url(&url, location.trim());
                last_redirect_url = Some(next_url.clone());
                url = next_url;
                println!("Location: {}", url);
                continue;
            } else {
                return Err(anyhow::anyhow!("重定向响应缺少Location {:?}", url));
            }
        }
        // 处理 200 响应
        else if response.status_code().is_success() {
            for line in body_str.lines() {
                let trimmed = line.trim();
                if parse_host_port(trimmed) {
                    println!("text: {}", trimmed);
                    return Ok(Some(trimmed.to_string()));
                }
            }
            return Ok(last_redirect_url);
        }
        return Ok(last_redirect_url);
    }
}

fn resolve_redirect_url(base: &str, location: &str) -> String {
    let location = location.trim();
    let location_lower = location.to_ascii_lowercase();
    if location_lower.starts_with("http://") || location_lower.starts_with("https://") {
        return location.to_string();
    }
    if let Some(rest) = location.strip_prefix("//") {
        let scheme = if base.to_ascii_lowercase().starts_with("https://") {
            "https:"
        } else {
            "http:"
        };
        return format!("{}//{}", scheme, rest);
    }
    // 解析 base 的 scheme://authority 前缀
    if let Some(scheme_end) = base.find("://").map(|i| i + 3) {
        let origin_end = base[scheme_end..]
            .find('/')
            .map(|i| scheme_end + i)
            .unwrap_or(base.len());
        let origin = &base[..origin_end];
        if location.starts_with('/') {
            return format!("{}{}", origin, location);
        }
        let base_path = &base[origin_end..];
        let path_dir = base_path
            .rfind('/')
            .map(|i| &base_path[..=i])
            .unwrap_or("/");
        return format!("{}{}{}", origin, path_dir, location);
    }
    location.to_string()
}

/// 去掉 http:// 或 https:// 前缀
fn remove_http_prefix(url: &str) -> String {
    let url = if url
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        &url[7..]
    } else if url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        &url[8..]
    } else {
        url
    };
    url.trim_end_matches('/').to_string()
}

fn query<'a>(
    udp: &UdpSocket,
    domain: &str,
    name_server: SocketAddr,
    record_type: QueryType,
    buf: &'a mut [u8],
) -> anyhow::Result<Packet<'a>> {
    let mut builder = Builder::new_query(1, true);
    builder.add_question(domain, false, record_type, QueryClass::IN);
    let packet = builder.build().unwrap();

    udp.connect(name_server)
        .with_context(|| format!("DNS {:?} error ", name_server))?;
    let mut count = 0;
    let len = loop {
        udp.send(&packet)?;

        match udp.recv(buf) {
            Ok(len) => {
                break len;
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                    count += 1;
                    if count < 3 {
                        continue;
                    }
                }
                Err(e).with_context(|| format!("DNS {:?} recv error ", name_server))?
            }
        };
    };

    let pkt = Packet::parse(&buf[..len])
        .with_context(|| format!("domain {:?} DNS {:?} data error ", domain, name_server))?;
    if pkt.header.response_code != ResponseCode::NoError {
        return Err(anyhow::anyhow!(
            "response_code {} DNS {:?} domain {:?}",
            pkt.header.response_code,
            name_server,
            domain
        ));
    }
    if pkt.answers.is_empty() {
        return Err(anyhow::anyhow!(
            "No records received DNS {:?} domain {:?}",
            name_server,
            domain
        ));
    }

    Ok(pkt)
}

pub fn txt_dns(
    domain: &str,
    name_server: String,
    default_interface: &LocalInterface,
) -> anyhow::Result<Vec<SocketAddr>> {
    let name_server_addr: SocketAddr = name_server.parse()?;
    let udp = bind_udp(name_server_addr, default_interface)?;
    let mut buf = [0; 65536];
    let message = query(&udp, domain, name_server_addr, QueryType::TXT, &mut buf)?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::TXT(txt) = record.data {
            // DNS TXT同一记录可能由多个字符串块拼接组成，并且一条记录内可能用空格分隔多个地址
            let mut text = String::new();
            for x in txt.iter() {
                match std::str::from_utf8(x) {
                    Ok(part) => text.push_str(part),
                    Err(e) => log::warn!("txt记录包含非UTF8内容: {:?}", e),
                }
            }
            for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if let Ok(addr) = SocketAddr::from_str(token) {
                    if addr.port() != 0 && !addr.ip().is_unspecified() && !rs.contains(&addr) {
                        rs.push(addr);
                    }
                    continue;
                }
                if let Ok(ip) = Ipv4Addr::from_str(token) {
                    let addr = SocketAddr::new(ip.into(), 3478);
                    if !rs.contains(&addr) {
                        rs.push(addr);
                    }
                    continue;
                }
                if token.matches(':').count() > 1 {
                    log::warn!("忽略不支持的txt stun地址: {}", token);
                    continue;
                }
                let (host, port) = match token.rsplit_once(':') {
                    Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
                        Ok(port) if port != 0 => (host, port),
                        _ => {
                            log::warn!("txt stun地址端口无效: {}", token);
                            continue;
                        }
                    },
                    _ => (token, 3478),
                };
                if Ipv4Addr::from_str(host).is_ok() {
                    let addr = SocketAddr::new(Ipv4Addr::from_str(host).unwrap().into(), port);
                    if !rs.contains(&addr) {
                        rs.push(addr);
                    }
                    continue;
                }
                match a_dns(host.to_string(), name_server.clone(), default_interface) {
                    Ok(ips) => {
                        for ip in ips {
                            let addr = SocketAddr::new(ip.into(), port);
                            if !rs.contains(&addr) {
                                rs.push(addr);
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("txt stun域名解析失败 {}: {:?}", token, e);
                    }
                }
            }
        }
    }
    Ok(rs)
}

fn bind_udp(
    name_server: SocketAddr,
    default_interface: &LocalInterface,
) -> anyhow::Result<UdpSocket> {
    let addr: SocketAddr = if name_server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = crate::channel::socket::bind_udp(addr, default_interface)?;
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_millis(800)))?;
    Ok(socket.into())
}

pub fn a_dns(
    domain: String,
    name_server: String,
    default_interface: &LocalInterface,
) -> anyhow::Result<Vec<Ipv4Addr>> {
    let name_server: SocketAddr = name_server.parse()?;
    let udp = bind_udp(name_server, default_interface)?;
    let mut buf = [0; 65536];
    let message = query(&udp, &domain, name_server, QueryType::A, &mut buf)?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::A(a) = record.data {
            rs.push(a.0);
        }
    }
    Ok(rs)
}

pub fn aaaa_dns(
    domain: String,
    name_server: String,
    default_interface: &LocalInterface,
) -> anyhow::Result<Vec<Ipv6Addr>> {
    let name_server: SocketAddr = name_server.parse()?;
    let udp = bind_udp(name_server, default_interface)?;
    let mut buf = [0; 65536];
    let message = query(&udp, &domain, name_server, QueryType::AAAA, &mut buf)?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::AAAA(a) = record.data {
            rs.push(a.0);
        }
    }
    Ok(rs)
}
