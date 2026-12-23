use std::sync::Arc;
use std::time::Duration;

use crossbeam_utils::atomic::AtomicCell;

use crate::channel::context::ChannelContext;
use crate::channel::punch::NatType;
use crate::handle::{BaseConfigInfo, CurrentDeviceInfo};
use crate::nat::NatTest;
use crate::protocol::{control_packet, NetPacket, Protocol, MAX_TTL};
use crate::util::Scheduler;

pub fn addr_request(
    scheduler: &Scheduler,
    context: ChannelContext,
    current_device_info: Arc<AtomicCell<CurrentDeviceInfo>>,
    nat_test: NatTest,
    _config: BaseConfigInfo,
) {
    pub_address_request(scheduler, context, current_device_info.clone(), nat_test, 0);
}

fn pub_address_request(
    scheduler: &Scheduler,
    context: ChannelContext,
    current_device_info: Arc<AtomicCell<CurrentDeviceInfo>>,
    nat_test: NatTest,
    count: usize,
) {
    let channel_num = context.channel_num();
    let index = count % channel_num;
    if let Err(e) = addr_request0(&context, &current_device_info, &nat_test, index) {
        log::warn!("{:?}", e);
    }
    let nat_info = nat_test.nat_info();
    let time = if !nat_info.public_ports.contains(&0) && !nat_info.public_ips.is_empty() {
        //对称网络探测端口没啥作用，把频率放低，（锥形网络也只在打洞前需要探测端口，后续可以改改）
        if nat_info.nat_type == NatType::Symmetric {
            600
        } else {
            if index == channel_num - 1 {
                19
            } else {
                9
            }
        }
    } else {
        3
    };

    let rs = scheduler.timeout(Duration::from_secs(time), move |s| {
        pub_address_request(s, context, current_device_info, nat_test, index + 1)
    });
    if !rs {
        log::info!("定时任务停止");
    }
}

fn addr_request0(
    context: &ChannelContext,
    current_device: &AtomicCell<CurrentDeviceInfo>,
    nat_test: &NatTest,
    index: usize,
) -> anyhow::Result<()> {
    let current_dev = current_device.load();
    if current_dev.status.offline() {
        return Ok(());
    }
    // STUN 无响应时仍继续向服务端探测，避免外网 STUN 被拦截时公网地址一直为空
    match nat_test.send_data() {
        Ok((data, addr)) => {
            if let Err(e) = context.send_main_udp(index, &data, addr) {
                log::warn!("发送stun请求失败:{:?}", e);
            }
        }
        Err(e) => log::warn!("获取stun服务器地址失败:{:?}", e),
    }
    // 复用服务端已有的 Control AddrRequest/AddrResponse 回显当前主 UDP socket 的来源地址
    if current_dev.connect_server.is_ipv4() {
        let mut packet = NetPacket::new([0u8; 12])?;
        packet.set_default_version();
        packet.set_gateway_flag(true);
        packet.set_protocol(Protocol::Control);
        packet.set_transport_protocol(control_packet::Protocol::AddrRequest.into());
        packet.set_source(current_dev.virtual_ip);
        packet.set_destination(current_dev.virtual_gateway);
        packet.first_set_ttl(MAX_TTL);
        if let Err(e) = context.send_main_udp(index, packet.buffer(), current_dev.connect_server) {
            log::warn!("发送服务端地址探测失败:{:?}", e);
        }
    }
    // 前缀STUN地址连续探测不通时再按退避策略重新解析
    nat_test.refresh_prefix_stun_if_needed(context.default_interface());
    Ok(())
}
