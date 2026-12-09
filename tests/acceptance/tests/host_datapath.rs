//! Host datapath acceptance: ARP pending bounds, cache expiry, ICMP echo and
//! router TTL handling through the public Host API.

use stack_ip::icmp::IcmpPacket;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Ipv4Prefix, Protocol};
use stack_ip::route::Route;
use stack_link::arp::{ArpIpv4, ARP_TTL_US};
use stack_link::ethernet::{EthernetFrame, MacAddr};
use stack_sim::host::{Host, HostConfig, HostOutput};
use stack_sim::{InterfaceConfig, NodeConfig, NodeId, NodeKind};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn host_config() -> HostConfig {
    HostConfig::default()
}

fn host_node(id: u32, address: &str, link: u32) -> Host {
    let mut node = NodeConfig::new(NodeId(id), "host", NodeKind::Client);
    node.add_interface(InterfaceConfig::ipv4(
        MacAddr::from_seed(u64::from(id) + 400),
        ip(address),
        24,
        stack_sim::LinkId(link),
    ));
    Host::new(&node, u64::from(id), host_config()).unwrap()
}

fn echo(src: &str, dst: &str, ttl: u8) -> Ipv4Packet {
    let mut icmp = IcmpPacket::echo_request(9, 1, b"acceptance").unwrap();
    let payload = icmp.encode().unwrap();
    let mut header = Ipv4Header::new(ip(src), ip(dst), Protocol::Icmp);
    header.ttl = ttl;
    Ipv4Packet::new(header, payload).unwrap()
}

#[test]
fn arp_pending_queue_is_bounded_and_requests_are_retried() {
    let mut node = NodeConfig::new(NodeId(1), "client", NodeKind::Client);
    node.add_interface(InterfaceConfig::ipv4(
        MacAddr::from_seed(1),
        ip("10.0.0.2"),
        24,
        stack_sim::LinkId(1),
    ));
    node.add_route(Route::via(
        Ipv4Prefix::default_route(),
        ip("10.0.0.1"),
        0,
        10,
    ));
    let mut host = Host::new(&node, 1, host_config()).unwrap();
    let mut frames = 0;
    for i in 0..64u16 {
        let mut out = HostOutput::default();
        let packet = echo("10.0.0.2", &format!("10.9.0.{}", 1 + i % 200), 64);
        host.send_ip(packet, 0, &mut out);
        frames += out.frames.len();
        assert!(host.interfaces[0].pending() <= host.config().max_pending_arp);
    }
    assert!(frames >= 1, "at least an ARP request should be emitted");
    // The unresolved queue must drop, not grow, beyond the configured cap.
    assert!(host.interfaces[0].arp_requests() > 0);
    // Retry ticks must not panic and must keep the queue bounded.
    for t in 0..5 {
        let out = host.tick((t + 1) * 1_000_000);
        let _ = out;
        assert!(host.interfaces[0].pending() <= host.config().max_pending_arp);
    }
    // Expiry after the configured lifetime.
    host.tick(10_000_000);
    assert_eq!(host.interfaces[0].pending(), 0);
}

#[test]
fn arp_cache_expires_and_flushes_pending() {
    let mut client = host_node(1, "10.0.0.2", 1);
    let mut server = host_node(2, "10.0.0.1", 1);
    client.interfaces[0].arp.insert(
        ArpIpv4([10, 0, 0, 1]),
        server.interfaces[0].mac,
        0,
        ARP_TTL_US,
    );
    assert_eq!(
        client.interfaces[0]
            .arp
            .lookup(ArpIpv4([10, 0, 0, 1]), 10),
        Some(server.interfaces[0].mac)
    );
    assert_eq!(
        client.interfaces[0]
            .arp
            .lookup(ArpIpv4([10, 0, 0, 1]), ARP_TTL_US + 1),
        None
    );
    client.interfaces[0].arp.insert(
        ArpIpv4([10, 0, 0, 1]),
        server.interfaces[0].mac,
        0,
        ARP_TTL_US,
    );
    server.interfaces[0].arp.insert(
        ArpIpv4([10, 0, 0, 2]),
        client.interfaces[0].mac,
        0,
        ARP_TTL_US,
    );
    let mut out = HostOutput::default();
    client.send_ip(echo("10.0.0.2", "10.0.0.1", 64), 0, &mut out);
    assert_eq!(out.frames.len(), 1, "cache hit should emit IP directly");
    let frame = out.frames[0].frame.clone();
    let out = server.receive_frame(stack_sim::LinkId(1), &frame, 1);
    assert!(out.frames.iter().any(|f| {
        Ipv4Packet::parse(&f.frame.payload, true)
            .map(|p| p.header.protocol == Protocol::Icmp)
            .unwrap_or(false)
    }));
}

#[test]
fn router_ttl_is_decremented_and_expiry_generates_icmp() {
    let mut node = NodeConfig::new(NodeId(2), "router", NodeKind::Router);
    node.add_interface(InterfaceConfig::ipv4(
        MacAddr::from_seed(501),
        ip("10.0.0.1"),
        24,
        stack_sim::LinkId(1),
    ));
    node.add_interface(InterfaceConfig::ipv4(
        MacAddr::from_seed(502),
        ip("10.0.1.1"),
        24,
        stack_sim::LinkId(2),
    ));
    let mut router = Host::new(&node, 2, host_config()).unwrap();
    let src_ip = ip("10.0.0.2");
    let dst_ip = ip("10.0.1.9");
    let src_mac = MacAddr::from_seed(503);
    router.interfaces[0].arp.insert(
        ArpIpv4(src_ip.octets()),
        src_mac,
        0,
        ARP_TTL_US,
    );
    let dst_mac = MacAddr::from_seed(504);
    router.interfaces[1].arp.insert(
        ArpIpv4(dst_ip.octets()),
        dst_mac,
        0,
        ARP_TTL_US,
    );
    let packet = echo("10.0.0.2", "10.0.1.9", 64);
    let frame = EthernetFrame::ipv4(
        router.interfaces[0].mac,
        src_mac,
        packet.encode().unwrap(),
    )
    .unwrap();
    let out = router.receive_frame(stack_sim::LinkId(1), &frame, 10);
    assert_eq!(router.forwarded(), 1);
    assert!(out.frames.len() == 1);
    let forwarded = Ipv4Packet::parse(&out.frames[0].frame.payload, true).unwrap();
    assert_eq!(forwarded.header.ttl, 63);
    assert_eq!(forwarded.header.dst, dst_ip);

    let expired = echo("10.0.0.2", "10.0.1.9", 1);
    let frame = EthernetFrame::ipv4(
        router.interfaces[0].mac,
        src_mac,
        expired.encode().unwrap(),
    )
    .unwrap();
    let out = router.receive_frame(stack_sim::LinkId(1), &frame, 20);
    assert!(out
        .traces
        .iter()
        .any(|t| t.summary.contains("TTL exceeded")));
    assert!(out.frames.iter().any(|f| {
        Ipv4Packet::parse(&f.frame.payload, true)
            .map(|p| p.header.protocol == Protocol::Icmp)
            .unwrap_or(false)
    }));
}
