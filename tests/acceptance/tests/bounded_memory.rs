//! Bounded-memory invariants: queues, reassembly, sockets, resolver and TCP
//! send buffers must refuse growth rather than silently consuming memory.

mod common;

use common::{handshake, pair};
use stack_app::dhcp::{
    ClientMac, DhcpClient, DhcpConfig, DhcpMessage, DhcpMessageType, DhcpServer,
};
use stack_app::socket::SocketSet;
use stack_app::udp::{UdpConfig, UdpDatagram, UdpEndpoint};
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use stack_ip::reassembly::{Reassembler, ReassemblyConfig};
use stack_link::ethernet::{EthernetFrame, MacAddr};
use stack_link::link::{FrameQueue, LinkConfig, MacTable};
use stack_sim::{EventQueue, TraceKind, TraceLog};
use stack_tcp::reassembly::{OooBuffer, OooConfig};

fn small_packet(size: usize) -> Ipv4Packet {
    let mut header = Ipv4Header::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        Protocol::Udp,
    );
    header.identification = 1;
    Ipv4Packet::new(header, vec![0; size]).unwrap()
}

#[test]
fn frame_queues_and_mac_tables_are_hard_capped() {
    let mut queue = FrameQueue::new(2, 256);
    let frame =
        EthernetFrame::ipv4(MacAddr::BROADCAST, MacAddr::from_seed(1), vec![0; 32]).unwrap();
    assert!(queue.push(frame.clone()));
    assert!(queue.push(frame.clone()));
    assert!(!queue.push(frame));
    assert_eq!(queue.len(), 2);
    assert_eq!(queue.dropped(), 1);

    let mut table = MacTable::new(2);
    assert!(table.learn(MacAddr::from_seed(1), stack_link::link::PortId(0), 0));
    assert!(table.learn(MacAddr::from_seed(2), stack_link::link::PortId(1), 0));
    assert!(table.learn(MacAddr::from_seed(3), stack_link::link::PortId(2), 0));
    assert_eq!(table.len(), 2);
}

#[test]
fn reassembly_and_out_of_order_buffers_are_capped() {
    let mut reassembler = Reassembler::new(ReassemblyConfig {
        max_datagrams: 2,
        max_bytes_per_datagram: 32,
        max_total_bytes: 64,
        timeout_us: 10,
    });
    let packet = small_packet(200);
    let fragments = packet.fragment(48).unwrap();
    assert!(fragments.len() > 2);
    // First two fragments from different datagrams are allowed; exceeding the
    // per-datagram byte cap or datagram count must fail.
    let mut other = small_packet(200);
    other.header.identification = 2;
    let other_frags = other.fragment(48).unwrap();
    assert!(reassembler.insert(&fragments[0], 0).is_ok());
    assert_eq!(
        reassembler.insert(&fragments[1], 0),
        Err(stack_ip::IpError::CapacityExceeded)
    );
    assert!(reassembler.insert(&other_frags[0], 0).is_ok());
    assert_eq!(reassembler.len(), 2);
    assert_eq!(reassembler.expire(10), 2);
    assert_eq!(reassembler.buffered_bytes(), 0);

    let mut ooo = OooBuffer::new(OooConfig {
        max_bytes: 32,
        max_segments: 2,
    });
    assert!(ooo.insert(4, b"abcdefgh").unwrap());
    assert!(ooo.insert(16, b"ijklmnop").unwrap());
    assert_eq!(
        ooo.insert(32, b"q").unwrap_err(),
        stack_tcp::TcpError::CapacityExceeded
    );
    assert_eq!(ooo.bytes(), 16);
    assert!(ooo.insert(8, b"overlap").is_err());
}

#[test]
fn udp_and_dns_queues_drop_instead_of_growing() {
    let mut udp = UdpEndpoint::new(UdpConfig {
        max_queue_datagrams: 2,
        max_queue_bytes: 1024,
        ..UdpConfig::default()
    });
    let ip = Ipv4Addr::new(10, 0, 0, 1);
    let port = udp.bind(ip, 5000).unwrap();
    for i in 0..10u8 {
        assert!(udp.input(
            ip,
            Ipv4Addr::new(10, 0, 0, 2),
            UdpDatagram::new(9000, port, vec![i]).unwrap()
        ));
    }
    assert_eq!(udp.queued(ip, port), 2);
    assert_eq!(udp.dropped(), 8);

    let mut resolver = stack_app::dns::DnsResolver::new(1);
    for i in 0..100u32 {
        let name = format!("host{i}.stack.local");
        if resolver.query(&name, stack_app::DnsType::A, 0).is_err() {
            assert!(resolver.pending() <= 64);
            break;
        }
    }
    assert!(resolver.pending() <= 64);
}

#[test]
fn dhcp_pool_is_bounded_and_reuses_leases() {
    let config = DhcpConfig {
        server_ip: "10.0.0.1".parse().unwrap(),
        subnet_mask: "255.255.255.0".parse().unwrap(),
        router: "10.0.0.1".parse().unwrap(),
        dns: vec!["10.0.0.1".parse().unwrap()],
        pool_start: "10.0.0.100".parse().unwrap(),
        pool_end: "10.0.0.101".parse().unwrap(),
        lease_secs: 60,
        max_leases: 2,
    };
    let mut server = DhcpServer::new(config);
    for i in 0..3u8 {
        let mac = ClientMac([2, 0, 0, 0, 0, i]);
        let mut client = DhcpClient::new(mac, u64::from(i));
        let discover = client.start(0);
        let reply = server.handle(&discover, 0);
        if i < 2 {
            assert!(reply.is_some());
            assert_eq!(reply.unwrap().message_type(), Some(DhcpMessageType::Offer));
        } else {
            assert!(reply.is_none());
        }
    }
    assert_eq!(server.len(), 2);
    assert_eq!(server.expire(60_000_000), 2);
    // A late request cannot silently allocate beyond the pool.
    let request = DhcpMessage::client(1, ClientMac([2, 0, 0, 0, 0, 9]), DhcpMessageType::Request);
    assert_eq!(
        server.handle(&request, 60_000_000).unwrap().message_type(),
        Some(DhcpMessageType::Nak)
    );
}

#[test]
fn tcp_send_buffer_and_socket_table_are_bounded() {
    let (mut client, mut server, mut network, _cid) = pair(123, 0, 0);
    let mut now = 0;
    let (client_id, _server_id) =
        handshake(&mut client, &mut server, &mut network, &mut now).unwrap();
    let cap = client.config().tcp.max_send_buffer;
    let payload = vec![7u8; cap + 10_000];
    let (accepted, _events) = client.send(client_id, &payload, now).unwrap();
    assert!(accepted <= cap);
    assert!(client.snapshot(client_id).unwrap().queued_send <= cap);
    let mut sockets = SocketSet::new(
        1,
        UdpConfig {
            max_sockets: 2,
            ..UdpConfig::default()
        },
        stack_tcp::endpoint::EndpointConfig::default(),
    );
    assert!(sockets.udp_open(Ipv4Addr::new(10, 0, 0, 1), 0).is_ok());
    assert!(sockets.udp_open(Ipv4Addr::new(10, 0, 0, 1), 0).is_ok());
    assert!(sockets.udp_open(Ipv4Addr::new(10, 0, 0, 1), 0).is_err());
}

#[test]
fn event_queue_and_trace_rings_evict() {
    let mut queue = EventQueue::new(1);
    assert!(queue.schedule(1, "a"));
    assert!(!queue.schedule(2, "b"));
    assert_eq!(queue.dropped(), 1);
    assert_eq!(queue.pop(), Some((1, "a")));

    let mut trace = TraceLog::new(2);
    for i in 0..10 {
        trace.push(i, None, None, TraceKind::Ip, "x", None);
    }
    assert_eq!(trace.len(), 2);
    assert_eq!(trace.total(), 10);
    assert!(trace.hash() != 0);

    // Link queues themselves are part of the same cap story.
    let config = LinkConfig {
        queue_frames: 1,
        queue_bytes: 64,
        ..LinkConfig::default()
    };
    let mut link = stack_sim::LinkRuntime::new(stack_sim::LinkId(1), config);
    let mut rng = stack_sim::Rng::new(1);
    assert!(link.transmit(10, &mut rng).delay_us.is_some());
    assert_eq!(
        link.transmit(10, &mut rng).dropped,
        Some(stack_sim::DropReason::QueueFull)
    );
}
