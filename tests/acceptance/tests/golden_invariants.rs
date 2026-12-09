//! Internal reference implementations and golden invariants. No external
//! protocol oracle is used: checksums and CRCs have slow independent versions,
//! and wire encodings are checked byte-for-byte.

use stack_ip::checksum::{internet_checksum, verify_transport};
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use stack_ip::reassembly::Reassembler;
use stack_link::ethernet::{crc32, EthernetFrame};
use stack_sim::Rng;
use stack_tcp::segment::{TcpFlags, TcpSegment};

fn slow_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn slow_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[test]
fn checksum_matches_slow_reference_for_random_lengths() {
    let mut rng = Rng::new(0xc0ff_ee);
    for len in 0..=300usize {
        let bytes: Vec<u8> = (0..len).map(|_| rng.next_u32() as u8).collect();
        assert_eq!(
            u32::from(internet_checksum(&bytes)),
            u32::from(slow_checksum(&bytes)),
            "len {len}"
        );
        assert_eq!(crc32(&bytes), slow_crc32(&bytes), "crc len {len}");
    }
}

#[test]
fn known_crc_and_checksum_vectors() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0);
    assert_eq!(
        internet_checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    assert_eq!(internet_checksum(&[]), 0xffff);
}

#[test]
fn ipv4_fragmentation_round_trips_random_sizes() {
    let mut rng = Rng::new(88);
    for case in 0..80u32 {
        let size = 1 + rng.below(5000) as usize;
        let mtu = 80 + rng.below(1400) as usize;
        let mut header = Ipv4Header::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Protocol::Udp,
        );
        header.identification = (case & 0xffff) as u16;
        let payload: Vec<u8> = (0..size).map(|_| rng.next_u32() as u8).collect();
        let packet = Ipv4Packet::new(header, payload.clone()).unwrap();
        let fragments = match packet.fragment(mtu) {
            Ok(fragments) => fragments,
            Err(_) => continue,
        };
        let mut reassembler = Reassembler::default();
        if fragments.len() == 1 && !fragments[0].header.is_fragment() {
            assert_eq!(fragments[0].payload, payload);
            continue;
        }
        let mut order: Vec<usize> = (0..fragments.len()).collect();
        rng.shuffle(&mut order);
        let mut done = None;
        for index in order {
            if let Some(full) = reassembler.insert(&fragments[index], case as u64).unwrap() {
                done = Some(full);
            }
        }
        let full = done.expect("complete");
        assert_eq!(full.payload, payload, "case {case} size {size}");
        assert!(Ipv4Packet::parse(&full.encode().unwrap(), true).is_ok());
        let mut corrupt = full.encode().unwrap();
        corrupt[10] ^= 1;
        assert!(Ipv4Packet::parse(&corrupt, true).is_err());
    }
}

#[test]
fn tcp_and_udp_checksums_match_independent_pseudo_header() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let mut segment = TcpSegment::new(40000, 80, 1, 2, TcpFlags::ACK, 4096);
    segment.payload = b"checksum reference".to_vec();
    let wire = segment.encode(src, dst).unwrap();
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.0);
    pseudo.extend_from_slice(&dst.0);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    let mut zeroed = wire.clone();
    zeroed[16] = 0;
    zeroed[17] = 0;
    pseudo.extend_from_slice(&zeroed);
    assert_eq!(
        u16::from_be_bytes([wire[16], wire[17]]),
        slow_checksum(&pseudo)
    );
    assert!(verify_transport(src.0, dst.0, 6, &wire));
    assert!(TcpSegment::parse(&wire, src, dst, true).is_ok());

    let mut udp = stack_app::UdpDatagram::new(5000, 53, b"dns".to_vec()).unwrap();
    let wire = udp.encode(src, dst).unwrap();
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.0);
    pseudo.extend_from_slice(&dst.0);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    let mut zeroed = wire.clone();
    zeroed[6] = 0;
    zeroed[7] = 0;
    pseudo.extend_from_slice(&zeroed);
    assert_eq!(
        u16::from_be_bytes([wire[6], wire[7]]),
        slow_checksum(&pseudo)
    );
    assert!(stack_app::UdpDatagram::parse(&wire, src, dst, true).is_ok());
}

#[test]
fn dns_query_wire_is_golden() {
    let query = stack_app::dns::DnsMessage::query(
        0x1234,
        stack_app::dns::DnsName::parse("files.stack.local").unwrap(),
        stack_app::dns::DnsType::A,
    );
    let wire = query.encode().unwrap();
    let expected_head = [
        0x12, 0x34, // id
        0x01, 0x00, // RD
        0x00, 0x01, // qdcount
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(&wire[..12], &expected_head);
    assert_eq!(
        &wire[12..],
        &[
            5, b'f', b'i', b'l', b'e', b's', 5, b's', b't', b'a', b'c', b'k', 5, b'l', b'o', b'c',
            b'a', b'l', 0, 0, 1, 0, 1
        ]
    );
    assert_eq!(stack_app::dns::DnsMessage::parse(&wire).unwrap(), query);
}

#[test]
fn ethernet_fcs_and_routing_invariants() {
    let frame = EthernetFrame::ipv4(
        stack_link::MacAddr([2, 0, 0, 0, 0, 2]),
        stack_link::MacAddr([2, 0, 0, 0, 0, 1]),
        vec![1, 2, 3, 4, 5],
    )
    .unwrap();
    let wire = frame.encode_with_fcs();
    assert_eq!(EthernetFrame::decode_with_fcs(&wire).unwrap(), frame);
    for bit in [0usize, 7, 13, 14, wire.len() - 1] {
        let mut corrupt = wire.clone();
        corrupt[bit] ^= 0x10;
        assert!(
            EthernetFrame::decode_with_fcs(&corrupt).is_err(),
            "bit {bit}"
        );
    }

    let mut table = stack_ip::route::RoutingTable::default();
    let prefix24 = "10.0.0.0/24".parse().unwrap();
    let prefix16 = "10.0.0.0/16".parse().unwrap();
    let host = "10.0.0.7/32".parse().unwrap();
    table
        .add(stack_ip::route::Route::connected(prefix16, 0))
        .unwrap();
    table
        .add(stack_ip::route::Route::connected(prefix24, 1))
        .unwrap();
    table
        .add(stack_ip::route::Route::connected(host, 2))
        .unwrap();
    assert_eq!(
        table.lookup("10.0.0.7".parse().unwrap()).unwrap().interface,
        2
    );
    assert_eq!(
        table.lookup("10.0.1.1".parse().unwrap()).unwrap().interface,
        0
    );
    assert!(table.lookup("11.0.0.1".parse().unwrap()).is_none());
}
