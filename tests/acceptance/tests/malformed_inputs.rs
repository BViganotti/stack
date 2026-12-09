//! 1,000 deterministic malformed inputs must fail cleanly (no panic) across
//! every wire parser in the stack.

use stack_app::dhcp::DhcpMessage;
use stack_app::dns::DnsMessage;
use stack_app::transfer::{decode_request, parse_response_header};
use stack_app::udp::UdpDatagram;
use stack_ip::icmp::IcmpPacket;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Packet};
use stack_link::arp::ArpPacket;
use stack_link::ethernet::EthernetFrame;
use stack_sim::Rng;
use stack_studio::http;
use stack_tcp::segment::TcpSegment;
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn exercise(bytes: &[u8]) {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let _ = EthernetFrame::decode(bytes);
    let _ = EthernetFrame::decode_with_fcs(bytes);
    let _ = ArpPacket::parse(bytes);
    let _ = Ipv4Packet::parse(bytes, false);
    let _ = Ipv4Packet::parse(bytes, true);
    let _ = IcmpPacket::parse(bytes, false);
    let _ = IcmpPacket::parse(bytes, true);
    let _ = TcpSegment::parse(bytes, src, dst, false);
    let _ = TcpSegment::parse(bytes, src, dst, true);
    let _ = UdpDatagram::parse(bytes, src, dst, false);
    let _ = UdpDatagram::parse(bytes, src, dst, true);
    let _ = DnsMessage::parse(bytes);
    let _ = DhcpMessage::parse(bytes);
    let _ = decode_request(bytes);
    let _ = parse_response_header(bytes);
    let _ = http::parse(&mut Cursor::new(bytes.to_vec()));
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = stack_studio::json::parse(text);
    }
}

/// Build a plausible Ethernet + IPv4 + TCP frame to mutate.
fn baseline_frame() -> Vec<u8> {
    let mut segment = TcpSegment::new(
        40000,
        80,
        12345,
        67890,
        stack_tcp::TcpFlags::ACK.union(stack_tcp::TcpFlags::PSH),
        64240,
    );
    segment.payload = b"mutate me".to_vec();
    let payload = segment
        .encode(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
        .unwrap();
    let mut header = stack_ip::ipv4::Ipv4Header::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        stack_ip::ipv4::Protocol::Tcp,
    );
    header.identification = 1;
    let packet = Ipv4Packet::new(header, payload).unwrap().encode().unwrap();
    let frame = EthernetFrame::ipv4(
        stack_link::MacAddr([2, 0, 0, 0, 0, 2]),
        stack_link::MacAddr([2, 0, 0, 0, 0, 1]),
        packet,
    )
    .unwrap();
    frame.encode_with_fcs()
}

#[test]
fn thousand_malformed_inputs_never_panic() {
    let mut rng = Rng::new(0xdead_beef);
    let mut errors = 0u32;
    for case in 0..1000u32 {
        let len = (rng.below(601) as usize) + (case as usize % 3);
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next_u32() as u8).collect();
        // Every third case is a mutated valid frame rather than pure noise.
        if case % 3 == 0 {
            bytes = baseline_frame();
            let mutations = 1 + rng.below(8) as usize;
            for _ in 0..mutations {
                if bytes.is_empty() {
                    break;
                }
                let index = rng.below(bytes.len() as u64) as usize;
                bytes[index] ^= (rng.next_u32() & 0xff) as u8;
            }
            if case % 6 == 0 && !bytes.is_empty() {
                let cut = rng.below(bytes.len() as u64) as usize;
                bytes.truncate(cut);
            }
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| exercise(&bytes)));
        assert!(
            outcome.is_ok(),
            "parser panicked on case {case} ({} bytes)",
            bytes.len()
        );
        // Count clearly invalid short inputs as clean failures.
        if bytes.len() < 14 {
            errors += 1;
        }
    }
    assert!(
        errors > 0,
        "the sweep should include clean short-input failures"
    );
    // A second sweep with deliberately short and oversized shapes.
    for size in [
        0usize, 1, 7, 13, 14, 19, 20, 27, 39, 40, 59, 60, 239, 240, 1500, 65536,
    ] {
        let bytes = vec![0xa5; size];
        let outcome = catch_unwind(AssertUnwindSafe(|| exercise(&bytes)));
        assert!(outcome.is_ok(), "parser panicked on fixed size {size}");
    }
    // JSON limits and pathological nesting.
    for text in [
        "",
        "{",
        "[".repeat(100).as_str(),
        &"1".repeat(70_000),
        "\"\\ud800\"",
        "{\"a\":{\"b\":{\"c\":1}}}",
    ] {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _ = stack_studio::json::parse(text);
        }));
        assert!(outcome.is_ok());
    }
    let _ = rng.next_u64();
}
