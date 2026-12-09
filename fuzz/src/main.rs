//! Deterministic in-repo fuzz harness. Standard library only: no cargo-fuzz,
//! no external crates. Mutates a seed corpus and random buffers, then exercises
//! every wire parser. Any panic aborts with a nonzero exit code.

use stack_app::dhcp::DhcpMessage;
use stack_app::dns::DnsMessage;
use stack_app::transfer::{decode_request, parse_response_header};
use stack_app::udp::UdpDatagram;
use stack_ip::icmp::IcmpPacket;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Packet};
use stack_ip::reassembly::{Reassembler, ReassemblyConfig};
use stack_link::arp::ArpPacket;
use stack_link::ethernet::EthernetFrame;
use stack_sim::Rng;
use stack_studio::{http, json};
use stack_tcp::segment::TcpSegment;
use std::io::Cursor;

const CORPUS: &[(&str, &[u8])] = &[
    ("arp-request", include_bytes!("../corpus/arp-request.bin")),
    ("ipv4-icmp", include_bytes!("../corpus/ipv4-icmp.bin")),
    ("ipv4-tcp-syn", include_bytes!("../corpus/ipv4-tcp-syn.bin")),
    (
        "ipv4-dns-query",
        include_bytes!("../corpus/ipv4-dns-query.bin"),
    ),
    (
        "dhcp-discover",
        include_bytes!("../corpus/dhcp-discover.bin"),
    ),
];

#[derive(Default)]
struct Totals {
    cases: u64,
    errors: u64,
    ethernet_ok: u64,
    ipv4_ok: u64,
    tcp_ok: u64,
    dns_ok: u64,
    dhcp_ok: u64,
    http_ok: u64,
    json_ok: u64,
    digest: u64,
}

fn exercise(bytes: &[u8], totals: &mut Totals) {
    if EthernetFrame::decode(bytes).is_ok() {
        totals.ethernet_ok += 1;
    }
    let _ = EthernetFrame::decode_with_fcs(bytes);
    let _ = ArpPacket::parse(bytes);
    let packet = Ipv4Packet::parse(bytes, false);
    if let Ok(packet) = &packet {
        totals.ipv4_ok += 1;
        if packet.header.is_fragment() {
            let mut reassembler = Reassembler::new(ReassemblyConfig {
                max_datagrams: 4,
                max_bytes_per_datagram: 2048,
                max_total_bytes: 4096,
                timeout_us: 1000,
            });
            let _ = reassembler.insert(packet, 0);
            let _ = reassembler.expire(1000);
        }
    }
    let _ = Ipv4Packet::parse(bytes, true);
    let _ = IcmpPacket::parse(bytes, true);
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    if TcpSegment::parse(bytes, src, dst, false).is_ok() {
        totals.tcp_ok += 1;
    }
    let _ = TcpSegment::parse(bytes, src, dst, true);
    let _ = UdpDatagram::parse(bytes, src, dst, true);
    if DnsMessage::parse(bytes).is_ok() {
        totals.dns_ok += 1;
    }
    if DhcpMessage::parse(bytes).is_ok() {
        totals.dhcp_ok += 1;
    }
    let _ = decode_request(bytes);
    let _ = parse_response_header(bytes);
    if http::parse(&mut Cursor::new(bytes.to_vec())).is_ok() {
        totals.http_ok += 1;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if json::parse(text).is_ok() {
            totals.json_ok += 1;
        }
        totals.digest ^= fnv1a(text.as_bytes()).rotate_left(1);
    } else {
        totals.errors += 1;
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn mutate(base: &[u8], rng: &mut Rng, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(base);
    let mutations = 1 + rng.below(12) as usize;
    for _ in 0..mutations {
        match rng.below(6) {
            0 if !out.is_empty() => {
                let index = rng.below(out.len() as u64) as usize;
                out[index] ^= (rng.next_u32() & 0xff) as u8;
            }
            1 if !out.is_empty() => {
                let index = rng.below(out.len() as u64) as usize;
                out[index] = rng.next_u32() as u8;
            }
            2 if !out.is_empty() => {
                let cut = rng.below(out.len() as u64) as usize;
                out.truncate(cut);
            }
            3 => {
                let add = rng.below(32) as usize;
                for _ in 0..add {
                    out.push(rng.next_u32() as u8);
                }
            }
            4 if out.len() >= 2 => {
                let offset = rng.below(out.len() as u64) as usize;
                let len = (1 + rng.below(32) as usize).min(out.len() - offset);
                let copy = out[offset..offset + len].to_vec();
                out.splice(offset..offset, copy);
            }
            _ if !out.is_empty() => {
                let index = rng.below(out.len() as u64) as usize;
                out[index] = out[index].wrapping_add(1);
            }
            _ => {}
        }
    }
}

fn main() {
    let iterations: u64 = std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000)
        .min(5_000_000);
    let seed: u64 = std::env::var("FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_0f0f);
    let mut rng = Rng::new(seed);
    let mut totals = Totals::default();
    let mut buffer = Vec::with_capacity(1024);
    for case in 0..iterations {
        if case % 4 == 3 {
            let len = rng.below(600) as usize;
            buffer.clear();
            buffer.extend((0..len).map(|_| rng.next_u32() as u8));
        } else {
            let (_, corpus) = CORPUS[rng.below(CORPUS.len() as u64) as usize];
            mutate(corpus, &mut rng, &mut buffer);
        }
        exercise(&buffer, &mut totals);
        totals.cases += 1;
    }
    println!(
        "fuzz seed={seed} iterations={} cases={} digest={:016x}",
        iterations, totals.cases, totals.digest
    );
    println!(
        "parsed-ok ethernet={} ipv4={} tcp={} dns={} dhcp={} http={} json={} utf8-errors={}",
        totals.ethernet_ok,
        totals.ipv4_ok,
        totals.tcp_ok,
        totals.dns_ok,
        totals.dhcp_ok,
        totals.http_ok,
        totals.json_ok,
        totals.errors
    );
}
