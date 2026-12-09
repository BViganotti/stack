//! Self-contained benchmark harness. No criterion, no external crates: each
//! number printed here is measured with `std::time::Instant` on this machine.

use stack_app::dns::{DnsMessage, DnsName, DnsType};
use stack_app::udp::UdpDatagram;
use stack_ip::checksum::internet_checksum;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use stack_ip::reassembly::{Reassembler, ReassemblyConfig};
use stack_link::ethernet::EthernetFrame;
use stack_sim::{RunState, Simulation};
use stack_studio::StudioState;
use stack_tcp::segment::{TcpFlags, TcpSegment};
use std::hint::black_box;
use std::time::Instant;

struct Measurement {
    name: &'static str,
    iterations: u64,
    total_ns: u128,
    checksum: u64,
}

impl Measurement {
    fn ns_per_op(&self) -> f64 {
        self.total_ns as f64 / self.iterations as f64
    }
    fn ops_per_sec(&self) -> f64 {
        1_000_000_000.0 / self.ns_per_op()
    }
    fn line(&self) -> String {
        format!(
            "{:<28} iters={:>9} ns/op={:>10.2} ops/s={:>12.0} checksum={:016x}",
            self.name,
            self.iterations,
            self.ns_per_op(),
            self.ops_per_sec(),
            self.checksum
        )
    }
}

fn measure<F>(name: &'static str, iterations: u64, mut f: F) -> Measurement
where
    F: FnMut(u64) -> u64,
{
    for i in 0..1_000 {
        black_box(f(i));
    }
    let start = Instant::now();
    let mut checksum = 0u64;
    for i in 0..iterations {
        checksum = checksum.wrapping_add(f(i));
    }
    let total_ns = start.elapsed().as_nanos();
    black_box(checksum);
    Measurement {
        name,
        iterations,
        total_ns,
        checksum,
    }
}

fn valid_frame() -> Vec<u8> {
    let mut segment = TcpSegment::new(
        40000,
        80,
        0x1020_3040,
        0x5060_7080,
        TcpFlags::ACK.union(TcpFlags::PSH),
        64240,
    );
    segment.payload = vec![0xab; 1200];
    let tcp = segment
        .encode(
            stack_ip::Ipv4Addr::new(10, 0, 0, 1),
            stack_ip::Ipv4Addr::new(10, 0, 0, 2),
        )
        .unwrap();
    let mut header = stack_ip::Ipv4Header::new(
        stack_ip::Ipv4Addr::new(10, 0, 0, 1),
        stack_ip::Ipv4Addr::new(10, 0, 0, 2),
        stack_ip::Protocol::Tcp,
    );
    header.identification = 7;
    let packet = stack_ip::Ipv4Packet::new(header, tcp)
        .unwrap()
        .encode()
        .unwrap();
    let frame = EthernetFrame::ipv4(
        stack_link::MacAddr([2, 0, 0, 0, 0, 2]),
        stack_link::MacAddr([2, 0, 0, 0, 0, 1]),
        packet,
    )
    .unwrap();
    frame.encode_with_fcs()
}

fn main() {
    let iterations: u64 = std::env::var("BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000)
        .clamp(1_000, 10_000_000);
    println!(
        "stack-bench version={} iterations={iterations}",
        stack_studio::assets::VERSION
    );
    println!("machine stdout is real measured time; no synthetic samples");

    let frame = valid_frame();
    let ip = Ipv4Packet::parse(&frame[14..frame.len() - 4], true).unwrap();
    let ip_bytes = ip.encode().unwrap();
    let mut tcp_segment =
        TcpSegment::new(50000, 443, 0x1122_3344, 0x5566_7788, TcpFlags::ACK, 65535);
    tcp_segment.payload = vec![0x5a; 1200];
    let tcp_bytes = tcp_segment
        .encode(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
        .unwrap();
    let mut udp = UdpDatagram::new(53000, 53, vec![0x42; 512]).unwrap();
    let udp_bytes = udp
        .encode(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
        .unwrap();
    let dns = DnsMessage::query(7, DnsName::parse("files.stack.local").unwrap(), DnsType::A)
        .encode()
        .unwrap();
    let mut big_header = Ipv4Header::new(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        Protocol::Udp,
    );
    big_header.identification = 99;
    let big_packet = Ipv4Packet::new(big_header, vec![0x77; 4000]).unwrap();
    let fragment_iters = (iterations / 10).max(1_000);
    let sim_iters = 5u64;
    let snapshot_iters = 40u64;
    let measurements = vec![
        measure("ethernet_decode_fcs", iterations, |_| {
            let decoded = EthernetFrame::decode_with_fcs(black_box(&frame)).unwrap();
            decoded.payload.len() as u64
        }),
        measure("ethernet_encode_fcs", iterations, |_| {
            let decoded = EthernetFrame::decode_with_fcs(black_box(&frame)).unwrap();
            black_box(decoded.encode_with_fcs()).len() as u64
        }),
        measure("crc32_fcs", iterations, |_| {
            u64::from(stack_link::crc32(black_box(&frame)))
        }),
        measure("internet_checksum_1254", iterations, |_| {
            u64::from(internet_checksum(black_box(&frame)))
        }),
        measure("ipv4_parse_verify", iterations, |_| {
            let packet = Ipv4Packet::parse(black_box(&ip_bytes), true).unwrap();
            packet.payload.len() as u64
        }),
        measure("ipv4_encode", iterations, |_| {
            black_box(ip.encode().unwrap()).len() as u64
        }),
        measure("fragment_reassemble_4k", fragment_iters, |_| {
            let fragments = big_packet.fragment(600).unwrap();
            let mut reassembler = Reassembler::new(ReassemblyConfig::default());
            let mut complete = 0u64;
            for fragment in &fragments {
                if reassembler.insert(fragment, 1).unwrap().is_some() {
                    complete += 1;
                }
            }
            complete
        }),
        measure("tcp_parse_verify", iterations, |_| {
            let segment = TcpSegment::parse(
                black_box(&tcp_bytes),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                true,
            )
            .unwrap();
            segment.payload.len() as u64
        }),
        measure("tcp_encode", iterations, |_| {
            let mut segment = tcp_segment.clone();
            black_box(
                segment
                    .encode(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
                    .unwrap(),
            )
            .len() as u64
        }),
        measure("udp_parse_verify", iterations, |_| {
            let datagram = UdpDatagram::parse(
                black_box(&udp_bytes),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                true,
            )
            .unwrap();
            datagram.payload.len() as u64
        }),
        measure("dns_query_parse", iterations, |_| {
            let message = DnsMessage::parse(black_box(&dns)).unwrap();
            message.questions.len() as u64
        }),
        measure("sim_demo_full_run", sim_iters, |i| {
            let mut sim = Simulation::demo(0x1000 + i).unwrap();
            sim.run_until_done(12_000_000);
            let verified = sim.metrics().transfer_verified;
            let bytes = sim.metrics().transfer_bytes;
            assert_eq!(sim.state(), RunState::Complete);
            assert!(verified);
            bytes
        }),
        measure("studio_snapshot_260", snapshot_iters, |i| {
            let mut state = StudioState::new(0x2000 + i).unwrap();
            state.step_ms(500);
            black_box(state.snapshot(260)).to_string().len() as u64
        }),
    ];
    for measurement in &measurements {
        println!("{}", measurement.line());
    }

    // A final full demo prints the measurable end-to-end evidence.
    let mut sim = Simulation::demo(0x5eed).unwrap();
    let start = Instant::now();
    sim.run_until_done(12_000_000);
    let elapsed = start.elapsed();
    let metrics = sim.metrics();
    println!(
        "demo_e2e state={:?} sim_us={} events={} trace={} transfer={} verified={} checksum={:?} retrans={} fast={} timeouts={} throughput_bps={} wall_ms={:.3}",
        sim.state(),
        sim.now_us(),
        sim.processed_events(),
        sim.trace().total(),
        metrics.transfer_bytes,
        metrics.transfer_verified,
        metrics.transfer_checksum,
        metrics.tcp_retransmissions,
        metrics.tcp_fast_retransmits,
        metrics.tcp_timeouts,
        metrics.throughput_bps(),
        elapsed.as_secs_f64() * 1000.0
    );
    println!("trace_hash={:016x}", sim.trace().hash());
}
