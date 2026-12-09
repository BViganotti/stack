//! Reno congestion invariants over real lossy ACK feedback.

mod common;

use common::{handshake, pair};
use stack_tcp::TcpState;

#[test]
fn congestion_history_is_real_and_within_invariants() {
    let mut cases = 0;
    let mut total_retransmissions = 0u64;
    let mut total_fast = 0u64;
    let mut saw_growth = false;
    for case in 0..12u64 {
        let (mut client, mut server, mut network, _) =
            pair(9000 + case, 5_000 + (case as u32 * 2_000), 0);
        let mut now = 0u64;
        let (client_id, server_id) =
            handshake(&mut client, &mut server, &mut network, &mut now).unwrap();
        let payload: Vec<u8> = (0..16 * 1024).map(|i| (i as u8).wrapping_mul(31)).collect();
        let (accepted, events) = client.send(client_id, &payload, now).unwrap();
        assert_eq!(accepted, payload.len());
        network.schedule_events(events, true, now);
        let end = now + 30_000_000;
        while now < end {
            network.pump(
                &mut client,
                &mut server,
                &mut now,
                10_000,
                end,
                |_, _, _| {},
            );
            if server.snapshot(server_id).is_some_and(|s| {
                s.state == TcpState::Established && s.bytes_received >= payload.len() as u64
            }) {
                break;
            }
        }
        let snapshot = client.snapshot(client_id).unwrap();
        assert!(snapshot.bytes_received == 0);
        assert!(snapshot.bytes_sent >= payload.len() as u64);
        assert_eq!(snapshot.state, TcpState::Established);
        assert!(!snapshot.cwnd_history.is_empty(), "case {case}");
        let mut last_time = 0;
        let initial = snapshot.cwnd_history[0].cwnd;
        let mss = client.config().tcp.local_mss as u32;
        let max_cwnd = client.config().tcp.max_cwnd;
        let mut max_seen = 0;
        for sample in &snapshot.cwnd_history {
            assert!(sample.time_us >= last_time, "time must be monotonic");
            last_time = sample.time_us;
            assert!(sample.cwnd >= mss, "cwnd below one MSS");
            assert!(sample.cwnd <= max_cwnd, "cwnd above configured cap");
            assert!(sample.ssthresh >= 2 * mss, "ssthresh below two MSS");
            assert!(
                ["slow-start", "congestion-avoidance", "fast-recovery"]
                    .contains(&sample.state.name()),
                "unknown congestion state {}",
                sample.state.name()
            );
            max_seen = max_seen.max(sample.cwnd);
        }
        if max_seen > initial {
            saw_growth = true;
        }
        total_retransmissions += snapshot.retransmissions;
        total_fast += snapshot.fast_retransmits;
        cases += 1;
    }
    assert_eq!(cases, 12);
    assert!(saw_growth, "slow start should grow cwnd");
    assert!(total_retransmissions > 0, "lossy cases must retransmit");
    assert!(
        total_fast > 0,
        "duplicate ACK losses should trigger fast retransmit"
    );
}

#[test]
fn demo_cwnd_samples_are_bounded_and_ordered() {
    let mut sim = stack_sim::Simulation::demo(1234).unwrap();
    sim.run_until_done(15_000_000);
    let mut found = false;
    for host in sim.hosts() {
        for conn in host.tcp_snapshots() {
            if conn.cwnd_history.is_empty() {
                continue;
            }
            found = true;
            let mut last = 0;
            for sample in &conn.cwnd_history {
                assert!(sample.time_us <= sim.now_us());
                assert!(sample.time_us >= last);
                last = sample.time_us;
                assert!(sample.cwnd > 0);
                assert!(sample.cwnd <= host.config().endpoint.tcp.max_cwnd);
            }
        }
    }
    assert!(found, "demo should record cwnd samples");
    assert!(sim.metrics().transfer_verified);
}
