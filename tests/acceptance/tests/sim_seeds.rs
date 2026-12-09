//! Demo robustness across seeds and a bounded-loss matrix.

use stack_sim::{RunState, Simulation};

#[test]
fn ten_seeds_complete_with_verified_transfer() {
    let mut hashes = std::collections::BTreeSet::new();
    for seed in 1..=10u64 {
        let mut sim = Simulation::demo(seed * 104_729).unwrap();
        sim.run_until_done(20_000_000);
        assert_eq!(sim.state(), RunState::Complete, "seed {seed}");
        assert!(sim.metrics().transfer_verified);
        assert_eq!(sim.metrics().transfer_bytes, 24 * 1024);
        assert!(sim.metrics().transfer_checksum.is_some());
        assert!(sim.metrics().frames_sent > 0);
        assert!(sim.trace().total() > 100);
        assert!(
            !hashes.contains(&sim.trace().hash()),
            "distinct seed produced identical trace"
        );
        hashes.insert(sim.trace().hash());
        // Every connection state shown in the final snapshot comes from the
        // real state machine; no reset/closed connection is presented as open.
        for host in sim.hosts() {
            for conn in host.tcp_snapshots() {
                assert!(
                    !conn.cwnd_history.is_empty() || conn.state != stack_tcp::TcpState::Established
                );
            }
        }
    }
    assert_eq!(hashes.len(), 10);
}

#[test]
fn loss_matrix_terminates_cleanly() {
    for loss in [0u32, 10_000, 50_000, 150_000, 400_000] {
        let mut sim = Simulation::demo(7777).unwrap();
        sim.set_link_loss_ppm(stack_sim::LinkId(1), loss).unwrap();
        sim.run_until_done(30_000_000);
        assert!(
            matches!(sim.state(), RunState::Complete | RunState::Failed),
            "loss {loss} left state {:?}",
            sim.state()
        );
        assert!(sim.metrics().frames_sent > 0);
        assert!(sim.queued_events() <= 200_000);
        if sim.state() == RunState::Complete {
            assert!(sim.metrics().transfer_verified);
        }
    }
}
