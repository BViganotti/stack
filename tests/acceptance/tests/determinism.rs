//! Deterministic replay and trace invariants for the event-driven simulation.

use stack_sim::{LinkId, RunState, Simulation};

#[test]
fn same_seed_same_trace_hash_metrics_and_state() {
    for seed in [1u64, 42, 0x5eed, 0xffff_0001] {
        let mut a = Simulation::demo(seed).unwrap();
        let mut b = Simulation::demo(seed).unwrap();
        a.run_until_done(15_000_000);
        b.run_until_done(15_000_000);
        assert_eq!(a.state(), RunState::Complete, "seed {seed}");
        assert_eq!(a.trace().hash(), b.trace().hash(), "seed {seed}");
        assert_eq!(a.trace().total(), b.trace().total());
        assert_eq!(a.metrics(), b.metrics());
        assert_eq!(a.processed_events(), b.processed_events());
        assert_eq!(a.now_us(), b.now_us());
        assert!(a.metrics().transfer_verified);
        assert_eq!(a.metrics().transfer_bytes, 24 * 1024);
    }
}

#[test]
fn distinct_seeds_produce_distinct_traces() {
    let mut a = Simulation::demo(11).unwrap();
    let mut b = Simulation::demo(12).unwrap();
    a.run_until_done(15_000_000);
    b.run_until_done(15_000_000);
    assert_ne!(a.trace().hash(), b.trace().hash());
}

#[test]
fn partition_prevents_app_completion_until_healed() {
    let mut sim = Simulation::demo(7).unwrap();
    sim.set_link_up(LinkId(1), false).unwrap();
    sim.run_until_done(1_000_000);
    assert_eq!(sim.state(), RunState::Running);
    assert!(!sim.metrics().transfer_verified);
    sim.set_link_up(LinkId(1), true).unwrap();
    sim.run_until_done(20_000_000);
    assert_eq!(sim.state(), RunState::Complete);
    assert!(sim.metrics().transfer_verified);
}

#[test]
fn queue_and_trace_are_bounded_even_under_loss() {
    let mut sim = Simulation::demo(99).unwrap();
    sim.set_link_loss_ppm(LinkId(1), 150_000).unwrap();
    sim.run_until_done(30_000_000);
    assert!(sim.trace().len() <= sim.trace().capacity());
    assert!(sim.queued_events() <= 200_000);
    assert!(sim.dropped_events() < 1_000);
    assert!(sim.metrics().frames_sent > 0);
    assert!(sim.metrics().frames_dropped > 0);
    // Even with heavy loss the deterministic engine must terminate in a
    // defined state, never hang or panic.
    assert!(matches!(sim.state(), RunState::Complete | RunState::Failed));
}
