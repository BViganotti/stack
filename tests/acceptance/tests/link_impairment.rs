//! Link impairment invariant sweep: deterministic plans, bounded in-flight
//! state, partition semantics and honest counters.

use stack_link::link::LinkConfig;
use stack_sim::{DropReason, LinkId, LinkRuntime, Rng};

fn config(seed: u64) -> LinkConfig {
    LinkConfig {
        delay_us: 1_000 + seed % 9_000,
        jitter_us: seed % 4_000,
        loss_ppm: (seed % 40) as u32 * 25_000,
        duplicate_ppm: (seed % 7) as u32 * 12_000,
        reorder_ppm: (seed % 5) as u32 * 10_000,
        bandwidth_bps: 1_000_000 + (seed % 4) * 1_000_000,
        queue_frames: 8,
        queue_bytes: 4096,
        up: true,
        ..LinkConfig::default()
    }
}

#[test]
fn thousand_impairment_plans_are_deterministic_and_bounded() {
    for case in 0..1000u64 {
        let cfg = config(case);
        let mut a = LinkRuntime::new(LinkId(case as u32 + 1), cfg);
        let mut b = a.clone();
        let mut ra = Rng::new(case + 1);
        let mut rb = Rng::new(case + 1);
        for _ in 0..32 {
            let pa = a.transmit(150, &mut ra);
            let pb = b.transmit(150, &mut rb);
            assert_eq!(pa, pb, "case {case}");
            if let Some(delay) = pa.delay_us {
                assert!(delay > 0);
                if let Some(dup) = pa.duplicate_delay_us {
                    assert!(dup >= delay);
                }
            } else {
                assert!(pa.dropped.is_some());
            }
            assert!(a.in_flight() <= cfg.queue_frames.max(1));
            assert!(a.in_flight_bytes() <= cfg.queue_bytes.max(64));
            if pa.delay_us.is_some() {
                a.delivered(150);
                b.delivered(150);
                if pa.duplicate_delay_us.is_some() {
                    a.duplicate_delivered(150);
                    b.duplicate_delivered(150);
                }
            }
            if a.in_flight() == 0 {
                assert_eq!(a.in_flight_bytes(), 0);
            }
        }
        assert_eq!(a.stats(), b.stats());
        assert_eq!(a.stats().tx_frames, 32);
        assert!(a.stats().dropped_frames <= 32);
        assert!(a.stats().rx_frames <= 64);
    }
}

#[test]
fn partitions_loss_and_queue_caps_are_honest() {
    let mut link = LinkRuntime::new(
        LinkId(1),
        LinkConfig {
            delay_us: 1,
            bandwidth_bps: 0,
            loss_ppm: 0,
            duplicate_ppm: 0,
            reorder_ppm: 0,
            queue_frames: 2,
            queue_bytes: 300,
            up: true,
            ..LinkConfig::default()
        },
    );
    let mut rng = Rng::new(5);
    assert!(link.transmit(100, &mut rng).delay_us.is_some());
    assert!(link.transmit(100, &mut rng).delay_us.is_some());
    assert_eq!(
        link.transmit(100, &mut rng).dropped,
        Some(DropReason::QueueFull)
    );
    link.delivered(100);
    link.delivered(100);
    assert_eq!(link.in_flight(), 0);
    assert_eq!(link.in_flight_bytes(), 0);
    link.set_up(false);
    assert_eq!(
        link.transmit(10, &mut rng).dropped,
        Some(DropReason::Partition)
    );
    link.set_up(true);
    let mut always_loss = LinkRuntime::new(
        LinkId(2),
        LinkConfig {
            loss_ppm: 1_000_000,
            ..LinkConfig::default()
        },
    );
    for _ in 0..50 {
        assert_eq!(
            always_loss.transmit(64, &mut rng).dropped,
            Some(DropReason::Loss)
        );
    }
    assert_eq!(always_loss.stats().dropped_frames, 50);
    assert_eq!(always_loss.stats().rx_frames, 0);
}
