//! Deterministic link impairment planning: delay, serialization, loss,
//! duplication, reordering and capacity.

use crate::ids::LinkId;
use crate::prng::Rng;
use stack_link::link::{LinkConfig, LinkStats};

/// Where a frame was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Operator partition.
    Partition,
    /// Loss impairment.
    Loss,
    /// Bounded link queue full.
    QueueFull,
}

impl DropReason {
    /// Stable label for traces.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Partition => "partition",
            Self::Loss => "loss",
            Self::QueueFull => "queue-full",
        }
    }
}

/// The result of offering one frame to a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlan {
    /// First copy delivery delay, if any.
    pub delay_us: Option<u64>,
    /// Extra copy delivery delay for duplication.
    pub duplicate_delay_us: Option<u64>,
    /// Loss/drop reason when the frame never reaches the other side.
    pub dropped: Option<DropReason>,
    /// Wire bytes accounted against the link.
    pub wire_len: usize,
    /// Whether the first copy was deliberately reordered.
    pub reordered: bool,
}

/// Mutable runtime state for one bidirectional link.
#[derive(Debug, Clone)]
pub struct LinkRuntime {
    id: LinkId,
    config: LinkConfig,
    stats: LinkStats,
    in_flight_frames: usize,
    in_flight_bytes: usize,
    up: bool,
}

impl LinkRuntime {
    /// Creates a runtime from a sanitized config.
    pub fn new(id: LinkId, config: LinkConfig) -> Self {
        Self {
            id,
            config: config.sanitized(),
            stats: LinkStats::default(),
            in_flight_frames: 0,
            in_flight_bytes: 0,
            up: config.up,
        }
    }

    /// Link id.
    pub fn id(&self) -> LinkId {
        self.id
    }

    /// Active config.
    pub fn config(&self) -> LinkConfig {
        self.config
    }

    /// Replace parameters (used by Studio impairment controls).
    pub fn set_config(&mut self, config: LinkConfig) {
        self.config = config.sanitized();
        self.up = config.up;
    }

    /// Partition/unpartition.
    pub fn set_up(&mut self, up: bool) {
        self.up = up;
        self.config.up = up;
    }

    /// True when not partitioned.
    pub fn is_up(&self) -> bool {
        self.up
    }

    /// Counters.
    pub fn stats(&self) -> LinkStats {
        self.stats
    }

    /// Current in-flight frames.
    pub fn in_flight(&self) -> usize {
        self.in_flight_frames
    }

    /// Current in-flight bytes.
    pub fn in_flight_bytes(&self) -> usize {
        self.in_flight_bytes
    }

    /// Plans delivery of one frame. On success the frame counts as in flight
    /// until the simulator calls [`Self::delivered`].
    pub fn transmit(&mut self, wire_len: usize, rng: &mut Rng) -> TxPlan {
        self.stats.record_tx(wire_len);
        if !self.up {
            self.stats.record_drop();
            return TxPlan {
                delay_us: None,
                duplicate_delay_us: None,
                dropped: Some(DropReason::Partition),
                wire_len,
                reordered: false,
            };
        }
        if rng.chance_ppm(self.config.loss_ppm) {
            self.stats.record_drop();
            return TxPlan {
                delay_us: None,
                duplicate_delay_us: None,
                dropped: Some(DropReason::Loss),
                wire_len,
                reordered: false,
            };
        }
        if self.in_flight_frames >= self.config.queue_frames
            || self.in_flight_bytes.saturating_add(wire_len) > self.config.queue_bytes
        {
            self.stats.record_drop();
            return TxPlan {
                delay_us: None,
                duplicate_delay_us: None,
                dropped: Some(DropReason::QueueFull),
                wire_len,
                reordered: false,
            };
        }
        let serialize = self.config.serialization_us(wire_len);
        let jitter = rng.jitter_us(self.config.jitter_us);
        let mut delay = self
            .config
            .delay_us
            .saturating_add(serialize)
            .saturating_add(jitter);
        let reordered = rng.chance_ppm(self.config.reorder_ppm);
        if reordered {
            delay = delay.saturating_add(
                self.config
                    .delay_us
                    .saturating_mul(2)
                    .saturating_add(self.config.jitter_us)
                    .max(1),
            );
            self.stats.reordered_frames = self.stats.reordered_frames.saturating_add(1);
        }
        let duplicate_delay_us = if rng.chance_ppm(self.config.duplicate_ppm) {
            self.stats.duplicated_frames = self.stats.duplicated_frames.saturating_add(1);
            Some(
                delay
                    .saturating_add(self.config.delay_us)
                    .saturating_add(rng.jitter_us(self.config.jitter_us.max(1))),
            )
        } else {
            None
        };
        self.in_flight_frames = self.in_flight_frames.saturating_add(1);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(wire_len);
        TxPlan {
            delay_us: Some(delay.max(1)),
            duplicate_delay_us,
            dropped: None,
            wire_len,
            reordered,
        }
    }

    /// Records that the first copy was delivered, releasing link capacity.
    /// Duplicate copies do not count against capacity twice.
    pub fn delivered(&mut self, wire_len: usize) {
        self.in_flight_frames = self.in_flight_frames.saturating_sub(1);
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(wire_len);
        self.stats.record_rx(wire_len);
    }

    /// Records an additional duplicate delivery without capacity accounting.
    pub fn duplicate_delivered(&mut self, wire_len: usize) {
        self.stats.record_rx(wire_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> LinkConfig {
        LinkConfig {
            delay_us: 1_000,
            jitter_us: 0,
            loss_ppm: 0,
            duplicate_ppm: 0,
            reorder_ppm: 0,
            bandwidth_bps: 0,
            queue_frames: 2,
            queue_bytes: 1024,
            up: true,
            ..LinkConfig::default()
        }
    }

    #[test]
    fn deterministic_same_seed_same_plan() {
        let mut a = LinkRuntime::new(
            LinkId(1),
            LinkConfig {
                loss_ppm: 500_000,
                duplicate_ppm: 300_000,
                reorder_ppm: 200_000,
                jitter_us: 500,
                ..config()
            },
        );
        let mut b = a.clone();
        let mut ra = Rng::new(99);
        let mut rb = Rng::new(99);
        for _ in 0..64 {
            let pa = a.transmit(100, &mut ra);
            let pb = b.transmit(100, &mut rb);
            assert_eq!(pa, pb);
            if pa.delay_us.is_some() {
                a.delivered(100);
                b.delivered(100);
            }
        }
    }

    #[test]
    fn partition_drops_everything() {
        let mut link = LinkRuntime::new(LinkId(1), config());
        link.set_up(false);
        let plan = link.transmit(100, &mut Rng::new(1));
        assert_eq!(plan.dropped, Some(DropReason::Partition));
        assert_eq!(link.stats().dropped_frames, 1);
        assert_eq!(link.in_flight(), 0);
    }

    #[test]
    fn queue_capacity_releases() {
        let mut link = LinkRuntime::new(LinkId(1), config());
        let mut rng = Rng::new(2);
        assert!(link.transmit(100, &mut rng).delay_us.is_some());
        assert!(link.transmit(100, &mut rng).delay_us.is_some());
        let rejected = link.transmit(100, &mut rng);
        assert_eq!(rejected.dropped, Some(DropReason::QueueFull));
        link.delivered(100);
        assert!(link.transmit(100, &mut rng).delay_us.is_some());
    }

    #[test]
    fn duplicate_and_reorder_counters() {
        let mut link = LinkRuntime::new(
            LinkId(1),
            LinkConfig {
                duplicate_ppm: 1_000_000,
                reorder_ppm: 1_000_000,
                ..config()
            },
        );
        let plan = link.transmit(50, &mut Rng::new(3));
        assert!(plan.duplicate_delay_us.unwrap() > plan.delay_us.unwrap());
        assert!(plan.reordered);
        assert_eq!(link.stats().duplicated_frames, 1);
        assert_eq!(link.stats().reordered_frames, 1);
        link.delivered(50);
        link.duplicate_delivered(50);
        assert_eq!(link.stats().rx_frames, 2);
    }

    #[test]
    fn serialization_delay_is_real() {
        let mut link = LinkRuntime::new(
            LinkId(1),
            LinkConfig {
                delay_us: 2_000,
                bandwidth_bps: 8_000, // 1000 bytes/s => 100 bytes in 0.1s
                ..config()
            },
        );
        let plan = link.transmit(100, &mut Rng::new(4));
        assert!(plan.delay_us.unwrap() >= 2_000 + 100_000);
    }
}
