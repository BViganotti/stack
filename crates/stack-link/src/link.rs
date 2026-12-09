//! Link model parameters, statistics, bounded frame queues and a learning
//! bridge MAC table.

use crate::error::{LinkError, Result};
use crate::ethernet::{EthernetFrame, MacAddr};
use std::collections::{BTreeMap, VecDeque};

/// A link identifier in a simulated topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(pub u32);

/// A switch port number local to a bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortId(pub u16);

/// Deterministic link impairment and capacity parameters.
///
/// Loss and duplication are expressed in parts per million so all decisions
/// can be made with integer PRNG draws. `reorder_ppm` means a frame is given
/// extra delay and may arrive after a later frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkConfig {
    /// Maximum frame payload accepted by the link.
    pub mtu: usize,
    /// One-way propagation delay in microseconds.
    pub delay_us: u64,
    /// Maximum additional random delay in microseconds.
    pub jitter_us: u64,
    /// Loss probability, 0..=1_000_000.
    pub loss_ppm: u32,
    /// Duplication probability, 0..=1_000_000.
    pub duplicate_ppm: u32,
    /// Reordering probability, 0..=1_000_000.
    pub reorder_ppm: u32,
    /// Serialization bandwidth in bytes per second (0 means unlimited).
    pub bandwidth_bps: u64,
    /// Bounded transmit queue capacity in frames.
    pub queue_frames: usize,
    /// Bounded transmit queue capacity in bytes.
    pub queue_bytes: usize,
    /// Partitions drop everything while false.
    pub up: bool,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            delay_us: 2_000,
            jitter_us: 0,
            loss_ppm: 0,
            duplicate_ppm: 0,
            reorder_ppm: 0,
            bandwidth_bps: 100_000_000,
            queue_frames: 256,
            queue_bytes: 512 * 1024,
            up: true,
        }
    }
}

impl LinkConfig {
    /// A clean low-latency link.
    pub fn clean() -> Self {
        Self::default()
    }

    /// A lossy, jittery link suitable for a demo.
    pub fn lossy(loss_ppm: u32) -> Self {
        Self {
            delay_us: 8_000,
            jitter_us: 3_000,
            loss_ppm: loss_ppm.min(1_000_000),
            duplicate_ppm: 5_000,
            reorder_ppm: 10_000,
            bandwidth_bps: 10_000_000,
            ..Self::default()
        }
    }

    /// Returns a copy with probabilities clamped to a valid range.
    pub fn sanitized(mut self) -> Self {
        self.mtu = self.mtu.clamp(64, 1500);
        self.loss_ppm = self.loss_ppm.min(1_000_000);
        self.duplicate_ppm = self.duplicate_ppm.min(1_000_000);
        self.reorder_ppm = self.reorder_ppm.min(1_000_000);
        self.queue_frames = self.queue_frames.max(1);
        self.queue_bytes = self.queue_bytes.max(64);
        self
    }

    /// Serialization delay for a frame of `frame_len` bytes including FCS.
    pub fn serialization_us(&self, frame_len: usize) -> u64 {
        if self.bandwidth_bps == 0 {
            0
        } else {
            let bits = (frame_len as u64).saturating_add(20).saturating_mul(8);
            bits.saturating_mul(1_000_000).div_ceil(self.bandwidth_bps)
        }
    }
}

/// Monotonic counters for a link. All updates saturate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Frames accepted for transmission.
    pub tx_frames: u64,
    /// Frames delivered to a receiver.
    pub rx_frames: u64,
    /// Bytes accepted for transmission, including Ethernet+FCS framing.
    pub tx_bytes: u64,
    /// Bytes delivered.
    pub rx_bytes: u64,
    /// Frames dropped by impairment, queue overflow or partition.
    pub dropped_frames: u64,
    /// Duplicated transmissions injected.
    pub duplicated_frames: u64,
    /// Frames deliberately reordered.
    pub reordered_frames: u64,
    /// Frames rejected as malformed.
    pub malformed_frames: u64,
}

impl LinkStats {
    /// Records a transmitted frame of `bytes` wire bytes.
    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_frames = self.tx_frames.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
    }

    /// Records a delivered frame of `bytes` wire bytes.
    pub fn record_rx(&mut self, bytes: usize) {
        self.rx_frames = self.rx_frames.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
    }

    /// Records a drop.
    pub fn record_drop(&mut self) {
        self.dropped_frames = self.dropped_frames.saturating_add(1);
    }
}

/// A bounded, byte-accounted FIFO of Ethernet frames.
///
/// The queue is the backpressure point between a host's IP layer and a slow
/// link. Pushing while full drops the *new* frame and reports it, so a remote
/// sender can never evict already-queued local work.
#[derive(Debug, Clone)]
pub struct FrameQueue {
    frames: VecDeque<EthernetFrame>,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
    dropped: u64,
}

impl FrameQueue {
    /// Creates a queue with independent frame and byte caps.
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            bytes: 0,
            max_frames: max_frames.max(1),
            max_bytes: max_bytes.max(64),
            dropped: 0,
        }
    }

    /// Pushes a frame, returning `false` and dropping it when full.
    pub fn push(&mut self, frame: EthernetFrame) -> bool {
        let len = frame.wire_len();
        if self.frames.len() >= self.max_frames || self.bytes + len > self.max_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.bytes += len;
        self.frames.push_back(frame);
        true
    }

    /// Pops the oldest frame.
    pub fn pop(&mut self) -> Option<EthernetFrame> {
        let frame = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(frame.wire_len());
        Some(frame)
    }

    /// Number of queued frames.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// True when no frames are queued.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Queued bytes measured as Ethernet wire bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Frames refused because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Clears queued frames but keeps the drop counter.
    pub fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
    }
}

/// A bounded MAC learning table used by the simulated bridge.
#[derive(Debug, Clone)]
pub struct MacTable {
    entries: BTreeMap<MacAddr, (PortId, u64)>,
    capacity: usize,
}

impl Default for MacTable {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl MacTable {
    /// Creates a table with a hard entry cap.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Learns a source MAC on a port. Returns true when a new binding was
    /// inserted, false when refreshed/ignored. Broadcast/multicast sources are
    /// never learned. When full, the least-recently-seen entry is evicted.
    pub fn learn(&mut self, mac: MacAddr, port: PortId, now_us: u64) -> bool {
        if mac.is_multicast() {
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&mac) {
            *entry = (port, now_us);
            return false;
        }
        if self.entries.len() >= self.capacity {
            if let Some((&victim, _)) = self
                .entries
                .iter()
                .min_by_key(|(mac, (_, seen))| (*seen, **mac))
            {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(mac, (port, now_us));
        true
    }

    /// Looks up the port for a unicast MAC.
    pub fn lookup(&self, mac: MacAddr) -> Option<PortId> {
        if mac.is_multicast() {
            return None;
        }
        self.entries.get(&mac).map(|(port, _)| *port)
    }

    /// Drops entries older than `max_age_us` relative to `now_us`.
    pub fn age(&mut self, now_us: u64, max_age_us: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, (_, seen)| now_us.saturating_sub(*seen) <= max_age_us);
        before - self.entries.len()
    }

    /// Number of learned addresses.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no addresses are learned.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clears all bindings.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Decides the bridge output ports for a frame, learning the source port.
///
/// Unknown unicast and all multicast traffic is flooded to every port except
/// the ingress port. A known unicast is forwarded only to its learned port.
pub fn bridge_decision(
    table: &mut MacTable,
    frame: &EthernetFrame,
    ingress: PortId,
    port_count: u16,
    now_us: u64,
) -> Vec<PortId> {
    table.learn(frame.src, ingress, now_us);
    if let Some(port) = table.lookup(frame.dst) {
        if port != ingress {
            return vec![port];
        }
        return Vec::new();
    }
    (0..port_count)
        .map(PortId)
        .filter(|port| *port != ingress)
        .collect()
}

/// Validates that a decoded frame is consistent with a link's MTU.
pub fn check_mtu(frame: &EthernetFrame, mtu: usize) -> Result<()> {
    if frame.payload.len() > mtu {
        Err(LinkError::PayloadTooLarge)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethernet::EtherType;

    fn frame(payload: usize) -> EthernetFrame {
        EthernetFrame::ipv4(MacAddr::BROADCAST, MacAddr::from_seed(1), vec![0; payload]).unwrap()
    }

    #[test]
    fn queue_is_bounded_by_frames_and_bytes() {
        let mut queue = FrameQueue::new(2, 1024);
        assert!(queue.push(frame(10)));
        assert!(queue.push(frame(10)));
        assert!(!queue.push(frame(10)));
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.bytes(), 2 * 28);
        assert!(queue.pop().is_some());
        assert_eq!(queue.bytes(), 28);
        assert!(queue.push(frame(10)));
        queue.clear();
        assert!(queue.is_empty());
        assert_eq!(queue.dropped(), 1);
    }

    #[test]
    fn queue_enforces_byte_cap() {
        let mut queue = FrameQueue::new(10, 64);
        assert!(queue.push(frame(10)));
        assert!(!queue.push(frame(100)));
        assert_eq!(queue.bytes(), 28);
    }

    #[test]
    fn mac_table_learns_unicast_only_and_evicts() {
        let mut table = MacTable::new(2);
        let a = MacAddr::from_seed(1);
        let b = MacAddr::from_seed(2);
        let c = MacAddr::from_seed(3);
        assert!(table.learn(a, PortId(1), 10));
        assert!(!table.learn(a, PortId(2), 20));
        assert_eq!(table.lookup(a), Some(PortId(2)));
        assert!(!table.learn(MacAddr::BROADCAST, PortId(1), 30));
        assert!(table.learn(b, PortId(1), 30));
        assert!(table.learn(c, PortId(2), 40));
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup(a), None);
        assert_eq!(table.age(100, 50), 2);
    }

    #[test]
    fn bridge_floods_unknown_and_forwards_known() {
        let mut table = MacTable::new(8);
        let a = MacAddr::from_seed(1);
        let b = MacAddr::from_seed(2);
        let f = EthernetFrame::new(b, a, EtherType::Ipv4, vec![0; 4]).unwrap();
        assert_eq!(
            bridge_decision(&mut table, &f, PortId(0), 3, 1),
            vec![PortId(1), PortId(2)]
        );
        table.learn(b, PortId(2), 5);
        assert_eq!(
            bridge_decision(&mut table, &f, PortId(0), 3, 6),
            vec![PortId(2)]
        );
        assert!(bridge_decision(&mut table, &f, PortId(2), 3, 7).is_empty());
    }

    #[test]
    fn link_config_clamps_and_computes_delay() {
        let cfg = LinkConfig {
            loss_ppm: 2_000_000,
            mtu: 9000,
            queue_frames: 0,
            ..LinkConfig::default()
        }
        .sanitized();
        assert_eq!(cfg.loss_ppm, 1_000_000);
        assert_eq!(cfg.mtu, 1500);
        assert_eq!(cfg.queue_frames, 1);
        let clean = LinkConfig::default();
        assert!(clean.serialization_us(1500) > 0);
        assert_eq!(
            LinkConfig {
                bandwidth_bps: 0,
                ..clean
            }
            .serialization_us(1500),
            0
        );
    }

    #[test]
    fn stats_saturate() {
        let mut stats = LinkStats {
            tx_frames: u64::MAX,
            ..LinkStats::default()
        };
        stats.record_tx(100);
        assert_eq!(stats.tx_frames, u64::MAX);
        stats.record_rx(10);
        stats.record_drop();
        assert_eq!(stats.rx_bytes, 10);
    }

    #[test]
    fn mtu_check() {
        let f = frame(1500);
        assert!(check_mtu(&f, 1500).is_ok());
        assert_eq!(check_mtu(&f, 1400), Err(LinkError::PayloadTooLarge));
    }
}
