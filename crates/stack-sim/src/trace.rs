//! Bounded packet/event traces with a deterministic content hash.

use crate::ids::{LinkId, NodeId};
use stack_ip::ipv4::Ipv4Addr;
use stack_link::MacAddr;
use std::collections::VecDeque;

/// Lowercase hex preview capped at `limit` bytes.
pub fn hex_preview(bytes: &[u8], limit: usize) -> String {
    let mut out = String::with_capacity(limit.saturating_mul(2));
    for byte in bytes.iter().take(limit) {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// High-level trace category used for filtering in the Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceKind {
    /// Ethernet frame accepted by a link.
    Frame,
    /// Frame delivered to a node.
    Delivery,
    /// Frame dropped by impairment/queue/partition.
    Drop,
    /// ARP request/reply/cache event.
    Arp,
    /// IPv4 routing or forwarding.
    Ip,
    /// ICMP exchange.
    Icmp,
    /// UDP send/receive.
    Udp,
    /// TCP segment/state event.
    Tcp,
    /// DNS query/answer.
    Dns,
    /// DHCP exchange.
    Dhcp,
    /// File transfer progress.
    Transfer,
    /// Application state.
    App,
    /// Simulator lifecycle.
    System,
}

impl TraceKind {
    /// Stable lowercase label for JSON.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Frame => "frame",
            Self::Delivery => "delivery",
            Self::Drop => "drop",
            Self::Arp => "arp",
            Self::Ip => "ip",
            Self::Icmp => "icmp",
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dns => "dns",
            Self::Dhcp => "dhcp",
            Self::Transfer => "transfer",
            Self::App => "app",
            Self::System => "system",
        }
    }
}

/// Decoded packet fields for the inspector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PacketDigest {
    /// Full wire length in bytes.
    pub wire_len: usize,
    /// Source MAC, when known.
    pub src_mac: Option<MacAddr>,
    /// Destination MAC, when known.
    pub dst_mac: Option<MacAddr>,
    /// Source IP, when known.
    pub src_ip: Option<Ipv4Addr>,
    /// Destination IP, when known.
    pub dst_ip: Option<Ipv4Addr>,
    /// Protocol label.
    pub protocol: String,
    /// Source port, when known.
    pub src_port: Option<u16>,
    /// Destination port, when known.
    pub dst_port: Option<u16>,
    /// TCP flags or ICMP type label.
    pub flags: String,
    /// TCP sequence, when known.
    pub seq: Option<u32>,
    /// TCP acknowledgement, when known.
    pub ack: Option<u32>,
    /// TCP/ICMP/DNS payload length.
    pub payload_len: usize,
    /// Bounded hex preview (first 96 wire bytes).
    pub preview_hex: String,
}

impl PacketDigest {
    /// A short layer summary.
    pub fn summary(&self) -> String {
        let mut out = format!("{} bytes", self.wire_len);
        if let (Some(src), Some(dst)) = (self.src_ip, self.dst_ip) {
            out.push_str(&format!(" {src} -> {dst}"));
        }
        if !self.protocol.is_empty() {
            out.push(' ');
            out.push_str(&self.protocol);
        }
        if let (Some(s), Some(d)) = (self.src_port, self.dst_port) {
            out.push_str(&format!(" {s}->{d}"));
        }
        if !self.flags.is_empty() {
            out.push(' ');
            out.push_str(&self.flags);
        }
        out
    }
}

/// One retained trace entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    /// Monotonic index.
    pub index: u64,
    /// Simulation time in microseconds.
    pub time_us: u64,
    /// Node that emitted the event, if any.
    pub node: Option<NodeId>,
    /// Link involved, if any.
    pub link: Option<LinkId>,
    /// Category.
    pub kind: TraceKind,
    /// Short bounded text.
    pub summary: String,
    /// Optional decoded packet.
    pub packet: Option<PacketDigest>,
}

/// A bounded ring of trace events and a rolling hash.
#[derive(Debug)]
pub struct TraceLog {
    events: VecDeque<TraceEvent>,
    capacity: usize,
    next_index: u64,
    total: u64,
    hash: u64,
}

impl TraceLog {
    /// Creates a trace log with a hard capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity.min(4096)),
            capacity: capacity.max(1),
            next_index: 0,
            total: 0,
            hash: 0xcbf2_9ce4_8422_2325,
        }
    }

    /// Appends an event, evicting the oldest when full. Returns its index.
    pub fn push(
        &mut self,
        time_us: u64,
        node: Option<NodeId>,
        link: Option<LinkId>,
        kind: TraceKind,
        summary: &str,
        packet: Option<PacketDigest>,
    ) -> u64 {
        let index = self.next_index;
        self.next_index = self.next_index.wrapping_add(1);
        self.total = self.total.saturating_add(1);
        let event = TraceEvent {
            index,
            time_us,
            node,
            link,
            kind,
            summary: truncate(summary, 160),
            packet,
        };
        self.hash = hash_event(self.hash, &event);
        self.events.push_back(event);
        while self.events.len() > self.capacity {
            self.events.pop_front();
        }
        index
    }

    /// Retained events in time order.
    pub fn entries(&self) -> impl Iterator<Item = &TraceEvent> {
        self.events.iter()
    }

    /// Most recent `n` events, oldest first, cloned for snapshotting.
    pub fn recent(&self, n: usize) -> Vec<TraceEvent> {
        let skip = self.events.len().saturating_sub(n);
        self.events.iter().skip(skip).cloned().collect()
    }

    /// Number retained.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// True when no events are retained.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Events ever pushed, including evicted ones.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Rolling deterministic hash of every event ever pushed.
    pub fn hash(&self) -> u64 {
        self.hash
    }

    /// Clears retained events and resets the hash/index.
    pub fn clear(&mut self) {
        self.events.clear();
        self.next_index = 0;
        self.total = 0;
        self.hash = 0xcbf2_9ce4_8422_2325;
    }
}

impl Default for TraceLog {
    fn default() -> Self {
        Self::new(20_000)
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let budget = max.saturating_sub(3);
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() + ch.len_utf8() > budget {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

fn hash_event(mut hash: u64, event: &TraceEvent) -> u64 {
    fn mix(hash: &mut u64, bytes: &[u8]) {
        for &byte in bytes {
            *hash ^= u64::from(byte);
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    mix(&mut hash, &event.index.to_le_bytes());
    mix(&mut hash, &event.time_us.to_le_bytes());
    mix(&mut hash, &[event.kind as u8]);
    mix(&mut hash, event.summary.as_bytes());
    if let Some(packet) = &event.packet {
        mix(&mut hash, packet.preview_hex.as_bytes());
        mix(&mut hash, &(packet.wire_len as u64).to_le_bytes());
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> PacketDigest {
        PacketDigest {
            wire_len: 60,
            src_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            protocol: "TCP".into(),
            src_port: Some(40000),
            dst_port: Some(80),
            flags: "ACK,PSH".into(),
            payload_len: 20,
            preview_hex: "4500...".into(),
            ..PacketDigest::default()
        }
    }

    #[test]
    fn ring_evicts_but_total_and_hash_progress() {
        let mut log = TraceLog::new(2);
        for i in 0..5 {
            log.push(
                i,
                Some(NodeId(1)),
                Some(LinkId(1)),
                TraceKind::Frame,
                "frame",
                None,
            );
        }
        assert_eq!(log.len(), 2);
        assert_eq!(log.total(), 5);
        assert_eq!(log.entries().next().unwrap().index, 3);
        assert_ne!(log.hash(), 0xcbf2_9ce4_8422_2325);
        assert_eq!(log.recent(10).len(), 2);
    }

    #[test]
    fn hash_is_deterministic_for_same_events() {
        let mut a = TraceLog::default();
        let mut b = TraceLog::default();
        for time in [1u64, 2, 3] {
            a.push(time, None, None, TraceKind::Ip, "packet", Some(digest()));
            b.push(time, None, None, TraceKind::Ip, "packet", Some(digest()));
        }
        assert_eq!(a.hash(), b.hash());
        b.push(4, None, None, TraceKind::Ip, "packet", None);
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn summaries_are_bounded_on_char_boundaries() {
        let mut log = TraceLog::new(4);
        let long = "é".repeat(200);
        log.push(0, None, None, TraceKind::App, &long, None);
        let event = log.entries().next().unwrap();
        assert!(event.summary.len() <= 160);
        assert!(event.summary.ends_with('…'));
    }

    #[test]
    fn digest_summary_contains_layers() {
        let s = digest().summary();
        assert!(s.contains("TCP"));
        assert!(s.contains("40000->80"));
        assert!(s.contains("10.0.0.1"));
    }

    #[test]
    fn clear_resets_retained_state() {
        let mut log = TraceLog::new(4);
        log.push(1, None, None, TraceKind::System, "x", None);
        log.clear();
        assert!(log.is_empty());
        assert_eq!(log.total(), 0);
        assert_eq!(log.hash(), 0xcbf2_9ce4_8422_2325);
    }
}
