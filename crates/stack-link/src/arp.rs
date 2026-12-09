//! ARP for Ethernet over IPv4, plus a bounded cache.
//!
//! The wire format is the 28-byte RFC 826 / RFC 5227 packet for Ethernet
//! hardware and IPv4 protocol addresses. Unsupported hardware/protocol pairs
//! are rejected rather than guessed at.

use crate::error::{LinkError, Result};
use crate::ethernet::MacAddr;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// An IPv4 address as carried by ARP. The IP layer owns the canonical
/// address type; this copy keeps `stack-link` dependency-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArpIpv4(pub [u8; 4]);

impl ArpIpv4 {
    /// The all-zeros "this host" address.
    pub const UNSPECIFIED: Self = Self([0; 4]);
    /// The limited broadcast address.
    pub const BROADCAST: Self = Self([255; 4]);

    /// Builds from octets.
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    /// Raw octets.
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    /// True for the limited broadcast address.
    pub const fn is_broadcast(self) -> bool {
        matches!(self.0, [255, 255, 255, 255])
    }
}

impl fmt::Display for ArpIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl FromStr for ArpIpv4 {
    type Err = LinkError;

    fn from_str(s: &str) -> Result<Self> {
        let mut out = [0u8; 4];
        let mut parts = s.split('.');
        for slot in &mut out {
            let part = parts.next().ok_or(LinkError::BadIpv4)?;
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LinkError::BadIpv4);
            }
            let value: u16 = part.parse().map_err(|_| LinkError::BadIpv4)?;
            if value > 255 {
                return Err(LinkError::BadIpv4);
            }
            *slot = value as u8;
        }
        if parts.next().is_some() {
            return Err(LinkError::BadIpv4);
        }
        Ok(Self(out))
    }
}

/// ARP operation code with unknown values preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArpOperation {
    /// Request (1).
    Request,
    /// Reply (2).
    Reply,
    /// Reverse request (3).
    ReverseRequest,
    /// Reverse reply (4).
    ReverseReply,
    /// An unassigned operation.
    Unknown(u16),
}

impl ArpOperation {
    /// Parses a wire operation.
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::Request,
            2 => Self::Reply,
            3 => Self::ReverseRequest,
            4 => Self::ReverseReply,
            other => Self::Unknown(other),
        }
    }

    /// Wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Request => 1,
            Self::Reply => 2,
            Self::ReverseRequest => 3,
            Self::ReverseReply => 4,
            Self::Unknown(v) => v,
        }
    }
}

/// The fixed Ethernet/IPv4 ARP packet. `hlen = 6`, `plen = 4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    /// Hardware type (must be 1 for Ethernet).
    pub hardware_type: u16,
    /// Protocol type (must be `0x0800` for IPv4).
    pub protocol_type: u16,
    /// Operation.
    pub operation: ArpOperation,
    /// Sender hardware address.
    pub sender_mac: MacAddr,
    /// Sender protocol address.
    pub sender_ip: ArpIpv4,
    /// Target hardware address (zeroed in requests).
    pub target_mac: MacAddr,
    /// Target protocol address.
    pub target_ip: ArpIpv4,
}

impl ArpPacket {
    /// Encoded length of a supported packet.
    pub const WIRE_LEN: usize = 28;

    /// Builds an ARP request.
    pub fn request(sender_mac: MacAddr, sender_ip: ArpIpv4, target_ip: ArpIpv4) -> Self {
        Self {
            hardware_type: 1,
            protocol_type: 0x0800,
            operation: ArpOperation::Request,
            sender_mac,
            sender_ip,
            target_mac: MacAddr::ZERO,
            target_ip,
        }
    }

    /// Builds an ARP reply.
    pub fn reply(
        sender_mac: MacAddr,
        sender_ip: ArpIpv4,
        target_mac: MacAddr,
        target_ip: ArpIpv4,
    ) -> Self {
        Self {
            hardware_type: 1,
            protocol_type: 0x0800,
            operation: ArpOperation::Reply,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        }
    }

    /// Parses and validates the fixed 28-byte packet. Trailing padding is
    /// tolerated (Ethernet minimum frame padding), but another complete packet
    /// is not: only the first 28 bytes are considered.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < Self::WIRE_LEN {
            return Err(LinkError::Truncated);
        }
        let hardware_type = u16::from_be_bytes([data[0], data[1]]);
        let protocol_type = u16::from_be_bytes([data[2], data[3]]);
        let hlen = data[4];
        let plen = data[5];
        if hardware_type != 1 || protocol_type != 0x0800 || hlen != 6 || plen != 4 {
            return Err(LinkError::UnsupportedArp);
        }
        let operation = ArpOperation::from_u16(u16::from_be_bytes([data[6], data[7]]));
        let mut sender = [0u8; 6];
        sender.copy_from_slice(&data[8..14]);
        let sender_ip = ArpIpv4([data[14], data[15], data[16], data[17]]);
        let mut target = [0u8; 6];
        target.copy_from_slice(&data[18..24]);
        let target_ip = ArpIpv4([data[24], data[25], data[26], data[27]]);
        Ok(Self {
            hardware_type,
            protocol_type,
            operation,
            sender_mac: MacAddr(sender),
            sender_ip,
            target_mac: MacAddr(target),
            target_ip,
        })
    }

    /// Serializes to exactly 28 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(&self.hardware_type.to_be_bytes());
        out.extend_from_slice(&self.protocol_type.to_be_bytes());
        out.push(6);
        out.push(4);
        out.extend_from_slice(&self.operation.as_u16().to_be_bytes());
        out.extend_from_slice(&self.sender_mac.0);
        out.extend_from_slice(&self.sender_ip.0);
        out.extend_from_slice(&self.target_mac.0);
        out.extend_from_slice(&self.target_ip.0);
        out
    }

    /// A concise human-readable summary for the packet inspector.
    pub fn summary(&self) -> String {
        match self.operation {
            ArpOperation::Request => format!("who has {}? tell {}", self.target_ip, self.sender_ip),
            ArpOperation::Reply => format!(
                "{} is at {}",
                self.sender_ip,
                self.sender_mac.to_colon_string()
            ),
            other => format!("ARP op {} from {}", other.as_u16(), self.sender_ip),
        }
    }
}

/// One learned ARP binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpEntry {
    /// Hardware address.
    pub mac: MacAddr,
    /// Absolute expiry in microseconds on the owner's clock.
    pub expires_at: u64,
}

/// A bounded, expiring ARP cache with deterministic ordering.
#[derive(Debug, Clone)]
pub struct ArpCache {
    entries: BTreeMap<ArpIpv4, ArpEntry>,
    capacity: usize,
}

impl Default for ArpCache {
    fn default() -> Self {
        Self::new(128)
    }
}

impl ArpCache {
    /// Creates a cache with the given hard capacity. A zero capacity is
    /// clamped to one so the cache can always make progress.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Number of live entries (including not-yet-expired stale entries).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Hard capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Inserts a binding, replacing an existing one. When full, the entry
    /// closest to expiry is evicted; ties break on address order. Returns the
    /// evicted address, if any.
    pub fn insert(
        &mut self,
        ip: ArpIpv4,
        mac: MacAddr,
        now_us: u64,
        ttl_us: u64,
    ) -> Option<ArpIpv4> {
        if let Some(existing) = self.entries.get_mut(&ip) {
            *existing = ArpEntry {
                mac,
                expires_at: now_us.saturating_add(ttl_us.max(1)),
            };
            return None;
        }
        let mut evicted = None;
        if self.entries.len() >= self.capacity {
            if let Some((&victim, _)) = self
                .entries
                .iter()
                .min_by_key(|(ip, e)| (e.expires_at, **ip))
            {
                self.entries.remove(&victim);
                evicted = Some(victim);
            }
        }
        self.entries.insert(
            ip,
            ArpEntry {
                mac,
                expires_at: now_us.saturating_add(ttl_us.max(1)),
            },
        );
        evicted
    }

    /// Looks up a live binding, expiring it lazily when stale.
    pub fn lookup(&mut self, ip: ArpIpv4, now_us: u64) -> Option<MacAddr> {
        match self.entries.get(&ip) {
            Some(entry) if entry.expires_at > now_us => Some(entry.mac),
            Some(_) => {
                self.entries.remove(&ip);
                None
            }
            None => None,
        }
    }

    /// Non-mutating lookup that ignores expiry (for diagnostics).
    pub fn peek(&self, ip: ArpIpv4) -> Option<ArpEntry> {
        self.entries.get(&ip).copied()
    }

    /// Removes all expired entries and returns how many were dropped.
    pub fn expire(&mut self, now_us: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.expires_at > now_us);
        before - self.entries.len()
    }

    /// Removes a single binding.
    pub fn remove(&mut self, ip: ArpIpv4) -> Option<ArpEntry> {
        self.entries.remove(&ip)
    }

    /// Clears everything.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Iterates in address order.
    pub fn iter(&self) -> impl Iterator<Item = (&ArpIpv4, &ArpEntry)> {
        self.entries.iter()
    }
}

/// Default ARP cache lifetime in microseconds (120 seconds).
pub const ARP_TTL_US: u64 = 120_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    const A_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
    const B_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);
    const A_IP: ArpIpv4 = ArpIpv4([10, 0, 0, 1]);
    const B_IP: ArpIpv4 = ArpIpv4([10, 0, 0, 2]);

    #[test]
    fn packet_round_trip() {
        let request = ArpPacket::request(A_MAC, A_IP, B_IP);
        let raw = request.encode();
        assert_eq!(raw.len(), 28);
        assert_eq!(ArpPacket::parse(&raw).unwrap(), request);
        assert_eq!(request.summary(), "who has 10.0.0.2? tell 10.0.0.1");

        let reply = ArpPacket::reply(B_MAC, B_IP, A_MAC, A_IP);
        assert_eq!(ArpPacket::parse(&reply.encode()).unwrap(), reply);
        assert!(reply.summary().contains("is at 02:00"));
    }

    #[test]
    fn packet_rejects_truncation_and_unsupported_fields() {
        assert_eq!(ArpPacket::parse(&[]), Err(LinkError::Truncated));
        let mut raw = ArpPacket::request(A_MAC, A_IP, B_IP).encode();
        for (index, value) in [(0usize, 6u8), (2, 0x86), (4, 5), (5, 16)] {
            let mut bad = raw.clone();
            bad[index] = value;
            assert_eq!(ArpPacket::parse(&bad), Err(LinkError::UnsupportedArp));
        }
        raw.push(0xaa);
        assert!(ArpPacket::parse(&raw).is_ok(), "padding tolerated");
    }

    #[test]
    fn unknown_operation_survives_round_trip() {
        let mut packet = ArpPacket::request(A_MAC, A_IP, B_IP);
        packet.operation = ArpOperation::Unknown(99);
        assert_eq!(
            ArpPacket::parse(&packet.encode()).unwrap().operation,
            ArpOperation::Unknown(99)
        );
    }

    #[test]
    fn cache_expiry_and_eviction() {
        let mut cache = ArpCache::new(2);
        assert_eq!(cache.insert(A_IP, A_MAC, 0, 100), None);
        assert_eq!(cache.lookup(A_IP, 99), Some(A_MAC));
        assert_eq!(cache.lookup(A_IP, 100), None);
        assert!(cache.is_empty());

        assert_eq!(cache.insert(A_IP, A_MAC, 0, 100), None);
        assert_eq!(cache.insert(B_IP, B_MAC, 0, 100), None);
        let third = ArpIpv4([10, 0, 0, 3]);
        let evicted = cache.insert(third, A_MAC, 0, 100);
        assert!(evicted.is_some());
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.expire(101), 2);
    }

    #[test]
    fn refresh_does_not_evict() {
        let mut cache = ArpCache::new(1);
        cache.insert(A_IP, A_MAC, 0, 50);
        assert_eq!(cache.insert(A_IP, B_MAC, 10, 100), None);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lookup(A_IP, 20), Some(B_MAC));
    }

    #[test]
    fn address_parsing_is_strict() {
        assert_eq!(
            "10.1.2.3".parse::<ArpIpv4>().unwrap().octets(),
            [10, 1, 2, 3]
        );
        for bad in [
            "",
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.256",
            "1.2..3",
            "a.b.c.d",
            " 1.2.3.4",
        ] {
            assert!(bad.parse::<ArpIpv4>().is_err(), "{bad:?}");
        }
    }
}
