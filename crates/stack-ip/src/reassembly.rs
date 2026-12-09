//! Bounded IPv4 fragment reassembly.
//!
//! Design choices:
//! * Overlaps are rejected, never silently merged. Overlapping fragments are a
//!   classic evasion technique.
//! * Duplicate identical fragments are ignored.
//! * Per-datagram bytes, datagram count and total buffered bytes are capped.
//! * Entries expire on the owner's clock.
//! * A datagram is only delivered when bytes from offset 0 through the final
//!   fragment are present with no holes.

use crate::error::{IpError, Result};
use crate::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use std::collections::BTreeMap;

/// Hard limits for the reassembler. All fields are clamped by [`Self::sanitized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblyConfig {
    /// Maximum concurrent partial datagrams.
    pub max_datagrams: usize,
    /// Maximum buffered payload bytes for one datagram.
    pub max_bytes_per_datagram: usize,
    /// Maximum buffered payload bytes across all datagrams.
    pub max_total_bytes: usize,
    /// Entry lifetime in microseconds.
    pub timeout_us: u64,
}

impl Default for ReassemblyConfig {
    fn default() -> Self {
        Self {
            max_datagrams: 64,
            max_bytes_per_datagram: 65_535,
            max_total_bytes: 2 * 1024 * 1024,
            timeout_us: 30_000_000,
        }
    }
}

impl ReassemblyConfig {
    /// Clamps zero/absurd values to a sound minimum.
    pub fn sanitized(mut self) -> Self {
        self.max_datagrams = self.max_datagrams.clamp(1, 4096);
        self.max_bytes_per_datagram = self.max_bytes_per_datagram.clamp(8, 65_535);
        self.max_total_bytes = self
            .max_total_bytes
            .clamp(8, 64 * 1024 * 1024);
        self.timeout_us = self.timeout_us.max(1);
        self
    }
}

/// A partial datagram.
#[derive(Debug)]
struct Slot {
    header: Ipv4Header,
    created_us: u64,
    /// Payload pieces keyed by byte offset.
    pieces: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
    /// Total payload length learned from the fragment without MF.
    final_len: Option<usize>,
}

impl Slot {
    fn new(header: Ipv4Header, now_us: u64) -> Self {
        Self {
            header,
            created_us: now_us,
            pieces: BTreeMap::new(),
            bytes: 0,
            final_len: None,
        }
    }

    fn is_complete(&self) -> bool {
        let Some(total) = self.final_len else {
            return false;
        };
        if total == 0 {
            return true;
        }
        let mut cursor = 0usize;
        for (&offset, data) in &self.pieces {
            if offset > cursor {
                return false;
            }
            cursor = cursor.max(offset.saturating_add(data.len()));
            if cursor >= total {
                return true;
            }
        }
        cursor == total
    }

    fn assemble(&self) -> Result<Vec<u8>> {
        let total = self.final_len.ok_or(IpError::BadFragment)?;
        let mut out = Vec::with_capacity(total);
        let mut cursor = 0usize;
        for (&offset, data) in &self.pieces {
            if offset != cursor {
                if offset > cursor {
                    return Err(IpError::BadFragment);
                }
                // Should have been rejected at insertion; defensive check.
                return Err(IpError::OverlapConflict);
            }
            let take = (total - cursor).min(data.len());
            out.extend_from_slice(&data[..take]);
            cursor += take;
            if cursor == total {
                break;
            }
        }
        if out.len() == total {
            Ok(out)
        } else {
            Err(IpError::BadFragment)
        }
    }
}

/// Identifies a fragmented datagram: source, destination, protocol, ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReassemblyKey {
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// IP protocol byte.
    pub protocol: u8,
    /// Datagram identification.
    pub id: u16,
}

impl From<&Ipv4Header> for ReassemblyKey {
    fn from(h: &Ipv4Header) -> Self {
        Self {
            src: h.src,
            dst: h.dst,
            protocol: h.protocol.as_u8(),
            id: h.identification,
        }
    }
}

/// Bounded fragment reassembler.
#[derive(Debug)]
pub struct Reassembler {
    slots: BTreeMap<ReassemblyKey, Slot>,
    total_bytes: usize,
    config: ReassemblyConfig,
    expired: u64,
    rejected_overlaps: u64,
}

impl Reassembler {
    /// Creates a reassembler with sanitized limits.
    pub fn new(config: ReassemblyConfig) -> Self {
        Self {
            slots: BTreeMap::new(),
            total_bytes: 0,
            config: config.sanitized(),
            expired: 0,
            rejected_overlaps: 0,
        }
    }

    /// Configuration in effect.
    pub fn config(&self) -> ReassemblyConfig {
        self.config
    }

    /// Inserts a fragment. Returns `Some(packet)` once the datagram is complete.
    pub fn insert(&mut self, packet: &Ipv4Packet, now_us: u64) -> Result<Option<Ipv4Packet>> {
        let header = &packet.header;
        if !header.is_fragment() {
            return Err(IpError::BadFragment);
        }
        if header.fragment_offset != 0 && packet.payload.is_empty() {
            return Err(IpError::BadFragment);
        }
        let offset = usize::from(header.fragment_offset) * 8;
        let end = offset
            .checked_add(packet.payload.len())
            .ok_or(IpError::BadFragment)?;
        if end > 65_535 {
            return Err(IpError::BadFragment);
        }
        if header.flags.more_fragments && packet.payload.len() % 8 != 0 {
            return Err(IpError::BadFragment);
        }

        let key: ReassemblyKey = header.into();
        if !self.slots.contains_key(&key) {
            if self.slots.len() >= self.config.max_datagrams {
                return Err(IpError::CapacityExceeded);
            }
            self.slots
                .insert(key, Slot::new(header.clone(), now_us));
        }
        let slot = self.slots.get_mut(&key).ok_or(IpError::BadFragment)?;

        if let Some(total) = slot.final_len {
            if end > total {
                self.slots.remove(&key);
                return Err(IpError::OverlapConflict);
            }
        }

        // Check the two neighbouring pieces for overlaps. A BTreeMap keyed by
        // exact start offset makes duplicates distinguishable.
        if let Some(existing) = slot.pieces.get(&offset) {
            if existing.as_slice() == packet.payload.as_slice() {
                if !header.flags.more_fragments {
                    slot.final_len = Some(end);
                    if slot.is_complete() {
                        return self.finish(key);
                    }
                }
                return Ok(None);
            }
            self.slots.remove(&key);
            self.rejected_overlaps = self.rejected_overlaps.saturating_add(1);
            return Err(IpError::OverlapConflict);
        }
        let mut overlap = false;
        if let Some((&prev_off, prev)) = slot.pieces.range(..offset).next_back() {
            if prev_off + prev.len() > offset {
                overlap = true;
            }
        }
        if !overlap {
            if let Some((&next_off, _)) = slot.pieces.range(offset..).next() {
                if end > next_off {
                    overlap = true;
                }
            }
        }
        if overlap {
            self.slots.remove(&key);
            self.rejected_overlaps = self.rejected_overlaps.saturating_add(1);
            return Err(IpError::OverlapConflict);
        }

        if slot.bytes + packet.payload.len() > self.config.max_bytes_per_datagram
            || self.total_bytes + packet.payload.len() > self.config.max_total_bytes
        {
            return Err(IpError::CapacityExceeded);
        }
        slot.bytes += packet.payload.len();
        self.total_bytes += packet.payload.len();
        if !header.flags.more_fragments {
            slot.final_len = Some(end);
        }
        slot.pieces.insert(offset, packet.payload.clone());

        if slot.is_complete() {
            self.finish(key)
        } else {
            Ok(None)
        }
    }

    fn finish(&mut self, key: ReassemblyKey) -> Result<Option<Ipv4Packet>> {
        let slot = self.slots.remove(&key).ok_or(IpError::BadFragment)?;
        self.total_bytes = self.total_bytes.saturating_sub(slot.bytes);
        let assembled = match slot.assemble() {
            Ok(bytes) => bytes,
            Err(err) => return Err(err),
        };
        let mut header = slot.header;
        header.flags.more_fragments = false;
        header.flags.dont_fragment = false;
        header.fragment_offset = 0;
        header.total_len = (header.header_len() + assembled.len()) as u16;
        header.checksum = 0;
        Ok(Some(Ipv4Packet {
            header,
            payload: assembled,
        }))
    }

    /// Drops expired entries and returns how many were removed.
    pub fn expire(&mut self, now_us: u64) -> usize {
        let mut removed = Vec::new();
        for (key, slot) in &self.slots {
            if now_us.saturating_sub(slot.created_us) >= self.config.timeout_us {
                removed.push(*key);
            }
        }
        for key in &removed {
            if let Some(slot) = self.slots.remove(key) {
                self.total_bytes = self.total_bytes.saturating_sub(slot.bytes);
                self.expired = self.expired.saturating_add(1);
            }
        }
        removed.len()
    }

    /// Number of partial datagrams.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when no partial datagrams are buffered.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Buffered payload bytes.
    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Total entries expired over the lifetime of the reassembler.
    pub fn expired(&self) -> u64 {
        self.expired
    }

    /// Total overlap rejections.
    pub fn rejected_overlaps(&self) -> u64 {
        self.rejected_overlaps
    }

    /// Drops all partial datagrams.
    pub fn clear(&mut self) {
        self.slots.clear();
        self.total_bytes = 0;
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(ReassemblyConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4::{Ipv4Addr, Ipv4Header, Protocol};

    fn packet(payload: Vec<u8>) -> Ipv4Packet {
        let mut header = Ipv4Header::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Protocol::Icmp,
        );
        header.identification = 99;
        Ipv4Packet::new(header, payload).unwrap()
    }

    #[test]
    fn out_of_order_reassembly() {
        let original = packet((0..=255u8).cycle().take(2000).collect());
        let frags = original.fragment(600).unwrap();
        assert!(frags.len() > 1);
        let mut r = Reassembler::default();
        let mut order: Vec<usize> = (0..frags.len()).collect();
        order.reverse();
        let mut done = None;
        for (i, idx) in order.iter().enumerate() {
            if let Some(p) = r.insert(&frags[*idx], i as u64).unwrap() {
                done = Some(p);
            }
        }
        let reassembled = done.expect("complete");
        assert_eq!(reassembled.payload, original.payload);
        assert_eq!(reassembled.header.total_len as usize, 20 + 2000);
        assert!(!reassembled.header.is_fragment());
        assert!(r.is_empty());
        assert_eq!(r.buffered_bytes(), 0);
        let raw = reassembled.encode().unwrap();
        assert!(Ipv4Packet::parse(&raw, true).is_ok());
    }

    #[test]
    fn duplicate_is_ignored_and_overlap_rejected() {
        let original = packet(vec![7u8; 600]);
        let frags = original.fragment(200).unwrap();
        let mut r = Reassembler::default();
        assert!(r.insert(&frags[0], 0).unwrap().is_none());
        assert!(r.insert(&frags[0], 1).unwrap().is_none());
        assert_eq!(r.buffered_bytes(), frags[0].payload.len());
        let mut bad = frags[1].clone();
        bad.payload = vec![9; 8];
        bad.header.fragment_offset = 10; // byte 80, inside fragment 0
        assert_eq!(r.insert(&bad, 2), Err(IpError::OverlapConflict));
        assert!(r.is_empty());
    }

    #[test]
    fn conflict_evicts_entry() {
        let original = packet(vec![1; 1000]);
        let frags = original.fragment(300).unwrap();
        let mut r = Reassembler::default();
        assert!(r.insert(&frags[0], 0).unwrap().is_none());
        let mut bad = frags[1].clone();
        bad.payload = vec![2; frags[1].payload.len()];
        bad.header.fragment_offset = 30; // 240, overlaps fragment 0
        assert!(r.insert(&bad, 1).is_err());
        assert!(r.is_empty());
    }

    #[test]
    fn missing_first_or_last_never_completes() {
        let original = packet(vec![3; 900]);
        let frags = original.fragment(200).unwrap();
        let mut r = Reassembler::default();
        for f in frags.iter().skip(1) {
            assert!(r.insert(f, 0).unwrap().is_none());
        }
        assert!(!r.is_empty());
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn bounds_and_expiry() {
        let config = ReassemblyConfig {
            max_datagrams: 1,
            max_bytes_per_datagram: 32,
            max_total_bytes: 32,
            timeout_us: 10,
        };
        let mut r = Reassembler::new(config);
        let original = packet(vec![5; 100]);
        let frags = original.fragment(40).unwrap();
        // First fragment is 20 payload bytes; fits.
        assert!(r.insert(&frags[0], 0).is_ok());
        let too_big = packet_with_id(vec![1; 100]);
        let big_frags = too_big.fragment(80).unwrap();
        assert_eq!(r.insert(&big_frags[0], 0), Err(IpError::CapacityExceeded)); // byte cap
        assert_eq!(r.expire(9), 0);
        assert_eq!(r.expire(10), 1);
        assert!(r.is_empty());
        assert_eq!(r.expired(), 1);
    }

    fn packet_with_id(payload: Vec<u8>) -> Ipv4Packet {
        let mut p = packet(payload);
        p.header.identification = 100;
        p
    }

    #[test]
    fn non_fragments_rejected() {
        let p = packet(vec![1; 10]);
        let mut r = Reassembler::default();
        assert_eq!(r.insert(&p, 0), Err(IpError::BadFragment));
    }

    #[test]
    fn overlapping_middle_is_rejected() {
        let original = packet(vec![0u8; 256]);
        let frags = original.fragment(128).unwrap();
        assert_eq!(frags.len(), 3);
        let mut r = Reassembler::default();
        r.insert(&frags[0], 0).unwrap();
        let mut mid = frags[1].clone();
        mid.header.fragment_offset = 4; // overlaps first fragment payload 0..104
        assert_eq!(r.insert(&mid, 1), Err(IpError::OverlapConflict));
    }
}
