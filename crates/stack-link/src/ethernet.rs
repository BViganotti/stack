//! Ethernet II frames, MAC addresses and the 32-bit frame check sequence.
//!
//! The implementation is deliberately conservative: frames larger than the
//! configured MTU are rejected, the optional FCS is verified on request, and
//! every read is bounds checked.

use crate::error::{LinkError, Result};
use std::fmt;
use std::str::FromStr;

/// A 48-bit IEEE 802 MAC address stored in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// The all-ones broadcast address.
    pub const BROADCAST: Self = Self([0xff; 6]);
    /// An all-zero, unassigned address.
    pub const ZERO: Self = Self([0; 6]);

    /// Constructs an address from six octets.
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the raw octets.
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// True when the least-significant bit of the first octet is set.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 == 1
    }

    /// True for the broadcast address.
    pub const fn is_broadcast(self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }

    /// True for a unicast station address (including zero, which is never a
    /// valid source on a real network but is syntactically unicast).
    pub const fn is_unicast(self) -> bool {
        !self.is_multicast()
    }

    /// True when the locally administered bit is set.
    pub const fn is_local(self) -> bool {
        self.0[0] & 2 == 2
    }

    /// Formats as `aa:bb:cc:dd:ee:ff`.
    pub fn to_colon_string(self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }

    /// Formats as `AABB.CCDD.EEFF`, the Cisco style used in the UI.
    pub fn to_cisco_string(self) -> String {
        format!(
            "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }

    /// Deterministically derives a locally administered unicast MAC from a
    /// seed. Used by the simulator for reproducible topologies.
    pub const fn from_seed(seed: u64) -> Self {
        // SplitMix64 finalizer, evaluated in const context.
        let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        let b = x.to_le_bytes();
        Self([
            (b[0] | 0x02) & 0xfe,
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
        ])
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_colon_string())
    }
}

impl FromStr for MacAddr {
    type Err = LinkError;

    fn from_str(s: &str) -> Result<Self> {
        parse_mac(s)
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_mac(s: &str) -> Result<MacAddr> {
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return Err(LinkError::BadMac);
    }
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let base = i * 3;
        let hi = hex_nibble(bytes[base]).ok_or(LinkError::BadMac)?;
        let lo = hex_nibble(bytes[base + 1]).ok_or(LinkError::BadMac)?;
        *slot = (hi << 4) | lo;
        if i < 5 && bytes[base + 2] != b':' {
            return Err(LinkError::BadMac);
        }
    }
    Ok(MacAddr(out))
}

/// Ethernet payload type, preserving unknown values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EtherType {
    /// IPv4 (`0x0800`).
    Ipv4,
    /// ARP (`0x0806`).
    Arp,
    /// IEEE 802.1Q VLAN tag (`0x8100`).
    Vlan,
    /// IPv6 (`0x86dd`), carried opaquely by this stack.
    Ipv6,
    /// Any unregistered type.
    Unknown(u16),
}

impl EtherType {
    /// Converts from the wire value.
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0x0800 => Self::Ipv4,
            0x0806 => Self::Arp,
            0x8100 => Self::Vlan,
            0x86dd => Self::Ipv6,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Ipv4 => 0x0800,
            Self::Arp => 0x0806,
            Self::Vlan => 0x8100,
            Self::Ipv6 => 0x86dd,
            Self::Unknown(v) => v,
        }
    }
}

impl fmt::Display for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4 => f.write_str("IPv4"),
            Self::Arp => f.write_str("ARP"),
            Self::Vlan => f.write_str("VLAN"),
            Self::Ipv6 => f.write_str("IPv6"),
            Self::Unknown(v) => write!(f, "0x{v:04x}"),
        }
    }
}

/// Default maximum Ethernet payload (without FCS).
pub const DEFAULT_MTU: usize = 1500;
/// An Ethernet header is 14 bytes: destination, source, ethertype.
pub const ETHERNET_HEADER_LEN: usize = 14;
/// The FCS is a 4-byte little-endian CRC-32.
pub const FCS_LEN: usize = 4;
/// Maximum payload accepted by [`EthernetFrame::decode`].
pub const MAX_PAYLOAD: usize = 1500;

/// A decoded Ethernet II frame. The FCS is not retained: [`Self::encode`]
/// computes a fresh one and [`EthernetFrame::decode_with_fcs`] validates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    /// Frame destination.
    pub dst: MacAddr,
    /// Frame source.
    pub src: MacAddr,
    /// Protocol identifier.
    pub ethertype: EtherType,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl EthernetFrame {
    /// Builds a frame, validating the payload bound.
    pub fn new(dst: MacAddr, src: MacAddr, ethertype: EtherType, payload: Vec<u8>) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD {
            return Err(LinkError::PayloadTooLarge);
        }
        Ok(Self {
            dst,
            src,
            ethertype,
            payload,
        })
    }

    /// Builds an IPv4 frame.
    pub fn ipv4(dst: MacAddr, src: MacAddr, payload: Vec<u8>) -> Result<Self> {
        Self::new(dst, src, EtherType::Ipv4, payload)
    }

    /// Builds an ARP frame.
    pub fn arp(dst: MacAddr, src: MacAddr, payload: Vec<u8>) -> Result<Self> {
        Self::new(dst, src, EtherType::Arp, payload)
    }

    /// Decodes a frame without FCS. Extra trailing bytes up to the MTU are
    /// treated as payload padding, matching how a NIC presents small frames.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < ETHERNET_HEADER_LEN {
            return Err(LinkError::Truncated);
        }
        let payload_len = data.len() - ETHERNET_HEADER_LEN;
        if payload_len > MAX_PAYLOAD {
            return Err(LinkError::PayloadTooLarge);
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&data[0..6]);
        src.copy_from_slice(&data[6..12]);
        let ethertype = EtherType::from_u16(u16::from_be_bytes([data[12], data[13]]));
        Ok(Self {
            dst: MacAddr(dst),
            src: MacAddr(src),
            ethertype,
            payload: data[ETHERNET_HEADER_LEN..].to_vec(),
        })
    }

    /// Decodes a frame that includes the trailing 4-byte FCS, verifying it.
    pub fn decode_with_fcs(data: &[u8]) -> Result<Self> {
        if data.len() < ETHERNET_HEADER_LEN + FCS_LEN {
            return Err(LinkError::Truncated);
        }
        let split = data.len() - FCS_LEN;
        let expected = u32::from_le_bytes([
            data[split],
            data[split + 1],
            data[split + 2],
            data[split + 3],
        ]);
        let actual = crc32(&data[..split]);
        if actual != expected {
            return Err(LinkError::BadFcs);
        }
        Self::decode(&data[..split])
    }

    /// Encodes the frame without an FCS.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ETHERNET_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.dst.0);
        out.extend_from_slice(&self.src.0);
        out.extend_from_slice(&self.ethertype.as_u16().to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Encodes the frame and appends a little-endian CRC-32 FCS.
    pub fn encode_with_fcs(&self) -> Vec<u8> {
        let mut out = self.encode();
        let fcs = crc32(&out);
        out.extend_from_slice(&fcs.to_le_bytes());
        out
    }

    /// Wire length including the FCS.
    pub fn wire_len(&self) -> usize {
        ETHERNET_HEADER_LEN + self.payload.len() + FCS_LEN
    }

    /// True when the destination is broadcast, multicast, or this station.
    pub fn is_for(&self, mac: MacAddr) -> bool {
        self.dst.is_broadcast() || self.dst.is_multicast() || self.dst == mac
    }
}

/// CRC-32/ISO-HDLC (the Ethernet FCS polynomial, reflected).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 1]);
    const B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 2]);

    #[test]
    fn mac_round_trip_and_flags() {
        let mac: MacAddr = "02:00:5e:10:00:01".parse().unwrap();
        assert_eq!(mac.to_string(), "02:00:5e:10:00:01");
        assert!(mac.is_unicast());
        assert!(mac.is_local());
        assert!(!mac.is_broadcast());
        assert!(MacAddr::BROADCAST.is_broadcast());
        assert!(MacAddr([1, 0, 0, 0, 0, 0]).is_multicast());
    }

    #[test]
    fn malformed_mac_strings_are_rejected() {
        for bad in [
            "",
            "02:00:00:00:00",
            "02-00-00-00-00-01",
            "gg:00:00:00:00:00",
            "02:00:00:00:00:01:00",
            " 2:00:00:00:00:01",
        ] {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ethertype_values_round_trip() {
        for v in [0x0800u16, 0x0806, 0x86dd, 0x1234, 0] {
            assert_eq!(EtherType::from_u16(v).as_u16(), v);
        }
        assert_eq!(EtherType::Ipv4.to_string(), "IPv4");
    }

    #[test]
    fn frame_round_trip_with_and_without_fcs() {
        let frame = EthernetFrame::ipv4(B, A, vec![1, 2, 3, 4]).unwrap();
        let raw = frame.encode();
        assert_eq!(raw.len(), 18);
        assert_eq!(EthernetFrame::decode(&raw).unwrap(), frame);

        let with_fcs = frame.encode_with_fcs();
        assert_eq!(with_fcs.len(), 22);
        assert_eq!(EthernetFrame::decode_with_fcs(&with_fcs).unwrap(), frame);

        let mut corrupt = with_fcs;
        corrupt[14] ^= 0x80;
        assert_eq!(
            EthernetFrame::decode_with_fcs(&corrupt),
            Err(LinkError::BadFcs)
        );
    }

    #[test]
    fn truncation_and_oversize_are_rejected() {
        assert_eq!(EthernetFrame::decode(&[]), Err(LinkError::Truncated));
        assert_eq!(EthernetFrame::decode(&[0; 13]), Err(LinkError::Truncated));
        let oversized = vec![0u8; ETHERNET_HEADER_LEN + MAX_PAYLOAD + 1];
        assert_eq!(
            EthernetFrame::decode(&oversized),
            Err(LinkError::PayloadTooLarge)
        );
        assert_eq!(
            EthernetFrame::new(A, B, EtherType::Ipv4, vec![0; MAX_PAYLOAD + 1]),
            Err(LinkError::PayloadTooLarge)
        );
    }

    #[test]
    fn fcs_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn seeded_macs_are_local_unicast_and_stable() {
        let a = MacAddr::from_seed(42);
        assert!(a.is_local());
        assert!(a.is_unicast());
        assert_eq!(a, MacAddr::from_seed(42));
        assert_ne!(a, MacAddr::from_seed(43));
    }

    #[test]
    fn frame_filter_and_wire_len() {
        let frame = EthernetFrame::ipv4(MacAddr::BROADCAST, A, vec![0; 10]).unwrap();
        assert!(frame.is_for(B));
        assert_size(frame.wire_len(), 28);
        let unicast = EthernetFrame::ipv4(B, A, vec![]).unwrap();
        assert!(unicast.is_for(B));
        assert!(!unicast.is_for(MacAddr([9, 9, 9, 9, 9, 9])));
    }

    fn assert_size(actual: usize, expected: usize) {
        assert_eq!(actual, expected);
    }
}
