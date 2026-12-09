//! IPv4 addressing, headers, packet codec and fragmentation.
//!
//! Parsing is strict about version, IHL, total length and (optionally) the
//! header checksum. Options are carried opaquely; they are length-checked and
//! word aligned but not interpreted. Fragmentation is implemented at the
//! packet layer with 8-byte payload alignment and a bounded fragment count.

use crate::checksum::{internet_checksum, verify_checksum};
use crate::error::{IpError, Result};
use std::fmt;
use std::str::FromStr;

/// IPv4 address in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    /// Unspecified address `0.0.0.0`.
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);
    /// Limited broadcast `255.255.255.255`.
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);
    /// Loopback `127.0.0.1`.
    pub const LOCALHOST: Self = Self([127, 0, 0, 1]);

    /// Octet constructor.
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    /// Raw octets.
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    /// Big-endian integer value.
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    /// From big-endian integer value.
    pub const fn from_u32(value: u32) -> Self {
        Self(value.to_be_bytes())
    }

    /// True for `0.0.0.0`.
    pub const fn is_unspecified(self) -> bool {
        self.to_u32() == 0
    }

    /// True for `255.255.255.255`.
    pub const fn is_broadcast(self) -> bool {
        self.to_u32() == u32::MAX
    }

    /// True for `127.0.0.0/8`.
    pub const fn is_loopback(self) -> bool {
        self.0[0] == 127
    }

    /// True for `224.0.0.0/4`.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 0xf0 == 0xe0
    }

    /// True for `10/8`, `172.16/12` and `192.168/16`.
    pub const fn is_private(self) -> bool {
        let [a, b, _, _] = self.0;
        a == 10 || (a == 172 && b & 0xf0 == 16) || (a == 192 && b == 168)
    }

    /// True for `169.254.0.0/16`.
    pub const fn is_link_local(self) -> bool {
        self.0[0] == 169 && self.0[1] == 254
    }

    /// Applies a prefix mask.
    pub fn masked(self, prefix_len: u8) -> Self {
        Self::from_u32(self.to_u32() & prefix_mask(prefix_len.min(32)))
    }

    /// Network broadcast for a prefix.
    pub fn broadcast_for(self, prefix_len: u8) -> Self {
        let mask = prefix_mask(prefix_len.min(32));
        Self::from_u32(self.to_u32() | !mask)
    }

    /// True when the address belongs to the given prefix.
    pub fn in_prefix(self, prefix: Ipv4Prefix) -> bool {
        self.masked(prefix.len) == prefix.addr
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl FromStr for Ipv4Addr {
    type Err = IpError;

    fn from_str(s: &str) -> Result<Self> {
        let mut out = [0u8; 4];
        let mut parts = s.split('.');
        for slot in &mut out {
            let part = parts.next().ok_or(IpError::BadPrefix)?;
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IpError::BadPrefix);
            }
            let value: u16 = part.parse().map_err(|_| IpError::BadPrefix)?;
            if value > 255 {
                return Err(IpError::BadPrefix);
            }
            *slot = value as u8;
        }
        if parts.next().is_some() {
            return Err(IpError::BadPrefix);
        }
        Ok(Self(out))
    }
}

/// Returns the host-order prefix mask for a length in 0..=32.
pub const fn prefix_mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - len)
    }
}

/// A network prefix with host bits masked off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Prefix {
    /// Network address.
    pub addr: Ipv4Addr,
    /// Prefix length, 0..=32.
    pub len: u8,
}

impl Ipv4Prefix {
    /// Creates a prefix, masking host bits. Lengths above 32 are rejected.
    pub fn new(addr: Ipv4Addr, len: u8) -> Result<Self> {
        if len > 32 {
            return Err(IpError::BadPrefix);
        }
        Ok(Self {
            addr: addr.masked(len),
            len,
        })
    }

    /// Creates a host route (`/32`).
    pub const fn host(addr: Ipv4Addr) -> Self {
        Self { addr, len: 32 }
    }

    /// The default route `0.0.0.0/0`.
    pub const fn default_route() -> Self {
        Self {
            addr: Ipv4Addr::UNSPECIFIED,
            len: 0,
        }
    }

    /// Number of addresses in the prefix.
    pub fn size(self) -> u64 {
        1u64 << (32 - u32::from(self.len.min(32)))
    }

    /// True when another prefix is fully contained in this one.
    pub fn contains_prefix(self, other: Ipv4Prefix) -> bool {
        other.len >= self.len && other.addr.masked(self.len) == self.addr
    }

    /// True when the address is in the prefix.
    pub fn contains(self, addr: Ipv4Addr) -> bool {
        addr.masked(self.len) == self.addr
    }

    /// The network broadcast address.
    pub fn broadcast(self) -> Ipv4Addr {
        self.addr.broadcast_for(self.len)
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Ipv4Prefix {
    type Err = IpError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr, len) = s.split_once('/').ok_or(IpError::BadPrefix)?;
        let addr: Ipv4Addr = addr.parse()?;
        if len.is_empty() || len.len() > 2 {
            return Err(IpError::BadPrefix);
        }
        let len: u8 = len.parse().map_err(|_| IpError::BadPrefix)?;
        Self::new(addr, len)
    }
}

/// IP protocol numbers used by the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// ICMP.
    Icmp,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// OSPF (routing).
    Ospf,
    /// Any other protocol.
    Other(u8),
}

impl Protocol {
    /// Parses a protocol byte.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            89 => Self::Ospf,
            other => Self::Other(other),
        }
    }

    /// Wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Icmp => 1,
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Ospf => 89,
            Self::Other(v) => v,
        }
    }

    /// Human label.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Ospf => "OSPF",
            Self::Other(_) => "IP",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(v) => write!(f, "IP({v})"),
            other => f.write_str(other.name()),
        }
    }
}

/// Fragmentation flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FragFlags {
    /// Must be false; bit 15.
    pub reserved: bool,
    /// Do not fragment; bit 14.
    pub dont_fragment: bool,
    /// More fragments follow; bit 13.
    pub more_fragments: bool,
}

impl FragFlags {
    /// Parses the low three flag bits.
    pub const fn from_bits(bits: u16) -> Self {
        Self {
            reserved: bits & 0x8000 != 0,
            dont_fragment: bits & 0x4000 != 0,
            more_fragments: bits & 0x2000 != 0,
        }
    }

    /// Encodes to the high three bits.
    pub const fn bits(self) -> u16 {
        (if self.reserved { 0x8000 } else { 0 })
            | (if self.dont_fragment { 0x4000 } else { 0 })
            | (if self.more_fragments { 0x2000 } else { 0 })
    }

    /// True when any flag is set.
    pub const fn is_any(self) -> bool {
        self.reserved || self.dont_fragment || self.more_fragments
    }
}

/// IPv4 fixed header plus options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Differentiated services / ECN byte, carried opaquely.
    pub dscp_ecn: u8,
    /// Total packet length, recomputed by encoding.
    pub total_len: u16,
    /// Datagram identifier used by fragmentation.
    pub identification: u16,
    /// Fragment flags.
    pub flags: FragFlags,
    /// Fragment offset in 8-byte units.
    pub fragment_offset: u16,
    /// Time to live, decremented by routers.
    pub ttl: u8,
    /// Payload protocol.
    pub protocol: Protocol,
    /// Header checksum; recomputed by encoding.
    pub checksum: u16,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// Options bytes, length 0..=40 and a multiple of four.
    pub options: Vec<u8>,
}

impl Ipv4Header {
    /// Builds a header with common defaults: DSCP 0, TTL 64, no options,
    /// zero checksum and no fragmentation.
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, protocol: Protocol) -> Self {
        Self {
            dscp_ecn: 0,
            total_len: 0,
            identification: 0,
            flags: FragFlags::default(),
            fragment_offset: 0,
            ttl: 64,
            protocol,
            checksum: 0,
            src,
            dst,
            options: Vec::new(),
        }
    }

    /// Header length including options.
    pub fn header_len(&self) -> usize {
        20 + self.options.len()
    }

    /// True when the packet is a fragment (offset non-zero or MF set).
    pub fn is_fragment(&self) -> bool {
        self.fragment_offset != 0 || self.flags.more_fragments
    }

    /// Encodes the 20-byte fixed part plus options, computing the checksum.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.options.len() > 40 || self.options.len() % 4 != 0 {
            return Err(IpError::BadOptions);
        }
        let header_len = self.header_len();
        let mut out = Vec::with_capacity(header_len);
        out.push(0x45 | 0x0f); // overwritten below for IHL
        out[0] = 0x40 | (header_len / 4) as u8;
        out.push(self.dscp_ecn);
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.identification.to_be_bytes());
        let flags_and_offset = self.flags.bits() | (self.fragment_offset & 0x1fff);
        out.extend_from_slice(&flags_and_offset.to_be_bytes());
        out.push(self.ttl);
        out.push(self.protocol.as_u8());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.src.0);
        out.extend_from_slice(&self.dst.0);
        out.extend_from_slice(&self.options);
        let checksum = internet_checksum(&out);
        out[10..12].copy_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    /// Human-readable summary for logs and the packet inspector.
    pub fn summary(&self) -> String {
        if self.is_fragment() {
            format!(
                "{} -> {} {} ttl={} frag off={} mf={}",
                self.src,
                self.dst,
                self.protocol,
                self.ttl,
                self.fragment_offset * 8,
                self.flags.more_fragments
            )
        } else {
            format!(
                "{} -> {} {} ttl={} len={}",
                self.src, self.dst, self.protocol, self.ttl, self.total_len
            )
        }
    }
}

/// A decoded IPv4 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Packet {
    /// Header fields.
    pub header: Ipv4Header,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl Ipv4Packet {
    /// Builds a packet, setting total length only during encoding.
    pub fn new(header: Ipv4Header, payload: Vec<u8>) -> Result<Self> {
        if 20 + header.options.len() + payload.len() > 65_535 {
            return Err(IpError::TooLarge);
        }
        Ok(Self { header, payload })
    }

    /// Parses a packet from an Ethernet payload. When `verify` is true the
    /// header checksum must be correct. Trailing bytes beyond `total_len`
    /// (Ethernet padding) are ignored.
    pub fn parse(data: &[u8], verify: bool) -> Result<Self> {
        if data.len() < 20 {
            return Err(IpError::Truncated);
        }
        if data[0] >> 4 != 4 {
            return Err(IpError::BadVersion);
        }
        let ihl = usize::from(data[0] & 0x0f);
        if !(5..=15).contains(&ihl) {
            return Err(IpError::BadHeaderLength);
        }
        let header_len = ihl * 4;
        if data.len() < header_len {
            return Err(IpError::Truncated);
        }
        let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if total_len < header_len {
            return Err(IpError::BadTotalLength);
        }
        if total_len > data.len() {
            return Err(IpError::BadTotalLength);
        }
        if verify && !verify_checksum(&data[..header_len]) {
            return Err(IpError::BadChecksum);
        }
        let flags = FragFlags::from_bits(u16::from_be_bytes([data[6], data[7]]));
        if flags.reserved {
            return Err(IpError::BadFlags);
        }
        let fragment_offset = u16::from_be_bytes([data[6], data[7]]) & 0x1fff;
        if flags.dont_fragment && fragment_offset != 0 {
            return Err(IpError::BadFragment);
        }
        let options = data[20..header_len].to_vec();
        let header = Ipv4Header {
            dscp_ecn: data[1],
            total_len: total_len as u16,
            identification: u16::from_be_bytes([data[4], data[5]]),
            flags,
            fragment_offset,
            ttl: data[8],
            protocol: Protocol::from_u8(data[9]),
            checksum: u16::from_be_bytes([data[10], data[11]]),
            src: Ipv4Addr([data[12], data[13], data[14], data[15]]),
            dst: Ipv4Addr([data[16], data[17], data[18], data[19]]),
            options,
        };
        if header.fragment_offset != 0 && header.flags.more_fragments {
            // This combination is legal but the final fragment must exist; the
            // reassembler enforces that, not the parser.
        }
        let payload = data[header_len..total_len].to_vec();
        Ok(Self { header, payload })
    }

    /// Encodes the header with a fresh checksum and appends the payload.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let header_len = self.header.header_len();
        let total_len = header_len + self.payload.len();
        if total_len > 65_535 {
            return Err(IpError::TooLarge);
        }
        let mut header = self.header.clone();
        header.total_len = total_len as u16;
        let mut out = header.encode()?;
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Wire length.
    pub fn len(&self) -> usize {
        self.header.header_len() + self.payload.len()
    }

    /// True when there is no payload.
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// A short description for trace entries.
    pub fn summary(&self) -> String {
        self.header.summary()
    }

    /// Splits this packet to fit `mtu` (including the IP header).
    ///
    /// Returns one packet unchanged when it already fits. A DF packet that
    /// needs splitting is rejected. Each non-final fragment's payload length is
    /// a positive multiple of 8; options are copied to every fragment.
    pub fn fragment(&self, mtu: usize) -> Result<Vec<Ipv4Packet>> {
        if self.len() <= mtu {
            return Ok(vec![self.clone()]);
        }
        if self.header.flags.dont_fragment {
            return Err(IpError::BadFragment);
        }
        let header_len = self.header.header_len();
        if mtu <= header_len + 7 {
            return Err(IpError::BadFragment);
        }
        let max_payload = (mtu - header_len) & !7;
        if max_payload == 0 {
            return Err(IpError::BadFragment);
        }
        let mut fragments = Vec::new();
        let mut offset = 0usize;
        while offset < self.payload.len() {
            let end = (offset + max_payload).min(self.payload.len());
            let chunk = self.payload[offset..end].to_vec();
            let mut header = self.header.clone();
            header.flags.dont_fragment = false;
            header.flags.more_fragments = end < self.payload.len();
            header.fragment_offset = (offset / 8) as u16;
            header.total_len = (header_len + chunk.len()) as u16;
            // A fresh checksum is computed by Ipv4Packet::encode.
            header.checksum = 0;
            fragments.push(Ipv4Packet {
                header,
                payload: chunk,
            });
            offset = end;
            if fragments.len() > 8192 {
                return Err(IpError::TooLarge);
            }
        }
        Ok(fragments)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(payload: Vec<u8>) -> Ipv4Packet {
        let mut header = Ipv4Header::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Protocol::Udp,
        );
        header.identification = 7;
        header.ttl = 32;
        Ipv4Packet::new(header, payload).unwrap()
    }

    #[test]
    fn address_helpers() {
        let a: Ipv4Addr = "192.168.1.77".parse().unwrap();
        assert!(a.is_private());
        assert_eq!(a.masked(24), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(a.broadcast_for(24), Ipv4Addr::new(192, 168, 1, 255));
        assert_eq!(Ipv4Addr::from_u32(a.to_u32()), a);
        assert!(Ipv4Addr::BROADCAST.is_broadcast());
        assert!(Ipv4Addr::LOCALHOST.is_loopback());
        assert!(Ipv4Addr::new(224, 0, 0, 9).is_multicast());
        assert!(Ipv4Addr::new(169, 254, 1, 1).is_link_local());
        for bad in ["", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1..2.3"] {
            assert!(bad.parse::<Ipv4Addr>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prefix_parsing_and_predicates() {
        let p: Ipv4Prefix = "10.1.2.99/24".parse().unwrap();
        assert_eq!(p.addr, Ipv4Addr::new(10, 1, 2, 0));
        assert_eq!(p.len, 24);
        assert_eq!(p.to_string(), "10.1.2.0/24");
        assert!(p.contains(Ipv4Addr::new(10, 1, 2, 200)));
        assert!(!p.contains(Ipv4Addr::new(10, 1, 3, 1)));
        assert_eq!(p.size(), 256);
        assert_eq!(p.broadcast(), Ipv4Addr::new(10, 1, 2, 255));
        assert!(Ipv4Prefix::default_route().contains(Ipv4Addr::BROADCAST));
        assert!("10.0.0.0/33".parse::<Ipv4Prefix>().is_err());
    }

    #[test]
    fn packet_round_trip_and_checksum() {
        let p = packet(vec![1, 2, 3, 4, 5]);
        let raw = p.encode().unwrap();
        assert_eq!(raw.len(), 25);
        let parsed = Ipv4Packet::parse(&raw, true).unwrap();
        assert_eq!(parsed.payload, vec![1, 2, 3, 4, 5]);
        assert_eq!(parsed.header.total_len, 25);
        assert_eq!(parsed.header.ttl, 32);
        assert!(!parsed.header.is_fragment());

        let mut corrupt = raw;
        corrupt[2] = 0;
        corrupt[3] = 10;
        assert_eq!(
            Ipv4Packet::parse(&corrupt, true),
            Err(IpError::BadTotalLength)
        );
        corrupt[2] = 0;
        corrupt[3] = 25;
        corrupt[1] ^= 0x10;
        assert_eq!(
            Ipv4Packet::parse(&corrupt, true),
            Err(IpError::BadChecksum)
        );
        assert!(Ipv4Packet::parse(&corrupt, false).is_ok());
    }

    #[test]
    fn rejects_bad_versions_lengths_flags() {
        let raw = packet(vec![0; 8]).encode().unwrap();
        let mut bad = raw.clone();
        bad[0] = 0x65;
        assert_eq!(Ipv4Packet::parse(&bad, false), Err(IpError::BadVersion));
        bad[0] = 0x44;
        assert_eq!(
            Ipv4Packet::parse(&bad, false),
            Err(IpError::BadHeaderLength)
        );
        bad[0] = 0x45;
        bad[6] = 0x80;
        assert_eq!(Ipv4Packet::parse(&bad, false), Err(IpError::BadFlags));
        bad[6] = 0x40;
        bad[7] = 1;
        assert_eq!(
            Ipv4Packet::parse(&bad, false),
            Err(IpError::BadFragment)
        );
        assert_eq!(Ipv4Packet::parse(&raw[..19], false), Err(IpError::Truncated));
    }

    #[test]
    fn tolerates_ethernet_padding_and_options() {
        let p = packet(vec![9, 9]);
        let mut raw = p.encode().unwrap();
        raw.extend_from_slice(&[0; 18]);
        assert!(Ipv4Packet::parse(&raw, true).is_ok());

        let mut with_options = packet(vec![1]);
        with_options.header.options = vec![1, 1, 0, 0];
        let raw = with_options.encode().unwrap();
        let parsed = Ipv4Packet::parse(&raw, true).unwrap();
        assert_eq!(parsed.header.options, vec![1, 1, 0, 0]);
        assert_eq!(parsed.header.header_len(), 24);
    }

    #[test]
    fn fragmentation_round_trip_boundaries() {
        let p = packet(vec![0xab; 1000]);
        let fragments = p.fragment(400).unwrap();
        assert_eq!(fragments.len(), 3);
        let mut total = 0;
        for (i, f) in fragments.iter().enumerate() {
            let raw = f.encode().unwrap();
            let parsed = Ipv4Packet::parse(&raw, true).unwrap();
            assert!(parsed.header.is_fragment());
            assert_eq!(parsed.header.identification, 7);
            assert_eq!(parsed.header.flags.more_fragments, i + 1 < fragments.len());
            assert_eq!(parsed.header.fragment_offset, (total / 8) as u16);
            if i + 1 < fragments.len() {
                assert_eq!(parsed.payload.len() % 8, 0);
            }
            total += parsed.payload.len();
        }
        assert_eq!(total, 1000);
    }

    #[test]
    fn fragmentation_rejects_df_and_tiny_mtu() {
        let mut p = packet(vec![0; 100]);
        p.header.flags.dont_fragment = true;
        assert_eq!(p.fragment(60), Err(IpError::BadFragment));
        p.header.flags.dont_fragment = false;
        assert_eq!(p.fragment(20), Err(IpError::BadFragment));
        assert_eq!(packet(vec![1]).fragment(1500).unwrap().len(), 1);
    }

    #[test]
    fn options_are_bounded_and_aligned() {
        let mut p = packet(vec![1]);
        p.header.options = vec![0; 42];
        assert_eq!(p.encode(), Err(IpError::BadOptions));
        p.header.options = vec![0; 2];
        assert_eq!(p.encode(), Err(IpError::BadOptions));
        p.header.options = vec![0; 4];
        assert!(p.encode().unwrap().len() == 25);
    }
}
