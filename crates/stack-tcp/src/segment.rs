//! TCP segment encoding/decoding, flags and options.

use crate::error::{TcpError, TcpResult};
use stack_ip::checksum::transport_checksum;
use stack_ip::ipv4::{Ipv4Addr, Protocol};
use std::fmt;

/// A port number.
pub type Port = u16;

/// TCP control flags, represented as the low eight bits of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    /// No flags.
    pub const NONE: Self = Self(0);
    /// FIN.
    pub const FIN: Self = Self(0x01);
    /// SYN.
    pub const SYN: Self = Self(0x02);
    /// RST.
    pub const RST: Self = Self(0x04);
    /// PSH.
    pub const PSH: Self = Self(0x08);
    /// ACK.
    pub const ACK: Self = Self(0x10);
    /// URG.
    pub const URG: Self = Self(0x20);
    /// ECE.
    pub const ECE: Self = Self(0x40);
    /// CWR.
    pub const CWR: Self = Self(0x80);

    /// True when every bit in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns the union.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when no flags are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Short names in wire order.
    pub fn names(self) -> String {
        const NAMES: [(u8, &str); 8] = [
            (0x80, "CWR"),
            (0x40, "ECE"),
            (0x20, "URG"),
            (0x10, "ACK"),
            (0x08, "PSH"),
            (0x04, "RST"),
            (0x02, "SYN"),
            (0x01, "FIN"),
        ];
        let mut out = Vec::new();
        for (bit, name) in NAMES {
            if self.0 & bit != 0 {
                out.push(name);
            }
        }
        out.join(",")
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.names())
    }
}

/// A decoded TCP option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpOption {
    /// End of option list, kind 0.
    End,
    /// No-op padding, kind 1.
    Noop,
    /// Maximum segment size, kind 2.
    Mss(u16),
    /// Window scale shift, kind 3. Parsed but not applied in v1.
    WindowScale(u8),
    /// SACK permitted, kind 4, length 2.
    SackPermitted,
    /// SACK blocks, kind 5.
    Sack(Vec<(u32, u32)>),
    /// Timestamps, kind 8.
    Timestamps {
        /// Sender timestamp value.
        tsval: u32,
        /// Echoed timestamp.
        tsecr: u32,
    },
    /// Any option this stack does not interpret, preserved raw.
    Unknown {
        /// Option kind.
        kind: u8,
        /// Option data excluding kind and length.
        data: Vec<u8>,
    },
}

impl TcpOption {
    /// Encodes one option including kind and (except End/Noop) length.
    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::End => out.push(0),
            Self::Noop => out.push(1),
            Self::Mss(value) => {
                out.extend_from_slice(&[2, 4]);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::WindowScale(shift) => {
                out.extend_from_slice(&[3, 3, *shift]);
            }
            Self::SackPermitted => {
                out.extend_from_slice(&[4, 2]);
            }
            Self::Sack(blocks) => {
                let count = blocks.len().min(4);
                out.push(5);
                out.push(2 + (count * 8) as u8);
                for (left, right) in blocks.iter().take(count) {
                    out.extend_from_slice(&left.to_be_bytes());
                    out.extend_from_slice(&right.to_be_bytes());
                }
            }
            Self::Timestamps { tsval, tsecr } => {
                out.extend_from_slice(&[8, 10]);
                out.extend_from_slice(&tsval.to_be_bytes());
                out.extend_from_slice(&tsecr.to_be_bytes());
            }
            Self::Unknown { kind, data } => {
                let len = data.len() + 2;
                out.push(*kind);
                out.push(len.min(255) as u8);
                out.extend_from_slice(&data[..data.len().min(253)]);
            }
        }
    }
}

/// Parses the options region, enforcing lengths and a 40-byte maximum.
pub fn parse_options(data: &[u8]) -> TcpResult<Vec<TcpOption>> {
    if data.len() > 40 {
        return Err(TcpError::BadOptions);
    }
    let mut options = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let kind = data[i];
        i += 1;
        match kind {
            0 => {
                options.push(TcpOption::End);
                // Remaining bytes must be zero padding; anything else is
                // malformed rather than silently discarded.
                if data[i..].iter().any(|&b| b != 0) {
                    return Err(TcpError::BadOptions);
                }
                break;
            }
            1 => options.push(TcpOption::Noop),
            _ => {
                if i >= data.len() {
                    return Err(TcpError::BadOptions);
                }
                let len = usize::from(data[i]);
                let end = (i - 1).checked_add(len).ok_or(TcpError::BadOptions)?;
                if len < 2 || end > data.len() {
                    return Err(TcpError::BadOptions);
                }
                let payload = &data[i + 1..end];
                i = end;
                match kind {
                    2 => {
                        if len != 4 {
                            return Err(TcpError::BadOptions);
                        }
                        options.push(TcpOption::Mss(u16::from_be_bytes([payload[0], payload[1]])));
                    }
                    3 => {
                        if len != 3 {
                            return Err(TcpError::BadOptions);
                        }
                        options.push(TcpOption::WindowScale(payload[0].min(14)));
                    }
                    4 => {
                        if len != 2 {
                            return Err(TcpError::BadOptions);
                        }
                        options.push(TcpOption::SackPermitted);
                    }
                    5 => {
                        if !payload.len().is_multiple_of(8) {
                            return Err(TcpError::BadOptions);
                        }
                        let mut blocks = Vec::new();
                        for chunk in payload.chunks_exact(8) {
                            blocks.push((
                                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                            ));
                            if blocks.len() > 4 {
                                return Err(TcpError::BadOptions);
                            }
                        }
                        options.push(TcpOption::Sack(blocks));
                    }
                    8 => {
                        if len != 10 {
                            return Err(TcpError::BadOptions);
                        }
                        options.push(TcpOption::Timestamps {
                            tsval: u32::from_be_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]),
                            tsecr: u32::from_be_bytes([
                                payload[4], payload[5], payload[6], payload[7],
                            ]),
                        });
                    }
                    other => options.push(TcpOption::Unknown {
                        kind: other,
                        data: payload.to_vec(),
                    }),
                }
            }
        }
    }
    Ok(options)
}

/// Encodes options and pads to a four-byte boundary.
fn encode_options(options: &[TcpOption]) -> TcpResult<Vec<u8>> {
    let mut out = Vec::new();
    for option in options {
        option.encode_into(&mut out);
        if out.len() > 40 {
            return Err(TcpError::BadOptions);
        }
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    if out.len() > 40 {
        return Err(TcpError::BadOptions);
    }
    Ok(out)
}

/// A decoded TCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    /// Source port.
    pub src_port: Port,
    /// Destination port.
    pub dst_port: Port,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgement number.
    pub ack: u32,
    /// Control flags.
    pub flags: TcpFlags,
    /// Advertised receive window.
    pub window: u16,
    /// Checksum as decoded, or zero before encoding.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent: u16,
    /// Parsed options.
    pub options: Vec<TcpOption>,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl TcpSegment {
    /// Fixed header length.
    pub const MIN_HEADER_LEN: usize = 20;
    /// Maximum header length including options.
    pub const MAX_HEADER_LEN: usize = 60;
    /// Maximum payload for a segment (without IP options).
    pub const MAX_PAYLOAD: usize = 65_495;

    /// Creates a segment with no options or payload.
    pub fn new(
        src_port: Port,
        dst_port: Port,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
    ) -> Self {
        Self {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            checksum: 0,
            urgent: 0,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// Number of sequence-space units consumed by this segment.
    pub fn seq_len(&self) -> u32 {
        let mut len = self.payload.len() as u32;
        if self.flags.contains(TcpFlags::SYN) {
            len += 1;
        }
        if self.flags.contains(TcpFlags::FIN) {
            len += 1;
        }
        len
    }

    /// Header length including options, padded.
    pub fn header_len(&self) -> TcpResult<usize> {
        Ok(20 + encode_options(&self.options)?.len())
    }

    /// Parses a TCP segment from an IPv4 payload. When `verify` is true the
    /// pseudo-header checksum is validated using `src`/`dst`.
    pub fn parse(data: &[u8], src: Ipv4Addr, dst: Ipv4Addr, verify: bool) -> TcpResult<Self> {
        if data.len() < 20 {
            return Err(TcpError::Truncated);
        }
        let data_offset = usize::from(data[12] >> 4);
        if !(5..=15).contains(&data_offset) {
            return Err(TcpError::BadHeaderLength);
        }
        let header_len = data_offset * 4;
        if data.len() < header_len {
            return Err(TcpError::Truncated);
        }
        if data.len() - 20 > 40 + Self::MAX_PAYLOAD {
            return Err(TcpError::TooLarge);
        }
        if verify
            && !stack_ip::checksum::verify_transport(
                src.octets(),
                dst.octets(),
                Protocol::Tcp.as_u8(),
                data,
            )
        {
            return Err(TcpError::BadChecksum);
        }
        let src_port = u16::from_be_bytes([data[0], data[1]]);
        let dst_port = u16::from_be_bytes([data[2], data[3]]);
        let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let ack = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let flags = TcpFlags(data[13]);
        let window = u16::from_be_bytes([data[14], data[15]]);
        let checksum = u16::from_be_bytes([data[16], data[17]]);
        let urgent = u16::from_be_bytes([data[18], data[19]]);
        let options = parse_options(&data[20..header_len])?;
        let payload = data[header_len..].to_vec();
        Ok(Self {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            checksum,
            urgent,
            options,
            payload,
        })
    }

    /// Encodes the segment and writes the pseudo-header checksum.
    pub fn encode(&mut self, src: Ipv4Addr, dst: Ipv4Addr) -> TcpResult<Vec<u8>> {
        if self.payload.len() > Self::MAX_PAYLOAD {
            return Err(TcpError::TooLarge);
        }
        let options = encode_options(&self.options)?;
        let header_len = 20 + options.len();
        let mut out = Vec::with_capacity(header_len + self.payload.len());
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.push(((header_len / 4) as u8) << 4);
        out.push(self.flags.bits());
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.urgent.to_be_bytes());
        out.extend_from_slice(&options);
        out.extend_from_slice(&self.payload);
        let checksum = transport_checksum(src.octets(), dst.octets(), Protocol::Tcp.as_u8(), &out);
        self.checksum = checksum;
        out[16..18].copy_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    /// MSS option value, if present.
    pub fn mss(&self) -> Option<u16> {
        self.options.iter().find_map(|o| match o {
            TcpOption::Mss(v) => Some(*v),
            _ => None,
        })
    }

    /// Window scale option value, if present.
    pub fn window_scale(&self) -> Option<u8> {
        self.options.iter().find_map(|o| match o {
            TcpOption::WindowScale(v) => Some(*v),
            _ => None,
        })
    }

    /// True when the ACK bit is set.
    pub fn has_ack(&self) -> bool {
        self.flags.contains(TcpFlags::ACK)
    }

    /// Short summary for the packet inspector.
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} -> {} [{}] seq={} ack={} win={}",
            self.src_port,
            self.dst_port,
            self.flags.names(),
            self.seq,
            self.ack,
            self.window
        );
        if !self.payload.is_empty() {
            out.push_str(&format!(" len={}", self.payload.len()));
        }
        out
    }
}

impl fmt::Display for TcpSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const DST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn segment() -> TcpSegment {
        let mut seg = TcpSegment::new(
            40000,
            80,
            0x1234_5678,
            0x9abc_def0,
            TcpFlags::ACK.union(TcpFlags::PSH),
            64240,
        );
        seg.payload = b"hello".to_vec();
        seg
    }

    #[test]
    fn round_trip_data_segment() {
        let mut original = segment();
        let raw = original.encode(SRC, DST).unwrap();
        assert_eq!(raw.len(), 25);
        let parsed = TcpSegment::parse(&raw, SRC, DST, true).unwrap();
        assert_eq!(parsed.payload, b"hello");
        assert_eq!(parsed.seq, 0x1234_5678);
        assert_eq!(parsed.ack, 0x9abc_def0);
        assert_eq!(parsed.window, 64240);
        assert!(parsed.flags.contains(TcpFlags::PSH));
        assert_eq!(parsed.checksum, original.checksum);
    }

    #[test]
    fn checksum_and_length_rejections() {
        let mut raw = segment().encode(SRC, DST).unwrap();
        raw[18] ^= 0x01;
        assert_eq!(
            TcpSegment::parse(&raw, SRC, DST, true),
            Err(TcpError::BadChecksum)
        );
        assert!(TcpSegment::parse(&raw, SRC, DST, false).is_ok());
        assert_eq!(
            TcpSegment::parse(&raw[..19], SRC, DST, false),
            Err(TcpError::Truncated)
        );
        let mut bad = segment();
        bad.payload = vec![0; TcpSegment::MAX_PAYLOAD + 1];
        assert_eq!(bad.encode(SRC, DST), Err(TcpError::TooLarge));
    }

    #[test]
    fn options_round_trip_and_mss() {
        let mut seg = TcpSegment::new(1, 2, 10, 0, TcpFlags::SYN, 4096);
        seg.options = vec![
            TcpOption::Mss(1460),
            TcpOption::SackPermitted,
            TcpOption::WindowScale(7),
            TcpOption::Timestamps { tsval: 5, tsecr: 4 },
            TcpOption::Noop,
            TcpOption::End,
        ];
        assert_eq!(seg.header_len().unwrap(), 44);
        let raw = seg.encode(SRC, DST).unwrap();
        let parsed = TcpSegment::parse(&raw, SRC, DST, true).unwrap();
        assert_eq!(parsed.mss(), Some(1460));
        assert_eq!(parsed.window_scale(), Some(7));
        assert!(parsed.options.contains(&TcpOption::SackPermitted));
    }

    #[test]
    fn options_are_bounded_and_validated() {
        assert_eq!(parse_options(&[0; 41]), Err(TcpError::BadOptions));
        assert_eq!(parse_options(&[2]), Err(TcpError::BadOptions));
        assert_eq!(parse_options(&[2, 3, 0]), Err(TcpError::BadOptions));
        assert_eq!(parse_options(&[2, 4, 1]), Err(TcpError::BadOptions));
        assert_eq!(parse_options(&[3, 2]), Err(TcpError::BadOptions));
        assert_eq!(parse_options(&[0, 1]), Err(TcpError::BadOptions));
        let mut too_many = TcpSegment::new(1, 2, 0, 0, TcpFlags::SYN, 0);
        too_many.options = vec![TcpOption::Noop; 41];
        assert_eq!(too_many.encode(SRC, DST), Err(TcpError::BadOptions));
    }

    #[test]
    fn unknown_option_round_trips() {
        let opts = parse_options(&[30, 4, 0xaa, 0xbb]).unwrap();
        assert_eq!(
            opts,
            vec![TcpOption::Unknown {
                kind: 30,
                data: vec![0xaa, 0xbb]
            }]
        );
        let mut seg = TcpSegment::new(1, 2, 0, 0, TcpFlags::SYN, 0);
        seg.options = opts;
        let raw = seg.encode(SRC, DST).unwrap();
        let parsed = TcpSegment::parse(&raw, SRC, DST, true).unwrap();
        assert_eq!(
            parsed.options[0],
            TcpOption::Unknown {
                kind: 30,
                data: vec![0xaa, 0xbb]
            }
        );
    }

    #[test]
    fn seq_len_counts_syn_and_fin() {
        let mut seg = TcpSegment::new(1, 2, 0, 0, TcpFlags::SYN, 0);
        assert_eq!(seg.seq_len(), 1);
        seg.flags = TcpFlags::FIN;
        assert_eq!(seg.seq_len(), 1);
        seg.flags = TcpFlags::SYN.union(TcpFlags::FIN);
        seg.payload = vec![0; 3];
        assert_eq!(seg.seq_len(), 5);
    }

    #[test]
    fn malformed_data_offsets() {
        let mut raw = segment().encode(SRC, DST).unwrap();
        raw[12] = 4 << 4;
        assert_eq!(
            TcpSegment::parse(&raw, SRC, DST, false),
            Err(TcpError::BadHeaderLength)
        );
        raw[12] = 15 << 4;
        assert_eq!(
            TcpSegment::parse(&raw, SRC, DST, false),
            Err(TcpError::Truncated)
        );
    }
}
