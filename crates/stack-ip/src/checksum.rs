//! The Internet checksum (RFC 1071) and transport pseudo-header checksum.

/// Incremental one's-complement checksum accumulator.
///
/// Feed bytes in any chunk sizes, then call [`finish`](Self::finish). Odd
/// chunks are buffered so IP/TCP/UDP segment checksums can be computed without
/// allocating a contiguous copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Checksum {
    sum: u32,
    odd: Option<u8>,
}

impl Checksum {
    /// A fresh zero accumulator.
    pub const fn new() -> Self {
        Self { sum: 0, odd: None }
    }

    /// Adds bytes. Little-endian word order is immaterial to the final sum.
    pub fn add_bytes(&mut self, data: &[u8]) {
        for &byte in data {
            if let Some(hi) = self.odd.take() {
                self.sum += (u32::from(hi) << 8) | u32::from(byte);
            } else {
                self.odd = Some(byte);
            }
        }
    }

    /// Adds a single octet.
    pub fn add_byte(&mut self, byte: u8) {
        self.add_bytes(&[byte]);
    }

    /// Adds a 16-bit big-endian word. Must only be called on an even byte
    /// boundary; internal callers satisfy this.
    pub fn add_u16(&mut self, value: u16) {
        debug_assert!(self.odd.is_none());
        self.sum += u32::from(value);
    }

    /// Folds carries and complements the sum.
    pub fn finish(self) -> u16 {
        let mut sum = self.sum;
        if let Some(odd) = self.odd {
            sum += u32::from(odd) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}

/// One-shot Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut c = Checksum::new();
    c.add_bytes(data);
    c.finish()
}

/// Verifies a region whose embedded checksum should sum to `0xffff`.
pub fn verify_checksum(data: &[u8]) -> bool {
    internet_checksum(data) == 0
}

/// Transport checksum over the IPv4 pseudo-header and a segment.
///
/// The segment must already contain a zero checksum field in the position
/// defined by its protocol. Returns `0xffff` for a computed zero, the standard
/// UDP/TCP representation (zero is reserved for "no UDP checksum").
pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], protocol: u8, segment: &[u8]) -> u16 {
    let mut c = Checksum::new();
    c.add_bytes(&src);
    c.add_bytes(&dst);
    c.add_byte(0);
    c.add_byte(protocol);
    c.add_u16(segment.len() as u16);
    c.add_bytes(segment);
    match c.finish() {
        0 => 0xffff,
        other => other,
    }
}

/// Verifies a transport checksum using the pseudo-header and full segment.
pub fn verify_transport(src: [u8; 4], dst: [u8; 4], protocol: u8, segment: &[u8]) -> bool {
    let mut c = Checksum::new();
    c.add_bytes(&src);
    c.add_bytes(&dst);
    c.add_byte(0);
    c.add_byte(protocol);
    c.add_u16(segment.len() as u16);
    c.add_bytes(segment);
    c.finish() == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // RFC 1071 example data.
        let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
        assert_eq!(internet_checksum(&[]), 0xffff);
        assert_eq!(internet_checksum(&[0x12, 0x34]), !0x1234u16);
    }

    #[test]
    fn incremental_matches_one_shot_for_all_split_points() {
        let data: Vec<u8> = (0..97u8).collect();
        let expected = internet_checksum(&data);
        for split in 0..=data.len() {
            let mut c = Checksum::new();
            c.add_bytes(&data[..split]);
            c.add_bytes(&data[split..]);
            assert_eq!(c.finish(), expected, "split {split}");
        }
    }

    #[test]
    fn odd_byte_high_order() {
        let mut c = Checksum::new();
        c.add_byte(0x01);
        assert_eq!(c.finish(), !0x0100u16);
    }

    #[test]
    fn verification_and_transport_zero_mapping() {
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[2..4].copy_from_slice(&20u16.to_be_bytes());
        let sum = internet_checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        assert!(verify_checksum(&header));
        let mut corrupt = header;
        corrupt[9] ^= 1;
        assert!(!verify_checksum(&corrupt));

        let segment = [0u8; 8];
        let c = transport_checksum([10, 0, 0, 1], [10, 0, 0, 2], 6, &segment);
        assert_ne!(c, 0);
    }
}
