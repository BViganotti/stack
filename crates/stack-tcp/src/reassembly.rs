//! Bounded out-of-order TCP receive buffer.
//!
//! Offsets are relative to the connection's `rcv_nxt` when the segment was
//! inserted. The connection calls [`OooBuffer::consume_prefix`] after accepting
//! in-order bytes, then [`OooBuffer::take_ready`] to drain newly contiguous
//! data. Overlaps are rejected rather than merged, which keeps data integrity
//! easy to audit at the cost of forcing a retransmission.

use crate::error::{TcpError, TcpResult};
use std::collections::BTreeMap;

/// Limits for out-of-order buffering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OooConfig {
    /// Maximum bytes held across all gaps.
    pub max_bytes: usize,
    /// Maximum number of non-contiguous pieces.
    pub max_segments: usize,
}

impl Default for OooConfig {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024,
            max_segments: 128,
        }
    }
}

impl OooConfig {
    /// Clamps to sound limits.
    pub fn sanitized(mut self) -> Self {
        self.max_bytes = self.max_bytes.clamp(1, 4 * 1024 * 1024);
        self.max_segments = self.max_segments.clamp(1, 4096);
        self
    }
}

/// A gap buffer keyed by exact relative offset.
#[derive(Debug)]
pub struct OooBuffer {
    pieces: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
    config: OooConfig,
    rejected: u64,
}

impl OooBuffer {
    /// Creates a buffer with sanitized limits.
    pub fn new(config: OooConfig) -> Self {
        Self {
            pieces: BTreeMap::new(),
            bytes: 0,
            config: config.sanitized(),
            rejected: 0,
        }
    }

    /// Inserts out-of-order bytes at a positive relative offset.
    ///
    /// Returns `Ok(true)` for a new piece, `Ok(false)` for an exact duplicate.
    /// Conflicting overlaps return [`TcpError::OverlapConflict`] and leave the
    /// buffer unchanged.
    pub fn insert(&mut self, offset: u32, data: &[u8]) -> TcpResult<bool> {
        if data.is_empty() {
            return Ok(false);
        }
        if offset == 0 {
            return Err(TcpError::InvalidArgument);
        }
        let end = usize::try_from(offset)
            .ok()
            .and_then(|o| o.checked_add(data.len()))
            .ok_or(TcpError::TooLarge)?;
        if end > (1usize << 31) {
            return Err(TcpError::TooLarge);
        }
        if let Some(existing) = self.pieces.get(&offset) {
            if existing.as_slice() == data {
                return Ok(false);
            }
            self.rejected = self.rejected.saturating_add(1);
            return Err(TcpError::OverlapConflict);
        }
        // Adjacent pieces are fine; only overlapping ranges conflict.
        if let Some((&prev_off, prev)) = self.pieces.range(..offset).next_back() {
            if usize::try_from(prev_off).unwrap_or(usize::MAX) + prev.len()
                > usize::try_from(offset).unwrap_or(0)
            {
                self.rejected = self.rejected.saturating_add(1);
                return Err(TcpError::OverlapConflict);
            }
        }
        if let Some((&next_off, _)) = self.pieces.range(offset..).next() {
            if end > usize::try_from(next_off).unwrap_or(usize::MAX) {
                self.rejected = self.rejected.saturating_add(1);
                return Err(TcpError::OverlapConflict);
            }
        }
        if self.bytes + data.len() > self.config.max_bytes {
            return Err(TcpError::CapacityExceeded);
        }
        if self.pieces.len() >= self.config.max_segments {
            return Err(TcpError::CapacityExceeded);
        }
        self.pieces.insert(offset, data.to_vec());
        self.bytes += data.len();
        Ok(true)
    }

    /// Discards or trims buffered bytes covered by newly accepted in-order
    /// data of length `consumed`, then shifts remaining offsets down.
    pub fn consume_prefix(&mut self, consumed: usize) {
        if consumed == 0 {
            return;
        }
        let mut rebuilt = BTreeMap::new();
        for (offset, data) in std::mem::take(&mut self.pieces) {
            let off = usize::try_from(offset).unwrap_or(usize::MAX);
            let end = off.saturating_add(data.len());
            if end <= consumed {
                self.bytes = self.bytes.saturating_sub(data.len());
                continue;
            }
            if off >= consumed {
                let new_off = (off - consumed) as u32;
                rebuilt.insert(new_off, data);
            } else {
                let drop = consumed - off;
                self.bytes = self.bytes.saturating_sub(drop);
                let trimmed = data[drop..].to_vec();
                if !trimmed.is_empty() {
                    rebuilt.insert(0, trimmed);
                }
            }
        }
        self.pieces = rebuilt;
    }

    /// Removes and concatenates all pieces that are now contiguous from offset
    /// zero. Advances internal offsets by the returned length.
    pub fn take_ready(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let next_offset = out.len() as u32;
            let Some(piece) = self.pieces.remove(&next_offset) else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(piece.len());
            out.extend_from_slice(&piece);
        }
        out
    }

    /// Prunes and returns ready data after a prefix consumption, a convenience
    /// used by the connection.
    pub fn advance(&mut self, consumed: usize) -> Vec<u8> {
        self.consume_prefix(consumed);
        let ready = self.take_ready();
        self.consume_prefix(ready.len());
        ready
    }

    /// Bytes currently buffered.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Number of gap pieces.
    pub fn segments(&self) -> usize {
        self.pieces.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// Conflicting insert count.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// Configuration.
    pub fn config(&self) -> OooConfig {
        self.config
    }

    /// Drops all buffered data.
    pub fn clear(&mut self) {
        self.pieces.clear();
        self.bytes = 0;
    }
}

impl Default for OooBuffer {
    fn default() -> Self {
        Self::new(OooConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_reorder_and_drain() {
        let mut b = OooBuffer::default();
        assert!(b.insert(9, b"cccc").unwrap());
        assert!(b.insert(5, b"bb").unwrap());
        assert!(b.insert(7, b"bb").unwrap());
        assert_eq!(b.bytes(), 8);
        assert!(b.take_ready().is_empty());
        assert_eq!(b.advance(5), b"bbbbcccc");
        assert!(b.is_empty());
        assert_eq!(b.bytes(), 0);
    }

    #[test]
    fn duplicates_and_conflicts() {
        let mut b = OooBuffer::default();
        assert!(b.insert(4, b"abcd").unwrap());
        assert!(!b.insert(4, b"abcd").unwrap());
        assert_eq!(b.insert(4, b"abce"), Err(TcpError::OverlapConflict));
        assert_eq!(b.insert(2, b"xxxx"), Err(TcpError::OverlapConflict));
        assert_eq!(b.insert(5, b"zz"), Err(TcpError::OverlapConflict));
        assert_eq!(b.rejected(), 3);
        assert_eq!(b.bytes(), 4);
    }

    #[test]
    fn adjacent_pieces_drain() {
        let mut b = OooBuffer::default();
        b.insert(4, b"efgh").unwrap();
        b.insert(0 + 8, b"ij").unwrap();
        assert_eq!(b.advance(4), b"efghij");
    }

    #[test]
    fn prefix_consumption_trims_leading_overlap() {
        let mut b = OooBuffer::default();
        b.insert(4, b"abcdefgh").unwrap();
        assert_eq!(b.advance(8), b"efgh");
        assert!(b.is_empty());
        b.insert(10, b"0123456789").unwrap();
        b.advance(4);
        assert_eq!(b.take_ready(), b"");
        assert_eq!(b.advance(10), b"456789");
    }

    #[test]
    fn limits_are_enforced() {
        let mut b = OooBuffer::new(OooConfig {
            max_bytes: 4,
            max_segments: 1,
        });
        b.insert(4, b"abcd").unwrap();
        assert_eq!(b.insert(8, b"e"), Err(TcpError::CapacityExceeded));
        assert_eq!(b.insert(1, b"abcd"), Err(TcpError::OverlapConflict));
        b.clear();
        assert!(b.insert(0, b"x").is_err());
        assert_eq!(b.insert(1, &[]), Ok(false));
        assert_eq!(b.insert(1, &vec![0; 5]), Err(TcpError::CapacityExceeded));
    }

    #[test]
    fn huge_offsets_rejected() {
        let mut b = OooBuffer::default();
        assert_eq!(b.insert(u32::MAX, b"x"), Err(TcpError::TooLarge));
    }
}
