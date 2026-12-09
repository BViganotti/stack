//! TCP sequence-number arithmetic (modulo 2^32).
//!
//! TCP compares sequence numbers with serial-number arithmetic: differences
//! are interpreted as signed 32-bit integers. All comparisons go through these
//! helpers so wrap-around is handled consistently.

/// True when `a` is strictly before `b` in serial arithmetic.
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// True when `a` is before or equal to `b`.
#[inline]
pub fn seq_leq(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// True when `a` is strictly after `b`.
#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// True when `a` is after or equal to `b`.
#[inline]
pub fn seq_geq(a: u32, b: u32) -> bool {
    a == b || seq_gt(a, b)
}

/// Forward distance from `a` to `b`, modulo 2^32.
#[inline]
pub fn seq_diff(a: u32, b: u32) -> u32 {
    b.wrapping_sub(a)
}

/// Adds a byte count to a sequence number, wrapping.
#[inline]
pub fn seq_add(seq: u32, bytes: u32) -> u32 {
    seq.wrapping_add(bytes)
}

/// True when `seq` lies in the half-open interval `[start, start+len)` using
/// serial arithmetic. `len` must be less than 2^31.
#[inline]
pub fn seq_in_range(seq: u32, start: u32, len: u32) -> bool {
    if len == 0 {
        false
    } else {
        seq_geq(seq, start) && seq_lt(seq.wrapping_sub(start), len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn around_zero() {
        assert!(seq_lt(u32::MAX, 0));
        assert!(seq_lt(u32::MAX - 1, 0));
        assert!(seq_gt(0, u32::MAX));
        assert!(seq_leq(u32::MAX, 0));
        assert!(!seq_lt(0, 0));
        assert!(!seq_gt(0, 0));
        assert_eq!(seq_diff(u32::MAX, 0), 1);
        assert_eq!(seq_diff(0, u32::MAX), u32::MAX);
    }

    #[test]
    fn ordinary_ordering() {
        assert!(seq_lt(1, 2));
        assert!(seq_gt(2, 1));
        assert!(!seq_lt(2, 2));
        assert_eq!(seq_add(u32::MAX, 1), 0);
    }

    #[test]
    fn interval() {
        assert!(seq_in_range(5, 5, 1));
        assert!(seq_in_range(9, 5, 5));
        assert!(!seq_in_range(10, 5, 5));
        assert!(!seq_in_range(4, 5, 5));
        assert!(!seq_in_range(5, 5, 0));
        assert!(seq_in_range(0, u32::MAX, 2));
    }

    #[test]
    fn wrap_in_range() {
        assert!(seq_in_range(u32::MAX, u32::MAX - 1, 4));
        assert!(seq_in_range(0, u32::MAX - 1, 4));
        assert!(seq_in_range(1, u32::MAX - 1, 4));
        assert!(!seq_in_range(2, u32::MAX - 1, 4));
    }
}
