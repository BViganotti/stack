//! Deterministic pseudo-random numbers for the simulator.
//!
//! xorshift64* is used deliberately: tiny, fast, reproducible and sufficient
//! for impairment draws. It is not used for anything cryptographic.

/// A seeded xorshift64* generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rng {
    state: u64,
    draws: u64,
}

impl Rng {
    /// Creates a generator. A zero seed is mapped to a fixed non-zero value.
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
            draws: 0,
        }
    }

    /// Current internal state.
    pub fn state(self) -> u64 {
        self.state
    }

    /// Number of draws made.
    pub fn draws(self) -> u64 {
        self.draws
    }

    /// Next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        self.draws = self.draws.saturating_add(1);
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Next 32-bit value.
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Uniform integer in `[0, bound)`; returns 0 when bound is 0.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    /// Uniform integer in `[low, high]` inclusive. Requires low <= high.
    pub fn range_u64(&mut self, low: u64, high: u64) -> u64 {
        if high <= low {
            low
        } else {
            low + self.below(high - low + 1)
        }
    }

    /// Draws with probability `ppm / 1_000_000`.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        self.below(1_000_000) < u64::from(ppm)
    }

    /// True with probability `numerator / denominator`.
    pub fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
        if denominator == 0 {
            false
        } else {
            self.below(u64::from(denominator)) < u64::from(numerator)
        }
    }

    /// Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below((i + 1) as u64) as usize;
            items.swap(i, j);
        }
    }

    /// Exponential-ish inter-arrival jitter, bounded by `max_us`.
    pub fn jitter_us(&mut self, max_us: u64) -> u64 {
        if max_us == 0 {
            0
        } else {
            self.below(max_us.saturating_add(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_sequence() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        let left: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        let right: Vec<u64> = (0..16).map(|_| b.next_u64()).collect();
        assert_eq!(left, right);
        assert!(left.windows(2).any(|w| w[0] != w[1]));
        assert_eq!(a.draws(), 16);
    }

    #[test]
    fn different_seeds_diverge_and_zero_is_valid() {
        let mut a = Rng::new(1);
        let mut b = Rng::new(2);
        assert_ne!(a.next_u64(), b.next_u64());
        let mut z = Rng::new(0);
        assert_ne!(z.next_u64(), 0);
        assert_eq!(Rng::new(0).state(), Rng::new(0).state());
    }

    #[test]
    fn bounds_and_chance() {
        let mut r = Rng::new(7);
        for _ in 0..1000 {
            assert!(r.below(10) < 10);
            let v = r.range_u64(5, 9);
            assert!((5..=9).contains(&v));
        }
        assert!(!r.chance_ppm(0));
        assert!(r.chance_ppm(1_000_000));
        assert!(!r.chance(1, 0));
    }

    #[test]
    fn shuffle_is_permutation() {
        let mut r = Rng::new(3);
        let mut v: Vec<u32> = (0..64).collect();
        r.shuffle(&mut v);
        v.sort_unstable();
        assert_eq!(v, (0..64).collect::<Vec<_>>());
    }

    #[test]
    fn zero_jitter_and_range() {
        let mut r = Rng::new(9);
        assert_eq!(r.jitter_us(0), 0);
        for _ in 0..100 {
            assert!(r.jitter_us(50) <= 50);
            assert_eq!(r.range_u64(4, 4), 4);
        }
    }
}
