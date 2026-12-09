//! RFC 6298 round-trip time estimation and retransmission timeout backoff.

/// Deterministic integer RTT/RTO estimator in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttEstimator {
    srtt_us: u64,
    rttvar_us: u64,
    rto_us: u64,
    min_rto_us: u64,
    max_rto_us: u64,
    samples: u64,
    backoffs: u64,
}

/// Default minimum RTO in microseconds (200 ms).
pub const MIN_RTO_US: u64 = 200_000;
/// Default maximum RTO in microseconds (60 s).
pub const MAX_RTO_US: u64 = 60_000_000;
/// Default initial RTO in microseconds (1 s).
pub const INITIAL_RTO_US: u64 = 1_000_000;

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new(MIN_RTO_US, MAX_RTO_US, INITIAL_RTO_US)
    }
}

impl RttEstimator {
    /// Creates an estimator with explicit bounds.
    pub fn new(min_rto_us: u64, max_rto_us: u64, initial_rto_us: u64) -> Self {
        let min = min_rto_us.max(1);
        let max = max_rto_us.max(min);
        let initial = initial_rto_us.clamp(min, max);
        Self {
            srtt_us: 0,
            rttvar_us: 0,
            rto_us: initial,
            min_rto_us: min,
            max_rto_us: max,
            samples: 0,
            backoffs: 0,
        }
    }

    /// Feeds a round-trip sample. Callers must implement Karn's rule by not
    /// sampling retransmitted segments.
    pub fn sample(&mut self, rtt_us: u64) {
        let sample = rtt_us.max(1);
        if self.samples == 0 {
            self.srtt_us = sample;
            self.rttvar_us = sample / 2;
        } else {
            let delta = self.srtt_us.abs_diff(sample);
            self.rttvar_us = (3 * self.rttvar_us + delta) / 4;
            self.srtt_us = (7 * self.srtt_us + sample) / 8;
        }
        self.samples = self.samples.saturating_add(1);
        self.backoffs = 0;
        self.rto_us = self
            .srtt_us
            .saturating_add(4 * self.rttvar_us)
            .clamp(self.min_rto_us, self.max_rto_us);
    }

    /// Exponential backoff after a timeout.
    pub fn backoff(&mut self) {
        self.rto_us = self.rto_us.saturating_mul(2).min(self.max_rto_us);
        self.backoffs = self.backoffs.saturating_add(1);
    }

    /// Current retransmission timeout.
    pub fn rto_us(&self) -> u64 {
        self.rto_us
    }

    /// Smoothed RTT, zero before the first sample.
    pub fn srtt_us(&self) -> u64 {
        self.srtt_us
    }

    /// RTT variance, zero before the first sample.
    pub fn rttvar_us(&self) -> u64 {
        self.rttvar_us
    }

    /// Number of valid samples.
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Number of backoff events since the last sample.
    pub fn backoffs(&self) -> u64 {
        self.backoffs
    }

    /// Resets to the initial state.
    pub fn reset(&mut self) {
        let initial = self.rto_us.clamp(self.min_rto_us, self.max_rto_us);
        self.srtt_us = 0;
        self.rttvar_us = 0;
        self.rto_us = initial;
        self.samples = 0;
        self.backoffs = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_sets_values() {
        let mut rtt = RttEstimator::default();
        rtt.sample(100_000);
        assert_eq!(rtt.srtt_us(), 100_000);
        assert_eq!(rtt.rttvar_us(), 50_000);
        assert_eq!(rtt.rto_us(), 300_000);
        assert_eq!(rtt.samples(), 1);
    }

    #[test]
    fn subsequent_samples_follow_rfc6298() {
        let mut rtt = RttEstimator::default();
        rtt.sample(100_000);
        rtt.sample(200_000);
        // srtt = 7/8*100000 + 1/8*200000 = 112500
        // rttvar = 3/4*50000 + 1/4*100000 = 62500
        assert_eq!(rtt.srtt_us(), 112_500);
        assert_eq!(rtt.rttvar_us(), 62_500);
        assert_eq!(rtt.rto_us(), 362_500);
    }

    #[test]
    fn bounds_and_backoff() {
        let mut rtt = RttEstimator::new(200_000, 2_000_000, 1_000_000);
        rtt.sample(1_000);
        assert!(rtt.rto_us() >= 200_000);
        for _ in 0..20 {
            rtt.backoff();
        }
        assert_eq!(rtt.rto_us(), 2_000_000);
        assert_eq!(rtt.backoffs(), 20);
        rtt.sample(1_000);
        assert_eq!(rtt.backoffs(), 0);
        assert!(rtt.rto_us() >= 200_000);
    }

    #[test]
    fn zero_and_huge_samples_are_clamped() {
        let mut rtt = RttEstimator::default();
        rtt.sample(0);
        assert_eq!(rtt.srtt_us(), 1);
        rtt.sample(u64::MAX / 8);
        assert!(rtt.rto_us() <= MAX_RTO_US);
    }
}
