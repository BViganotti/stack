//! Reno congestion control with slow start, congestion avoidance, fast
//! retransmit/recovery and timeout collapse.
//!
//! The controller operates in bytes. It does not fabricate samples: the
//! connection feeds it newly acknowledged data and duplicate-ACK events, and
//! the Studio plots the resulting real `cwnd` series.

/// Congestion phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionState {
    /// Exponential growth until `ssthresh`.
    SlowStart,
    /// Additive increase, one MSS per congestion window.
    CongestionAvoidance,
    /// Fast recovery after three duplicate ACKs.
    FastRecovery,
}

impl CongestionState {
    /// Stable lowercase name for JSON snapshots.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SlowStart => "slow-start",
            Self::CongestionAvoidance => "congestion-avoidance",
            Self::FastRecovery => "fast-recovery",
        }
    }
}

/// Configuration for a congestion controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Sender MSS in bytes.
    pub mss: u32,
    /// Initial window (RFC 6928 suggests ten segments).
    pub initial_window: u32,
    /// Initial slow-start threshold.
    pub initial_ssthresh: u32,
    /// Hard ceiling for cwnd.
    pub max_cwnd: u32,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            mss: 1460,
            initial_window: 10 * 1460,
            initial_ssthresh: 64 * 1024,
            max_cwnd: 4 * 1024 * 1024,
        }
    }
}

impl CongestionConfig {
    /// A configuration for the given MSS and receive ceiling.
    pub fn for_mss(mss: u32) -> Self {
        let mss = mss.clamp(536, 65_495);
        Self {
            mss,
            initial_window: 10 * mss,
            initial_ssthresh: 64 * 1024,
            max_cwnd: 4 * 1024 * 1024,
        }
    }

    fn sanitized(mut self) -> Self {
        self.mss = self.mss.clamp(536, 65_495);
        self.initial_window = self.initial_window.clamp(self.mss, self.mss.saturating_mul(64));
        self.initial_ssthresh = self
            .initial_ssthresh
            .clamp(2 * self.mss, self.max_cwnd.max(2 * self.mss));
        self.max_cwnd = self.max_cwnd.max(2 * self.mss);
        self
    }
}

/// Reno congestion window controller.
#[derive(Debug, Clone)]
pub struct CongestionController {
    cwnd: u32,
    ssthresh: u32,
    state: CongestionState,
    mss: u32,
    max_cwnd: u32,
    ca_accumulator: u32,
    dup_acks: u8,
    recover: u32,
    losses: u64,
    fast_retransmits: u64,
    timeouts: u64,
}

impl Default for CongestionController {
    fn default() -> Self {
        Self::new(CongestionConfig::default())
    }
}

impl CongestionController {
    /// Creates a controller in slow start.
    pub fn new(config: CongestionConfig) -> Self {
        let config = config.sanitized();
        Self {
            cwnd: config.initial_window.min(config.max_cwnd),
            ssthresh: config.initial_ssthresh,
            state: CongestionState::SlowStart,
            mss: config.mss,
            max_cwnd: config.max_cwnd,
            ca_accumulator: 0,
            dup_acks: 0,
            recover: 0,
            losses: 0,
            fast_retransmits: 0,
            timeouts: 0,
        }
    }

    /// Current congestion window in bytes.
    pub fn cwnd(&self) -> u32 {
        self.cwnd
    }

    /// Current slow-start threshold.
    pub fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    /// Current phase.
    pub fn state(&self) -> CongestionState {
        self.state
    }

    /// Duplicate ACK counter.
    pub fn dup_acks(&self) -> u8 {
        self.dup_acks
    }

    /// Recovery sequence point.
    pub fn recover(&self) -> u32 {
        self.recover
    }

    /// Sender MSS.
    pub fn mss(&self) -> u32 {
        self.mss
    }

    /// Loss events (timeouts plus fast-retransmit episodes).
    pub fn losses(&self) -> u64 {
        self.losses
    }

    /// Fast-retransmit episodes.
    pub fn fast_retransmits(&self) -> u64 {
        self.fast_retransmits
    }

    /// Timeout episodes.
    pub fn timeouts(&self) -> u64 {
        self.timeouts
    }

    /// Number of ACKed bytes accumulated toward the next congestion-avoidance
    /// increment, exposed for diagnostics.
    pub fn ca_accumulator(&self) -> u32 {
        self.ca_accumulator
    }

    /// Processes a new ACK that acknowledged `acked_data` payload bytes.
    /// `ack_number` is the cumulative acknowledgement, used to exit fast
    /// recovery.
    pub fn on_ack(&mut self, acked_data: u32, ack_number: u32) {
        self.dup_acks = 0;
        match self.state {
            CongestionState::FastRecovery => {
                if super::seq::seq_geq(ack_number, self.recover) {
                    self.state = CongestionState::CongestionAvoidance;
                    self.cwnd = self.ssthresh.max(2 * self.mss).min(self.max_cwnd);
                    self.ca_accumulator = 0;
                } else if acked_data > 0 {
                    // Partial acknowledgement while recovering: deflate a
                    // little toward ssthresh but do not leave recovery.
                    self.cwnd = self
                        .cwnd
                        .saturating_sub(acked_data)
                        .max(self.ssthresh.saturating_add(2 * self.mss))
                        .min(self.max_cwnd);
                }
            }
            CongestionState::SlowStart => {
                self.cwnd = self
                    .cwnd
                    .saturating_add(acked_data)
                    .min(self.max_cwnd);
                if self.cwnd >= self.ssthresh {
                    self.state = CongestionState::CongestionAvoidance;
                    self.ca_accumulator = 0;
                }
            }
            CongestionState::CongestionAvoidance => {
                if acked_data > 0 {
                    self.ca_accumulator = self.ca_accumulator.saturating_add(acked_data);
                    while self.ca_accumulator >= self.cwnd && self.cwnd < self.max_cwnd {
                        self.ca_accumulator = self.ca_accumulator.saturating_sub(self.cwnd);
                        self.cwnd = self.cwnd.saturating_add(self.mss).min(self.max_cwnd);
                    }
                }
            }
        }
    }

    /// Registers a duplicate ACK. Returns true exactly when the third
    /// duplicate ACK triggers fast retransmit. `recover` is normally
    /// `snd_nxt` at the moment of the third duplicate ACK.
    pub fn on_dup_ack(&mut self, recover: u32) -> bool {
        if self.state == CongestionState::FastRecovery {
            return false;
        }
        self.dup_acks = self.dup_acks.saturating_add(1);
        if self.dup_acks == 3 {
            self.enter_fast_recovery(recover);
            true
        } else {
            false
        }
    }

    fn enter_fast_recovery(&mut self, recover: u32) {
        self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
        self.cwnd = self
            .ssthresh
            .saturating_add(3 * self.mss)
            .min(self.max_cwnd);
        self.state = CongestionState::FastRecovery;
        self.recover = recover;
        self.dup_acks = 0;
        self.ca_accumulator = 0;
        self.losses = self.losses.saturating_add(1);
        self.fast_retransmits = self.fast_retransmits.saturating_add(1);
    }

    /// Registers a retransmission-timer expiry and collapses the window to one
    /// segment.
    pub fn on_timeout(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
        self.cwnd = self.mss;
        self.state = CongestionState::SlowStart;
        self.dup_acks = 0;
        self.ca_accumulator = 0;
        self.losses = self.losses.saturating_add(1);
        self.timeouts = self.timeouts.saturating_add(1);
    }

    /// Updates the MSS after handshake negotiation. Only valid before data is
    /// in flight; the connection creates the controller at that point.
    pub fn set_mss(&mut self, mss: u32) {
        self.mss = mss.clamp(536, 65_495);
        if self.cwnd < self.mss {
            self.cwnd = self.mss;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> CongestionController {
        CongestionController::new(CongestionConfig {
            mss: 1000,
            initial_window: 1000,
            initial_ssthresh: 4000,
            max_cwnd: 100_000,
        })
    }

    #[test]
    fn slow_start_then_congestion_avoidance() {
        let mut c = controller();
        assert_eq!(c.state(), CongestionState::SlowStart);
        assert_eq!(c.cwnd(), 1000);
        c.on_ack(1000, 1000);
        assert_eq!(c.cwnd(), 2000);
        c.on_ack(1000, 2000);
        assert_eq!(c.cwnd(), 3000);
        c.on_ack(1000, 3000);
        assert_eq!(c.cwnd(), 4000);
        assert_eq!(c.state(), CongestionState::CongestionAvoidance);
        // Additive: one MSS per full cwnd ACKed.
        c.on_ack(1000, 4000);
        assert_eq!(c.cwnd(), 4000);
        c.on_ack(3000, 7000);
        assert_eq!(c.cwnd(), 5000);
    }

    #[test]
    fn duplicate_acks_trigger_fast_retransmit() {
        let mut c = controller();
        c.on_ack(3000, 3000);
        let cwnd_before = c.cwnd();
        assert!(!c.on_dup_ack(5000));
        assert!(!c.on_dup_ack(5000));
        assert!(c.on_dup_ack(5000));
        assert_eq!(c.state(), CongestionState::FastRecovery);
        assert_eq!(c.ssthresh(), (cwnd_before / 2).max(2000));
        assert_eq!(c.cwnd(), c.ssthresh() + 3000);
        assert_eq!(c.recover(), 5000);
        assert_eq!(c.fast_retransmits(), 1);
        assert_eq!(c.losses(), 1);
        // Recovery ACK exits to CA.
        c.on_ack(1000, 5000);
        assert_eq!(c.state(), CongestionState::CongestionAvoidance);
        assert_eq!(c.cwnd(), c.ssthresh());
    }

    #[test]
    fn timeout_collapses_window() {
        let mut c = controller();
        c.on_ack(3000, 3000);
        let before = c.cwnd();
        c.on_timeout();
        assert_eq!(c.state(), CongestionState::SlowStart);
        assert_eq!(c.cwnd(), 1000);
        assert_eq!(c.ssthresh(), (before / 2).max(2000));
        assert_eq!(c.timeouts(), 1);
        assert_eq!(c.dup_acks(), 0);
        assert_eq!(c.losses(), 1);
    }

    #[test]
    fn window_is_capped() {
        let mut c = CongestionController::new(CongestionConfig {
            mss: 1000,
            initial_window: 1000,
            initial_ssthresh: 100_000,
            max_cwnd: 3000,
        });
        for ack in 1..=20 {
            c.on_ack(1000, ack * 1000);
        }
        assert_eq!(c.cwnd(), 3000);
    }

    #[test]
    fn duplicates_reset_on_new_ack() {
        let mut c = controller();
        c.on_dup_ack(1);
        c.on_dup_ack(1);
        assert_eq!(c.dup_acks(), 2);
        c.on_ack(1, 10);
        assert_eq!(c.dup_acks(), 0);
        assert!(!c.on_dup_ack(2));
    }

    #[test]
    fn zero_ack_and_limits_are_safe() {
        let mut c = controller();
        c.on_ack(0, 0);
        assert_eq!(c.cwnd(), 1000);
        let huge = CongestionConfig {
            mss: 65_495,
            initial_window: 0,
            initial_ssthresh: 0,
            max_cwnd: 1,
        };
        let c = CongestionController::new(huge);
        assert!(c.cwnd() >= c.mss());
        assert!(c.ssthresh() >= 2 * c.mss());
    }

    #[test]
    fn names_are_stable_for_json() {
        assert_eq!(CongestionState::SlowStart.name(), "slow-start");
        assert_eq!(
            CongestionState::CongestionAvoidance.name(),
            "congestion-avoidance"
        );
        assert_eq!(CongestionState::FastRecovery.name(), "fast-recovery");
    }
}
