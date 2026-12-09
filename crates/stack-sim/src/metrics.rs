//! Simulation metrics derived from real link and connection counters.

use stack_tcp::endpoint::ConnectionSnapshot;

/// Aggregate counters for a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metrics {
    /// Run start in microseconds.
    pub start_us: u64,
    /// Last update time in microseconds.
    pub end_us: u64,
    /// Frames offered to links.
    pub frames_sent: u64,
    /// Frames delivered to nodes.
    pub frames_delivered: u64,
    /// Frames dropped.
    pub frames_dropped: u64,
    /// Wire bytes sent.
    pub bytes_sent: u64,
    /// Wire bytes delivered.
    pub bytes_delivered: u64,
    /// TCP connections observed in snapshots.
    pub tcp_connections: u64,
    /// TCP payload bytes sent across connections.
    pub tcp_bytes_sent: u64,
    /// TCP payload bytes received.
    pub tcp_bytes_received: u64,
    /// TCP retransmissions.
    pub tcp_retransmissions: u64,
    /// Fast retransmit episodes.
    pub tcp_fast_retransmits: u64,
    /// RTO episodes.
    pub tcp_timeouts: u64,
    /// UDP datagrams delivered.
    pub udp_delivered: u64,
    /// UDP datagrams dropped.
    pub udp_dropped: u64,
    /// DHCP ACKs observed.
    pub dhcp_acks: u64,
    /// DNS answers observed.
    pub dns_answers: u64,
    /// Verified transfer bytes.
    pub transfer_bytes: u64,
    /// Whether the transfer checksum verified.
    pub transfer_verified: bool,
    /// Transfer checksum value when verified.
    pub transfer_checksum: Option<u32>,
    /// Transfer completion time in microseconds.
    pub transfer_complete_us: Option<u64>,
}

impl Metrics {
    /// Creates metrics starting at `now_us`.
    pub fn new(now_us: u64) -> Self {
        Self {
            start_us: now_us,
            end_us: now_us,
            ..Self::default()
        }
    }

    /// Records a frame transmission.
    pub fn record_tx(&mut self, wire_len: usize) {
        self.frames_sent = self.frames_sent.saturating_add(1);
        self.bytes_sent = self.bytes_sent.saturating_add(wire_len as u64);
    }

    /// Records a delivery.
    pub fn record_rx(&mut self, wire_len: usize) {
        self.frames_delivered = self.frames_delivered.saturating_add(1);
        self.bytes_delivered = self.bytes_delivered.saturating_add(wire_len as u64);
    }

    /// Records a drop.
    pub fn record_drop(&mut self) {
        self.frames_dropped = self.frames_dropped.saturating_add(1);
    }

    /// Recomputes TCP aggregates from cumulative snapshots.
    pub fn update_tcp<'a>(&mut self, snapshots: impl Iterator<Item = &'a ConnectionSnapshot>) {
        let mut connections = 0u64;
        let mut sent = 0u64;
        let mut received = 0u64;
        let mut retrans = 0u64;
        let mut fast = 0u64;
        let mut timeouts = 0u64;
        for snapshot in snapshots {
            connections += 1;
            sent = sent.saturating_add(snapshot.bytes_sent);
            received = received.saturating_add(snapshot.bytes_received);
            retrans = retrans.saturating_add(snapshot.retransmissions);
            fast = fast.saturating_add(snapshot.fast_retransmits);
            timeouts = timeouts.saturating_add(snapshot.timeouts);
        }
        self.tcp_connections = connections;
        self.tcp_bytes_sent = sent;
        self.tcp_bytes_received = received;
        self.tcp_retransmissions = retrans;
        self.tcp_fast_retransmits = fast;
        self.tcp_timeouts = timeouts;
    }

    /// Updates UDP counters from endpoint totals.
    pub fn update_udp(&mut self, delivered: u64, dropped: u64) {
        self.udp_delivered = delivered;
        self.udp_dropped = dropped;
    }

    /// Marks a verified transfer complete.
    pub fn record_transfer(&mut self, bytes: usize, checksum: u32, now_us: u64) {
        self.transfer_bytes = bytes as u64;
        self.transfer_verified = true;
        self.transfer_checksum = Some(checksum);
        self.transfer_complete_us = Some(now_us);
    }

    /// Simulated elapsed time.
    pub fn elapsed_us(&self) -> u64 {
        self.end_us.saturating_sub(self.start_us)
    }

    /// Transfer throughput in bits per second, measured from verified bytes and
    /// simulated run time. Zero until a transfer has completed.
    pub fn throughput_bps(&self) -> u64 {
        let elapsed = self
            .transfer_complete_us
            .unwrap_or(self.end_us)
            .saturating_sub(self.start_us);
        if elapsed == 0 || !self.transfer_verified {
            0
        } else {
            self.transfer_bytes
                .saturating_mul(8)
                .saturating_mul(1_000_000)
                / elapsed
        }
    }

    /// Fraction of offered frames that were dropped, in parts per million.
    pub fn drop_ppm(&self) -> u32 {
        if self.frames_sent == 0 {
            0
        } else {
            ((self.frames_dropped.saturating_mul(1_000_000)) / self.frames_sent).min(1_000_000)
                as u32
        }
    }

    /// Real measured summary for logs/UI.
    pub fn summary(&self) -> String {
        format!(
            "{} frames, {} delivered, {} dropped ({} ppm), TCP retrans={} fast={} timeouts={}, {} B verified, {} kbps",
            self.frames_sent,
            self.frames_delivered,
            self.frames_dropped,
            self.drop_ppm(),
            self.tcp_retransmissions,
            self.tcp_fast_retransmits,
            self.tcp_timeouts,
            self.transfer_bytes,
            self.throughput_bps() / 1000
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_rates() {
        let mut m = Metrics::new(0);
        for len in [100, 200, 300] {
            m.record_tx(len);
        }
        m.record_rx(100);
        m.record_drop();
        assert_eq!(m.bytes_sent, 600);
        assert_eq!(m.bytes_delivered, 100);
        assert_eq!(m.frames_sent, 3);
        assert_eq!(m.drop_ppm(), 333_333);
        m.record_transfer(1000, 42, 10_000_000);
        assert_eq!(m.throughput_bps(), 800);
        assert!(m.summary().contains("1000 B verified"));
    }

    #[test]
    fn no_transfer_means_zero_throughput() {
        let m = Metrics::new(0);
        assert_eq!(m.throughput_bps(), 0);
        assert_eq!(m.drop_ppm(), 0);
        assert_eq!(m.elapsed_us(), 0);
    }

    #[test]
    fn tcp_snapshot_aggregation_is_idempotent() {
        let snapshot = ConnectionSnapshot {
            id: stack_tcp::ConnId(1),
            state: stack_tcp::TcpState::Established,
            local_ip: "10.0.0.1".parse().unwrap(),
            local_port: 1000,
            remote_ip: "10.0.0.2".parse().unwrap(),
            remote_port: 80,
            cwnd: 1000,
            ssthresh: 4000,
            congestion_state: "slow-start",
            snd_wnd: 4000,
            snd_una: 0,
            snd_nxt: 10,
            rcv_nxt: 0,
            readable: 0,
            queued_send: 0,
            srtt_us: 1000,
            rto_us: 200000,
            retransmissions: 2,
            fast_retransmits: 1,
            timeouts: 1,
            bytes_sent: 100,
            bytes_received: 50,
            peer_closed: false,
            passive: false,
            cwnd_history: Vec::new(),
        };
        let mut m = Metrics::default();
        m.update_tcp(std::iter::once(&snapshot));
        m.update_tcp(std::iter::once(&snapshot));
        assert_eq!(m.tcp_bytes_sent, 100);
        assert_eq!(m.tcp_retransmissions, 2);
        assert_eq!(m.tcp_connections, 1);
    }
}
