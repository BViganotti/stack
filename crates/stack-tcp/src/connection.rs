//! A deterministic TCP connection state machine.
//!
//! This is a documented TCP subset, not a kernel socket:
//! active/passive open, cumulative ACK, sliding window, bounded out-of-order
//! reassembly, RTO retransmission with Karn's rule, three-duplicate-ACK fast
//! retransmit, Reno congestion control, FIN teardown and RST.
//!
//! Deliberate simplifications (see `LIMITATIONS.md`): no window scaling, no
//! SACK recovery, no timestamps, no delayed ACKs, no SYN cookies, no TCP Fast
//! Open. Options are parsed; the stack advertises only MSS and ignores scaling
//! factors. ACKs are sent per data segment.

use crate::congestion::{CongestionConfig, CongestionController, CongestionState};
use crate::error::{TcpError, TcpResult};
use crate::reassembly::{OooBuffer, OooConfig};
use crate::rtt::RttEstimator;
use crate::segment::{Port, TcpFlags, TcpOption, TcpSegment};
use crate::seq::{seq_add, seq_diff, seq_geq, seq_gt, seq_lt};
use stack_ip::ipv4::Ipv4Addr;
use std::collections::VecDeque;
use std::fmt;

/// TCP states from RFC 793 plus the closed state used before/after a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TcpState {
    /// No connection.
    Closed,
    /// Passive listener (endpoint-level; a connection is not created yet).
    Listen,
    /// SYN sent, waiting for SYN-ACK.
    SynSent,
    /// SYN received and SYN-ACK sent, waiting for the final ACK.
    SynReceived,
    /// Data transfer.
    Established,
    /// Our FIN sent; waiting for its ACK or a peer FIN.
    FinWait1,
    /// Our FIN acknowledged; waiting for a peer FIN.
    FinWait2,
    /// Peer FIN received; application may still send.
    CloseWait,
    /// Both FINs exchanged but our FIN not yet acknowledged.
    Closing,
    /// Peer FIN received and our FIN sent; waiting for our FIN ACK.
    LastAck,
    /// Both FINs acknowledged; waiting 2MSL.
    TimeWait,
}

impl TcpState {
    /// Stable lowercase name for JSON/UI.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Listen => "LISTEN",
            Self::SynSent => "SYN-SENT",
            Self::SynReceived => "SYN-RECEIVED",
            Self::Established => "ESTABLISHED",
            Self::FinWait1 => "FIN-WAIT-1",
            Self::FinWait2 => "FIN-WAIT-2",
            Self::CloseWait => "CLOSE-WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST-ACK",
            Self::TimeWait => "TIME-WAIT",
        }
    }

    /// True while the connection can carry payload in at least one direction.
    pub const fn is_open(self) -> bool {
        matches!(
            self,
            Self::Established | Self::FinWait1 | Self::FinWait2 | Self::CloseWait | Self::Closing
        )
    }

    /// True when an application may still send new payload.
    pub const fn can_send(self) -> bool {
        matches!(self, Self::Established | Self::CloseWait)
    }
}

impl fmt::Display for TcpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Configuration for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConfig {
    /// MSS this endpoint advertises and will not exceed when sending.
    pub local_mss: u16,
    /// Bounded send buffer (unacknowledged plus unsent bytes).
    pub max_send_buffer: usize,
    /// Bounded receive buffer (in-order application bytes).
    pub max_recv_buffer: usize,
    /// Out-of-order limits.
    pub ooo: OooConfig,
    /// Initial RTO.
    pub initial_rto_us: u64,
    /// Minimum RTO.
    pub min_rto_us: u64,
    /// Maximum RTO.
    pub max_rto_us: u64,
    /// 2MSL duration for TIME-WAIT.
    pub time_wait_us: u64,
    /// Consecutive timeouts before the connection is aborted.
    pub max_retransmits: u32,
    /// Initial congestion window in segments.
    pub initial_window_segments: u32,
    /// Initial slow-start threshold.
    pub initial_ssthresh: u32,
    /// Hard congestion-window cap.
    pub max_cwnd: u32,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            local_mss: 1460,
            max_send_buffer: 256 * 1024,
            max_recv_buffer: 256 * 1024,
            ooo: OooConfig::default(),
            initial_rto_us: 1_000_000,
            min_rto_us: 200_000,
            max_rto_us: 60_000_000,
            time_wait_us: 30_000_000,
            max_retransmits: 12,
            initial_window_segments: 10,
            initial_ssthresh: 64 * 1024,
            max_cwnd: 4 * 1024 * 1024,
        }
    }
}

impl TcpConfig {
    /// A small fast-timeout configuration for tests and demos.
    pub fn demo() -> Self {
        Self {
            local_mss: 1200,
            time_wait_us: 2_000_000,
            initial_rto_us: 200_000,
            min_rto_us: 50_000,
            max_rto_us: 4_000_000,
            max_retransmits: 16,
            ..Self::default()
        }
    }

    fn sanitized(mut self) -> Self {
        self.local_mss = self.local_mss.clamp(536, 65_495);
        self.max_send_buffer = self.max_send_buffer.clamp(4096, 16 * 1024 * 1024);
        self.max_recv_buffer = self.max_recv_buffer.clamp(4096, 16 * 1024 * 1024);
        self.ooo = self.ooo.sanitized();
        self.min_rto_us = self.min_rto_us.max(1_000);
        self.max_rto_us = self.max_rto_us.max(self.min_rto_us);
        self.initial_rto_us = self.initial_rto_us.clamp(self.min_rto_us, self.max_rto_us);
        self.time_wait_us = self.time_wait_us.clamp(1_000, 600_000_000);
        self.max_retransmits = self.max_retransmits.clamp(1, 100);
        self.initial_window_segments = self.initial_window_segments.clamp(1, 64);
        self.initial_ssthresh = self.initial_ssthresh.max(2 * u32::from(self.local_mss));
        self.max_cwnd = self.max_cwnd.max(2 * u32::from(self.local_mss));
        self
    }

    fn congestion_config(self, peer_mss: u32) -> CongestionConfig {
        let mss = peer_mss.clamp(536, u32::from(self.local_mss));
        CongestionConfig {
            mss,
            initial_window: (self.initial_window_segments * mss).min(self.max_send_buffer as u32),
            initial_ssthresh: self.initial_ssthresh.max(2 * mss),
            max_cwnd: self.max_cwnd.max(2 * mss),
        }
    }
}

/// One outgoing segment with its IP endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendSegment {
    /// Source IP.
    pub src: Ipv4Addr,
    /// Destination IP.
    pub dst: Ipv4Addr,
    /// TCP segment, already carrying a checksum after encoding by the host.
    pub segment: TcpSegment,
}

/// Connection events and outgoing segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpOutput {
    /// Transmit a segment.
    Send(SendSegment),
    /// Active or passive handshake completed.
    Established,
    /// New in-order payload was delivered to the receive buffer.
    Data(Vec<u8>),
    /// Peer FIN received (half close).
    PeerClosed,
    /// Connection fully closed.
    Closed,
    /// Reset received or generated.
    Reset,
    /// A fatal protocol condition.
    Error(TcpError),
}

/// A `cwnd` sample for the congestion plot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CwndSample {
    /// Time in microseconds.
    pub time_us: u64,
    /// Congestion window in bytes.
    pub cwnd: u32,
    /// Slow-start threshold.
    pub ssthresh: u32,
    /// Congestion phase.
    pub state: CongestionState,
}

/// Per-connection counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnStats {
    /// Payload bytes accepted from the application and sent.
    pub bytes_sent: u64,
    /// Payload bytes acknowledged.
    pub bytes_acked: u64,
    /// Payload bytes received in order.
    pub bytes_received: u64,
    /// Segments transmitted including retransmissions.
    pub segments_sent: u64,
    /// Segments received.
    pub segments_received: u64,
    /// Retransmissions (timeout and fast).
    pub retransmissions: u64,
    /// Duplicate ACKs observed.
    pub dup_acks: u64,
    /// Fast retransmit episodes.
    pub fast_retransmits: u64,
    /// Timeout episodes.
    pub timeouts: u64,
    /// Segments dropped due to full buffers or conflicts.
    pub dropped_segments: u64,
}

/// A live TCP connection.
#[derive(Debug)]
pub struct TcpConnection {
    state: TcpState,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_port: Port,
    remote_port: Port,
    iss: u32,
    irs: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    rcv_nxt: u32,
    snd_buf: VecDeque<u8>,
    recv_buf: VecDeque<u8>,
    ooo: OooBuffer,
    peer_mss: u32,
    local_mss: u32,
    congestion: CongestionController,
    rtt: RttEstimator,
    config: TcpConfig,
    rto_deadline: Option<u64>,
    sample_start: Option<u64>,
    sample_retransmitted: bool,
    retransmit_count: u32,
    syn_retries: u32,
    fin_sent: bool,
    fin_seq: Option<u32>,
    close_requested: bool,
    peer_closed: bool,
    closed_reported: bool,
    pending_ack: bool,
    last_adv_window: u16,
    time_wait_until: Option<u64>,
    created_us: u64,
    last_activity_us: u64,
    stats: ConnStats,
    cwnd_history: VecDeque<CwndSample>,
    last_cwnd: u32,
    last_congestion_state: CongestionState,
}

impl TcpConnection {
    /// Starts an active open and returns the SYN to transmit.
    pub fn connect(
        local_ip: Ipv4Addr,
        local_port: Port,
        remote_ip: Ipv4Addr,
        remote_port: Port,
        iss: u32,
        now_us: u64,
        config: TcpConfig,
    ) -> TcpResult<(Self, Vec<TcpOutput>)> {
        if local_port == 0 || remote_port == 0 {
            return Err(TcpError::InvalidArgument);
        }
        let config = config.sanitized();
        let initial_window = conn_window(&config);
        let mut congestion = CongestionController::new(config.congestion_config(536));
        congestion.set_mss(536);
        let mut conn = Self {
            state: TcpState::SynSent,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            iss,
            irs: 0,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_wnd: 0,
            rcv_nxt: 0,
            snd_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            ooo: OooBuffer::new(config.ooo),
            peer_mss: 536,
            local_mss: u32::from(config.local_mss),
            congestion,
            rtt: RttEstimator::new(
                config.min_rto_us,
                config.max_rto_us,
                config.initial_rto_us,
            ),
            config,
            rto_deadline: Some(now_us.saturating_add(config.initial_rto_us)),
            sample_start: Some(now_us),
            sample_retransmitted: false,
            retransmit_count: 0,
            syn_retries: 0,
            fin_sent: false,
            fin_seq: None,
            close_requested: false,
            peer_closed: false,
            closed_reported: false,
            pending_ack: false,
            last_adv_window: initial_window,
            time_wait_until: None,
            created_us: now_us,
            last_activity_us: now_us,
            stats: ConnStats::default(),
            cwnd_history: VecDeque::new(),
            last_cwnd: 0,
            last_congestion_state: CongestionState::SlowStart,
        };
        let syn = conn.build_syn();
        let mut out = Vec::new();
        conn.emit_send(syn, now_us, &mut out, false);
        Ok((conn, out))
    }

    /// Creates a passive connection from a validated incoming SYN.
    pub fn accept_syn(
        local_ip: Ipv4Addr,
        local_port: Port,
        remote_ip: Ipv4Addr,
        remote_port: Port,
        iss: u32,
        syn: &TcpSegment,
        now_us: u64,
        config: TcpConfig,
    ) -> TcpResult<(Self, Vec<TcpOutput>)> {
        if !syn.flags.contains(TcpFlags::SYN) || syn.flags.contains(TcpFlags::RST) {
            return Err(TcpError::InvalidArgument);
        }
        if local_port == 0 || remote_port == 0 {
            return Err(TcpError::InvalidArgument);
        }
        let config = config.sanitized();
        let initial_window = conn_window(&config);
        let peer_mss = clamp_peer_mss(syn.mss(), config.local_mss);
        let congestion = CongestionController::new(config.congestion_config(peer_mss));
        let mut conn = Self {
            state: TcpState::SynReceived,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            iss,
            irs: syn.seq,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_wnd: u32::from(syn.window),
            rcv_nxt: syn.seq.wrapping_add(1),
            snd_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            ooo: OooBuffer::new(config.ooo),
            peer_mss,
            local_mss: u32::from(config.local_mss),
            congestion,
            rtt: RttEstimator::new(
                config.min_rto_us,
                config.max_rto_us,
                config.initial_rto_us,
            ),
            config,
            rto_deadline: Some(now_us.saturating_add(config.initial_rto_us)),
            sample_start: Some(now_us),
            sample_retransmitted: false,
            retransmit_count: 0,
            syn_retries: 0,
            fin_sent: false,
            fin_seq: None,
            close_requested: false,
            peer_closed: false,
            closed_reported: false,
            pending_ack: false,
            last_adv_window: initial_window,
            time_wait_until: None,
            created_us: now_us,
            last_activity_us: now_us,
            stats: ConnStats::default(),
            cwnd_history: VecDeque::new(),
            last_cwnd: 0,
            last_congestion_state: CongestionState::SlowStart,
        };
        let synack = conn.build_synack();
        let mut out = Vec::new();
        conn.emit_send(synack, now_us, &mut out, false);
        Ok((conn, out))
    }

    fn build_syn(&self) -> TcpSegment {
        let mut seg = TcpSegment::new(
            self.local_port,
            self.remote_port,
            self.iss,
            0,
            TcpFlags::SYN,
            conn_window(&self.config),
        );
        seg.options = vec![TcpOption::Mss(self.config.local_mss)];
        seg
    }

    fn build_synack(&self) -> TcpSegment {
        let mut seg = TcpSegment::new(
            self.local_port,
            self.remote_port,
            self.iss,
            self.rcv_nxt,
            TcpFlags::SYN.union(TcpFlags::ACK),
            self.advertised_window(),
        );
        seg.options = vec![TcpOption::Mss(self.config.local_mss)];
        seg
    }

    fn emit_send(
        &mut self,
        mut segment: TcpSegment,
        now_us: u64,
        out: &mut Vec<TcpOutput>,
        retransmission: bool,
    ) {
        segment.checksum = 0;
        if retransmission {
            self.stats.retransmissions = self.stats.retransmissions.saturating_add(1);
            self.stats.segments_sent = self.stats.segments_sent.saturating_add(1);
            self.sample_retransmitted = true;
        } else {
            self.stats.segments_sent = self.stats.segments_sent.saturating_add(1);
        }
        out.push(TcpOutput::Send(SendSegment {
            src: self.local_ip,
            dst: self.remote_ip,
            segment,
        }));
        self.last_activity_us = self.last_activity_us.max(now_us);
    }

    /// Current state.
    pub fn state(&self) -> TcpState {
        self.state
    }

    /// Local IP.
    pub fn local_ip(&self) -> Ipv4Addr {
        self.local_ip
    }

    /// Remote IP.
    pub fn remote_ip(&self) -> Ipv4Addr {
        self.remote_ip
    }

    /// Local port.
    pub fn local_port(&self) -> Port {
        self.local_port
    }

    /// Remote port.
    pub fn remote_port(&self) -> Port {
        self.remote_port
    }

    /// Initial send sequence.
    pub fn iss(&self) -> u32 {
        self.iss
    }

    /// Initial receive sequence.
    pub fn irs(&self) -> u32 {
        self.irs
    }

    /// First unacknowledged sequence.
    pub fn snd_una(&self) -> u32 {
        self.snd_una
    }

    /// Next sequence to send.
    pub fn snd_nxt(&self) -> u32 {
        self.snd_nxt
    }

    /// Next expected receive sequence.
    pub fn rcv_nxt(&self) -> u32 {
        self.rcv_nxt
    }

    /// Peer advertised window, in bytes (no scaling).
    pub fn snd_wnd(&self) -> u32 {
        self.snd_wnd
    }

    /// Negotiated peer MSS.
    pub fn peer_mss(&self) -> u32 {
        self.peer_mss
    }

    /// Locally configured MSS.
    pub fn local_mss(&self) -> u32 {
        self.local_mss
    }

    /// Current congestion window.
    pub fn cwnd(&self) -> u32 {
        self.congestion.cwnd()
    }

    /// Slow-start threshold.
    pub fn ssthresh(&self) -> u32 {
        self.congestion.ssthresh()
    }

    /// Congestion phase.
    pub fn congestion_state(&self) -> CongestionState {
        self.congestion.state()
    }

    /// RTT estimator.
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Configuration.
    pub fn config(&self) -> &TcpConfig {
        &self.config
    }

    /// Counters.
    pub fn stats(&self) -> ConnStats {
        let mut stats = self.stats;
        stats.fast_retransmits = self.congestion.fast_retransmits();
        stats.timeouts = self.congestion.timeouts();
        stats
    }

    /// Receive buffer bytes available to the application.
    pub fn readable_bytes(&self) -> usize {
        self.recv_buf.len()
    }

    /// Send buffer bytes (unacknowledged plus unsent).
    pub fn send_buffer_len(&self) -> usize {
        self.snd_buf.len()
    }

    /// Unacknowledged sequence bytes.
    pub fn unacked_bytes(&self) -> u32 {
        seq_diff(self.snd_una, self.snd_nxt)
    }

    /// Bounded cwnd samples.
    pub fn cwnd_history(&self) -> &VecDeque<CwndSample> {
        &self.cwnd_history
    }

    /// Creation time.
    pub fn created_us(&self) -> u64 {
        self.created_us
    }

    /// Last activity time.
    pub fn last_activity_us(&self) -> u64 {
        self.last_activity_us
    }

    /// True for CLOSED.
    pub fn is_closed(&self) -> bool {
        self.state == TcpState::Closed
    }

    /// True when the peer has sent FIN.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Receive window currently advertisable.
    pub fn advertised_window(&self) -> u16 {
        let used = self.recv_buf.len().saturating_add(self.ooo.bytes());
        let free = self.config.max_recv_buffer.saturating_sub(used);
        free.min(usize::from(u16::MAX)) as u16
    }

    fn record_cwnd(&mut self, now_us: u64) {
        let state = self.congestion.state();
        let cwnd = self.congestion.cwnd();
        if cwnd == self.last_cwnd && state == self.last_congestion_state {
            return;
        }
        self.last_cwnd = cwnd;
        self.last_congestion_state = state;
        self.cwnd_history.push_back(CwndSample {
            time_us: now_us,
            cwnd,
            ssthresh: self.congestion.ssthresh(),
            state,
        });
        while self.cwnd_history.len() > 512 {
            self.cwnd_history.pop_front();
        }
    }

    /// Processes one incoming segment. The caller must have validated the
    /// TCP checksum and matched the 4-tuple.
    pub fn on_segment(&mut self, segment: &TcpSegment, now_us: u64) -> Vec<TcpOutput> {
        let mut out = Vec::new();
        if segment.src_port != self.remote_port || segment.dst_port != self.local_port {
            return out;
        }
        if self.state == TcpState::Closed {
            return out;
        }
        self.last_activity_us = now_us;
        self.stats.segments_received = self.stats.segments_received.saturating_add(1);

        if segment.flags.contains(TcpFlags::RST) {
            self.state = TcpState::Closed;
            self.rto_deadline = None;
            self.closed_reported = true;
            out.push(TcpOutput::Reset);
            return out;
        }

        if self.state == TcpState::SynSent {
            self.handle_syn_sent(segment, now_us, &mut out);
            return out;
        }

        if self.state == TcpState::SynReceived {
            if segment.flags.contains(TcpFlags::SYN) && !segment.flags.contains(TcpFlags::ACK) {
                let synack = self.build_synack();
                self.emit_send(synack, now_us, &mut out, true);
                return out;
            }
            if !segment.has_ack() {
                return out;
            }
            if segment.ack != self.snd_nxt {
                return out;
            }
            self.snd_una = segment.ack;
            self.snd_wnd = u32::from(segment.window);
            self.state = TcpState::Established;
            self.rto_deadline = None;
            self.retransmit_count = 0;
            self.syn_retries = 0;
            if let Some(start) = self.sample_start.take() {
                if !self.sample_retransmitted {
                    self.rtt.sample(now_us.saturating_sub(start).max(1));
                }
            }
            self.record_cwnd(now_us);
            out.push(TcpOutput::Established);
            // Continue below to consume any payload and the peer window.
        }

        if segment.flags.contains(TcpFlags::SYN) {
            // A fresh SYN after establishment is invalid; challenge with ACK.
            out.extend(self.ack_output(now_us));
            return out;
        }
        if !segment.has_ack() {
            return out;
        }

        self.process_ack(segment, now_us, &mut out);
        if self.state == TcpState::Closed {
            return out;
        }
        self.process_payload(segment, now_us, &mut out);
        if self.state != TcpState::Closed && !matches!(self.state, TcpState::TimeWait) {
            out.extend(self.transmit(now_us));
        }
        if self.pending_ack && !matches!(self.state, TcpState::Closed | TcpState::TimeWait) {
            self.pending_ack = false;
            out.extend(self.ack_output(now_us));
        }
        out
    }

    fn handle_syn_sent(&mut self, segment: &TcpSegment, now_us: u64, out: &mut Vec<TcpOutput>) {
        if !segment.flags.contains(TcpFlags::SYN) {
            return;
        }
        self.irs = segment.seq;
        self.rcv_nxt = segment.seq.wrapping_add(1);
        self.snd_wnd = u32::from(segment.window);
        let peer_mss = clamp_peer_mss(segment.mss(), self.config.local_mss);
        self.peer_mss = peer_mss;
        self.congestion = CongestionController::new(self.config.congestion_config(peer_mss));
        if segment.has_ack() {
            if segment.ack != self.snd_nxt {
                // Invalid handshake acknowledgement: do not open. A RST is
                // safer than trusting a mismatched ACK.
                self.state = TcpState::Closed;
                out.push(TcpOutput::Reset);
                return;
            }
            self.snd_una = segment.ack;
            self.state = TcpState::Established;
            self.rto_deadline = None;
            self.retransmit_count = 0;
            if let Some(start) = self.sample_start.take() {
                if !self.sample_retransmitted {
                    self.rtt.sample(now_us.saturating_sub(start).max(1));
                }
            }
            self.record_cwnd(now_us);
            out.push(TcpOutput::Established);
            out.extend(self.ack_output(now_us));
        } else {
            // Simultaneous open: complete the passive side.
            self.state = TcpState::SynReceived;
            let synack = self.build_synack();
            self.emit_send(synack, now_us, out, false);
        }
    }

    fn process_ack(&mut self, segment: &TcpSegment, now_us: u64, out: &mut Vec<TcpOutput>) {
        let ack = segment.ack;
        if seq_gt(ack, self.snd_nxt) {
            // ACK for data we never sent: challenge, do not trust it.
            out.extend(self.ack_output(now_us));
            return;
        }
        if seq_gt(ack, self.snd_una) {
            let acked_seq = seq_diff(self.snd_una, ack);
            let data_acked = acked_seq.min(self.snd_buf.len() as u32);
            for _ in 0..data_acked {
                self.snd_buf.pop_front();
            }
            self.stats.bytes_acked = self.stats.bytes_acked.saturating_add(u64::from(data_acked));
            self.snd_una = ack;
            self.retransmit_count = 0;
            self.snd_wnd = u32::from(segment.window);
            if let Some(start) = self.sample_start.take() {
                if !self.sample_retransmitted {
                    let sample = now_us.saturating_sub(start);
                    if sample > 0 {
                        self.rtt.sample(sample);
                    }
                }
            }
            self.congestion.on_ack(data_acked, ack);
            self.record_cwnd(now_us);
            if self.snd_una == self.snd_nxt {
                self.rto_deadline = None;
            } else {
                self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
            }
            self.transition_on_fin_acked(now_us, out);
            if self.close_requested && self.state.can_send() {
                // transmit() below will send more data or the FIN.
            }
        } else if ack == self.snd_una {
            let window_changed = u32::from(segment.window) != self.snd_wnd;
            self.snd_wnd = u32::from(segment.window);
            let duplicate = !window_changed
                && segment.payload.is_empty()
                && !segment.flags.contains(TcpFlags::FIN)
                && !segment.flags.contains(TcpFlags::SYN)
                && seq_lt(self.snd_una, self.snd_nxt);
            if duplicate {
                self.stats.dup_acks = self.stats.dup_acks.saturating_add(1);
                if self.congestion.on_dup_ack(self.snd_nxt) {
                    self.record_cwnd(now_us);
                    self.fast_retransmit(now_us, out);
                }
            }
            if self.snd_una == self.snd_nxt {
                self.rto_deadline = None;
            }
        }
    }

    fn transition_on_fin_acked(&mut self, now_us: u64, out: &mut Vec<TcpOutput>) {
        let Some(fin) = self.fin_seq else {
            return;
        };
        if !seq_geq(self.snd_una, fin.wrapping_add(1)) {
            return;
        }
        match self.state {
            TcpState::FinWait1 => self.state = TcpState::FinWait2,
            TcpState::Closing => self.start_time_wait(now_us),
            TcpState::LastAck => self.close_fully(out),
            _ => {}
        }
    }

    fn process_payload(&mut self, segment: &TcpSegment, now_us: u64, out: &mut Vec<TcpOutput>) {
        if matches!(
            self.state,
            TcpState::Closed | TcpState::SynSent | TcpState::SynReceived
        ) {
            return;
        }
        let original_len = segment.payload.len() as u32;
        let mut seq = segment.seq;
        let mut data = segment.payload.as_slice();
        let fin = segment.flags.contains(TcpFlags::FIN);

        if seq_lt(seq, self.rcv_nxt) {
            let consumed = seq_diff(seq, self.rcv_nxt);
            if consumed >= original_len {
                if fin && segment.seq.wrapping_add(original_len) == self.rcv_nxt {
                    self.receive_fin(now_us, out);
                    out.extend(self.ack_output(now_us));
                } else if !segment.payload.is_empty() {
                    out.extend(self.ack_output(now_us));
                }
                return;
            }
            data = &data[consumed as usize..];
            seq = self.rcv_nxt;
        }

        let mut accepted = 0u32;
        if seq == self.rcv_nxt && !data.is_empty() {
            let free = self.advertised_window() as usize;
            if free == 0 {
                self.pending_ack = true;
            } else {
                let allowed = data.len().min(free);
                for &byte in &data[..allowed] {
                    self.recv_buf.push_back(byte);
                }
                self.stats.bytes_received = self
                    .stats
                    .bytes_received
                    .saturating_add(allowed as u64);
                self.rcv_nxt = seq_add(self.rcv_nxt, allowed as u32);
                accepted = allowed as u32;
                out.push(TcpOutput::Data(data[..allowed].to_vec()));
                let ready = self.ooo.advance(allowed);
                if !ready.is_empty() {
                    self.stats.bytes_received = self
                        .stats
                        .bytes_received
                        .saturating_add(ready.len() as u64);
                    for &byte in &ready {
                        self.recv_buf.push_back(byte);
                    }
                    self.rcv_nxt = seq_add(self.rcv_nxt, ready.len() as u32);
                    out.push(TcpOutput::Data(ready));
                }
            }
        } else if seq_gt(seq, self.rcv_nxt) && !data.is_empty() {
            let offset = seq_diff(self.rcv_nxt, seq);
            let window = u32::from(self.advertised_window());
            if offset < window.max(1) {
                match self.ooo.insert(offset, data) {
                    Ok(_) => {}
                    Err(_) => {
                        self.stats.dropped_segments =
                            self.stats.dropped_segments.saturating_add(1);
                    }
                }
            } else {
                self.stats.dropped_segments = self.stats.dropped_segments.saturating_add(1);
            }
            out.extend(self.ack_output(now_us));
            return;
        }

        if fin && accepted as usize == data.len() {
            let fin_at = seq_add(seq, accepted);
            if fin_at == self.rcv_nxt {
                self.receive_fin(now_us, out);
            }
        } else if accepted > 0 {
            out.extend(self.ack_output(now_us));
        }
    }

    fn receive_fin(&mut self, now_us: u64, out: &mut Vec<TcpOutput>) {
        if self.peer_closed {
            out.extend(self.ack_output(now_us));
            return;
        }
        self.peer_closed = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        out.push(TcpOutput::PeerClosed);
        match self.state {
            TcpState::Established => self.state = TcpState::CloseWait,
            TcpState::FinWait1 => {
                if self.fin_acked() {
                    self.start_time_wait(now_us);
                } else {
                    self.state = TcpState::Closing;
                }
            }
            TcpState::FinWait2 => self.start_time_wait(now_us),
            TcpState::TimeWait => {
                self.time_wait_until = Some(now_us.saturating_add(self.config.time_wait_us));
            }
            TcpState::Closing | TcpState::CloseWait | TcpState::LastAck => {}
            _ => {}
        }
        out.extend(self.ack_output(now_us));
    }

    fn fin_acked(&self) -> bool {
        self.fin_seq
            .is_some_and(|fin| seq_geq(self.snd_una, fin.wrapping_add(1)))
    }

    fn start_time_wait(&mut self, now_us: u64) {
        self.state = TcpState::TimeWait;
        self.rto_deadline = None;
        self.time_wait_until = Some(now_us.saturating_add(self.config.time_wait_us));
    }

    fn close_fully(&mut self, out: &mut Vec<TcpOutput>) {
        if !self.closed_reported {
            self.closed_reported = true;
            out.push(TcpOutput::Closed);
        }
        self.state = TcpState::Closed;
        self.rto_deadline = None;
    }

    fn ack_output(&mut self, _now_us: u64) -> Vec<TcpOutput> {
        let seg = TcpSegment::new(
            self.local_port,
            self.remote_port,
            self.snd_nxt,
            self.rcv_nxt,
            TcpFlags::ACK,
            self.advertised_window(),
        );
        self.last_adv_window = self.advertised_window();
        vec![TcpOutput::Send(SendSegment {
            src: self.local_ip,
            dst: self.remote_ip,
            segment: seg,
        })]
    }

    /// Queues application data and transmits what the windows allow.
    pub fn send(&mut self, data: &[u8], now_us: u64) -> TcpResult<(usize, Vec<TcpOutput>)> {
        if !self.state.can_send() {
            return Err(TcpError::InvalidState);
        }
        if self.peer_closed && self.state != TcpState::CloseWait {
            return Err(TcpError::InvalidState);
        }
        let capacity = self
            .config
            .max_send_buffer
            .saturating_sub(self.snd_buf.len());
        if data.len() > capacity && capacity == 0 {
            return Err(TcpError::BufferFull);
        }
        let accepted = data.len().min(capacity);
        for &byte in &data[..accepted] {
            self.snd_buf.push_back(byte);
        }
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(accepted as u64);
        let out = self.transmit(now_us);
        Ok((accepted, out))
    }

    fn transmit(&mut self, now_us: u64) -> Vec<TcpOutput> {
        let mut out = Vec::new();
        if !self.state.can_send() {
            return out;
        }
        let mut segments = 0usize;
        loop {
            if segments >= 64 || self.fin_sent {
                break;
            }
            let in_flight = seq_diff(self.snd_una, self.snd_nxt) as usize;
            if in_flight > self.snd_buf.len() {
                break;
            }
            let budget = (self.congestion.cwnd() as usize)
                .min(self.snd_wnd as usize);
            if in_flight >= budget {
                break;
            }
            let unsent = self.snd_buf.len() - in_flight;
            if unsent == 0 {
                break;
            }
            let chunk = unsent
                .min(usize::try_from(self.peer_mss).unwrap_or(536))
                .min(budget - in_flight);
            if chunk == 0 {
                break;
            }
            let payload: Vec<u8> = self.snd_buf.iter().skip(in_flight).take(chunk).copied().collect();
            let seg = TcpSegment {
                src_port: self.local_port,
                dst_port: self.remote_port,
                seq: self.snd_nxt,
                ack: self.rcv_nxt,
                flags: TcpFlags::ACK.union(TcpFlags::PSH),
                window: self.advertised_window(),
                checksum: 0,
                urgent: 0,
                options: Vec::new(),
                payload,
            };
            self.snd_nxt = self.snd_nxt.wrapping_add(chunk as u32);
            if self.rto_deadline.is_none() {
                self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
                self.sample_start = Some(now_us);
                self.sample_retransmitted = false;
            }
            self.emit_send(seg, now_us, &mut out, false);
            segments += 1;
        }
        if self.close_requested
            && !self.fin_sent
            && self.state.can_send()
            && self.snd_buf.len() == seq_diff(self.snd_una, self.snd_nxt) as usize
        {
            self.send_fin(now_us, &mut out);
        }
        self.record_cwnd(now_us);
        out
    }

    fn send_fin(&mut self, now_us: u64, out: &mut Vec<TcpOutput>) {
        if self.fin_sent {
            return;
        }
        let fin = TcpSegment::new(
            self.local_port,
            self.remote_port,
            self.snd_nxt,
            self.rcv_nxt,
            TcpFlags::ACK.union(TcpFlags::FIN),
            self.advertised_window(),
        );
        self.fin_seq = Some(self.snd_nxt);
        self.fin_sent = true;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        if self.rto_deadline.is_none() {
            self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
            self.sample_start = Some(now_us);
            self.sample_retransmitted = false;
        }
        self.state = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            other => other,
        };
        self.emit_send(fin, now_us, out, false);
        self.record_cwnd(now_us);
    }

    /// Requests a graceful close. Data already queued is sent first, then FIN.
    pub fn close(&mut self, now_us: u64) -> TcpResult<Vec<TcpOutput>> {
        match self.state {
            TcpState::Established | TcpState::CloseWait => {
                self.close_requested = true;
                Ok(self.transmit(now_us))
            }
            TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait => Ok(Vec::new()),
            TcpState::Closed => Ok(Vec::new()),
            _ => Err(TcpError::InvalidState),
        }
    }

    /// Aborts the connection with an RST and closes it locally.
    pub fn abort(&mut self) -> Vec<TcpOutput> {
        let mut out = Vec::new();
        if self.state == TcpState::Closed {
            return out;
        }
        let rst = TcpSegment::new(
            self.local_port,
            self.remote_port,
            self.snd_nxt,
            self.rcv_nxt,
            TcpFlags::RST.union(TcpFlags::ACK),
            self.advertised_window(),
        );
        out.push(TcpOutput::Send(SendSegment {
            src: self.local_ip,
            dst: self.remote_ip,
            segment: rst,
        }));
        self.state = TcpState::Closed;
        self.rto_deadline = None;
        self.closed_reported = true;
        out.push(TcpOutput::Reset);
        out
    }

    /// Reads up to `max` bytes from the receive buffer.
    pub fn read(&mut self, max: usize) -> Vec<u8> {
        let take = max.min(self.recv_buf.len());
        let out: Vec<u8> = self.recv_buf.drain(..take).collect();
        if !out.is_empty() {
            let window = self.advertised_window();
            if window > 0 && (self.last_adv_window == 0 || window / 2 > self.last_adv_window) {
                self.pending_ack = true;
            }
        }
        out
    }

    /// Polls timers. Must be called by the host periodically.
    pub fn poll(&mut self, now_us: u64) -> Vec<TcpOutput> {
        let mut out = Vec::new();
        match self.state {
            TcpState::Closed => return out,
            TcpState::TimeWait => {
                if let Some(until) = self.time_wait_until {
                    if now_us >= until {
                        self.close_fully(&mut out);
                    }
                }
                return out;
            }
            TcpState::SynSent | TcpState::SynReceived => {
                if let Some(deadline) = self.rto_deadline {
                    if now_us >= deadline {
                        self.syn_retries = self.syn_retries.saturating_add(1);
                        if self.syn_retries > self.config.max_retransmits {
                            out.push(TcpOutput::Error(TcpError::RetransmitLimit));
                            self.close_fully(&mut out);
                            return out;
                        }
                        let syn = if self.state == TcpState::SynSent {
                            self.build_syn()
                        } else {
                            self.build_synack()
                        };
                        self.emit_send(syn, now_us, &mut out, true);
                        self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                        self.rtt.backoff();
                        self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
                    }
                }
                return out;
            }
            _ => {}
        }
        if self.pending_ack {
            self.pending_ack = false;
            out.extend(self.ack_output(now_us));
        }
        if seq_lt(self.snd_una, self.snd_nxt) {
            if let Some(deadline) = self.rto_deadline {
                if now_us >= deadline {
                    self.retransmit_count = self.retransmit_count.saturating_add(1);
                    if self.retransmit_count > self.config.max_retransmits {
                        out.push(TcpOutput::Error(TcpError::RetransmitLimit));
                        let rst = TcpSegment::new(
                            self.local_port,
                            self.remote_port,
                            self.snd_nxt,
                            self.rcv_nxt,
                            TcpFlags::RST.union(TcpFlags::ACK),
                            self.advertised_window(),
                        );
                        out.push(TcpOutput::Send(SendSegment {
                            src: self.local_ip,
                            dst: self.remote_ip,
                            segment: rst,
                        }));
                        self.close_fully(&mut out);
                        return out;
                    }
                    self.congestion.on_timeout();
                    self.record_cwnd(now_us);
                    self.retransmit_oldest(now_us, &mut out, true);
                    self.rtt.backoff();
                    self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
                }
            }
        } else {
            self.rto_deadline = None;
        }
        if self.close_requested && self.state.can_send() && self.snd_buf.is_empty() && !self.fin_sent
        {
            self.send_fin(now_us, &mut out);
        }
        out
    }

    fn fast_retransmit(&mut self, now_us: u64, out: &mut Vec<TcpOutput>) {
        self.retransmit_oldest(now_us, out, false);
        self.rto_deadline = Some(now_us.saturating_add(self.rtt.rto_us()));
        self.sample_retransmitted = true;
    }

    fn retransmit_oldest(&mut self, now_us: u64, out: &mut Vec<TcpOutput>, timeout: bool) {
        let unacked = seq_diff(self.snd_una, self.snd_nxt);
        if self.snd_buf.is_empty() {
            if let Some(fin) = self.fin_seq {
                if self.snd_una == fin {
                    let seg = TcpSegment::new(
                        self.local_port,
                        self.remote_port,
                        fin,
                        self.rcv_nxt,
                        TcpFlags::ACK.union(TcpFlags::FIN),
                        self.advertised_window(),
                    );
                    self.emit_send(seg, now_us, out, true);
                }
            }
            return;
        }
        if unacked == 0 {
            return;
        }
        let mut data_bytes = unacked;
        if let Some(fin) = self.fin_seq {
            if seq_geq(self.snd_una, fin) {
                data_bytes = 0;
            }
        }
        if data_bytes == 0 {
            if let Some(fin) = self.fin_seq {
                if self.snd_una == fin {
                    let seg = TcpSegment::new(
                        self.local_port,
                        self.remote_port,
                        fin,
                        self.rcv_nxt,
                        TcpFlags::ACK.union(TcpFlags::FIN),
                        self.advertised_window(),
                    );
                    self.emit_send(seg, now_us, out, true);
                }
            }
            return;
        }
        let len = (data_bytes as usize)
            .min(self.snd_buf.len())
            .min(usize::try_from(self.peer_mss).unwrap_or(536));
        if len == 0 {
            return;
        }
        let payload: Vec<u8> = self.snd_buf.iter().take(len).copied().collect();
        let seg = TcpSegment {
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq: self.snd_una,
            ack: self.rcv_nxt,
            flags: TcpFlags::ACK.union(TcpFlags::PSH),
            window: self.advertised_window(),
            checksum: 0,
            urgent: 0,
            options: Vec::new(),
            payload,
        };
        self.emit_send(seg, now_us, out, true);
        if timeout {
            self.stats.timeouts = self.stats.timeouts.saturating_add(1);
        }
    }
}

fn conn_window(config: &TcpConfig) -> u16 {
    config.max_recv_buffer.min(usize::from(u16::MAX)) as u16
}

fn clamp_peer_mss(peer: Option<u16>, local_mss: u16) -> u32 {
    let peer = u32::from(peer.unwrap_or(536).max(536));
    peer.min(u32::from(local_mss).max(536)).clamp(536, 65_495)
}


#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn config() -> TcpConfig {
        TcpConfig {
            local_mss: 1000,
            max_send_buffer: 16 * 1024,
            max_recv_buffer: 16 * 1024,
            initial_window_segments: 2,
            initial_ssthresh: 8000,
            initial_rto_us: 100_000,
            min_rto_us: 20_000,
            max_rto_us: 2_000_000,
            time_wait_us: 10_000,
            max_retransmits: 8,
            ..TcpConfig::default()
        }
    }

    fn segments(outputs: &[TcpOutput]) -> Vec<TcpSegment> {
        outputs
            .iter()
            .filter_map(|o| match o {
                TcpOutput::Send(s) => Some(s.segment.clone()),
                _ => None,
            })
            .collect()
    }

    fn handshake() -> (TcpConnection, TcpConnection) {
        let (mut client, out) = TcpConnection::connect(
            CLIENT_IP,
            40000,
            SERVER_IP,
            80,
            1000,
            0,
            config(),
        )
        .unwrap();
        let syn = segments(&out).pop().unwrap();
        assert!(syn.flags.contains(TcpFlags::SYN));
        let (mut server, out) = TcpConnection::accept_syn(
            SERVER_IP,
            80,
            CLIENT_IP,
            40000,
            5000,
            &syn,
            1_000,
            config(),
        )
        .unwrap();
        let synack = segments(&out).pop().unwrap();
        assert!(synack.flags.contains(TcpFlags::SYN));
        assert!(synack.flags.contains(TcpFlags::ACK));
        let out = client.on_segment(&synack, 2_000);
        assert_eq!(client.state(), TcpState::Established);
        assert!(out.iter().any(|o| *o == TcpOutput::Established));
        let ack = segments(&out).pop().unwrap();
        let out = server.on_segment(&ack, 3_000);
        assert_eq!(server.state(), TcpState::Established);
        assert!(out.iter().any(|o| *o == TcpOutput::Established));
        (client, server)
    }

    #[test]
    fn handshake_reaches_established_and_negotiates_mss() {
        let (client, server) = handshake();
        assert_eq!(client.peer_mss(), 1000);
        assert_eq!(server.peer_mss(), 1000);
        assert_eq!(client.snd_una(), 1001);
        assert_eq!(server.snd_una(), 5001);
        assert!(client.cwnd() >= 2000);
    }

    #[test]
    fn data_flows_and_is_acknowledged() {
        let (mut client, mut server) = handshake();
        let (accepted, out) = client.send(b"hello stack", 4_000).unwrap();
        assert_eq!(accepted, 11);
        let data = segments(&out).pop().unwrap();
        assert_eq!(data.payload, b"hello stack");
        let out = server.on_segment(&data, 5_000);
        assert!(out.iter().any(|o| matches!(o, TcpOutput::Data(d) if d == b"hello stack")));
        assert_eq!(server.read(100), b"hello stack");
        let ack = segments(&out).pop().unwrap();
        let out = client.on_segment(&ack, 6_000);
        assert_eq!(client.unacked_bytes(), 0);
        assert_eq!(client.send_buffer_len(), 0);
        assert_eq!(client.stats().bytes_acked, 11);
        assert!(out.is_empty() || segments(&out).is_empty());
        assert!(client.rtt().samples() > 0);
    }

    #[test]
    fn out_of_order_data_is_reassembled() {
        let (mut client, mut server) = handshake();
        let (_, out) = client.send(&vec![7u8; 2500], 4_000).unwrap();
        let sends = segments(&out);
        assert_eq!(sends.len(), 2);
        // Deliver the second segment first.
        let out = server.on_segment(&sends[1], 5_000);
        assert!(!out.iter().any(|o| matches!(o, TcpOutput::Data(_))));
        let out = server.on_segment(&sends[0], 6_000);
        let mut received = Vec::new();
        for o in out {
            if let TcpOutput::Data(d) = o {
                received.extend_from_slice(&d);
            }
        }
        assert_eq!(received.len(), 2000);
        assert!(received.iter().all(|b| *b == 7));
        assert_eq!(server.ooo_buffer_bytes(), 0);
    }

    #[test]
    fn retransmission_recovers_lost_segment() {
        let (mut client, mut server) = handshake();
        let (_, out) = client.send(b"lost-then-found", 4_000).unwrap();
        let data = segments(&out).pop().unwrap();
        // Drop the data.
        assert!(client.poll(4_001).is_empty());
        let out = client.poll(200_000);
        let retrans = segments(&out);
        assert_eq!(retrans.len(), 1);
        assert_eq!(retrans[0].seq, data.seq);
        assert_eq!(retrans[0].payload, data.payload);
        assert!(client.stats().retransmissions >= 1);
        let out = server.on_segment(&retrans[0], 201_000);
        assert!(out.iter().any(|o| matches!(o, TcpOutput::Data(d) if d == b"lost-then-found")));
    }

    #[test]
    fn graceful_close_both_directions() {
        let (mut client, mut server) = handshake();
        let out = client.close(4_000).unwrap();
        let fin = segments(&out).pop().unwrap();
        assert!(fin.flags.contains(TcpFlags::FIN));
        assert_eq!(client.state(), TcpState::FinWait1);
        let out = server.on_segment(&fin, 5_000);
        assert!(out.iter().any(|o| *o == TcpOutput::PeerClosed));
        assert_eq!(server.state(), TcpState::CloseWait);
        let ack = segments(&out).pop().unwrap();
        let out = client.on_segment(&ack, 6_000);
        assert_eq!(client.state(), TcpState::FinWait2);
        assert!(segments(&out).is_empty());
        let out = server.close(7_000).unwrap();
        let fin2 = segments(&out).pop().unwrap();
        assert!(fin2.flags.contains(TcpFlags::FIN));
        assert_eq!(server.state(), TcpState::LastAck);
        let out = client.on_segment(&fin2, 8_000);
        assert!(out.iter().any(|o| *o == TcpOutput::PeerClosed));
        assert_eq!(client.state(), TcpState::TimeWait);
        let ack2 = segments(&out).pop().unwrap();
        let out = server.on_segment(&ack2, 9_000);
        assert!(out.iter().any(|o| *o == TcpOutput::Closed));
        assert_eq!(server.state(), TcpState::Closed);
        let out = client.poll(18_001);
        assert!(out.iter().any(|o| *o == TcpOutput::Closed));
        assert_eq!(client.state(), TcpState::Closed);
    }

    #[test]
    fn reset_aborts_connection() {
        let (mut client, mut server) = handshake();
        let rst = TcpSegment::new(80, 40000, 1, 1, TcpFlags::RST, 0);
        let out = client.on_segment(&rst, 4_000);
        assert_eq!(out, vec![TcpOutput::Reset]);
        assert!(client.is_closed());
        let out = server.abort();
        assert!(out.iter().any(|o| *o == TcpOutput::Reset));
        assert!(server.is_closed());
    }

    #[test]
    fn invalid_ack_does_not_advance() {
        let (mut client, _server) = handshake();
        let mut bad = TcpSegment::new(80, 40000, 1, 999_999, TcpFlags::ACK, 4096);
        bad.payload.clear();
        let before = client.snd_una();
        let out = client.on_segment(&bad, 4_000);
        assert_eq!(client.snd_una(), before);
        assert!(!segments(&out).is_empty()); // challenge ACK
    }

    impl TcpConnection {
        fn ooo_buffer_bytes(&self) -> usize {
            self.ooo.bytes()
        }
    }
}
