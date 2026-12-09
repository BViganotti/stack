//! A deterministic multi-connection TCP endpoint: listeners, connection
//! demultiplexing, deterministic ISS/port allocation and typed events.

use crate::connection::{CwndSample, SendSegment, TcpConfig, TcpConnection, TcpOutput, TcpState};
use crate::error::{TcpError, TcpResult};
use crate::segment::{Port, TcpFlags, TcpSegment};
use stack_ip::ipv4::Ipv4Addr;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Connection identifier local to an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u32);

/// Events emitted by an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointEvent {
    /// A segment to transmit. `conn` is `None` for connectionless resets.
    Send {
        /// Owning connection, if any.
        conn: Option<ConnId>,
        /// Full source/destination and segment.
        send: SendSegment,
    },
    /// Handshake completed.
    Established {
        /// Connection id.
        conn: ConnId,
    },
    /// In-order payload became readable.
    Data {
        /// Connection id.
        conn: ConnId,
        /// Bytes appended to the receive buffer.
        bytes: Vec<u8>,
    },
    /// Peer sent FIN.
    PeerClosed {
        /// Connection id.
        conn: ConnId,
    },
    /// Connection fully closed.
    Closed {
        /// Connection id.
        conn: ConnId,
    },
    /// Reset received or sent.
    Reset {
        /// Connection id.
        conn: ConnId,
    },
    /// Fatal protocol or retransmission error.
    Error {
        /// Connection id.
        conn: ConnId,
        /// Error value.
        error: TcpError,
    },
}

/// Limits for an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointConfig {
    /// Per-connection TCP configuration.
    pub tcp: TcpConfig,
    /// Hard connection cap.
    pub max_connections: usize,
    /// First ephemeral port.
    pub ephemeral_start: Port,
    /// Maximum registered listeners.
    pub max_listeners: usize,
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            tcp: TcpConfig::default(),
            max_connections: 512,
            ephemeral_start: 49152,
            max_listeners: 64,
        }
    }
}

impl EndpointConfig {
    fn sanitized(mut self) -> Self {
        self.max_connections = self.max_connections.clamp(1, 4096);
        self.ephemeral_start = self.ephemeral_start.max(1024);
        self.max_listeners = self.max_listeners.clamp(1, 1024);
        self
    }
}

/// A snapshot of one connection for the Studio and trace exporters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    /// Connection id.
    pub id: ConnId,
    /// Current state.
    pub state: TcpState,
    /// Local endpoint.
    pub local_ip: Ipv4Addr,
    /// Local port.
    pub local_port: Port,
    /// Remote endpoint.
    pub remote_ip: Ipv4Addr,
    /// Remote port.
    pub remote_port: Port,
    /// Congestion window.
    pub cwnd: u32,
    /// Slow-start threshold.
    pub ssthresh: u32,
    /// Congestion phase name.
    pub congestion_state: &'static str,
    /// Peer advertised window.
    pub snd_wnd: u32,
    /// First unacknowledged sequence.
    pub snd_una: u32,
    /// Next send sequence.
    pub snd_nxt: u32,
    /// Next receive sequence.
    pub rcv_nxt: u32,
    /// Readable application bytes.
    pub readable: usize,
    /// Queued send bytes.
    pub queued_send: usize,
    /// Smoothed RTT in microseconds.
    pub srtt_us: u64,
    /// Current RTO in microseconds.
    pub rto_us: u64,
    /// Retransmission count.
    pub retransmissions: u64,
    /// Fast retransmit count.
    pub fast_retransmits: u64,
    /// Timeout count.
    pub timeouts: u64,
    /// Payload bytes sent.
    pub bytes_sent: u64,
    /// Payload bytes received.
    pub bytes_received: u64,
    /// Peer FIN received.
    pub peer_closed: bool,
    /// Connection was accepted by a listener.
    pub passive: bool,
    /// Bounded cwnd samples.
    pub cwnd_history: Vec<CwndSample>,
}

/// A TCP endpoint owning many connections.
#[derive(Debug)]
pub struct TcpEndpoint {
    config: EndpointConfig,
    connections: BTreeMap<ConnId, TcpConnection>,
    index: BTreeMap<(Ipv4Addr, Port, Ipv4Addr, Port), ConnId>,
    listeners: BTreeSet<(Ipv4Addr, Port)>,
    passive: BTreeSet<ConnId>,
    accept_queue: VecDeque<ConnId>,
    next_id: u32,
    next_port: Port,
    iss_seed: u64,
    iss_counter: u64,
    total_connections: u64,
    refused: u64,
}

impl TcpEndpoint {
    /// Creates an endpoint with a seed for deterministic ISS generation.
    pub fn new(iss_seed: u64, config: EndpointConfig) -> Self {
        let config = config.sanitized();
        let start = config.ephemeral_start;
        Self {
            config,
            connections: BTreeMap::new(),
            index: BTreeMap::new(),
            listeners: BTreeSet::new(),
            passive: BTreeSet::new(),
            accept_queue: VecDeque::new(),
            next_id: 1,
            next_port: start,
            iss_seed,
            iss_counter: 0,
            total_connections: 0,
            refused: 0,
        }
    }

    /// Configuration in effect.
    pub fn config(&self) -> EndpointConfig {
        self.config
    }

    /// Number of live (including closing) connections.
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    /// True when no connections exist.
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// Connections ever created.
    pub fn total_connections(&self) -> u64 {
        self.total_connections
    }

    /// Connection attempts refused.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Registers a listener. `Ipv4Addr::UNSPECIFIED` matches any local IP.
    pub fn listen(&mut self, local_ip: Ipv4Addr, port: Port) -> TcpResult<()> {
        if port == 0 {
            return Err(TcpError::InvalidArgument);
        }
        if self.listeners.len() >= self.config.max_listeners
            && !self.listeners.contains(&(local_ip, port))
        {
            return Err(TcpError::CapacityExceeded);
        }
        self.listeners.insert((local_ip, port));
        Ok(())
    }

    /// Removes a listener.
    pub fn unlisten(&mut self, local_ip: Ipv4Addr, port: Port) -> bool {
        self.listeners.remove(&(local_ip, port))
    }

    /// Active open with an automatically allocated ephemeral port.
    pub fn connect(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: Port,
        now_us: u64,
    ) -> TcpResult<(ConnId, Vec<EndpointEvent>)> {
        if remote_port == 0 {
            return Err(TcpError::InvalidArgument);
        }
        if self.connections.len() >= self.config.max_connections {
            return Err(TcpError::CapacityExceeded);
        }
        let mut chosen = None;
        for _ in 0..1024 {
            let port = self.next_port();
            let key = (local_ip, port, remote_ip, remote_port);
            if !self.index.contains_key(&key) {
                chosen = Some((port, key));
                break;
            }
        }
        let (port, key) = chosen.ok_or(TcpError::CapacityExceeded)?;
        let id = self.alloc_id();
        let iss = self.next_iss();
        let (conn, outputs) = TcpConnection::connect(
            local_ip,
            port,
            remote_ip,
            remote_port,
            iss,
            now_us,
            self.config.tcp,
        )?;
        self.index.insert(key, id);
        self.connections.insert(id, conn);
        self.total_connections = self.total_connections.saturating_add(1);
        let events = self.map_outputs(id, outputs);
        Ok((id, events))
    }

    /// Active open from an explicit local port, for reproducible scripts.
    pub fn connect_from(
        &mut self,
        local_ip: Ipv4Addr,
        local_port: Port,
        remote_ip: Ipv4Addr,
        remote_port: Port,
        now_us: u64,
    ) -> TcpResult<(ConnId, Vec<EndpointEvent>)> {
        if local_port == 0 || remote_port == 0 {
            return Err(TcpError::InvalidArgument);
        }
        let key = (local_ip, local_port, remote_ip, remote_port);
        if self.index.contains_key(&key) {
            return Err(TcpError::InvalidArgument);
        }
        if self.connections.len() >= self.config.max_connections {
            return Err(TcpError::CapacityExceeded);
        }
        let id = self.alloc_id();
        let iss = self.next_iss();
        let (conn, outputs) = TcpConnection::connect(
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            iss,
            now_us,
            self.config.tcp,
        )?;
        self.index.insert(key, id);
        self.connections.insert(id, conn);
        self.total_connections = self.total_connections.saturating_add(1);
        Ok((id, self.map_outputs(id, outputs)))
    }

    /// Processes one incoming segment addressed to `local_ip` from `remote_ip`.
    pub fn input(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        segment: &TcpSegment,
        now_us: u64,
    ) -> Vec<EndpointEvent> {
        let key = (local_ip, segment.dst_port, remote_ip, segment.src_port);
        if let Some(id) = self.index.get(&key).copied() {
            let outputs = match self.connections.get_mut(&id) {
                Some(conn) => conn.on_segment(segment, now_us),
                None => Vec::new(),
            };
            return self.map_outputs(id, outputs);
        }
        // New connection: only a bare SYN is accepted.
        if segment.flags.contains(TcpFlags::SYN)
            && !segment.flags.contains(TcpFlags::ACK)
            && !segment.flags.contains(TcpFlags::RST)
        {
            if self.listener_for(local_ip, segment.dst_port) {
                if self.connections.len() >= self.config.max_connections {
                    self.refused = self.refused.saturating_add(1);
                    return self.refuse(local_ip, remote_ip, segment);
                }
                let id = self.alloc_id();
                let iss = self.next_iss();
                let result = TcpConnection::accept_syn(
                    local_ip,
                    segment.dst_port,
                    remote_ip,
                    segment.src_port,
                    iss,
                    segment,
                    now_us,
                    self.config.tcp,
                );
                match result {
                    Ok((conn, outputs)) => {
                        self.index.insert(key, id);
                        self.connections.insert(id, conn);
                        self.passive.insert(id);
                        self.total_connections = self.total_connections.saturating_add(1);
                        return self.map_outputs(id, outputs);
                    }
                    Err(_) => {
                        self.refused = self.refused.saturating_add(1);
                        return self.refuse(local_ip, remote_ip, segment);
                    }
                }
            }
        }
        self.refused = self.refused.saturating_add(1);
        self.refuse(local_ip, remote_ip, segment)
    }

    fn refuse(
        &self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        incoming: &TcpSegment,
    ) -> Vec<EndpointEvent> {
        let ack = incoming.seq.wrapping_add(incoming.seq_len());
        let segment = TcpSegment::new(
            incoming.dst_port,
            incoming.src_port,
            0,
            ack,
            TcpFlags::RST.union(TcpFlags::ACK),
            0,
        );
        vec![EndpointEvent::Send {
            conn: None,
            send: SendSegment {
                src: local_ip,
                dst: remote_ip,
                segment,
            },
        }]
    }

    fn listener_for(&self, local_ip: Ipv4Addr, port: Port) -> bool {
        self.listeners.contains(&(local_ip, port))
            || self.listeners.contains(&(Ipv4Addr::UNSPECIFIED, port))
    }

    fn alloc_id(&mut self) -> ConnId {
        let id = ConnId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn next_port(&mut self) -> Port {
        let port = self.next_port;
        self.next_port = if self.next_port == u16::MAX {
            self.config.ephemeral_start
        } else {
            self.next_port + 1
        };
        port
    }

    fn next_iss(&mut self) -> u32 {
        self.iss_counter = self.iss_counter.wrapping_add(1);
        let mut x = self
            .iss_seed
            .wrapping_add(self.iss_counter.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        x as u32
    }

    fn map_outputs(&mut self, id: ConnId, outputs: Vec<TcpOutput>) -> Vec<EndpointEvent> {
        let mut events = Vec::new();
        let mut became_established = false;
        for output in outputs {
            match output {
                TcpOutput::Send(send) => events.push(EndpointEvent::Send {
                    conn: Some(id),
                    send,
                }),
                TcpOutput::Established => {
                    became_established = true;
                    events.push(EndpointEvent::Established { conn: id });
                }
                TcpOutput::Data(bytes) => events.push(EndpointEvent::Data { conn: id, bytes }),
                TcpOutput::PeerClosed => events.push(EndpointEvent::PeerClosed { conn: id }),
                TcpOutput::Closed => events.push(EndpointEvent::Closed { conn: id }),
                TcpOutput::Reset => events.push(EndpointEvent::Reset { conn: id }),
                TcpOutput::Error(error) => events.push(EndpointEvent::Error { conn: id, error }),
            }
        }
        if became_established && self.passive.contains(&id) {
            self.accept_queue.push_back(id);
            while self.accept_queue.len() > self.config.max_connections {
                self.accept_queue.pop_front();
            }
        }
        events
    }

    /// Pops a completed passive connection from the accept queue.
    pub fn accept(&mut self) -> Option<ConnId> {
        self.accept_queue.pop_front()
    }

    /// Pending accepted connections.
    pub fn pending_accepts(&self) -> usize {
        self.accept_queue.len()
    }

    /// Sends application data, returning bytes accepted and events.
    pub fn send(
        &mut self,
        id: ConnId,
        data: &[u8],
        now_us: u64,
    ) -> TcpResult<(usize, Vec<EndpointEvent>)> {
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TcpError::ConnectionNotFound)?;
        let (accepted, outputs) = conn.send(data, now_us)?;
        Ok((accepted, self.map_outputs(id, outputs)))
    }

    /// Reads data and emits any window-update ACK.
    pub fn read(
        &mut self,
        id: ConnId,
        max: usize,
        now_us: u64,
    ) -> TcpResult<(Vec<u8>, Vec<EndpointEvent>)> {
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TcpError::ConnectionNotFound)?;
        let bytes = conn.read(max);
        let outputs = conn.poll(now_us);
        Ok((bytes, self.map_outputs(id, outputs)))
    }

    /// Requests a graceful close.
    pub fn close(&mut self, id: ConnId, now_us: u64) -> TcpResult<Vec<EndpointEvent>> {
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TcpError::ConnectionNotFound)?;
        let outputs = conn.close(now_us)?;
        Ok(self.map_outputs(id, outputs))
    }

    /// Aborts a connection.
    pub fn abort(&mut self, id: ConnId) -> TcpResult<Vec<EndpointEvent>> {
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TcpError::ConnectionNotFound)?;
        let outputs = conn.abort();
        Ok(self.map_outputs(id, outputs))
    }

    /// Polls every connection's timers.
    pub fn poll(&mut self, now_us: u64) -> Vec<EndpointEvent> {
        let ids: Vec<ConnId> = self.connections.keys().copied().collect();
        let mut events = Vec::new();
        for id in ids {
            let outputs = match self.connections.get_mut(&id) {
                Some(conn) => conn.poll(now_us),
                None => continue,
            };
            events.extend(self.map_outputs(id, outputs));
        }
        events
    }

    /// Looks up a connection id by 4-tuple.
    pub fn find(
        &self,
        local_ip: Ipv4Addr,
        local_port: Port,
        remote_ip: Ipv4Addr,
        remote_port: Port,
    ) -> Option<ConnId> {
        self.index
            .get(&(local_ip, local_port, remote_ip, remote_port))
            .copied()
    }

    /// Immutable connection access.
    pub fn connection(&self, id: ConnId) -> Option<&TcpConnection> {
        self.connections.get(&id)
    }

    /// Mutable connection access, for read-only tests/diagnostics.
    pub fn connection_mut(&mut self, id: ConnId) -> Option<&mut TcpConnection> {
        self.connections.get_mut(&id)
    }

    /// Iterates connection ids in deterministic order.
    pub fn ids(&self) -> impl Iterator<Item = ConnId> + '_ {
        self.connections.keys().copied()
    }

    /// Renders a connection snapshot.
    pub fn snapshot(&self, id: ConnId) -> Option<ConnectionSnapshot> {
        let conn = self.connections.get(&id)?;
        let stats = conn.stats();
        Some(ConnectionSnapshot {
            id,
            state: conn.state(),
            local_ip: conn.local_ip(),
            local_port: conn.local_port(),
            remote_ip: conn.remote_ip(),
            remote_port: conn.remote_port(),
            cwnd: conn.cwnd(),
            ssthresh: conn.ssthresh(),
            congestion_state: conn.congestion_state().name(),
            snd_wnd: conn.snd_wnd(),
            snd_una: conn.snd_una(),
            snd_nxt: conn.snd_nxt(),
            rcv_nxt: conn.rcv_nxt(),
            readable: conn.readable_bytes(),
            queued_send: conn.send_buffer_len(),
            srtt_us: conn.rtt().srtt_us(),
            rto_us: conn.rtt().rto_us(),
            retransmissions: stats.retransmissions,
            fast_retransmits: stats.fast_retransmits,
            timeouts: stats.timeouts,
            bytes_sent: stats.bytes_sent,
            bytes_received: stats.bytes_received,
            peer_closed: conn.peer_closed(),
            passive: self.passive.contains(&id),
            cwnd_history: conn.cwnd_history().iter().copied().collect(),
        })
    }

    /// All connection snapshots in id order.
    pub fn snapshots(&self) -> Vec<ConnectionSnapshot> {
        self.ids().filter_map(|id| self.snapshot(id)).collect()
    }

    /// Removes fully closed connections, releasing tuple space. Returns the
    /// number removed.
    pub fn reap_closed(&mut self) -> usize {
        let closed: Vec<ConnId> = self
            .connections
            .iter()
            .filter(|(_, conn)| conn.is_closed())
            .map(|(id, _)| *id)
            .collect();
        for id in &closed {
            if let Some(conn) = self.connections.remove(id) {
                self.index.remove(&(
                    conn.local_ip(),
                    conn.local_port(),
                    conn.remote_ip(),
                    conn.remote_port(),
                ));
                self.passive.remove(id);
            }
        }
        closed.len()
    }

    /// Closes all connections without emitting events, for teardown.
    pub fn clear(&mut self) {
        self.connections.clear();
        self.index.clear();
        self.passive.clear();
        self.accept_queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> EndpointConfig {
        EndpointConfig {
            tcp: TcpConfig {
                local_mss: 1000,
                initial_rto_us: 100_000,
                min_rto_us: 20_000,
                time_wait_us: 10_000,
                initial_window_segments: 2,
                max_recv_buffer: 16 * 1024,
                max_send_buffer: 16 * 1024,
                ..TcpConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    fn sends(events: &[EndpointEvent]) -> Vec<SendSegment> {
        events
            .iter()
            .filter_map(|e| match e {
                EndpointEvent::Send { send, .. } => Some(send.clone()),
                _ => None,
            })
            .collect()
    }

    fn established_pair() -> (TcpEndpoint, ConnId, TcpEndpoint, ConnId) {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let mut client = TcpEndpoint::new(7, cfg());
        let mut server = TcpEndpoint::new(9, cfg());
        server.listen(server_ip, 80).unwrap();
        let (cid, events) = client.connect(client_ip, server_ip, 80, 0).unwrap();
        let syn = sends(&events).pop().unwrap();
        let events = server.input(server_ip, client_ip, &syn.segment, 1_000);
        let synack = sends(&events).pop().unwrap();
        let events = client.input(client_ip, server_ip, &synack.segment, 2_000);
        let ack = sends(&events).pop().unwrap();
        let events = server.input(server_ip, client_ip, &ack.segment, 3_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, EndpointEvent::Established { .. })));
        let sid = server.accept().unwrap();
        (client, cid, server, sid)
    }

    #[test]
    fn handshake_and_data_across_endpoints() {
        let (mut client, cid, mut server, sid) = established_pair();
        assert_eq!(client.snapshot(cid).unwrap().state, TcpState::Established);
        assert_eq!(server.snapshot(sid).unwrap().state, TcpState::Established);
        let (n, events) = client.send(cid, b"ping", 4_000).unwrap();
        assert_eq!(n, 4);
        let data = sends(&events).pop().unwrap();
        let events = server.input(server_ip(), client_ip(), &data.segment, 5_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, EndpointEvent::Data { bytes, .. } if bytes == b"ping")));
        let ack = sends(&events).pop().unwrap();
        let _ = client.input(client_ip(), server_ip(), &ack.segment, 6_000);
        let (bytes, _) = server.read(sid, 10, 7_000).unwrap();
        assert_eq!(bytes, b"ping");
    }

    fn client_ip() -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, 1)
    }
    fn server_ip() -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, 2)
    }

    #[test]
    fn no_listener_refuses_with_reset() {
        let mut client = TcpEndpoint::new(1, cfg());
        let events = client
            .connect(client_ip(), Ipv4Addr::new(10, 0, 0, 9), 8080, 0)
            .unwrap()
            .1;
        let syn = sends(&events).pop().unwrap();
        let mut server = TcpEndpoint::new(2, cfg());
        let events = server.input(Ipv4Addr::new(10, 0, 0, 9), client_ip(), &syn.segment, 100);
        let rst = sends(&events).pop().unwrap();
        assert!(rst.segment.flags.contains(TcpFlags::RST));
        let events = client.input(client_ip(), Ipv4Addr::new(10, 0, 0, 9), &rst.segment, 200);
        assert!(events
            .iter()
            .any(|e| matches!(e, EndpointEvent::Reset { .. })));
        assert_eq!(server.refused(), 1);
    }

    #[test]
    fn wildcard_listener_matches_any_ip() {
        let mut server = TcpEndpoint::new(3, cfg());
        server.listen(Ipv4Addr::UNSPECIFIED, 5353).unwrap();
        let mut client = TcpEndpoint::new(4, cfg());
        let (_, events) = client
            .connect(
                Ipv4Addr::new(10, 1, 1, 1),
                Ipv4Addr::new(10, 2, 2, 2),
                5353,
                0,
            )
            .unwrap();
        let syn = sends(&events).pop().unwrap();
        let events = server.input(
            Ipv4Addr::new(10, 2, 2, 2),
            Ipv4Addr::new(10, 1, 1, 1),
            &syn.segment,
            10,
        );
        assert!(!sends(&events).is_empty());
    }

    #[test]
    fn endpoint_limits_and_reaping() {
        let mut e = TcpEndpoint::new(
            5,
            EndpointConfig {
                max_connections: 1,
                ..cfg()
            },
        );
        let (_id, _) = e
            .connect(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                80,
                0,
            )
            .unwrap();
        assert_eq!(
            e.connect(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 3),
                80,
                0
            ),
            Err(TcpError::CapacityExceeded)
        );
        let id = e.ids().next().unwrap();
        e.abort(id).unwrap();
        assert_eq!(e.reap_closed(), 1);
        assert!(e.is_empty());
    }

    #[test]
    fn snapshots_include_cwnd_history() {
        let (mut client, cid, mut server, sid) = established_pair();
        let (_, events) = client.send(cid, &[1u8; 500], 4_000).unwrap();
        let data = sends(&events).pop().unwrap();
        let events = server.input(server_ip(), client_ip(), &data.segment, 5_000);
        let ack = sends(&events).pop().unwrap();
        let _ = client.input(client_ip(), server_ip(), &ack.segment, 6_000);
        let snap = client.snapshot(cid).unwrap();
        assert!(!snap.cwnd_history.is_empty());
        assert!(snap.bytes_sent >= 500);
        assert_eq!(snap.passive, false);
        assert_eq!(server.snapshot(sid).unwrap().passive, true);
    }
}
