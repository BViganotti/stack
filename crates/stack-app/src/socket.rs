//! A small sockets-like facade over UDP and TCP endpoints.
//!
//! `SocketSet` assigns stable socket ids, exposes a uniform event stream and
//! keeps every underlying queue bounded. It is the API the simulator hosts use.

use crate::error::{AppError, AppResult};
use crate::udp::{Port, UdpConfig, UdpDatagram, UdpEndpoint};
use stack_ip::ipv4::Ipv4Addr;
use stack_tcp::endpoint::{ConnId, ConnectionSnapshot, EndpointConfig, EndpointEvent, TcpEndpoint};
use stack_tcp::error::TcpError;
use stack_tcp::segment::TcpSegment;
use std::collections::BTreeMap;

/// Stable socket identifier within a [`SocketSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketId(pub u32);

/// Socket address/role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    /// Bound UDP socket.
    Udp {
        /// Local IP.
        local_ip: Ipv4Addr,
        /// Local port.
        local_port: Port,
    },
    /// TCP listener.
    TcpListener {
        /// Local IP.
        local_ip: Ipv4Addr,
        /// Local port.
        local_port: Port,
    },
    /// TCP connection.
    Tcp {
        /// Local IP.
        local_ip: Ipv4Addr,
        /// Local port.
        local_port: Port,
        /// Remote IP.
        remote_ip: Ipv4Addr,
        /// Remote port.
        remote_port: Port,
    },
}

impl SocketKind {
    /// Local endpoint.
    pub fn local(&self) -> (Ipv4Addr, Port) {
        match *self {
            Self::Udp {
                local_ip,
                local_port,
            }
            | Self::TcpListener {
                local_ip,
                local_port,
            }
            | Self::Tcp {
                local_ip,
                local_port,
                ..
            } => (local_ip, local_port),
        }
    }

    /// True for UDP.
    pub fn is_udp(self) -> bool {
        matches!(self, Self::Udp { .. })
    }

    /// True for TCP listener.
    pub fn is_listener(self) -> bool {
        matches!(self, Self::TcpListener { .. })
    }
}

/// An outgoing UDP datagram with its IP endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSend {
    /// Source IP.
    pub src: Ipv4Addr,
    /// Destination IP.
    pub dst: Ipv4Addr,
    /// Datagram to encode.
    pub datagram: UdpDatagram,
}

/// Socket-set events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketEvent {
    /// Deliver a datagram to a UDP socket.
    Udp {
        /// Destination socket.
        socket: SocketId,
        /// Source IP from the IP header.
        src_ip: Ipv4Addr,
        /// Datagram.
        datagram: UdpDatagram,
    },
    /// TCP connection event.
    Tcp {
        /// Socket mapped to the connection.
        socket: SocketId,
        /// Underlying endpoint event.
        event: EndpointEvent,
    },
    /// Connectionless segment (for example a reset) to transmit.
    Raw {
        /// Segment to send.
        send: stack_tcp::SendSegment,
    },
}

#[derive(Debug)]
struct Entry {
    kind: SocketKind,
    conn: Option<ConnId>,
}

/// Unified UDP/TCP socket table.
#[derive(Debug)]
pub struct SocketSet {
    udp: UdpEndpoint,
    tcp: TcpEndpoint,
    entries: BTreeMap<SocketId, Entry>,
    udp_index: BTreeMap<(Ipv4Addr, Port), SocketId>,
    tcp_index: BTreeMap<ConnId, SocketId>,
    next_id: u32,
}

impl SocketSet {
    /// Creates a socket set with deterministic ISS and ephemeral ports.
    pub fn new(seed: u64, udp: UdpConfig, tcp: EndpointConfig) -> Self {
        Self {
            udp: UdpEndpoint::new(udp),
            tcp: TcpEndpoint::new(seed, tcp),
            entries: BTreeMap::new(),
            udp_index: BTreeMap::new(),
            tcp_index: BTreeMap::new(),
            next_id: 1,
        }
    }

    fn alloc(&mut self, kind: SocketKind, conn: Option<ConnId>) -> SocketId {
        let id = SocketId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.entries.insert(id, Entry { kind, conn });
        if let SocketKind::Udp {
            local_ip,
            local_port,
        } = kind
        {
            self.udp_index.insert((local_ip, local_port), id);
        }
        if let Some(conn) = conn {
            self.tcp_index.insert(conn, id);
        }
        id
    }

    /// Opens and binds a UDP socket. Port zero is ephemeral.
    pub fn udp_open(&mut self, local_ip: Ipv4Addr, port: Port) -> AppResult<SocketId> {
        let port = self.udp.bind(local_ip, port)?;
        Ok(self.alloc(
            SocketKind::Udp {
                local_ip,
                local_port: port,
            },
            None,
        ))
    }

    /// Closes a UDP socket.
    pub fn udp_close(&mut self, id: SocketId) -> AppResult<()> {
        let kind = self.kind(id)?;
        match kind {
            SocketKind::Udp {
                local_ip,
                local_port,
            } => {
                self.udp.unbind(local_ip, local_port);
                self.udp_index.remove(&(local_ip, local_port));
                self.entries.remove(&id);
                Ok(())
            }
            _ => Err(AppError::BadSocket),
        }
    }

    /// Sends a UDP datagram from a bound socket.
    pub fn udp_send(
        &self,
        id: SocketId,
        dst: Ipv4Addr,
        dst_port: Port,
        payload: &[u8],
    ) -> AppResult<UdpSend> {
        let kind = self.kind(id)?;
        let SocketKind::Udp {
            local_ip,
            local_port,
        } = kind
        else {
            return Err(AppError::BadSocket);
        };
        let datagram = UdpDatagram::new(local_port, dst_port, payload.to_vec())?;
        Ok(UdpSend {
            src: local_ip,
            dst,
            datagram,
        })
    }

    /// Delivers an incoming UDP datagram. Returns `None` if no socket is bound.
    pub fn udp_input(
        &mut self,
        local_ip: Ipv4Addr,
        src: Ipv4Addr,
        datagram: UdpDatagram,
    ) -> Option<SocketEvent> {
        let socket = self
            .udp_index
            .get(&(local_ip, datagram.dst_port))
            .copied()?;
        if self.udp.input(local_ip, src, datagram.clone()) {
            Some(SocketEvent::Udp {
                socket,
                src_ip: src,
                datagram,
            })
        } else {
            None
        }
    }

    /// Receives the oldest datagram for a UDP socket.
    pub fn udp_recv(&mut self, id: SocketId) -> AppResult<Option<UdpDatagram>> {
        let kind = self.kind(id)?;
        let SocketKind::Udp {
            local_ip,
            local_port,
        } = kind
        else {
            return Err(AppError::BadSocket);
        };
        Ok(self.udp.recv(local_ip, local_port))
    }

    /// Creates a TCP listener.
    pub fn tcp_listen(&mut self, local_ip: Ipv4Addr, port: Port) -> AppResult<SocketId> {
        self.tcp.listen(local_ip, port).map_err(map_tcp_error)?;
        Ok(self.alloc(
            SocketKind::TcpListener {
                local_ip,
                local_port: port,
            },
            None,
        ))
    }

    /// Starts an active TCP connection.
    pub fn tcp_connect(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: Port,
        now_us: u64,
    ) -> AppResult<(SocketId, Vec<SocketEvent>)> {
        let (conn, events) = self
            .tcp
            .connect(local_ip, remote_ip, remote_port, now_us)
            .map_err(map_tcp_error)?;
        let id = self.ensure_conn_socket(conn);
        Ok((id, self.map_events(events)))
    }

    /// Accepts a completed passive connection for a listener.
    pub fn tcp_accept(&mut self, listener: SocketId) -> AppResult<Option<SocketId>> {
        if !self.kind(listener)?.is_listener() {
            return Err(AppError::BadSocket);
        }
        let Some(conn) = self.tcp.accept() else {
            return Ok(None);
        };
        Ok(Some(self.ensure_conn_socket(conn)))
    }

    /// Feeds an incoming TCP segment into the endpoint.
    pub fn tcp_input(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        segment: &TcpSegment,
        now_us: u64,
    ) -> Vec<SocketEvent> {
        let events = self.tcp.input(local_ip, remote_ip, segment, now_us);
        self.map_events(events)
    }

    /// Sends TCP payload.
    pub fn tcp_send(
        &mut self,
        id: SocketId,
        data: &[u8],
        now_us: u64,
    ) -> AppResult<(usize, Vec<SocketEvent>)> {
        let conn = self.conn_for(id)?;
        let (accepted, events) = self.tcp.send(conn, data, now_us).map_err(map_tcp_error)?;
        Ok((accepted, self.map_events(events)))
    }

    /// Reads TCP payload.
    pub fn tcp_recv(
        &mut self,
        id: SocketId,
        max: usize,
        now_us: u64,
    ) -> AppResult<(Vec<u8>, Vec<SocketEvent>)> {
        let conn = self.conn_for(id)?;
        let (bytes, events) = self.tcp.read(conn, max, now_us).map_err(map_tcp_error)?;
        Ok((bytes, self.map_events(events)))
    }

    /// Closes a TCP socket gracefully.
    pub fn tcp_close(&mut self, id: SocketId, now_us: u64) -> AppResult<Vec<SocketEvent>> {
        let conn = self.conn_for(id)?;
        let events = self.tcp.close(conn, now_us).map_err(map_tcp_error)?;
        Ok(self.map_events(events))
    }

    /// Aborts a TCP socket.
    pub fn tcp_abort(&mut self, id: SocketId) -> AppResult<Vec<SocketEvent>> {
        let conn = self.conn_for(id)?;
        let events = self.tcp.abort(conn).map_err(map_tcp_error)?;
        Ok(self.map_events(events))
    }

    /// Polls all TCP timers.
    pub fn poll(&mut self, now_us: u64) -> Vec<SocketEvent> {
        let events = self.tcp.poll(now_us);
        self.map_events(events)
    }

    /// Socket kind.
    pub fn kind(&self, id: SocketId) -> AppResult<SocketKind> {
        self.entries
            .get(&id)
            .map(|e| e.kind)
            .ok_or(AppError::BadSocket)
    }

    /// All socket ids in order.
    pub fn ids(&self) -> impl Iterator<Item = SocketId> + '_ {
        self.entries.keys().copied()
    }

    /// Number of sockets including listeners.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn conn_for(&self, id: SocketId) -> AppResult<ConnId> {
        self.entries
            .get(&id)
            .and_then(|e| e.conn)
            .ok_or(AppError::BadSocket)
    }

    fn ensure_conn_socket(&mut self, conn: ConnId) -> SocketId {
        if let Some(id) = self.tcp_index.get(&conn).copied() {
            return id;
        }
        let Some(info) = self.tcp.connection(conn) else {
            return SocketId(0);
        };
        self.alloc(
            SocketKind::Tcp {
                local_ip: info.local_ip(),
                local_port: info.local_port(),
                remote_ip: info.remote_ip(),
                remote_port: info.remote_port(),
            },
            Some(conn),
        )
    }

    fn map_events(&mut self, events: Vec<EndpointEvent>) -> Vec<SocketEvent> {
        let mut out = Vec::with_capacity(events.len());
        for event in events {
            match event {
                EndpointEvent::Send { conn, send } => match conn {
                    Some(conn) => {
                        let socket = self.ensure_conn_socket(conn);
                        out.push(SocketEvent::Tcp {
                            socket,
                            event: EndpointEvent::Send {
                                conn: Some(conn),
                                send,
                            },
                        });
                    }
                    None => out.push(SocketEvent::Raw { send }),
                },
                EndpointEvent::Established { conn }
                | EndpointEvent::PeerClosed { conn }
                | EndpointEvent::Closed { conn }
                | EndpointEvent::Reset { conn } => {
                    let socket = self.ensure_conn_socket(conn);
                    out.push(SocketEvent::Tcp { socket, event });
                }
                EndpointEvent::Data { conn, bytes } => {
                    let socket = self.ensure_conn_socket(conn);
                    out.push(SocketEvent::Tcp {
                        socket,
                        event: EndpointEvent::Data { conn, bytes },
                    });
                }
                EndpointEvent::Error { conn, error } => {
                    let socket = self.ensure_conn_socket(conn);
                    out.push(SocketEvent::Tcp {
                        socket,
                        event: EndpointEvent::Error { conn, error },
                    });
                }
            }
        }
        out
    }

    /// TCP connection snapshot for a socket.
    pub fn tcp_snapshot(&self, id: SocketId) -> Option<ConnectionSnapshot> {
        let conn = self.entries.get(&id)?.conn?;
        self.tcp.snapshot(conn)
    }

    /// All TCP connection snapshots.
    pub fn tcp_snapshots(&self) -> Vec<ConnectionSnapshot> {
        self.tcp.snapshots()
    }

    /// UDP endpoint counters `(delivered, dropped)`.
    pub fn udp_counters(&self) -> (u64, u64) {
        (self.udp.delivered(), self.udp.dropped())
    }

    /// Number of UDP binds.
    pub fn udp_len(&self) -> usize {
        self.udp.len()
    }

    /// Number of TCP connections.
    pub fn tcp_len(&self) -> usize {
        self.tcp.len()
    }

    /// Removes fully closed TCP connections.
    pub fn reap_closed(&mut self) -> usize {
        let before: Vec<(ConnId, SocketId)> = self
            .tcp_index
            .iter()
            .map(|(conn, socket)| (*conn, *socket))
            .collect();
        let removed = self.tcp.reap_closed();
        for (conn, socket) in before {
            if self.tcp.connection(conn).is_none() {
                self.tcp_index.remove(&conn);
                if let Some(entry) = self.entries.get(&socket) {
                    if entry.conn.is_some() {
                        self.entries.remove(&socket);
                    }
                }
            }
        }
        removed
    }

    /// Invalidates all state.
    pub fn clear(&mut self) {
        self.udp = UdpEndpoint::new(UdpConfig::default());
        self.tcp.clear();
        self.entries.clear();
        self.udp_index.clear();
        self.tcp_index.clear();
    }
}

fn map_tcp_error(error: TcpError) -> AppError {
    match error {
        TcpError::ConnectionNotFound => AppError::BadSocket,
        TcpError::CapacityExceeded => AppError::CapacityExceeded,
        TcpError::BufferFull => AppError::CapacityExceeded,
        TcpError::InvalidArgument | TcpError::InvalidState => AppError::InvalidState,
        TcpError::AlreadyClosed => AppError::InvalidState,
        _ => AppError::InvalidState,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(seed: u64) -> SocketSet {
        SocketSet::new(
            seed,
            UdpConfig::default(),
            EndpointConfig {
                tcp: stack_tcp::connection::TcpConfig {
                    local_mss: 1000,
                    initial_rto_us: 100_000,
                    time_wait_us: 10_000,
                    max_recv_buffer: 16 * 1024,
                    max_send_buffer: 16 * 1024,
                    ..stack_tcp::connection::TcpConfig::default()
                },
                ..EndpointConfig::default()
            },
        )
    }

    #[test]
    fn udp_socket_flow() {
        let mut s = set(1);
        let id = s.udp_open(Ipv4Addr::new(10, 0, 0, 1), 5000).unwrap();
        assert_eq!(
            s.kind(id).unwrap().local(),
            (Ipv4Addr::new(10, 0, 0, 1), 5000)
        );
        let send = s
            .udp_send(id, Ipv4Addr::new(10, 0, 0, 2), 53, b"hi")
            .unwrap();
        assert_eq!(send.datagram.payload, b"hi");
        let ev = s.udp_input(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            UdpDatagram::new(53, 5000, b"yo".to_vec()).unwrap(),
        );
        assert!(matches!(ev, Some(SocketEvent::Udp { socket, .. }) if socket == id));
        let got = s.udp_recv(id).unwrap().unwrap();
        assert_eq!(got.payload, b"yo");
        s.udp_close(id).unwrap();
        assert!(s.is_empty());
    }

    #[test]
    fn tcp_socket_flow_and_accept() {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let mut client = set(3);
        let mut server = set(4);
        let listener = server.tcp_listen(server_ip, 80).unwrap();
        let (cid, events) = client.tcp_connect(client_ip, server_ip, 80, 0).unwrap();
        let syn = events
            .iter()
            .find_map(|e| match e {
                SocketEvent::Tcp {
                    event: EndpointEvent::Send { send, .. },
                    ..
                } => Some(send.clone()),
                _ => None,
            })
            .unwrap();
        let events = server.tcp_input(server_ip, client_ip, &syn.segment, 1_000);
        let synack = events
            .iter()
            .find_map(|e| match e {
                SocketEvent::Tcp {
                    event: EndpointEvent::Send { send, .. },
                    ..
                } => Some(send.clone()),
                _ => None,
            })
            .unwrap();
        let events = client.tcp_input(client_ip, server_ip, &synack.segment, 2_000);
        let ack = events
            .iter()
            .find_map(|e| match e {
                SocketEvent::Tcp {
                    event: EndpointEvent::Send { send, .. },
                    ..
                } => Some(send.clone()),
                _ => None,
            })
            .unwrap();
        let events = server.tcp_input(server_ip, client_ip, &ack.segment, 3_000);
        assert!(events.iter().any(|e| matches!(
            e,
            SocketEvent::Tcp {
                event: EndpointEvent::Established { .. },
                ..
            }
        )));
        let sid = server.tcp_accept(listener).unwrap().unwrap();
        let (accepted, events) = client.tcp_send(cid, b"abc", 4_000).unwrap();
        assert_eq!(accepted, 3);
        let data = events
            .iter()
            .find_map(|e| match e {
                SocketEvent::Tcp {
                    event: EndpointEvent::Send { send, .. },
                    ..
                } => Some(send.clone()),
                _ => None,
            })
            .unwrap();
        let events = server.tcp_input(server_ip, client_ip, &data.segment, 5_000);
        assert!(events.iter().any(|e| matches!(
            e,
            SocketEvent::Tcp {
                event: EndpointEvent::Data { bytes, .. },
                ..
            } if bytes == b"abc"
        )));
        let (bytes, _) = server.tcp_recv(sid, 10, 6_000).unwrap();
        assert_eq!(bytes, b"abc");
    }
}
