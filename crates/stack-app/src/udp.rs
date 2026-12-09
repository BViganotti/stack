//! UDP datagrams and a bounded socket demultiplexer.

use crate::error::{AppError, AppResult};
use stack_ip::checksum::{transport_checksum, verify_transport};
use stack_ip::ipv4::{Ipv4Addr, Protocol};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

/// A UDP port.
pub type Port = u16;

/// A decoded UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Source port.
    pub src_port: Port,
    /// Destination port.
    pub dst_port: Port,
    /// Checksum as decoded (zero means absent in IPv4).
    pub checksum: u16,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// Fixed UDP header length.
    pub const HEADER_LEN: usize = 8;
    /// Maximum UDP payload over IPv4.
    pub const MAX_PAYLOAD: usize = 65_507;

    /// Builds a datagram with a zero (to-be-computed) checksum.
    pub fn new(src_port: Port, dst_port: Port, payload: Vec<u8>) -> AppResult<Self> {
        if src_port == 0 || dst_port == 0 {
            return Err(AppError::BadPort);
        }
        if payload.len() > Self::MAX_PAYLOAD {
            return Err(AppError::TooLarge);
        }
        Ok(Self {
            src_port,
            dst_port,
            checksum: 0,
            payload,
        })
    }

    /// Parses a UDP datagram. When `verify` is true a non-zero checksum is
    /// validated; a zero checksum is accepted as "not computed" per RFC 768.
    pub fn parse(data: &[u8], src: Ipv4Addr, dst: Ipv4Addr, verify: bool) -> AppResult<Self> {
        if data.len() < Self::HEADER_LEN {
            return Err(AppError::Truncated);
        }
        let src_port = u16::from_be_bytes([data[0], data[1]]);
        let dst_port = u16::from_be_bytes([data[2], data[3]]);
        let length = usize::from(u16::from_be_bytes([data[4], data[5]]));
        if length < Self::HEADER_LEN || length > data.len() {
            return Err(AppError::BadLength);
        }
        if length - Self::HEADER_LEN > Self::MAX_PAYLOAD {
            return Err(AppError::TooLarge);
        }
        let checksum = u16::from_be_bytes([data[6], data[7]]);
        if verify
            && checksum != 0
            && !verify_transport(
                src.octets(),
                dst.octets(),
                Protocol::Udp.as_u8(),
                &data[..length],
            )
        {
            return Err(AppError::BadChecksum);
        }
        Ok(Self {
            src_port,
            dst_port,
            checksum,
            payload: data[Self::HEADER_LEN..length].to_vec(),
        })
    }

    /// Encodes the datagram with a pseudo-header checksum.
    pub fn encode(&mut self, src: Ipv4Addr, dst: Ipv4Addr) -> AppResult<Vec<u8>> {
        if self.payload.len() > Self::MAX_PAYLOAD {
            return Err(AppError::TooLarge);
        }
        let length = Self::HEADER_LEN + self.payload.len();
        let mut out = Vec::with_capacity(length);
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.payload);
        let checksum = transport_checksum(src.octets(), dst.octets(), Protocol::Udp.as_u8(), &out);
        self.checksum = checksum;
        out[6..8].copy_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    /// Wire length.
    pub fn len(&self) -> usize {
        Self::HEADER_LEN + self.payload.len()
    }

    /// True for an empty payload.
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// Short inspector summary.
    pub fn summary(&self) -> String {
        format!(
            "{} -> {} len={}",
            self.src_port,
            self.dst_port,
            self.payload.len()
        )
    }
}

impl fmt::Display for UdpDatagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

/// Limits for the UDP socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpConfig {
    /// Maximum bound sockets.
    pub max_sockets: usize,
    /// Per-socket queued datagrams.
    pub max_queue_datagrams: usize,
    /// Per-socket queued payload bytes.
    pub max_queue_bytes: usize,
    /// First ephemeral port.
    pub ephemeral_start: Port,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            max_sockets: 256,
            max_queue_datagrams: 64,
            max_queue_bytes: 256 * 1024,
            ephemeral_start: 49152,
        }
    }
}

impl UdpConfig {
    fn sanitized(mut self) -> Self {
        self.max_sockets = self.max_sockets.clamp(1, 4096);
        self.max_queue_datagrams = self.max_queue_datagrams.clamp(1, 4096);
        self.max_queue_bytes = self.max_queue_bytes.clamp(64, 16 * 1024 * 1024);
        self.ephemeral_start = self.ephemeral_start.max(1024);
        self
    }
}

#[derive(Debug)]
struct UdpQueue {
    datagrams: VecDeque<UdpDatagram>,
    bytes: usize,
    dropped: u64,
}

impl UdpQueue {
    fn new() -> Self {
        Self {
            datagrams: VecDeque::new(),
            bytes: 0,
            dropped: 0,
        }
    }
}

/// A bounded UDP endpoint keyed by `(local_ip, port)`.
#[derive(Debug)]
pub struct UdpEndpoint {
    config: UdpConfig,
    binds: BTreeMap<(Ipv4Addr, Port), UdpQueue>,
    next_port: Port,
    delivered: u64,
    dropped: u64,
}

impl UdpEndpoint {
    /// Creates an endpoint with sanitized limits.
    pub fn new(config: UdpConfig) -> Self {
        let config = config.sanitized();
        let next_port = config.ephemeral_start;
        Self {
            config,
            binds: BTreeMap::new(),
            next_port,
            delivered: 0,
            dropped: 0,
        }
    }

    /// Binds a UDP socket. Port zero allocates a deterministic ephemeral port.
    pub fn bind(&mut self, local_ip: Ipv4Addr, port: Port) -> AppResult<Port> {
        if self.binds.len() >= self.config.max_sockets {
            return Err(AppError::CapacityExceeded);
        }
        if port == 0 {
            let mut chosen = None;
            for _ in 0..1024 {
                let candidate = self.next_port();
                if !self.binds.contains_key(&(local_ip, candidate)) {
                    chosen = Some(candidate);
                    break;
                }
            }
            let port = chosen.ok_or(AppError::CapacityExceeded)?;
            self.binds.insert((local_ip, port), UdpQueue::new());
            return Ok(port);
        }
        if self.binds.contains_key(&(local_ip, port)) {
            return Err(AppError::CapacityExceeded);
        }
        self.binds.insert((local_ip, port), UdpQueue::new());
        Ok(port)
    }

    /// Unbinds a socket.
    pub fn unbind(&mut self, local_ip: Ipv4Addr, port: Port) -> bool {
        self.binds.remove(&(local_ip, port)).is_some()
    }

    /// True when a socket is bound.
    pub fn is_bound(&self, local_ip: Ipv4Addr, port: Port) -> bool {
        self.binds.contains_key(&(local_ip, port))
    }

    /// Delivers a datagram to the matching socket. Returns false when no
    /// socket is bound (the host should emit ICMP port unreachable).
    pub fn input(
        &mut self,
        local_ip: Ipv4Addr,
        source_ip: Ipv4Addr,
        datagram: UdpDatagram,
    ) -> bool {
        let _ = source_ip;
        let Some(queue) = self.binds.get_mut(&(local_ip, datagram.dst_port)) else {
            return false;
        };
        let len = datagram.payload.len();
        if queue.datagrams.len() >= self.config.max_queue_datagrams
            || queue.bytes + len > self.config.max_queue_bytes
        {
            queue.dropped = queue.dropped.saturating_add(1);
            self.dropped = self.dropped.saturating_add(1);
            return true;
        }
        queue.bytes += len;
        queue.datagrams.push_back(datagram);
        self.delivered = self.delivered.saturating_add(1);
        true
    }

    /// Dequeues one datagram.
    pub fn recv(&mut self, local_ip: Ipv4Addr, port: Port) -> Option<UdpDatagram> {
        let queue = self.binds.get_mut(&(local_ip, port))?;
        let datagram = queue.datagrams.pop_front()?;
        queue.bytes = queue.bytes.saturating_sub(datagram.payload.len());
        Some(datagram)
    }

    /// Number of queued datagrams for a socket.
    pub fn queued(&self, local_ip: Ipv4Addr, port: Port) -> usize {
        self.binds
            .get(&(local_ip, port))
            .map_or(0, |q| q.datagrams.len())
    }

    /// Total datagrams delivered to queues.
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Total datagrams dropped because a queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Number of bound sockets.
    pub fn len(&self) -> usize {
        self.binds.len()
    }

    /// True when nothing is bound.
    pub fn is_empty(&self) -> bool {
        self.binds.is_empty()
    }

    /// All bound `(ip, port)` pairs in deterministic order.
    pub fn binds(&self) -> impl Iterator<Item = (Ipv4Addr, Port)> + '_ {
        self.binds.keys().copied()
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
}

impl Default for UdpEndpoint {
    fn default() -> Self {
        Self::new(UdpConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const DST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn datagram_round_trip_and_checksum() {
        let mut d = UdpDatagram::new(53000, 53, b"query".to_vec()).unwrap();
        let raw = d.encode(SRC, DST).unwrap();
        assert_eq!(raw.len(), 13);
        let parsed = UdpDatagram::parse(&raw, SRC, DST, true).unwrap();
        assert_eq!(parsed.payload, b"query");
        assert_ne!(parsed.checksum, 0);
        let mut corrupt = raw;
        corrupt[8] ^= 1;
        assert_eq!(
            UdpDatagram::parse(&corrupt, SRC, DST, true),
            Err(AppError::BadChecksum)
        );
    }

    #[test]
    fn zero_checksum_is_accepted() {
        let raw = [0x00, 0x35, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00];
        let d = UdpDatagram::parse(&raw, SRC, DST, true).unwrap();
        assert!(d.payload.is_empty());
        assert_eq!(d.len(), 8);
    }

    #[test]
    fn bad_lengths_ports_and_oversize() {
        assert_eq!(
            UdpDatagram::parse(&[], SRC, DST, false),
            Err(AppError::Truncated)
        );
        let mut raw = UdpDatagram::new(1, 2, b"x".to_vec())
            .unwrap()
            .encode(SRC, DST)
            .unwrap();
        raw[4..6].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(
            UdpDatagram::parse(&raw, SRC, DST, false),
            Err(AppError::BadLength)
        );
        raw[4..6].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(
            UdpDatagram::parse(&raw, SRC, DST, false),
            Err(AppError::BadLength)
        );
        assert_eq!(UdpDatagram::new(0, 1, vec![]), Err(AppError::BadPort));
        assert!(UdpDatagram::new(1, 2, vec![0; UdpDatagram::MAX_PAYLOAD + 1]).is_err());
    }

    #[test]
    fn sockets_deliver_and_drop_with_bounds() {
        let mut udp = UdpEndpoint::new(UdpConfig {
            max_queue_datagrams: 2,
            max_queue_bytes: 1024,
            ..UdpConfig::default()
        });
        let port = udp.bind(DST, 53).unwrap();
        assert!(udp.input(
            DST,
            SRC,
            UdpDatagram::new(1234, port, b"a".to_vec()).unwrap()
        ));
        assert!(udp.input(
            DST,
            SRC,
            UdpDatagram::new(1234, port, b"b".to_vec()).unwrap()
        ));
        assert!(udp.input(
            DST,
            SRC,
            UdpDatagram::new(1234, port, b"c".to_vec()).unwrap()
        ));
        assert_eq!(udp.queued(DST, port), 2);
        assert_eq!(udp.dropped(), 1);
        assert_eq!(udp.recv(DST, port).unwrap().payload, b"a");
        assert_eq!(udp.recv(DST, port).unwrap().payload, b"b");
        assert!(udp.recv(DST, port).is_none());
        assert!(!udp.input(DST, SRC, UdpDatagram::new(1, 999, vec![]).unwrap()));
    }

    #[test]
    fn ephemeral_binding_is_deterministic_and_unique() {
        let mut udp = UdpEndpoint::default();
        let ip = Ipv4Addr::new(10, 0, 0, 5);
        let a = udp.bind(ip, 0).unwrap();
        let b = udp.bind(ip, 0).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, 49152);
        assert_eq!(b, 49153);
        assert_eq!(udp.bind(ip, a), Err(AppError::CapacityExceeded));
        assert!(udp.unbind(ip, a));
        assert_eq!(udp.len(), 1);
    }
}
