//! A compact DHCP-like client/server (BOOTP framing, RFC 2131 message types)
//! used to assign simulated IPv4 leases deterministically.

use crate::error::{AppError, AppResult};
use stack_ip::ipv4::Ipv4Addr;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// DHCP server UDP port.
pub const SERVER_PORT: u16 = 67;
/// DHCP client UDP port.
pub const CLIENT_PORT: u16 = 68;
/// BOOTP fixed area plus magic cookie.
pub const FIXED_LEN: usize = 240;
/// DHCP magic cookie.
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Hard message cap.
pub const MAX_MESSAGE: usize = 4096;
/// Maximum options accepted.
pub const MAX_OPTIONS: usize = 128;

/// A six-octet client hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientMac(pub [u8; 6]);

impl ClientMac {
    /// Raw octets.
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for ClientMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// DHCP message type (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhcpMessageType {
    /// Client broadcast request for an address.
    Discover,
    /// Server response with an address offer.
    Offer,
    /// Client request for an offered address.
    Request,
    /// Client declines an address (conflict).
    Decline,
    /// Server acknowledges a request.
    Ack,
    /// Server rejects a request.
    Nak,
    /// Client releases an address.
    Release,
    /// Client asks for configuration without a lease.
    Inform,
    /// Unknown message type.
    Unknown(u8),
}

impl DhcpMessageType {
    /// Wire value.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Discover => 1,
            Self::Offer => 2,
            Self::Request => 3,
            Self::Decline => 4,
            Self::Ack => 5,
            Self::Nak => 6,
            Self::Release => 7,
            Self::Inform => 8,
            Self::Unknown(v) => v,
        }
    }

    /// Parses a wire value.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            other => Self::Unknown(other),
        }
    }

    /// Presentation name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Discover => "DISCOVER",
            Self::Offer => "OFFER",
            Self::Request => "REQUEST",
            Self::Decline => "DECLINE",
            Self::Ack => "ACK",
            Self::Nak => "NAK",
            Self::Release => "RELEASE",
            Self::Inform => "INFORM",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// A parsed DHCP option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpOption {
    /// One byte of padding (0).
    Pad,
    /// End of options (255).
    End,
    /// Message type (53).
    MessageType(DhcpMessageType),
    /// Server identifier (54).
    ServerId(Ipv4Addr),
    /// Requested address (50).
    RequestedIp(Ipv4Addr),
    /// Lease time in seconds (51).
    LeaseTime(u32),
    /// Subnet mask (1).
    SubnetMask(Ipv4Addr),
    /// Router list (3).
    Router(Vec<Ipv4Addr>),
    /// DNS server list (6).
    Dns(Vec<Ipv4Addr>),
    /// Client identifier (61).
    ClientId(Vec<u8>),
    /// Parameter request list (55).
    ParameterRequest(Vec<u8>),
    /// Anything else, preserved raw.
    Unknown {
        /// Option code.
        code: u8,
        /// Option data.
        data: Vec<u8>,
    },
}

impl DhcpOption {
    /// Wire option code.
    pub const fn code(&self) -> u8 {
        match self {
            Self::Pad => 0,
            Self::End => 255,
            Self::SubnetMask(_) => 1,
            Self::Router(_) => 3,
            Self::Dns(_) => 6,
            Self::RequestedIp(_) => 50,
            Self::LeaseTime(_) => 51,
            Self::MessageType(_) => 53,
            Self::ServerId(_) => 54,
            Self::ParameterRequest(_) => 55,
            Self::ClientId(_) => 61,
            Self::Unknown { code, .. } => *code,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> AppResult<()> {
        match self {
            Self::Pad => out.push(0),
            Self::End => out.push(255),
            Self::MessageType(t) => {
                out.extend_from_slice(&[53, 1, t.as_u8()]);
            }
            Self::ServerId(ip) => {
                out.extend_from_slice(&[54, 4]);
                out.extend_from_slice(&ip.0);
            }
            Self::RequestedIp(ip) => {
                out.extend_from_slice(&[50, 4]);
                out.extend_from_slice(&ip.0);
            }
            Self::LeaseTime(seconds) => {
                out.extend_from_slice(&[51, 4]);
                out.extend_from_slice(&seconds.to_be_bytes());
            }
            Self::SubnetMask(ip) => {
                out.extend_from_slice(&[1, 4]);
                out.extend_from_slice(&ip.0);
            }
            Self::Router(list) => {
                let len = list.len() * 4;
                if len > 255 {
                    return Err(AppError::TooLarge);
                }
                out.extend_from_slice(&[3, len as u8]);
                for ip in list {
                    out.extend_from_slice(&ip.0);
                }
            }
            Self::Dns(list) => {
                let len = list.len() * 4;
                if len > 255 {
                    return Err(AppError::TooLarge);
                }
                out.extend_from_slice(&[6, len as u8]);
                for ip in list {
                    out.extend_from_slice(&ip.0);
                }
            }
            Self::ClientId(data) => {
                if data.len() > 255 {
                    return Err(AppError::TooLarge);
                }
                out.extend_from_slice(&[61, data.len() as u8]);
                out.extend_from_slice(data);
            }
            Self::ParameterRequest(codes) => {
                if codes.len() > 255 {
                    return Err(AppError::TooLarge);
                }
                out.extend_from_slice(&[55, codes.len() as u8]);
                out.extend_from_slice(codes);
            }
            Self::Unknown { code, data } => {
                if data.len() > 255 {
                    return Err(AppError::TooLarge);
                }
                out.extend_from_slice(&[*code, data.len() as u8]);
                out.extend_from_slice(data);
            }
        }
        Ok(())
    }
}

/// A DHCP/BOOTP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    /// 1 = request, 2 = reply.
    pub op: u8,
    /// Hardware type (1 for Ethernet).
    pub htype: u8,
    /// Hardware address length (6).
    pub hlen: u8,
    /// Hops.
    pub hops: u8,
    /// Transaction id.
    pub xid: u32,
    /// Seconds since start.
    pub secs: u16,
    /// Flags (0x8000 = broadcast).
    pub flags: u16,
    /// Client address.
    pub ciaddr: Ipv4Addr,
    /// Your address (assigned by server).
    pub yiaddr: Ipv4Addr,
    /// Server address.
    pub siaddr: Ipv4Addr,
    /// Relay address.
    pub giaddr: Ipv4Addr,
    /// Client hardware address (16 bytes; first `hlen` significant).
    pub chaddr: [u8; 16],
    /// Options.
    pub options: Vec<DhcpOption>,
}

impl DhcpMessage {
    /// Builds a client request.
    pub fn client(xid: u32, mac: ClientMac, message_type: DhcpMessageType) -> Self {
        Self {
            op: 1,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0x8000,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac_array(mac),
            options: vec![
                DhcpOption::MessageType(message_type),
                DhcpOption::ClientId(mac.0.to_vec()),
                DhcpOption::ParameterRequest(vec![1, 3, 6, 51]),
                DhcpOption::End,
            ],
        }
    }

    /// Builds a server reply skeleton.
    pub fn server_reply(xid: u32, mac: ClientMac, message_type: DhcpMessageType) -> Self {
        Self {
            op: 2,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0x8000,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac_array(mac),
            options: vec![DhcpOption::MessageType(message_type)],
        }
    }

    /// Client MAC.
    pub fn client_mac(&self) -> Option<ClientMac> {
        if self.hlen == 6 && self.htype == 1 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&self.chaddr[..6]);
            Some(ClientMac(mac))
        } else {
            None
        }
    }

    /// Message type option, if present.
    pub fn message_type(&self) -> Option<DhcpMessageType> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::MessageType(t) => Some(*t),
            _ => None,
        })
    }

    /// Server identifier option.
    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::ServerId(ip) => Some(*ip),
            _ => None,
        })
    }

    /// Requested address option.
    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::RequestedIp(ip) => Some(*ip),
            _ => None,
        })
    }

    /// Lease time option.
    pub fn lease_time(&self) -> Option<u32> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::LeaseTime(v) => Some(*v),
            _ => None,
        })
    }

    /// Subnet mask option.
    pub fn subnet_mask(&self) -> Option<Ipv4Addr> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::SubnetMask(ip) => Some(*ip),
            _ => None,
        })
    }

    /// Router option.
    pub fn router(&self) -> Option<&[Ipv4Addr]> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::Router(v) => Some(v.as_slice()),
            _ => None,
        })
    }

    /// DNS option.
    pub fn dns(&self) -> Option<&[Ipv4Addr]> {
        self.options.iter().find_map(|o| match o {
            DhcpOption::Dns(v) => Some(v.as_slice()),
            _ => None,
        })
    }

    /// Parses a message from UDP payload bytes.
    pub fn parse(data: &[u8]) -> AppResult<Self> {
        if data.len() < FIXED_LEN {
            return Err(AppError::Truncated);
        }
        if data.len() > MAX_MESSAGE {
            return Err(AppError::TooLarge);
        }
        let op = data[0];
        if op != 1 && op != 2 {
            return Err(AppError::BadDhcp);
        }
        let htype = data[1];
        let hlen = data[2];
        if htype != 1 || hlen != 6 {
            return Err(AppError::BadDhcp);
        }
        if data[236..240] != MAGIC_COOKIE {
            return Err(AppError::BadDhcp);
        }
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&data[28..44]);
        let mut options = Vec::new();
        let mut pos = FIXED_LEN;
        while pos < data.len() {
            if options.len() > MAX_OPTIONS {
                return Err(AppError::CapacityExceeded);
            }
            let code = data[pos];
            pos += 1;
            match code {
                0 => options.push(DhcpOption::Pad),
                255 => {
                    options.push(DhcpOption::End);
                    break;
                }
                _ => {
                    if pos >= data.len() {
                        return Err(AppError::BadDhcp);
                    }
                    let len = usize::from(data[pos]);
                    pos += 1;
                    if pos + len > data.len() {
                        return Err(AppError::BadDhcp);
                    }
                    let payload = &data[pos..pos + len];
                    pos += len;
                    let option = match code {
                        1 => {
                            if len != 4 {
                                return Err(AppError::BadDhcp);
                            }
                            DhcpOption::SubnetMask(Ipv4Addr([
                                payload[0], payload[1], payload[2], payload[3],
                            ]))
                        }
                        3 => DhcpOption::Router(parse_ip_list(payload)?),
                        6 => DhcpOption::Dns(parse_ip_list(payload)?),
                        50 => {
                            if len != 4 {
                                return Err(AppError::BadDhcp);
                            }
                            DhcpOption::RequestedIp(Ipv4Addr([
                                payload[0], payload[1], payload[2], payload[3],
                            ]))
                        }
                        51 => {
                            if len != 4 {
                                return Err(AppError::BadDhcp);
                            }
                            DhcpOption::LeaseTime(u32::from_be_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]))
                        }
                        53 => {
                            if len != 1 {
                                return Err(AppError::BadDhcp);
                            }
                            DhcpOption::MessageType(DhcpMessageType::from_u8(payload[0]))
                        }
                        54 => {
                            if len != 4 {
                                return Err(AppError::BadDhcp);
                            }
                            DhcpOption::ServerId(Ipv4Addr([
                                payload[0], payload[1], payload[2], payload[3],
                            ]))
                        }
                        61 => DhcpOption::ClientId(payload.to_vec()),
                        55 => DhcpOption::ParameterRequest(payload.to_vec()),
                        _ => DhcpOption::Unknown {
                            code,
                            data: payload.to_vec(),
                        },
                    };
                    options.push(option);
                    if options.len() > MAX_OPTIONS {
                        return Err(AppError::CapacityExceeded);
                    }
                }
            }
        }
        Ok(Self {
            op,
            htype,
            hlen,
            hops: data[3],
            xid: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            secs: u16::from_be_bytes([data[8], data[9]]),
            flags: u16::from_be_bytes([data[10], data[11]]),
            ciaddr: Ipv4Addr([data[12], data[13], data[14], data[15]]),
            yiaddr: Ipv4Addr([data[16], data[17], data[18], data[19]]),
            siaddr: Ipv4Addr([data[20], data[21], data[22], data[23]]),
            giaddr: Ipv4Addr([data[24], data[25], data[26], data[27]]),
            chaddr,
            options,
        })
    }

    /// Serializes the message with the magic cookie and at least 300 bytes of
    /// BOOTP minimum padding.
    pub fn encode(&self) -> AppResult<Vec<u8>> {
        if self.options.len() > MAX_OPTIONS {
            return Err(AppError::TooLarge);
        }
        let mut out = vec![0u8; FIXED_LEN];
        out[0] = self.op;
        out[1] = self.htype;
        out[2] = self.hlen;
        out[3] = self.hops;
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out[8..10].copy_from_slice(&self.secs.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..16].copy_from_slice(&self.ciaddr.0);
        out[16..20].copy_from_slice(&self.yiaddr.0);
        out[20..24].copy_from_slice(&self.siaddr.0);
        out[24..28].copy_from_slice(&self.giaddr.0);
        out[28..44].copy_from_slice(&self.chaddr);
        out[236..240].copy_from_slice(&MAGIC_COOKIE);
        for option in &self.options {
            option.encode_into(&mut out)?;
        }
        if !matches!(self.options.last(), Some(DhcpOption::End)) {
            out.push(255);
        }
        while out.len() < 300 {
            out.push(0);
        }
        if out.len() > MAX_MESSAGE {
            return Err(AppError::TooLarge);
        }
        Ok(out)
    }

    /// Short summary.
    pub fn summary(&self) -> String {
        format!(
            "{} xid={:08x} yiaddr={} options={}",
            self.message_type()
                .map(DhcpMessageType::name)
                .unwrap_or("DHCP"),
            self.xid,
            self.yiaddr,
            self.options.len()
        )
    }
}

fn parse_ip_list(payload: &[u8]) -> AppResult<Vec<Ipv4Addr>> {
    if payload.len() % 4 != 0 || payload.len() > 64 {
        return Err(AppError::BadDhcp);
    }
    Ok(payload
        .chunks_exact(4)
        .map(|c| Ipv4Addr([c[0], c[1], c[2], c[3]]))
        .collect())
}

fn mac_array(mac: ClientMac) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..6].copy_from_slice(&mac.0);
    out
}

/// Server pool and lease policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpConfig {
    /// Server identifier address.
    pub server_ip: Ipv4Addr,
    /// Subnet mask handed to clients.
    pub subnet_mask: Ipv4Addr,
    /// Default router handed to clients.
    pub router: Ipv4Addr,
    /// DNS servers handed to clients.
    pub dns: Vec<Ipv4Addr>,
    /// First pool address.
    pub pool_start: Ipv4Addr,
    /// Last pool address (inclusive).
    pub pool_end: Ipv4Addr,
    /// Lease time in seconds.
    pub lease_secs: u32,
    /// Maximum simultaneous leases.
    pub max_leases: usize,
}

impl DhcpConfig {
    /// A /24 pool configuration.
    pub fn slash24(
        server_ip: Ipv4Addr,
        pool_start: u8,
        pool_end: u8,
        lease_secs: u32,
    ) -> Self {
        let octets = server_ip.octets();
        Self {
            server_ip,
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: server_ip,
            dns: vec![server_ip],
            pool_start: Ipv4Addr::new(octets[0], octets[1], octets[2], pool_start),
            pool_end: Ipv4Addr::new(octets[0], octets[1], octets[2], pool_end),
            lease_secs,
            max_leases: 128,
        }
    }

    fn pool_size(&self) -> u32 {
        let start = self.pool_start.to_u32();
        let end = self.pool_end.to_u32();
        if end < start {
            0
        } else {
            end - start + 1
        }
    }
}

/// A bound lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// Client hardware address.
    pub mac: ClientMac,
    /// Assigned address.
    pub ip: Ipv4Addr,
    /// Expiry in microseconds.
    pub expires_us: u64,
    /// Transaction id.
    pub xid: u32,
}

/// A deterministic DHCP server with a bounded pool.
#[derive(Debug)]
pub struct DhcpServer {
    config: DhcpConfig,
    leases: BTreeMap<ClientMac, Lease>,
    used: BTreeSet<Ipv4Addr>,
    bad: BTreeSet<Ipv4Addr>,
    offered: BTreeMap<ClientMac, Ipv4Addr>,
    acks: u64,
    naks: u64,
}

impl DhcpServer {
    /// Creates a server with sanitized policy bounds.
    pub fn new(mut config: DhcpConfig) -> Self {
        config.lease_secs = config.lease_secs.clamp(10, 86_400 * 30);
        config.max_leases = config.max_leases.clamp(1, 4096);
        Self {
            config,
            leases: BTreeMap::new(),
            used: BTreeSet::new(),
            bad: BTreeSet::new(),
            offered: BTreeMap::new(),
            acks: 0,
            naks: 0,
        }
    }

    /// Configuration.
    pub fn config(&self) -> &DhcpConfig {
        &self.config
    }

    /// Current leases in MAC order.
    pub fn leases(&self) -> impl Iterator<Item = &Lease> {
        self.leases.values()
    }

    /// Lease count.
    pub fn len(&self) -> usize {
        self.leases.len()
    }

    /// True when no leases are held.
    pub fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }

    /// ACK messages sent.
    pub fn acks(&self) -> u64 {
        self.acks
    }

    /// NAK messages sent.
    pub fn naks(&self) -> u64 {
        self.naks
    }

    /// Expires leases at `now_us`, returning how many were freed.
    pub fn expire(&mut self, now_us: u64) -> usize {
        let expired: Vec<ClientMac> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.expires_us <= now_us)
            .map(|(mac, _)| *mac)
            .collect();
        for mac in &expired {
            if let Some(lease) = self.leases.remove(mac) {
                self.used.remove(&lease.ip);
                self.offered.remove(mac);
            }
        }
        expired.len()
    }

    /// Handles one client message, returning a reply if one is warranted.
    pub fn handle(&mut self, message: &DhcpMessage, now_us: u64) -> Option<DhcpMessage> {
        let mac = message.client_mac()?;
        match message.message_type()? {
            DhcpMessageType::Discover => {
                if self
                    .leases
                    .get(&mac)
                    .is_some_and(|lease| lease.expires_us <= now_us)
                {
                    if let Some(old) = self.leases.remove(&mac) {
                        self.used.remove(&old.ip);
                    }
                    self.offered.remove(&mac);
                }
                let ip = match self.leases.get(&mac) {
                    Some(lease) if lease.expires_us > now_us => lease.ip,
                    _ => match self.allocate(now_us) {
                        Some(ip) => {
                            self.used.insert(ip);
                            self.leases.insert(
                                mac,
                                Lease {
                                    mac,
                                    ip,
                                    expires_us: now_us
                                        .saturating_add(u64::from(self.config.lease_secs) * 1_000_000),
                                    xid: message.xid,
                                },
                            );
                            self.offered.insert(mac, ip);
                            ip
                        }
                        None => return None,
                    },
                };
                Some(self.reply(message, mac, ip, DhcpMessageType::Offer, now_us))
            }
            DhcpMessageType::Request => {
                let requested = message
                    .requested_ip()
                    .or(if message.ciaddr.is_unspecified() {
                        None
                    } else {
                        Some(message.ciaddr)
                    })
                    .or_else(|| self.offered.get(&mac).copied());
                let valid = match (self.leases.get(&mac), requested) {
                    (Some(lease), Some(ip)) => lease.ip == ip && lease.expires_us > now_us,
                    _ => false,
                };
                if valid {
                    if let Some(lease) = self.leases.get_mut(&mac) {
                        lease.expires_us = now_us
                            .saturating_add(u64::from(self.config.lease_secs) * 1_000_000);
                        lease.xid = message.xid;
                        let ip = lease.ip;
                        self.acks = self.acks.saturating_add(1);
                        return Some(self.reply(
                            message,
                            mac,
                            ip,
                            DhcpMessageType::Ack,
                            now_us,
                        ));
                    }
                }
                self.naks = self.naks.saturating_add(1);
                Some(self.reply(
                    message,
                    mac,
                    Ipv4Addr::UNSPECIFIED,
                    DhcpMessageType::Nak,
                    now_us,
                ))
            }
            DhcpMessageType::Release => {
                if let Some(lease) = self.leases.remove(&mac) {
                    self.used.remove(&lease.ip);
                }
                self.offered.remove(&mac);
                None
            }
            DhcpMessageType::Decline => {
                if let Some(lease) = self.leases.remove(&mac) {
                    self.used.remove(&lease.ip);
                    self.bad.insert(lease.ip);
                }
                self.offered.remove(&mac);
                None
            }
            DhcpMessageType::Inform => Some(self.reply(
                message,
                mac,
                Ipv4Addr::UNSPECIFIED,
                DhcpMessageType::Ack,
                now_us,
            )),
            _ => None,
        }
    }

    fn allocate(&mut self, now_us: u64) -> Option<Ipv4Addr> {
        if self.leases.len() >= self.config.max_leases {
            return None;
        }
        if self.config.pool_size() == 0 {
            return None;
        }
        let start = self.config.pool_start.to_u32();
        let end = self.config.pool_end.to_u32().min(start.saturating_add(65_535));
        for raw in start..=end {
            let ip = Ipv4Addr::from_u32(raw);
            if !self.used.contains(&ip) && !self.bad.contains(&ip) {
                return Some(ip);
            }
        }
        let _ = now_us;
        None
    }

    fn reply(
        &self,
        request: &DhcpMessage,
        mac: ClientMac,
        yiaddr: Ipv4Addr,
        message_type: DhcpMessageType,
        now_us: u64,
    ) -> DhcpMessage {
        let mut reply = DhcpMessage::server_reply(request.xid, mac, message_type);
        reply.yiaddr = yiaddr;
        reply.siaddr = self.config.server_ip;
        reply.giaddr = request.giaddr;
        reply.flags = request.flags;
        reply.options.push(DhcpOption::ServerId(self.config.server_ip));
        if message_type != DhcpMessageType::Nak {
            let seconds = if message_type == DhcpMessageType::Offer {
                self.config.lease_secs
            } else {
                self.config.lease_secs
            };
            reply.options.push(DhcpOption::LeaseTime(seconds));
            reply.options.push(DhcpOption::SubnetMask(self.config.subnet_mask));
            reply.options.push(DhcpOption::Router(vec![self.config.router]));
            if !self.config.dns.is_empty() {
                reply.options.push(DhcpOption::Dns(self.config.dns.clone()));
            }
        }
        reply.options.push(DhcpOption::End);
        let _ = now_us;
        reply
    }
}

/// Client configuration learned from an ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseConfig {
    /// Assigned address.
    pub ip: Ipv4Addr,
    /// Subnet mask.
    pub subnet_mask: Ipv4Addr,
    /// Default router.
    pub router: Ipv4Addr,
    /// Primary DNS server.
    pub dns: Ipv4Addr,
    /// Lease expiry in microseconds.
    pub expires_us: u64,
    /// Server identifier.
    pub server_ip: Ipv4Addr,
}

/// DHCP client state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpClientState {
    /// No lease, idle.
    Init,
    /// DISCOVER sent, waiting for offers.
    Selecting,
    /// REQUEST sent, waiting for ACK.
    Requesting,
    /// Lease bound.
    Bound,
    /// Lease released.
    Released,
}

/// Client events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpClientEvent {
    /// Send this message.
    Send(DhcpMessage),
    /// Lease acquired.
    Bound(LeaseConfig),
    /// Request refused.
    Nak,
    /// Lease expired.
    Expired,
    /// Message ignored.
    Ignored,
}

/// A deterministic DHCP client.
#[derive(Debug)]
pub struct DhcpClient {
    mac: ClientMac,
    xid: u32,
    state: DhcpClientState,
    offered_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    config: Option<LeaseConfig>,
    deadline_us: Option<u64>,
    attempts: u32,
    max_attempts: u32,
}

impl DhcpClient {
    /// Creates a client with a seed derived transaction id.
    pub fn new(mac: ClientMac, seed: u64) -> Self {
        let mut x = seed ^ u64::from(u32::from_be_bytes([
            u16::from_be_bytes([mac.0[0], mac.0[1]]) as u8,
            mac.0[2],
            mac.0[3],
            mac.0[4],
        ]));
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        Self {
            mac,
            xid: x as u32,
            state: DhcpClientState::Init,
            offered_ip: None,
            server_id: None,
            config: None,
            deadline_us: None,
            attempts: 0,
            max_attempts: 6,
        }
    }

    /// Client MAC.
    pub fn mac(&self) -> ClientMac {
        self.mac
    }

    /// Current state.
    pub fn state(&self) -> DhcpClientState {
        self.state
    }

    /// Current lease config, if bound.
    pub fn lease(&self) -> Option<LeaseConfig> {
        self.config
    }

    /// Starts a lease acquisition, returning the DISCOVER to send.
    pub fn start(&mut self, now_us: u64) -> DhcpMessage {
        self.state = DhcpClientState::Selecting;
        self.offered_ip = None;
        self.server_id = None;
        self.attempts = 1;
        self.deadline_us = Some(now_us.saturating_add(1_000_000));
        DhcpMessage::client(self.xid, self.mac, DhcpMessageType::Discover)
    }

    /// Handles a server reply.
    pub fn on_message(&mut self, message: &DhcpMessage, now_us: u64) -> DhcpClientEvent {
        if message.op != 2 || message.xid != self.xid {
            return DhcpClientEvent::Ignored;
        }
        let Some(message_type) = message.message_type() else {
            return DhcpClientEvent::Ignored;
        };
        match message_type {
            DhcpMessageType::Offer => {
                if self.state != DhcpClientState::Selecting {
                    return DhcpClientEvent::Ignored;
                }
                if message.yiaddr.is_unspecified() {
                    return DhcpClientEvent::Ignored;
                }
                self.offered_ip = Some(message.yiaddr);
                self.server_id = message.server_id();
                self.state = DhcpClientState::Requesting;
                self.attempts = 1;
                self.deadline_us = Some(now_us.saturating_add(1_000_000));
                let mut request =
                    DhcpMessage::client(self.xid, self.mac, DhcpMessageType::Request);
                request.options.insert(
                    1,
                    DhcpOption::RequestedIp(message.yiaddr),
                );
                if let Some(server) = self.server_id {
                    request.options.insert(1, DhcpOption::ServerId(server));
                }
                DhcpClientEvent::Send(request)
            }
            DhcpMessageType::Ack => {
                if self.state != DhcpClientState::Requesting && self.state != DhcpClientState::Selecting
                {
                    return DhcpClientEvent::Ignored;
                }
                let ip = message.yiaddr;
                if ip.is_unspecified() {
                    return DhcpClientEvent::Ignored;
                }
                let config = LeaseConfig {
                    ip,
                    subnet_mask: message
                        .subnet_mask()
                        .unwrap_or(Ipv4Addr::new(255, 255, 255, 0)),
                    router: message
                        .router()
                        .and_then(|r| r.first().copied())
                        .unwrap_or(Ipv4Addr::UNSPECIFIED),
                    dns: message
                        .dns()
                        .and_then(|d| d.first().copied())
                        .unwrap_or(Ipv4Addr::UNSPECIFIED),
                    expires_us: now_us.saturating_add(
                        u64::from(message.lease_time().unwrap_or(3600)) * 1_000_000,
                    ),
                    server_ip: message
                        .server_id()
                        .unwrap_or(Ipv4Addr::UNSPECIFIED),
                };
                self.config = Some(config);
                self.state = DhcpClientState::Bound;
                self.deadline_us = None;
                self.offered_ip = None;
                DhcpClientEvent::Bound(config)
            }
            DhcpMessageType::Nak => {
                self.state = DhcpClientState::Init;
                self.config = None;
                self.offered_ip = None;
                self.deadline_us = None;
                DhcpClientEvent::Nak
            }
            _ => DhcpClientEvent::Ignored,
        }
    }

    /// Retransmits pending discovery/request messages and expires leases.
    pub fn poll(&mut self, now_us: u64) -> DhcpClientEvent {
        if self.state == DhcpClientState::Bound {
            if let Some(config) = self.config {
                if now_us >= config.expires_us {
                    self.state = DhcpClientState::Init;
                    self.config = None;
                    return DhcpClientEvent::Expired;
                }
            }
            return DhcpClientEvent::Ignored;
        }
        let Some(deadline) = self.deadline_us else {
            return DhcpClientEvent::Ignored;
        };
        if now_us < deadline {
            return DhcpClientEvent::Ignored;
        }
        if self.attempts >= self.max_attempts {
            self.state = DhcpClientState::Init;
            self.deadline_us = None;
            return DhcpClientEvent::Ignored;
        }
        self.attempts += 1;
        self.deadline_us = Some(now_us.saturating_add(1_000_000));
        match self.state {
            DhcpClientState::Selecting => {
                DhcpClientEvent::Send(DhcpMessage::client(
                    self.xid,
                    self.mac,
                    DhcpMessageType::Discover,
                ))
            }
            DhcpClientState::Requesting => {
                let mut request =
                    DhcpMessage::client(self.xid, self.mac, DhcpMessageType::Request);
                if let Some(ip) = self.offered_ip {
                    request.options.insert(1, DhcpOption::RequestedIp(ip));
                }
                if let Some(server) = self.server_id {
                    request.options.insert(1, DhcpOption::ServerId(server));
                }
                DhcpClientEvent::Send(request)
            }
            _ => DhcpClientEvent::Ignored,
        }
    }

    /// Releases the current lease, returning a RELEASE message if bound.
    pub fn release(&mut self, now_us: u64) -> Option<DhcpMessage> {
        let config = self.config.take()?;
        self.state = DhcpClientState::Released;
        self.deadline_us = None;
        let mut message = DhcpMessage::client(self.xid, self.mac, DhcpMessageType::Release);
        message.ciaddr = config.ip;
        message.options.insert(1, DhcpOption::ServerId(config.server_ip));
        let _ = now_us;
        Some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn server() -> DhcpServer {
        DhcpServer::new(DhcpConfig::slash24(
            ips("10.0.0.1"),
            100,
            110,
            3600,
        ))
    }

    #[test]
    fn message_round_trip_and_options() {
        let mut msg = DhcpMessage::client(
            0xdead_beef,
            ClientMac([2, 0, 0, 0, 0, 1]),
            DhcpMessageType::Discover,
        );
        msg.options.insert(1, DhcpOption::RequestedIp(ips("10.0.0.100")));
        msg.options.insert(1, DhcpOption::Dns(vec![ips("10.0.0.1")]));
        let wire = msg.encode().unwrap();
        assert!(wire.len() >= 300);
        let parsed = DhcpMessage::parse(&wire).unwrap();
        assert_eq!(parsed.xid, 0xdead_beef);
        assert_eq!(parsed.message_type(), Some(DhcpMessageType::Discover));
        assert_eq!(parsed.client_mac(), Some(ClientMac([2, 0, 0, 0, 0, 1])));
        assert_eq!(parsed.requested_ip(), Some(ips("10.0.0.100")));
        assert_eq!(parsed.dns(), Some(&[ips("10.0.0.1")][..]));
        assert_eq!(parsed.subnet_mask(), None);
    }

    #[test]
    fn malformed_messages_rejected() {
        assert_eq!(DhcpMessage::parse(&[]), Err(AppError::Truncated));
        let mut wire = DhcpMessage::client(1, ClientMac([1; 6]), DhcpMessageType::Discover)
            .encode()
            .unwrap();
        wire[0] = 3;
        assert_eq!(DhcpMessage::parse(&wire), Err(AppError::BadDhcp));
        wire[0] = 1;
        wire[236] ^= 1;
        assert_eq!(DhcpMessage::parse(&wire), Err(AppError::BadDhcp));
        let mut wire = DhcpMessage::client(1, ClientMac([1; 6]), DhcpMessageType::Discover)
            .encode()
            .unwrap();
        // Truncate an option length beyond the end.
        wire[240] = 53;
        wire[241] = 1;
        wire[242] = 1;
        wire[243] = 1;
        wire[244] = 200;
        wire.truncate(245);
        assert!(DhcpMessage::parse(&wire).is_err());
    }

    #[test]
    fn discover_offer_request_ack() {
        let mut server = server();
        let mut client = DhcpClient::new(ClientMac([2, 0, 0, 0, 0, 7]), 42);
        let discover = client.start(0);
        let offer = server.handle(&discover, 10).unwrap();
        assert_eq!(offer.message_type(), Some(DhcpMessageType::Offer));
        assert_eq!(offer.yiaddr, ips("10.0.0.100"));
        let request = match client.on_message(&offer, 20) {
            DhcpClientEvent::Send(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(request.message_type(), Some(DhcpMessageType::Request));
        let ack = server.handle(&request, 30).unwrap();
        assert_eq!(ack.message_type(), Some(DhcpMessageType::Ack));
        let bound = match client.on_message(&ack, 40) {
            DhcpClientEvent::Bound(c) => c,
            other => panic!("{other:?}"),
        };
        assert_eq!(bound.ip, ips("10.0.0.100"));
        assert_eq!(bound.subnet_mask, ips("255.255.255.0"));
        assert_eq!(bound.router, ips("10.0.0.1"));
        assert_eq!(client.state(), DhcpClientState::Bound);
        assert_eq!(server.len(), 1);
    }

    #[test]
    fn pool_is_bounded_and_deterministic() {
        let mut s = server();
        let mut seen = BTreeSet::new();
        for i in 0..12u8 {
            let mac = ClientMac([2, 0, 0, 0, 0, i]);
            let mut c = DhcpClient::new(mac, u64::from(i));
            let d = c.start(0);
            if let Some(o) = s.handle(&d, 0) {
                seen.insert(o.yiaddr);
            }
        }
        assert_eq!(seen.len(), 11);
        let mut c = DhcpClient::new(ClientMac([2, 0, 0, 0, 1, 99]), 1);
        let d = c.start(0);
        assert!(s.handle(&d, 0).is_none());
    }

    #[test]
    fn wrong_request_gets_nak_and_release_frees() {
        let mut s = server();
        let mut c = DhcpClient::new(ClientMac([2, 0, 0, 0, 0, 8]), 1);
        let d = c.start(0);
        let o = s.handle(&d, 0).unwrap();
        let mut req = DhcpMessage::client(1, c.mac(), DhcpMessageType::Request);
        req.options.insert(1, DhcpOption::RequestedIp(ips("10.0.0.109")));
        let nak = s.handle(&req, 0).unwrap();
        assert_eq!(nak.message_type(), Some(DhcpMessageType::Nak));
        let _ = o;
        // Correct request after release.
        let _ = c.on_message(&o, 0);
        assert!(s.handle(&DhcpMessage::client(1, c.mac(), DhcpMessageType::Release), 0).is_none());
        assert!(s.is_empty());
    }

    #[test]
    fn client_retransmits_and_expires() {
        let mut c = DhcpClient::new(ClientMac([2, 0, 0, 0, 0, 9]), 1);
        let _ = c.start(0);
        assert!(matches!(c.poll(999_999), DhcpClientEvent::Ignored));
        assert!(matches!(c.poll(1_000_000), DhcpClientEvent::Send(_)));
        for t in [3_000_000u64, 5_000_000, 7_000_000, 9_000_000, 11_000_000] {
            let _ = c.poll(t);
        }
        assert_eq!(c.state(), DhcpClientState::Init);
    }

    #[test]
    fn lease_expiry_frees_address() {
        let mut s = server();
        let mut c = DhcpClient::new(ClientMac([2, 0, 0, 0, 0, 10]), 1);
        let d = c.start(0);
        let o = s.handle(&d, 0).unwrap();
        let r = match c.on_message(&o, 0) {
            DhcpClientEvent::Send(r) => r,
            _ => panic!(),
        };
        let a = s.handle(&r, 0).unwrap();
        let bound = match c.on_message(&a, 0) {
            DhcpClientEvent::Bound(b) => b,
            _ => panic!(),
        };
        assert_eq!(s.expire(bound.expires_us), 1);
        assert!(s.is_empty());
        assert_eq!(c.poll(bound.expires_us), DhcpClientEvent::Expired);
    }
}
