//! A simulated host/router: interfaces, ARP, IPv4 forwarding, ICMP, UDP/TCP
//! delivery and bounded pending queues.
//!
//! Applications live above this type and use its socket facade. The host emits
//! frames with a destination link; the simulator owns delay/loss and delivery.

use crate::error::{SimError, SimResult};
use crate::ids::{LinkId, NodeId};
use crate::topology::{InterfaceConfig, NodeConfig, NodeKind};
use stack_app::socket::{SocketEvent, SocketId, SocketSet};
use stack_app::udp::{UdpConfig, UdpDatagram};
use stack_ip::icmp::{types as icmp_types, IcmpPacket};
use stack_ip::ipv4::{Ipv4Addr, Ipv4Header, Ipv4Packet, Protocol};
use stack_ip::reassembly::{Reassembler, ReassemblyConfig};
use crate::trace::hex_preview;
use stack_ip::route::{Route, RoutingTable};
use stack_link::arp::{ArpCache, ArpIpv4, ArpOperation, ArpPacket, ARP_TTL_US};
use stack_link::ethernet::{EthernetFrame, EtherType, MacAddr};
use stack_tcp::endpoint::{ConnectionSnapshot, EndpointConfig, EndpointEvent};
use stack_tcp::SendSegment;
use stack_tcp::segment::TcpSegment;
use std::collections::VecDeque;

/// Pending frame waiting for ARP resolution.
#[derive(Debug, Clone)]
struct PendingFrame {
    next_hop: Ipv4Addr,
    packet: Vec<u8>,
    queued_us: u64,
    last_request_us: u64,
}

/// One host interface with link state.
#[derive(Debug)]
pub struct Interface {
    /// MAC address.
    pub mac: MacAddr,
    /// Configured address.
    pub ip: Option<Ipv4Addr>,
    /// Prefix length.
    pub prefix_len: u8,
    /// Attached link.
    pub link: LinkId,
    /// ARP cache.
    pub arp: ArpCache,
    pending: VecDeque<PendingFrame>,
    arp_requests: u64,
}

impl Interface {
    fn new(config: &InterfaceConfig) -> Self {
        Self {
            mac: config.mac,
            ip: config.ip,
            prefix_len: config.prefix_len,
            link: config.link,
            arp: ArpCache::new(64),
            pending: VecDeque::new(),
            arp_requests: 0,
        }
    }

    /// Pending ARP frames.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// ARP requests issued on this interface.
    pub fn arp_requests(&self) -> u64 {
        self.arp_requests
    }
}

/// Outbound frame tagged with the link it must traverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutFrame {
    /// Egress link.
    pub link: LinkId,
    /// Frame bytes are encoded by the simulator, which appends FCS.
    pub frame: EthernetFrame,
}

/// A trace line emitted by a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTrace {
    /// Category.
    pub kind: crate::trace::TraceKind,
    /// Bounded summary.
    pub summary: String,
    /// Optional packet digest.
    pub packet: Option<crate::trace::PacketDigest>,
}

/// Output of one host operation.
#[derive(Debug, Default, Clone)]
pub struct HostOutput {
    /// Frames to transmit.
    pub frames: Vec<OutFrame>,
    /// Trace lines.
    pub traces: Vec<HostTrace>,
    /// Socket events for applications above the host.
    pub socket_events: Vec<SocketEvent>,
}

impl HostOutput {
    pub(crate) fn trace(&mut self, kind: crate::trace::TraceKind, summary: String) {
        self.traces.push(HostTrace {
            kind,
            summary,
            packet: None,
        });
    }

    pub(crate) fn trace_packet(
        &mut self,
        kind: crate::trace::TraceKind,
        summary: String,
        packet: crate::trace::PacketDigest,
    ) {
        self.traces.push(HostTrace {
            kind,
            summary,
            packet: Some(packet),
        });
    }
}

/// Host limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostConfig {
    /// Pending ARP frames per interface.
    pub max_pending_arp: usize,
    /// ARP pending lifetime in microseconds.
    pub arp_pending_ttl_us: u64,
    /// ARP request retry interval.
    pub arp_retry_us: u64,
    /// Reassembly limits.
    pub reassembly: ReassemblyConfig,
    /// UDP socket limits.
    pub udp: UdpConfig,
    /// TCP endpoint limits.
    pub endpoint: EndpointConfig,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            max_pending_arp: 16,
            arp_pending_ttl_us: 3_000_000,
            arp_retry_us: 1_000_000,
            reassembly: ReassemblyConfig::default(),
            udp: UdpConfig::default(),
            endpoint: EndpointConfig::default(),
        }
    }
}

/// A simulated end host or router.
#[derive(Debug)]
pub struct Host {
    /// Node id.
    pub id: NodeId,
    /// Display name.
    pub name: String,
    /// Role.
    pub kind: NodeKind,
    /// Interfaces indexed by config order.
    pub interfaces: Vec<Interface>,
    /// Routing table.
    pub routing: RoutingTable,
    /// UDP/TCP sockets.
    pub sockets: SocketSet,
    /// Fragment reassembly for locally delivered packets.
    reassembler: Reassembler,
    config: HostConfig,
    dropped_no_route: u64,
    dropped_bad_frame: u64,
    forwarded: u64,
    delivered: u64,
    pub(crate) apps: crate::apps::HostApps,
    #[allow(dead_code)]
    pub(crate) seed: u64,
}

impl Host {
    /// Builds a runtime host from a validated node definition.
    pub fn new(node: &NodeConfig, seed: u64, config: HostConfig) -> SimResult<Self> {
        if node.interfaces.is_empty() {
            return Err(SimError::InvalidTopology("node has no interfaces"));
        }
        let mut interfaces = Vec::with_capacity(node.interfaces.len());
        for iface in &node.interfaces {
            interfaces.push(Interface::new(iface));
        }
        let mut routing = RoutingTable::new(256);
        for (index, iface) in node.interfaces.iter().enumerate() {
            if let Some(ip) = iface.ip {
                let prefix = stack_ip::ipv4::Ipv4Prefix::new(ip, iface.prefix_len)?;
                let _ = routing.add(Route::connected(prefix, index as u32));
            }
        }
        for route in &node.routes {
            routing.add(route.clone())?;
        }
        let mut endpoint = config.endpoint;
        if node.kind.is_host() {
            endpoint.tcp.local_mss = 1460;
        }
        let sockets = SocketSet::new(seed, config.udp, endpoint);
        Ok(Self {
            id: node.id,
            name: node.name.clone(),
            kind: node.kind,
            interfaces,
            routing,
            sockets,
            reassembler: Reassembler::new(config.reassembly),
            config,
            dropped_no_route: 0,
            dropped_bad_frame: 0,
            forwarded: 0,
            delivered: 0,
            apps: crate::apps::HostApps::None,
            seed,
        })
    }

    /// Host limits.
    pub fn config(&self) -> HostConfig {
        self.config
    }

    /// Interface count.
    pub fn interface_count(&self) -> usize {
        self.interfaces.len()
    }

    /// Connected/routing table.
    pub fn route_count(&self) -> usize {
        self.routing.len()
    }

    /// Packets forwarded by this host.
    pub fn forwarded(&self) -> u64 {
        self.forwarded
    }

    /// Locally delivered packets.
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Drops due to missing routes.
    pub fn dropped_no_route(&self) -> u64 {
        self.dropped_no_route
    }

    /// Drops due to malformed/misdirected frames.
    pub fn dropped_bad_frame(&self) -> u64 {
        self.dropped_bad_frame
    }

    /// Applies a DHCP lease to an interface and installs connected/default
    /// routes. Returns a trace output for diagnostics.
    pub fn configure_ipv4(
        &mut self,
        interface: usize,
        ip: Ipv4Addr,
        prefix_len: u8,
        router: Option<Ipv4Addr>,
    ) -> SimResult<HostOutput> {
        let mut out = HostOutput::default();
        if interface >= self.interfaces.len() {
            return Err(SimError::InvalidArgument);
        }
        let prefix = stack_ip::ipv4::Ipv4Prefix::new(ip, prefix_len)?;
        {
            let iface = &mut self.interfaces[interface];
            iface.ip = Some(ip);
            iface.prefix_len = prefix_len;
            iface.arp.clear();
        }
        let _ = self.routing.remove(prefix);
        self.routing.add(Route::connected(prefix, interface as u32))?;
        if let Some(gateway) = router {
            if !gateway.is_unspecified() {
                self.routing.add(Route::via(
                    stack_ip::ipv4::Ipv4Prefix::default_route(),
                    gateway,
                    interface as u32,
                    10,
                ))?;
            }
        }
        out.trace(
            crate::trace::TraceKind::Dhcp,
            format!("configured {ip}/{prefix_len} on if{interface}"),
        );
        Ok(out)
    }

    /// The interface attached to a link.
    pub fn interface_for_link(&self, link: LinkId) -> Option<usize> {
        self.interfaces.iter().position(|iface| iface.link == link)
    }

    /// UDP/TCP socket count for diagnostics.
    pub fn socket_count(&self) -> usize {
        self.sockets.len()
    }

    /// All configured addresses.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.interfaces.iter().filter_map(|iface| iface.ip)
    }

    /// Finds a configured interface address.
    pub fn has_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces.iter().any(|iface| iface.ip == Some(ip))
    }

    /// Current TCP snapshots.
    pub fn tcp_snapshots(&self) -> Vec<ConnectionSnapshot> {
        self.sockets.tcp_snapshots()
    }

    /// Receives a frame from a link.
    pub fn receive_frame(
        &mut self,
        link: LinkId,
        frame: &EthernetFrame,
        now_us: u64,
    ) -> HostOutput {
        let mut out = HostOutput::default();
        let Some(iface_idx) = self.interface_for_link(link) else {
            self.dropped_bad_frame = self.dropped_bad_frame.saturating_add(1);
            out.trace(
                crate::trace::TraceKind::Drop,
                "frame on unknown link".to_string(),
            );
            return out;
        };
        let mac = self.interfaces[iface_idx].mac;
        if !frame.is_for(mac) {
            self.dropped_bad_frame = self.dropped_bad_frame.saturating_add(1);
            out.trace(
                crate::trace::TraceKind::Drop,
                format!("frame for {} ignored", frame.dst),
            );
            return out;
        }
        let digest = self.frame_digest(&frame, None, None, None);
        out.trace_packet(
            crate::trace::TraceKind::Delivery,
            format!("{} frame {} bytes", frame.ethertype, frame.payload.len() + 14),
            digest,
        );
        match frame.ethertype {
            EtherType::Arp => self.handle_arp(iface_idx, &frame.payload, now_us, &mut out),
            EtherType::Ipv4 => {
                match Ipv4Packet::parse(&frame.payload, true) {
                    Ok(packet) => self.handle_ipv4(iface_idx, packet, now_us, &mut out),
                    Err(err) => {
                        self.dropped_bad_frame = self.dropped_bad_frame.saturating_add(1);
                        out.trace(
                            crate::trace::TraceKind::Drop,
                            format!("bad IPv4 packet: {err}"),
                        );
                    }
                }
            }
            other => {
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("unsupported ethertype {other}"),
                );
            }
        }
        self.pump_socket_sends(now_us, &mut out);
        self.run_apps(now_us, &mut out);
        out
    }

    fn handle_arp(
        &mut self,
        iface_idx: usize,
        payload: &[u8],
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let packet = match ArpPacket::parse(payload) {
            Ok(packet) => packet,
            Err(err) => {
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("bad ARP: {err}"),
                );
                return;
            }
        };
        let local_ip = self.interfaces[iface_idx].ip;
        {
            let iface = &mut self.interfaces[iface_idx];
            // Learn every sender, even unsolicited replies.
            if !packet.sender_ip.is_broadcast() && packet.sender_ip != ArpIpv4::UNSPECIFIED {
                iface
                    .arp
                    .insert(packet.sender_ip, packet.sender_mac, now_us, ARP_TTL_US);
            }
        }
        out.trace(
            crate::trace::TraceKind::Arp,
            packet.summary(),
        );
        if packet.operation == ArpOperation::Request {
            let Some(ip) = local_ip else {
                return;
            };
            if packet.target_ip.0 == ip.octets() {
                let reply = ArpPacket::reply(
                    self.interfaces[iface_idx].mac,
                    ArpIpv4(ip.octets()),
                    packet.sender_mac,
                    packet.sender_ip,
                );
                if let Ok(frame) = EthernetFrame::arp(
                    packet.sender_mac,
                    self.interfaces[iface_idx].mac,
                    reply.encode(),
                ) {
                    out.frames.push(OutFrame {
                        link: self.interfaces[iface_idx].link,
                        frame,
                    });
                }
            }
            return;
        }
        if packet.operation == ArpOperation::Reply {
            self.flush_pending(iface_idx, packet.sender_ip, packet.sender_mac, now_us, out);
        }
    }

    fn flush_pending(
        &mut self,
        iface_idx: usize,
        ip: ArpIpv4,
        mac: MacAddr,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let iface = &mut self.interfaces[iface_idx];
        let mut kept = VecDeque::new();
        while let Some(pending) = iface.pending.pop_front() {
            if pending.next_hop.octets() == ip.0 {
                if let Ok(frame) = EthernetFrame::ipv4(mac, iface.mac, pending.packet) {
                    out.frames.push(OutFrame {
                        link: iface.link,
                        frame,
                    });
                    out.trace(
                        crate::trace::TraceKind::Arp,
                        format!("resolved {} at {}", pending.next_hop, mac),
                    );
                }
            } else if now_us.saturating_sub(pending.queued_us) <= self.config.arp_pending_ttl_us {
                kept.push_back(pending);
            }
        }
        iface.pending = kept;
    }

    fn handle_ipv4(
        &mut self,
        iface_idx: usize,
        packet: Ipv4Packet,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let local = self.interfaces[iface_idx].ip;
        let dst = packet.header.dst;
        let is_local = local == Some(dst) || dst.is_broadcast() || dst.is_multicast();
        if !is_local {
            if self.kind == NodeKind::Router {
                self.forward(packet, iface_idx, now_us, out);
            } else {
                self.dropped_bad_frame = self.dropped_bad_frame.saturating_add(1);
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("IP packet for {dst} not local"),
                );
            }
            return;
        }
        if packet.header.is_fragment() {
            match self.reassembler.insert(&packet, now_us) {
                Ok(Some(full)) => self.deliver_ipv4(iface_idx, full, now_us, out),
                Ok(None) => {
                    out.trace(
                        crate::trace::TraceKind::Ip,
                        format!("buffered fragment id={}", packet.header.identification),
                    );
                }
                Err(err) => {
                    out.trace(
                        crate::trace::TraceKind::Drop,
                        format!("fragment rejected: {err}"),
                    );
                }
            }
            return;
        }
        self.deliver_ipv4(iface_idx, packet, now_us, out);
    }

    fn deliver_ipv4(
        &mut self,
        iface_idx: usize,
        packet: Ipv4Packet,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        self.delivered = self.delivered.saturating_add(1);
        let digest = self.ip_digest(&packet, None, None, None, None, 0);
        out.trace_packet(
            crate::trace::TraceKind::Ip,
            format!("deliver {}", packet.summary()),
            digest,
        );
        match packet.header.protocol {
            Protocol::Icmp => self.handle_icmp(iface_idx, &packet, now_us, out),
            Protocol::Udp => self.handle_udp(iface_idx, &packet, now_us, out),
            Protocol::Tcp => self.handle_tcp(iface_idx, &packet, now_us, out),
            other => {
                let error = IcmpPacket::destination_unreachable(2, &packet.encode().unwrap_or_default());
                if let Ok(mut icmp) = error {
                    if let Ok(payload) = icmp.encode() {
                        self.send_l4(
                            packet.header.src,
                            Protocol::Icmp,
                            payload,
                            iface_idx,
                            now_us,
                            out,
                        );
                    }
                }
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("unsupported protocol {other}"),
                );
            }
        }
    }

    fn handle_icmp(
        &mut self,
        iface_idx: usize,
        packet: &Ipv4Packet,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let Ok(icmp) = IcmpPacket::parse(&packet.payload, true) else {
            out.trace(
                crate::trace::TraceKind::Drop,
                "bad ICMP checksum or length".to_string(),
            );
            return;
        };
        out.trace(
            crate::trace::TraceKind::Icmp,
            icmp.summary(),
        );
        if icmp.msg_type == icmp_types::ECHO_REQUEST {
            let mut reply = match IcmpPacket::echo_reply(
                icmp.echo_id().unwrap_or(0),
                icmp.echo_seq().unwrap_or(0),
                &icmp.body,
            ) {
                Ok(reply) => reply,
                Err(_) => return,
            };
            let Ok(payload) = reply.encode() else {
                return;
            };
            self.send_l4(
                packet.header.src,
                Protocol::Icmp,
                payload,
                iface_idx,
                now_us,
                out,
            );
        }
    }

    fn handle_udp(
        &mut self,
        iface_idx: usize,
        packet: &Ipv4Packet,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let local_ip = self.interfaces[iface_idx].ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let datagram = match UdpDatagram::parse(
            &packet.payload,
            packet.header.src,
            packet.header.dst,
            true,
        ) {
            Ok(datagram) => datagram,
            Err(err) => {
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("bad UDP: {err}"),
                );
                return;
            }
        };
        out.trace(
            crate::trace::TraceKind::Udp,
            datagram.summary(),
        );
        let candidates = [
            packet.header.dst,
            local_ip,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::UNSPECIFIED,
        ];
        let mut delivered = false;
        for candidate in candidates {
            if let Some(event) = self
                .sockets
                .udp_input(candidate, packet.header.src, datagram.clone())
            {
                out.socket_events.push(event);
                delivered = true;
                break;
            }
        }
        if !delivered {
            out.trace(
                crate::trace::TraceKind::Drop,
                format!("UDP port {} unreachable", datagram.dst_port),
            );
            if !packet.header.src.is_unspecified()
                && !packet.header.src.is_broadcast()
                && !packet.header.src.is_multicast()
            {
                if let Ok(original) = packet.encode() {
                    if let Ok(mut icmp) = IcmpPacket::destination_unreachable(3, &original) {
                        if let Ok(payload) = icmp.encode() {
                            self.send_l4(
                                packet.header.src,
                                Protocol::Icmp,
                                payload,
                                iface_idx,
                                now_us,
                                out,
                            );
                        }
                    }
                }
            }
        }
    }

    fn handle_tcp(
        &mut self,
        iface_idx: usize,
        packet: &Ipv4Packet,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let local_ip = self.interfaces[iface_idx].ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let segment = match TcpSegment::parse(
            &packet.payload,
            packet.header.src,
            packet.header.dst,
            true,
        ) {
            Ok(segment) => segment,
            Err(err) => {
                out.trace(
                    crate::trace::TraceKind::Drop,
                    format!("bad TCP: {err}"),
                );
                return;
            }
        };
        out.trace(
            crate::trace::TraceKind::Tcp,
            segment.summary(),
        );
        let events = self.sockets.tcp_input(
            local_ip,
            packet.header.src,
            &segment,
            now_us,
        );
        out.socket_events.extend(events);
        self.pump_socket_sends(now_us, out);
    }

    fn forward(
        &mut self,
        mut packet: Ipv4Packet,
        iface_idx: usize,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        if packet.header.ttl <= 1 {
            out.trace(
                crate::trace::TraceKind::Icmp,
                format!("TTL exceeded for {} -> {}", packet.header.src, packet.header.dst),
            );
            if let Ok(original) = packet.encode() {
                if let Ok(mut icmp) = IcmpPacket::time_exceeded(0, &original) {
                    if let Ok(payload) = icmp.encode() {
                        self.send_l4(
                            packet.header.src,
                            Protocol::Icmp,
                            payload,
                            iface_idx,
                            now_us,
                            out,
                        );
                    }
                }
            }
            return;
        }
        let src = packet.header.src;
        let dst = packet.header.dst;
        packet.header.ttl -= 1;
        packet.header.checksum = 0;
        self.forwarded = self.forwarded.saturating_add(1);
        out.trace(
            crate::trace::TraceKind::Ip,
            format!("forward {src} -> {dst} ttl={}", packet.header.ttl),
        );
        self.send_ip(packet, now_us, out);
    }

    /// Sends an already-built IPv4 packet according to the routing table.
    pub fn send_ip(&mut self, packet: Ipv4Packet, now_us: u64, out: &mut HostOutput) {
        let dst = packet.header.dst;
        if dst.is_broadcast() || dst.is_multicast() {
            let iface_idx = 0;
            self.send_l2_broadcast(iface_idx, packet, now_us, out);
            return;
        }
        let Some(route) = self.routing.lookup(dst).cloned() else {
            self.dropped_no_route = self.dropped_no_route.saturating_add(1);
            out.trace(
                crate::trace::TraceKind::Drop,
                format!("no route to {dst}"),
            );
            return;
        };
        let iface_idx = route.interface as usize;
        if iface_idx >= self.interfaces.len() {
            self.dropped_no_route = self.dropped_no_route.saturating_add(1);
            out.trace(
                crate::trace::TraceKind::Drop,
                format!("route to {dst} uses bad interface {}", route.interface),
            );
            return;
        }
        let next_hop = route.next_hop.unwrap_or(dst);
        let Some(bytes) = packet.encode().ok() else {
            return;
        };
        let iface_ip = self.interfaces[iface_idx].ip;
        let iface = &mut self.interfaces[iface_idx];
        let mac = iface.arp.lookup(ArpIpv4(next_hop.octets()), now_us);
        if let Some(mac) = mac {
            if let Ok(frame) = EthernetFrame::ipv4(mac, iface.mac, bytes) {
                out.frames.push(OutFrame {
                    link: iface.link,
                    frame,
                });
                out.trace(
                    crate::trace::TraceKind::Frame,
                    format!("IP {} -> {} via {}", packet.header.src, next_hop, mac),
                );
            }
        } else {
            self.queue_for_arp(iface_idx, next_hop, bytes, now_us, out);
        }
        let _ = iface_ip;
    }

    fn send_l4(
        &mut self,
        dst: Ipv4Addr,
        protocol: Protocol,
        payload: Vec<u8>,
        iface_idx: usize,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let Some(src) = self.interfaces.get(iface_idx).and_then(|i| i.ip) else {
            out.trace(
                crate::trace::TraceKind::Drop,
                "no source address for local L4 send".to_string(),
            );
            return;
        };
        let mut header = Ipv4Header::new(src, dst, protocol);
        header.ttl = 64;
        if let Ok(packet) = Ipv4Packet::new(header, payload) {
            self.send_ip(packet, now_us, out);
        }
    }

    fn send_l2_broadcast(
        &mut self,
        iface_idx: usize,
        packet: Ipv4Packet,
        _now_us: u64,
        out: &mut HostOutput,
    ) {
        let Some(iface) = self.interfaces.get(iface_idx) else {
            return;
        };
        let Ok(bytes) = packet.encode() else {
            return;
        };
        if let Ok(frame) = EthernetFrame::ipv4(MacAddr::BROADCAST, iface.mac, bytes) {
            out.frames.push(OutFrame {
                link: iface.link,
                frame,
            });
            out.trace(
                crate::trace::TraceKind::Frame,
                format!("broadcast IP {} -> {}", packet.header.src, packet.header.dst),
            );
        }
    }

    fn queue_for_arp(
        &mut self,
        iface_idx: usize,
        next_hop: Ipv4Addr,
        bytes: Vec<u8>,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let iface = &mut self.interfaces[iface_idx];
        if iface.pending.len() >= self.config.max_pending_arp {
            iface.pending.pop_front();
            out.trace(
                crate::trace::TraceKind::Drop,
                format!("ARP pending queue full, dropped oldest for {next_hop}"),
            );
        }
        iface.pending.push_back(PendingFrame {
            next_hop,
            packet: bytes,
            queued_us: now_us,
            last_request_us: now_us,
        });
        self.send_arp_request(iface_idx, next_hop, now_us, out);
    }

    fn send_arp_request(
        &mut self,
        iface_idx: usize,
        target: Ipv4Addr,
        _now_us: u64,
        out: &mut HostOutput,
    ) {
        let Some(iface) = self.interfaces.get(iface_idx) else {
            return;
        };
        let sender_ip = iface.ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let request = ArpPacket::request(
            iface.mac,
            ArpIpv4(sender_ip.octets()),
            ArpIpv4(target.octets()),
        );
        if let Ok(frame) = EthernetFrame::arp(MacAddr::BROADCAST, iface.mac, request.encode()) {
            out.frames.push(OutFrame {
                link: iface.link,
                frame,
            });
            out.trace(
                crate::trace::TraceKind::Arp,
                format!("who has {target}? tell {sender_ip}"),
            );
            if let Some(iface) = self.interfaces.get_mut(iface_idx) {
                iface.arp_requests = iface.arp_requests.saturating_add(1);
            }
        }
    }

    /// Converts queued TCP Send events into IPv4 frames.
    pub fn pump_socket_sends(&mut self, now_us: u64, out: &mut HostOutput) {
        let mut sends = Vec::new();
        for event in &out.socket_events {
            match event {
                SocketEvent::Tcp {
                    event: EndpointEvent::Send { send, .. },
                    ..
                } => sends.push(send.clone()),
                SocketEvent::Raw { send } => sends.push(send.clone()),
                _ => {}
            }
        }
        for send in sends {
            self.send_segment(&send, now_us, out);
        }
    }

    fn send_segment(&mut self, send: &SendSegment, now_us: u64, out: &mut HostOutput) {
        let mut segment = send.segment.clone();
        let Ok(payload) = segment.encode(send.src, send.dst) else {
            return;
        };
        let mut header = Ipv4Header::new(send.src, send.dst, Protocol::Tcp);
        header.ttl = 64;
        if let Ok(packet) = Ipv4Packet::new(header, payload) {
            self.send_ip(packet, now_us, out);
        }
    }

    /// Sends a UDP payload from a bound socket.
    pub fn send_udp(
        &mut self,
        socket: SocketId,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        now_us: u64,
    ) -> SimResult<HostOutput> {
        let mut out = HostOutput::default();
        let send = self.sockets.udp_send(socket, dst_ip, dst_port, payload)?;
        let mut datagram = send.datagram;
        let wire = datagram.encode(send.src, send.dst)?;
        let mut header = Ipv4Header::new(send.src, send.dst, Protocol::Udp);
        header.ttl = 64;
        let packet = Ipv4Packet::new(header, wire)?;
        out.trace(
            crate::trace::TraceKind::Udp,
            format!(
                "send {}:{} -> {}:{} {} bytes",
                send.src,
                datagram.src_port,
                send.dst,
                datagram.dst_port,
                payload.len()
            ),
        );
        self.send_ip(packet, now_us, &mut out);
        Ok(out)
    }

    /// Sends a UDP datagram directly with an explicit source address; used for
    /// DHCP broadcast before an interface has an address.
    pub fn send_udp_raw(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        now_us: u64,
    ) -> SimResult<HostOutput> {
        let mut out = HostOutput::default();
        let mut datagram = UdpDatagram::new(src_port, dst_port, payload.to_vec())?;
        let wire = datagram.encode(src_ip, dst_ip)?;
        let mut header = Ipv4Header::new(src_ip, dst_ip, Protocol::Udp);
        header.ttl = 64;
        let packet = Ipv4Packet::new(header, wire)?;
        out.trace(
            crate::trace::TraceKind::Udp,
            format!("send {src_ip}:{src_port} -> {dst_ip}:{dst_port} {} bytes", payload.len()),
        );
        if dst_ip.is_broadcast() {
            self.send_l2_broadcast(0, packet, now_us, &mut out);
        } else {
            self.send_ip(packet, now_us, &mut out);
        }
        Ok(out)
    }

    /// Enables a TCP listener on an interface address.
    pub fn tcp_listen(&mut self, local_ip: Ipv4Addr, port: u16) -> SimResult<SocketId> {
        Ok(self.sockets.tcp_listen(local_ip, port)?)
    }

    /// Opens an active TCP connection.
    pub fn tcp_connect(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        now_us: u64,
    ) -> SimResult<(SocketId, HostOutput)> {
        let (id, events) = self.sockets.tcp_connect(local_ip, remote_ip, remote_port, now_us)?;
        let mut out = HostOutput {
            socket_events: events,
            ..HostOutput::default()
        };
        self.pump_socket_sends(now_us, &mut out);
        Ok((id, out))
    }

    /// Sends TCP payload and returns segments for transmission.
    pub fn tcp_send(
        &mut self,
        socket: SocketId,
        data: &[u8],
        now_us: u64,
    ) -> SimResult<(usize, HostOutput)> {
        let (accepted, events) = self.sockets.tcp_send(socket, data, now_us)?;
        let mut out = HostOutput {
            socket_events: events,
            ..HostOutput::default()
        };
        self.pump_socket_sends(now_us, &mut out);
        Ok((accepted, out))
    }

    /// Reads TCP payload.
    pub fn tcp_recv(
        &mut self,
        socket: SocketId,
        max: usize,
        now_us: u64,
    ) -> SimResult<(Vec<u8>, HostOutput)> {
        let (bytes, events) = self.sockets.tcp_recv(socket, max, now_us)?;
        let mut out = HostOutput {
            socket_events: events,
            ..HostOutput::default()
        };
        self.pump_socket_sends(now_us, &mut out);
        Ok((bytes, out))
    }

    /// Closes a TCP socket gracefully.
    pub fn tcp_close(&mut self, socket: SocketId, now_us: u64) -> SimResult<HostOutput> {
        let events = self.sockets.tcp_close(socket, now_us)?;
        let mut out = HostOutput {
            socket_events: events,
            ..HostOutput::default()
        };
        self.pump_socket_sends(now_us, &mut out);
        Ok(out)
    }

    /// Aborts a TCP socket.
    pub fn tcp_abort(&mut self, socket: SocketId) -> SimResult<HostOutput> {
        let events = self.sockets.tcp_abort(socket)?;
        let mut out = HostOutput {
            socket_events: events,
            ..HostOutput::default()
        };
        self.pump_socket_sends(0, &mut out);
        Ok(out)
    }

    /// Polls socket timers and ARP houseskeeping.
    pub fn tick(&mut self, now_us: u64) -> HostOutput {
        let mut out = HostOutput::default();
        let events = self.sockets.poll(now_us);
        out.socket_events.extend(events);
        self.pump_socket_sends(now_us, &mut out);
        // ARP expiry and pending retries.
        let ttl = self.config.arp_pending_ttl_us;
        let retry_us = self.config.arp_retry_us;
        for idx in 0..self.interfaces.len() {
            self.interfaces[idx].arp.expire(now_us);
            let mut retry = None;
            {
                let iface = &mut self.interfaces[idx];
                for pending in iface.pending.iter_mut() {
                    if now_us.saturating_sub(pending.queued_us) > ttl {
                        continue;
                    }
                    if now_us.saturating_sub(pending.last_request_us) >= retry_us {
                        pending.last_request_us = now_us;
                        retry = Some(pending.next_hop);
                        break;
                    }
                }
                iface
                    .pending
                    .retain(|p| now_us.saturating_sub(p.queued_us) <= ttl);
            }
            if let Some(next_hop) = retry {
                self.send_arp_request(idx, next_hop, now_us, &mut out);
            }
        }
        self.reassembler.expire(now_us);
        self.run_apps(now_us, &mut out);
        self.tick_apps(now_us, &mut out);
        out
    }

    fn frame_digest(
        &self,
        frame: &EthernetFrame,
        ip: Option<&Ipv4Packet>,
        ports: Option<(u16, u16)>,
        flags: Option<String>,
    ) -> crate::trace::PacketDigest {
        let mut digest = crate::trace::PacketDigest {
            wire_len: frame.wire_len(),
            src_mac: Some(frame.src),
            dst_mac: Some(frame.dst),
            protocol: frame.ethertype.to_string(),
            preview_hex: hex_preview(&frame.encode(), 96),
            ..crate::trace::PacketDigest::default()
        };
        if let Some(packet) = ip {
            digest.src_ip = Some(packet.header.src);
            digest.dst_ip = Some(packet.header.dst);
            digest.protocol = packet.header.protocol.to_string();
            digest.payload_len = packet.payload.len();
        }
        if let Some((src, dst)) = ports {
            digest.src_port = Some(src);
            digest.dst_port = Some(dst);
        }
        if let Some(flags) = flags {
            digest.flags = flags;
        }
        digest
    }

    fn ip_digest(
        &self,
        packet: &Ipv4Packet,
        ports: Option<(u16, u16)>,
        flags: Option<String>,
        seq: Option<u32>,
        ack: Option<u32>,
        payload_len: usize,
    ) -> crate::trace::PacketDigest {
        let mut digest = crate::trace::PacketDigest {
            wire_len: packet.len() + 18,
            src_ip: Some(packet.header.src),
            dst_ip: Some(packet.header.dst),
            protocol: packet.header.protocol.to_string(),
            payload_len,
            preview_hex: hex_preview(&packet.encode().unwrap_or_default(), 96),
            ..crate::trace::PacketDigest::default()
        };
        if let Some((src, dst)) = ports {
            digest.src_port = Some(src);
            digest.dst_port = Some(dst);
        }
        digest.flags = flags.unwrap_or_default();
        digest.seq = seq;
        digest.ack = ack;
        digest
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use stack_ip::icmp::IcmpPacket;
    use stack_ip::ipv4::Ipv4Prefix;
    use stack_link::arp::ArpIpv4;

    const LINK: LinkId = LinkId(1);

    fn config() -> HostConfig {
        HostConfig {
            endpoint: EndpointConfig {
                tcp: stack_tcp::TcpConfig {
                    local_mss: 1000,
                    initial_rto_us: 100_000,
                    time_wait_us: 10_000,
                    ..stack_tcp::TcpConfig::default()
                },
                ..EndpointConfig::default()
            },
            ..HostConfig::default()
        }
    }

    fn host(id: u32, ip: &str, link: LinkId) -> Host {
        let mut node = NodeConfig::new(NodeId(id), "host", NodeKind::Client);
        node.add_interface(InterfaceConfig::ipv4(
            MacAddr::from_seed(u64::from(id) + 10),
            ip.parse().unwrap(),
            24,
            link,
        ));
        Host::new(&node, u64::from(id), config()).unwrap()
    }

    fn echo_request(src: Ipv4Addr, dst: Ipv4Addr) -> Ipv4Packet {
        let mut icmp = IcmpPacket::echo_request(7, 1, b"ping").unwrap();
        let payload = icmp.encode().unwrap();
        let header = Ipv4Header::new(src, dst, Protocol::Icmp);
        Ipv4Packet::new(header, payload).unwrap()
    }

    fn deliver(host: &mut Host, link: LinkId, frame: &EthernetFrame, now: u64) -> HostOutput {
        host.receive_frame(link, frame, now)
    }

    #[test]
    fn arp_resolution_then_icmp_echo() {
        let mut client = host(1, "10.0.0.2", LINK);
        let mut server = host(2, "10.0.0.1", LINK);
        let src = "10.0.0.2".parse().unwrap();
        let dst = "10.0.0.1".parse().unwrap();

        let mut out = HostOutput::default();
        client.send_ip(echo_request(src, dst), 0, &mut out);
        assert_eq!(out.frames.len(), 1, "ARP request expected");
        let arp_frame = out.frames[0].frame.clone();
        assert_eq!(arp_frame.ethertype, EtherType::Arp);
        assert_eq!(client.interfaces[0].pending(), 1);

        let out = deliver(&mut server, LINK, &arp_frame, 1_000);
        assert_eq!(out.frames.len(), 1, "ARP reply expected");
        assert_eq!(out.frames[0].frame.ethertype, EtherType::Arp);
        let reply_frame = out.frames[0].frame.clone();

        let out = deliver(&mut client, LINK, &reply_frame, 2_000);
        assert_eq!(out.frames.len(), 1, "queued echo request flushed");
        assert_eq!(out.frames[0].frame.ethertype, EtherType::Ipv4);
        assert_eq!(client.interfaces[0].pending(), 0);
        let ping_frame = out.frames[0].frame.clone();

        let out = deliver(&mut server, LINK, &ping_frame, 3_000);
        assert_eq!(out.frames.len(), 1, "echo reply expected");
        let echo_frame = out.frames[0].frame.clone();
        assert!(out
            .traces
            .iter()
            .any(|t| t.summary.contains("echo request")));

        let out = deliver(&mut client, LINK, &echo_frame, 4_000);
        assert!(out
            .traces
            .iter()
            .any(|t| t.summary.contains("echo reply")));
    }

    #[test]
    fn router_forwards_and_decrements_ttl() {
        let client_mac = MacAddr::from_seed(101);
        let router_mac0 = MacAddr::from_seed(102);
        let router_mac1 = MacAddr::from_seed(103);
        let server_mac = MacAddr::from_seed(104);
        let mut client_node = NodeConfig::new(NodeId(1), "client", NodeKind::Client);
        client_node.add_interface(InterfaceConfig::ipv4(
            client_mac,
            "10.0.0.2".parse().unwrap(),
            24,
            LinkId(1),
        ));
        client_node.routing("10.0.0.1".parse().unwrap());
        let mut router_node = NodeConfig::new(NodeId(2), "router", NodeKind::Router);
        router_node.add_interface(InterfaceConfig::ipv4(
            router_mac0,
            "10.0.0.1".parse().unwrap(),
            24,
            LinkId(1),
        ));
        router_node.add_interface(InterfaceConfig::ipv4(
            router_mac1,
            "10.0.1.1".parse().unwrap(),
            24,
            LinkId(2),
        ));
        let mut server_node = NodeConfig::new(NodeId(3), "server", NodeKind::Server);
        server_node.add_interface(InterfaceConfig::ipv4(
            server_mac,
            "10.0.1.2".parse().unwrap(),
            24,
            LinkId(2),
        ));
        server_node.routing("10.0.1.1".parse().unwrap());
        let mut client = Host::new(&client_node, 1, config()).unwrap();
        let mut router = Host::new(&router_node, 2, config()).unwrap();
        let mut server = Host::new(&server_node, 3, config()).unwrap();
        let now = 10_000;
        client.interfaces[0].arp.insert(
            ArpIpv4([10, 0, 0, 1]),
            router_mac0,
            now,
            ARP_TTL_US,
        );
        router.interfaces[0].arp.insert(
            ArpIpv4([10, 0, 0, 2]),
            client_mac,
            now,
            ARP_TTL_US,
        );
        router.interfaces[1].arp.insert(
            ArpIpv4([10, 0, 1, 2]),
            server_mac,
            now,
            ARP_TTL_US,
        );
        server.interfaces[0].arp.insert(
            ArpIpv4([10, 0, 1, 1]),
            router_mac1,
            now,
            ARP_TTL_US,
        );
        let src = "10.0.0.2".parse().unwrap();
        let dst = "10.0.1.2".parse().unwrap();
        let mut out = HostOutput::default();
        client.send_ip(echo_request(src, dst), now, &mut out);
        assert_eq!(out.frames.len(), 1);
        let frame = out.frames[0].frame.clone();
        assert_eq!(frame.dst, router_mac0);
        let out = deliver(&mut router, LinkId(1), &frame, now + 1_000);
        assert_eq!(router.forwarded(), 1);
        assert_eq!(out.frames.len(), 1);
        let frame = out.frames[0].frame.clone();
        assert_eq!(frame.dst, server_mac);
        let parsed = Ipv4Packet::parse(&frame.payload, true).unwrap();
        assert_eq!(parsed.header.ttl, 63);
        let out = deliver(&mut server, LinkId(2), &frame, now + 2_000);
        assert!(out.traces.iter().any(|t| t.summary.contains("deliver")));
    }

    impl NodeConfig {
        fn routing(&mut self, gateway: Ipv4Addr) {
            self.add_route(Route::via(
                Ipv4Prefix::default_route(),
                gateway,
                0,
                10,
            ));
        }
    }

    #[test]
    fn malformed_frames_are_dropped_not_panicking() {
        let mut host = host(1, "10.0.0.1", LINK);
        let frame = EthernetFrame::ipv4(
            host.interfaces[0].mac,
            MacAddr::from_seed(77),
            vec![0xff; 32],
        )
        .unwrap();
        let out = host.receive_frame(LINK, &frame, 0);
        assert!(out.frames.is_empty());
        assert!(out
            .traces
            .iter()
            .any(|t| t.kind == crate::trace::TraceKind::Drop));
    }

    #[test]
    fn unreachable_udp_generates_icmp_error() {
        let mut host = host(1, "10.0.0.1", LINK);
        let mut udp = UdpDatagram::new(1000, 9999, b"x".to_vec()).unwrap();
        let src_ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let dst_ip: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let payload = udp.encode(src_ip, dst_ip).unwrap();
        let header = Ipv4Header::new(src_ip, dst_ip, Protocol::Udp);
        let packet = Ipv4Packet::new(header, payload).unwrap();
        let src_mac = MacAddr::from_seed(55);
        let frame = EthernetFrame::ipv4(
            host.interfaces[0].mac,
            src_mac,
            packet.encode().unwrap(),
        )
        .unwrap();
        host.interfaces[0].arp.insert(
            ArpIpv4(src_ip.octets()),
            src_mac,
            0,
            ARP_TTL_US,
        );
        let out = host.receive_frame(LINK, &frame, 10);
        assert!(out.frames.iter().any(|f| {
            Ipv4Packet::parse(&f.frame.payload, true)
                .map(|p| p.header.protocol == Protocol::Icmp)
                .unwrap_or(false)
        }));
    }
}
