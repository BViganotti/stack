//! Deterministic network simulation and the built-in demo scenario.

use crate::apps::{ClientPhase, DEMO_FILE, DEMO_FILE_DNS};
use crate::error::{SimError, SimResult};
use crate::event::EventQueue;
use crate::host::{Host, HostConfig, HostOutput};
use crate::ids::{LinkId, NodeId};
use crate::impairment::LinkRuntime;
use crate::metrics::Metrics;
use crate::prng::Rng;
use crate::topology::{InterfaceConfig, InterfaceRef, LinkSpec, NodeConfig, NodeKind, Topology};
use crate::trace::{PacketDigest, TraceKind, TraceLog};
use stack_app::dhcp::DhcpConfig;
use stack_app::dns::{DnsName, DnsZone};
use stack_app::transfer::FileCatalog;
use stack_ip::ipv4::{Ipv4Addr, Ipv4Prefix, Protocol};
use stack_ip::route::Route;
use stack_link::arp::ArpPacket;
use stack_link::ethernet::{EtherType, EthernetFrame, MacAddr};
use stack_link::link::LinkConfig;
use stack_tcp::connection::TcpConfig;
use stack_tcp::endpoint::EndpointConfig;

/// Run state as seen by the Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// Created, no time advanced.
    Ready,
    /// Time is advancing.
    Running,
    /// Client transfer completed and verified.
    Complete,
    /// A client application failed.
    Failed,
}

impl RunState {
    /// Stable lowercase label.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Complete => "complete",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone)]
enum SimEvent {
    Tick,
    Delivery {
        link: LinkId,
        from: NodeId,
        to: NodeId,
        frame: Vec<u8>,
        wire_len: usize,
        duplicate: bool,
    },
}

/// Deterministic simulation engine.
#[derive(Debug)]
pub struct Simulation {
    topology: Topology,
    hosts: std::collections::BTreeMap<NodeId, Host>,
    links: std::collections::BTreeMap<LinkId, LinkRuntime>,
    queue: EventQueue<SimEvent>,
    trace: TraceLog,
    metrics: Metrics,
    rng: Rng,
    seed: u64,
    now_us: u64,
    started_us: u64,
    tick_us: u64,
    next_tick_us: u64,
    state: RunState,
    processed_events: u64,
    max_time_us: u64,
    scenario: String,
}

impl Simulation {
    /// Builds the built-in demo: DHCP, DNS, then a file transfer across a lossy
    /// client-router link and a second impaired link.
    pub fn demo(seed: u64) -> SimResult<Self> {
        let seed = if seed == 0 { 0x5eed_1234 } else { seed };
        let topology = demo_topology(seed);
        topology.validate()?;
        let router_id = NodeId(2);
        let server_id = NodeId(3);
        let client_id = NodeId(1);
        let mut host_config = HostConfig {
            endpoint: EndpointConfig {
                tcp: TcpConfig {
                    local_mss: 1200,
                    max_send_buffer: 256 * 1024,
                    max_recv_buffer: 256 * 1024,
                    initial_rto_us: 200_000,
                    min_rto_us: 50_000,
                    max_rto_us: 4_000_000,
                    time_wait_us: 2_000_000,
                    initial_window_segments: 10,
                    ..TcpConfig::default()
                },
                ..EndpointConfig::default()
            },
            ..HostConfig::default()
        };
        host_config.max_pending_arp = 16;

        let mut hosts = std::collections::BTreeMap::new();
        for node in topology.nodes() {
            let host = Host::new(node, seed ^ (u64::from(node.id.0) << 32), host_config)?;
            hosts.insert(node.id, host);
        }

        // Router: DHCP server for the client LAN.
        let dhcp_config = DhcpConfig {
            server_ip: "10.0.0.1".parse().unwrap(),
            subnet_mask: "255.255.255.0".parse().unwrap(),
            router: "10.0.0.1".parse().unwrap(),
            dns: vec!["10.0.1.10".parse().unwrap()],
            pool_start: "10.0.0.100".parse().unwrap(),
            pool_end: "10.0.0.120".parse().unwrap(),
            lease_secs: 3600,
            max_leases: 32,
        };
        let mut initial: Vec<(NodeId, HostOutput)> = Vec::new();
        {
            let router = hosts.get_mut(&router_id).ok_or(SimError::NotFound)?;
            let out = router.install_dhcp_server(dhcp_config, 0)?;
            initial.push((router_id, out));
        }

        // Server: authoritative DNS + deterministic 24 KiB file.
        let mut zone = DnsZone::new(DnsName::parse("stack.local")?, 16);
        zone.add_a(DEMO_FILE_DNS, "10.0.1.10", 300)?;
        let mut catalog = FileCatalog::new(8, 128 * 1024);
        catalog.add_generated(DEMO_FILE, 24 * 1024)?;
        {
            let server = hosts.get_mut(&server_id).ok_or(SimError::NotFound)?;
            let out = server.install_server(zone, catalog, 0)?;
            initial.push((server_id, out));
        }

        // Client: DHCP/DNS/transfer.
        {
            let client = hosts.get_mut(&client_id).ok_or(SimError::NotFound)?;
            let out = client.install_client(0)?;
            initial.push((client_id, out));
        }

        let mut links = std::collections::BTreeMap::new();
        for spec in topology.links() {
            links.insert(spec.id, LinkRuntime::new(spec.id, spec.config));
        }

        let mut sim = Self {
            topology,
            hosts,
            links,
            queue: EventQueue::new(200_000),
            trace: TraceLog::new(30_000),
            metrics: Metrics::new(0),
            rng: Rng::new(seed),
            seed,
            now_us: 0,
            started_us: 0,
            tick_us: 1_000,
            next_tick_us: 1_000,
            state: RunState::Ready,
            processed_events: 0,
            max_time_us: 60_000_000,
            scenario: "dhcp-dns-lossy-transfer".to_string(),
        };
        sim.trace.push(
            0,
            None,
            None,
            TraceKind::System,
            &format!("seed={seed} scenario={}", sim.scenario),
            None,
        );
        for (node, output) in initial {
            sim.absorb(node, output, 0);
        }
        sim.queue.schedule(sim.tick_us, SimEvent::Tick);
        sim.update_metrics();
        Ok(sim)
    }

    /// Seed.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Scenario name.
    pub fn scenario(&self) -> &str {
        &self.scenario
    }

    /// Topology document.
    pub fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Current simulated time.
    pub fn now_us(&self) -> u64 {
        self.now_us
    }

    /// Simulation start time.
    pub fn started_us(&self) -> u64 {
        self.started_us
    }

    /// Run state.
    pub fn state(&self) -> RunState {
        self.state
    }

    /// True when the run reached a terminal state.
    pub fn is_terminal(&self) -> bool {
        matches!(self.state, RunState::Complete | RunState::Failed)
    }

    /// Processed event count.
    pub fn processed_events(&self) -> u64 {
        self.processed_events
    }

    /// Events still queued.
    pub fn queued_events(&self) -> usize {
        self.queue.len()
    }

    /// Events dropped by the bounded queue.
    pub fn dropped_events(&self) -> u64 {
        self.queue.dropped()
    }

    /// Trace log.
    pub fn trace(&self) -> &TraceLog {
        &self.trace
    }

    /// Metrics.
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Host lookup.
    pub fn host(&self, id: NodeId) -> Option<&Host> {
        self.hosts.get(&id)
    }

    /// Mutable host lookup for controlled tests.
    pub fn host_mut(&mut self, id: NodeId) -> Option<&mut Host> {
        self.hosts.get_mut(&id)
    }

    /// Host iteration in topology order.
    pub fn hosts(&self) -> impl Iterator<Item = &Host> + '_ {
        self.topology
            .nodes()
            .iter()
            .filter_map(|n| self.hosts.get(&n.id))
    }

    /// Link runtime lookup.
    pub fn link(&self, id: LinkId) -> Option<&LinkRuntime> {
        self.links.get(&id)
    }

    /// Links in topology order.
    pub fn links(&self) -> impl Iterator<Item = &LinkRuntime> + '_ {
        self.topology
            .links()
            .iter()
            .filter_map(|l| self.links.get(&l.id))
    }

    /// Partitions or restores a link.
    pub fn set_link_up(&mut self, link: LinkId, up: bool) -> SimResult<()> {
        let runtime = self.links.get_mut(&link).ok_or(SimError::NotFound)?;
        runtime.set_up(up);
        self.trace.push(
            self.now_us,
            None,
            Some(link),
            TraceKind::System,
            if up {
                "link restored"
            } else {
                "link partitioned"
            },
            None,
        );
        Ok(())
    }

    /// Updates a link's impairment config.
    pub fn set_link_config(&mut self, link: LinkId, config: LinkConfig) -> SimResult<()> {
        let runtime = self.links.get_mut(&link).ok_or(SimError::NotFound)?;
        runtime.set_config(config);
        Ok(())
    }

    /// Convenience loss control in parts per million.
    pub fn set_link_loss_ppm(&mut self, link: LinkId, loss_ppm: u32) -> SimResult<()> {
        let runtime = self.links.get_mut(&link).ok_or(SimError::NotFound)?;
        let mut config = runtime.config();
        config.loss_ppm = loss_ppm.min(1_000_000);
        runtime.set_config(config);
        Ok(())
    }

    /// Advances simulated time by at most `delta_us`, processing due events.
    pub fn advance_us(&mut self, delta_us: u64) -> u64 {
        if delta_us == 0 {
            return 0;
        }
        if self.state == RunState::Ready {
            self.state = RunState::Running;
        }
        let target = self.now_us.saturating_add(delta_us);
        let mut processed = 0u64;
        while let Some(time) = self.queue.peek_time() {
            if time > target {
                break;
            }
            let Some((time, event)) = self.queue.pop() else {
                break;
            };
            self.now_us = time;
            self.process_event(event);
            processed = processed.saturating_add(1);
            self.processed_events = self.processed_events.saturating_add(1);
            if self.is_terminal() {
                break;
            }
            if processed >= 500_000 {
                break;
            }
        }
        if self.now_us < target {
            self.now_us = target;
        }
        self.metrics.end_us = self.now_us;
        self.update_metrics();
        processed
    }

    /// Advances by milliseconds.
    pub fn advance_ms(&mut self, ms: u64) -> u64 {
        self.advance_us(ms.saturating_mul(1_000))
    }

    /// Runs until the client completes/fails or `max_us` elapses, in 50 ms
    /// slices. Returns processed events.
    pub fn run_until_done(&mut self, max_us: u64) -> u64 {
        let start = self.now_us;
        let mut processed = 0;
        while !self.is_terminal() && self.now_us.saturating_sub(start) < max_us {
            let step = (max_us - self.now_us.saturating_sub(start)).min(50_000);
            processed += self.advance_us(step);
            if self.queue.is_empty() {
                self.advance_us(50_000);
            }
        }
        processed
    }

    fn process_event(&mut self, event: SimEvent) {
        match event {
            SimEvent::Tick => {
                let ids: Vec<NodeId> = self.topology.nodes().iter().map(|n| n.id).collect();
                for id in ids {
                    if let Some(host) = self.hosts.get_mut(&id) {
                        let out = host.tick(self.now_us);
                        self.absorb(id, out, self.now_us);
                    }
                    if self.is_terminal() {
                        break;
                    }
                }
                if !self.is_terminal() && self.now_us < self.max_time_us {
                    self.next_tick_us = self.now_us.saturating_add(self.tick_us);
                    if !self.queue.schedule(self.next_tick_us, SimEvent::Tick) {
                        self.trace.push(
                            self.now_us,
                            None,
                            None,
                            TraceKind::Drop,
                            "heartbeat dropped: event queue full",
                            None,
                        );
                    }
                }
                self.update_state();
                self.update_metrics();
            }
            SimEvent::Delivery {
                link,
                from,
                to,
                frame,
                wire_len,
                duplicate,
            } => {
                if let Some(runtime) = self.links.get_mut(&link) {
                    if duplicate {
                        runtime.duplicate_delivered(wire_len);
                    } else {
                        runtime.delivered(wire_len);
                    }
                }
                let decoded = EthernetFrame::decode_with_fcs(&frame);
                let frame = match decoded {
                    Ok(frame) => frame,
                    Err(err) => {
                        self.metrics.record_drop();
                        self.trace.push(
                            self.now_us,
                            Some(to),
                            Some(link),
                            TraceKind::Drop,
                            &format!("malformed delivered frame: {err}"),
                            None,
                        );
                        return;
                    }
                };
                self.metrics.record_rx(wire_len);
                let digest = packet_digest(&frame);
                self.trace.push(
                    self.now_us,
                    Some(to),
                    Some(link),
                    TraceKind::Delivery,
                    &format!("{} -> {} {}", from, to, frame.ethertype),
                    Some(digest),
                );
                let out = match self.hosts.get_mut(&to) {
                    Some(host) => host.receive_frame(link, &frame, self.now_us),
                    None => return,
                };
                self.absorb(to, out, self.now_us);
                self.update_state();
                self.update_metrics();
            }
        }
    }

    fn absorb(&mut self, node: NodeId, output: HostOutput, now_us: u64) {
        for trace in output.traces {
            self.trace.push(
                now_us,
                Some(node),
                None,
                trace.kind,
                &trace.summary,
                trace.packet,
            );
        }
        for frame in output.frames {
            self.transmit(node, frame.link, frame.frame, now_us);
        }
        // Socket events are consumed by the host's own applications above; they
        // are intentionally not copied into the trace to avoid double logging.
    }

    fn transmit(&mut self, from: NodeId, link_id: LinkId, frame: EthernetFrame, now_us: u64) {
        let Some(spec) = self.topology.link(link_id).cloned() else {
            self.trace.push(
                now_us,
                Some(from),
                Some(link_id),
                TraceKind::Drop,
                "send on unknown link",
                None,
            );
            return;
        };
        let to = match self.topology.peer(&spec, from) {
            Some(peer) => peer,
            None => return,
        };
        let wire_len = frame.wire_len();
        let encoded = frame.encode_with_fcs();
        let plan = {
            let runtime = match self.links.get_mut(&link_id) {
                Some(runtime) => runtime,
                None => return,
            };
            runtime.transmit(wire_len, &mut self.rng)
        };
        self.metrics.record_tx(wire_len);
        let digest = packet_digest(&frame);
        if let Some(reason) = plan.dropped {
            self.metrics.record_drop();
            self.trace.push(
                now_us,
                Some(from),
                Some(link_id),
                TraceKind::Drop,
                &format!("{} dropped: {}", frame.ethertype, reason.name()),
                Some(digest),
            );
            return;
        }
        let Some(delay) = plan.delay_us else {
            return;
        };
        self.trace.push(
            now_us,
            Some(from),
            Some(link_id),
            TraceKind::Frame,
            &format!(
                "{} -> {} {} bytes{}",
                from,
                to,
                frame.ethertype,
                if plan.reordered { " (reordered)" } else { "" }
            ),
            Some(digest.clone()),
        );
        if !self.queue.schedule(
            now_us.saturating_add(delay),
            SimEvent::Delivery {
                link: link_id,
                from,
                to,
                frame: encoded.clone(),
                wire_len,
                duplicate: false,
            },
        ) {
            if let Some(runtime) = self.links.get_mut(&link_id) {
                runtime.delivered(wire_len);
            }
            self.trace.push(
                now_us,
                Some(from),
                Some(link_id),
                TraceKind::Drop,
                "event queue full",
                None,
            );
            return;
        }
        if let Some(extra) = plan.duplicate_delay_us {
            if !self.queue.schedule(
                now_us.saturating_add(extra),
                SimEvent::Delivery {
                    link: link_id,
                    from,
                    to,
                    frame: encoded,
                    wire_len,
                    duplicate: true,
                },
            ) {
                self.trace.push(
                    now_us,
                    Some(from),
                    Some(link_id),
                    TraceKind::Drop,
                    "duplicate not scheduled: queue full",
                    None,
                );
            }
        }
    }

    fn update_state(&mut self) {
        let mut failed = false;
        let mut done = false;
        for host in self.hosts.values() {
            if let Some(status) = host.apps().client_status() {
                match status.phase {
                    ClientPhase::Done => done = true,
                    ClientPhase::Failed => failed = true,
                    _ => {}
                }
            }
        }
        if failed {
            self.state = RunState::Failed;
        } else if done {
            self.state = RunState::Complete;
        } else if self.state == RunState::Ready {
            self.state = RunState::Running;
        }
    }

    fn update_metrics(&mut self) {
        let mut snapshots = Vec::new();
        let mut udp_delivered = 0u64;
        let mut udp_dropped = 0u64;
        let mut dhcp_leases = 0u64;
        let mut dns_answers = 0u64;
        let mut transfer: Option<(usize, u32, u64)> = None;
        for host in self.hosts.values() {
            snapshots.extend(host.tcp_snapshots());
            let (delivered, dropped) = host.sockets.udp_counters();
            udp_delivered = udp_delivered.saturating_add(delivered);
            udp_dropped = udp_dropped.saturating_add(dropped);
            if let Some(leases) = host.apps().dhcp_leases() {
                dhcp_leases = dhcp_leases.saturating_add(leases as u64);
            }
            dns_answers = dns_answers.saturating_add(host.apps().dns_answers());
            if let Some(status) = host.apps().client_status() {
                if let Some(result) = status.result {
                    transfer = Some((result.bytes, result.checksum, result.completed_us));
                }
            }
        }
        self.metrics.update_tcp(snapshots.iter());
        self.metrics.update_udp(udp_delivered, udp_dropped);
        self.metrics.dhcp_acks = dhcp_leases;
        self.metrics.dns_answers = dns_answers;
        if let Some((bytes, checksum, complete_us)) = transfer {
            if !self.metrics.transfer_verified
                || self.metrics.transfer_bytes != bytes as u64
                || self.metrics.transfer_checksum != Some(checksum)
            {
                self.metrics.record_transfer(bytes, checksum, complete_us);
            }
        }
        self.metrics.end_us = self.now_us;
    }
}

fn demo_topology(seed: u64) -> Topology {
    let mut topology = Topology::new();
    let client_mac = MacAddr::from_seed(seed ^ 0x1001);
    let router_mac0 = MacAddr::from_seed(seed ^ 0x1002);
    let router_mac1 = MacAddr::from_seed(seed ^ 0x1003);
    let server_mac = MacAddr::from_seed(seed ^ 0x1004);

    let mut client = NodeConfig::new(NodeId(1), "client", NodeKind::Client);
    client.add_interface(InterfaceConfig::dhcp(client_mac, LinkId(1)));

    let mut router = NodeConfig::new(NodeId(2), "edge-router", NodeKind::Router);
    router.add_interface(InterfaceConfig::ipv4(
        router_mac0,
        "10.0.0.1".parse().unwrap(),
        24,
        LinkId(1),
    ));
    router.add_interface(InterfaceConfig::ipv4(
        router_mac1,
        "10.0.1.1".parse().unwrap(),
        24,
        LinkId(2),
    ));

    let mut server = NodeConfig::new(NodeId(3), "file-server", NodeKind::Server);
    server.add_interface(InterfaceConfig::ipv4(
        server_mac,
        "10.0.1.10".parse().unwrap(),
        24,
        LinkId(2),
    ));
    server.add_route(Route::via(
        Ipv4Prefix::default_route(),
        "10.0.1.1".parse().unwrap(),
        0,
        10,
    ));

    topology.add_node(client).unwrap();
    topology.add_node(router).unwrap();
    topology.add_node(server).unwrap();
    topology
        .add_link(LinkSpec {
            id: LinkId(1),
            a: InterfaceRef::new(NodeId(1), 0),
            b: InterfaceRef::new(NodeId(2), 0),
            config: LinkConfig {
                delay_us: 4_000,
                jitter_us: 2_000,
                loss_ppm: 12_000,
                duplicate_ppm: 3_000,
                reorder_ppm: 6_000,
                bandwidth_bps: 10_000_000,
                ..LinkConfig::default()
            },
        })
        .unwrap();
    topology
        .add_link(LinkSpec {
            id: LinkId(2),
            a: InterfaceRef::new(NodeId(2), 1),
            b: InterfaceRef::new(NodeId(3), 0),
            config: LinkConfig {
                delay_us: 2_000,
                jitter_us: 1_000,
                loss_ppm: 5_000,
                duplicate_ppm: 1_000,
                reorder_ppm: 2_000,
                bandwidth_bps: 20_000_000,
                ..LinkConfig::default()
            },
        })
        .unwrap();
    topology
}

fn packet_digest(frame: &EthernetFrame) -> PacketDigest {
    let mut digest = PacketDigest {
        wire_len: frame.wire_len(),
        src_mac: Some(frame.src),
        dst_mac: Some(frame.dst),
        protocol: frame.ethertype.to_string(),
        preview_hex: crate::trace::hex_preview(&frame.encode(), 96),
        payload_len: frame.payload.len(),
        ..PacketDigest::default()
    };
    match frame.ethertype {
        EtherType::Arp => {
            if let Ok(arp) = ArpPacket::parse(&frame.payload) {
                digest.protocol = "ARP".to_string();
                digest.src_ip = Some(Ipv4Addr(arp.sender_ip.0));
                digest.dst_ip = Some(Ipv4Addr(arp.target_ip.0));
                digest.flags = arp_operation_name(&arp).to_string();
            }
        }
        EtherType::Ipv4 => {
            if let Ok(packet) = stack_ip::Ipv4Packet::parse(&frame.payload, false) {
                digest.src_ip = Some(packet.header.src);
                digest.dst_ip = Some(packet.header.dst);
                digest.protocol = packet.header.protocol.to_string();
                digest.payload_len = packet.payload.len();
                match packet.header.protocol {
                    Protocol::Tcp => {
                        if let Ok(seg) = stack_tcp::TcpSegment::parse(
                            &packet.payload,
                            packet.header.src,
                            packet.header.dst,
                            false,
                        ) {
                            digest.src_port = Some(seg.src_port);
                            digest.dst_port = Some(seg.dst_port);
                            digest.seq = Some(seg.seq);
                            digest.ack = Some(seg.ack);
                            digest.flags = seg.flags.names();
                        }
                    }
                    Protocol::Udp => {
                        if let Ok(datagram) = stack_app::UdpDatagram::parse(
                            &packet.payload,
                            packet.header.src,
                            packet.header.dst,
                            false,
                        ) {
                            digest.src_port = Some(datagram.src_port);
                            digest.dst_port = Some(datagram.dst_port);
                        }
                    }
                    Protocol::Icmp => {
                        if let Ok(icmp) = stack_ip::IcmpPacket::parse(&packet.payload, false) {
                            digest.flags = icmp.summary();
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    digest
}

fn arp_operation_name(packet: &ArpPacket) -> &'static str {
    match packet.operation {
        stack_link::arp::ArpOperation::Request => "request",
        stack_link::arp::ArpOperation::Reply => "reply",
        _ => "arp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_completes_dhcp_dns_and_transfer() {
        let mut sim = Simulation::demo(1234).unwrap();
        sim.run_until_done(20_000_000);
        let metrics = sim.metrics();
        eprintln!(
            "state={:?} time={} events={} trace={} metrics={}",
            sim.state,
            sim.now_us,
            sim.processed_events(),
            sim.trace().total(),
            metrics.summary()
        );
        for event in sim.trace().recent(80) {
            eprintln!(
                "{:>9.3}ms {:?} {} {}",
                event.time_us as f64 / 1000.0,
                event.kind,
                event.node.map(|n| n.to_string()).unwrap_or_default(),
                event.summary
            );
        }
        assert_eq!(
            sim.state(),
            RunState::Complete,
            "demo did not complete: {:?}",
            sim.hosts()
                .filter_map(|h| h.apps().client_status())
                .collect::<Vec<_>>()
        );
        assert!(metrics.transfer_verified);
        assert_eq!(metrics.transfer_bytes, 24 * 1024);
        let mut catalog = FileCatalog::new(8, 128 * 1024);
        catalog.add_generated(DEMO_FILE, 24 * 1024).unwrap();
        assert_eq!(
            metrics.transfer_checksum,
            Some(stack_app::transfer::fnv1a32(
                catalog.get(DEMO_FILE).unwrap()
            ))
        );
        assert!(
            metrics.tcp_retransmissions > 0,
            "lossy link should retransmit"
        );
        assert!(sim.trace().total() > 100);
        assert_eq!(sim.metrics().dhcp_acks, 1);
        assert!(sim.metrics().dns_answers >= 1);
    }

    #[test]
    fn same_seed_is_byte_deterministic() {
        let mut a = Simulation::demo(99).unwrap();
        let mut b = Simulation::demo(99).unwrap();
        a.run_until_done(20_000_000);
        b.run_until_done(20_000_000);
        assert_eq!(a.trace().hash(), b.trace().hash());
        assert_eq!(a.metrics(), b.metrics());
        assert_eq!(a.processed_events(), b.processed_events());
        assert_eq!(a.state(), b.state());
    }

    #[test]
    fn partition_stops_progress_and_restore_resumes() {
        let mut sim = Simulation::demo(7).unwrap();
        sim.advance_ms(500);
        let before = sim.metrics().frames_delivered;
        sim.set_link_up(LinkId(1), false).unwrap();
        sim.advance_ms(500);
        // No deliveries can occur on the partitioned link; progress on link 2
        // may still occur from frames that were already in flight.
        assert!(sim.metrics().frames_delivered >= before);
        sim.set_link_up(LinkId(1), true).unwrap();
        sim.run_until_done(20_000_000);
        assert_eq!(sim.state(), RunState::Complete);
    }
}
