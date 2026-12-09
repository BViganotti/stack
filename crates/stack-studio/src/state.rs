//! Shared Studio state and deterministic JSON snapshots for the UI.

use crate::json::Value;
use stack_ip::ipv4::Ipv4Addr;
use stack_sim::Simulation;
use std::collections::BTreeMap;

/// Mutable state protected by the server's mutex.
#[derive(Debug)]
pub struct StudioState {
    sim: Simulation,
    seed: u64,
    playing: bool,
    speed_percent: u32,
    version: u64,
}

impl StudioState {
    /// Creates the demo simulation in a paused, ready state.
    pub fn new(seed: u64) -> stack_sim::SimResult<Self> {
        let seed = if seed == 0 { 0x5eed_1234 } else { seed };
        Ok(Self {
            sim: Simulation::demo(seed)?,
            seed,
            playing: false,
            speed_percent: 50,
            version: 1,
        })
    }

    /// Simulation seed.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Current version counter.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// True when play is enabled.
    pub fn playing(&self) -> bool {
        self.playing
    }

    /// Speed percent (100 = real time).
    pub fn speed_percent(&self) -> u32 {
        self.speed_percent
    }

    /// Simulation access for tests.
    pub fn simulation(&self) -> &Simulation {
        &self.sim
    }

    /// Mutable simulation access for tests.
    pub fn simulation_mut(&mut self) -> &mut Simulation {
        &mut self.sim
    }

    /// Recreates the demo with a new seed.
    pub fn reset(&mut self, seed: u64) {
        let seed = if seed == 0 { 0x5eed_1234 } else { seed };
        if let Ok(sim) = Simulation::demo(seed) {
            self.sim = sim;
            self.seed = seed;
            self.playing = false;
            self.version = self.version.wrapping_add(1);
        }
    }

    /// Starts or pauses auto-run.
    pub fn set_playing(&mut self, playing: bool) {
        if playing && self.sim.is_terminal() {
            return;
        }
        self.playing = playing;
        self.version = self.version.wrapping_add(1);
    }

    /// Sets time speed in percent, clamped to 10..=800.
    pub fn set_speed(&mut self, percent: u32) {
        self.speed_percent = percent.clamp(10, 800);
        self.version = self.version.wrapping_add(1);
    }

    /// Advances a fixed number of simulated milliseconds.
    pub fn step_ms(&mut self, ms: u64) {
        self.playing = false;
        self.sim.advance_ms(ms.clamp(1, 2_000));
        self.version = self.version.wrapping_add(1);
    }

    /// Called by the background ticker. Uses wall-clock-free deltas so the
    /// simulation remains reproducible for a given step schedule.
    pub fn tick(&mut self, real_ms: u64) {
        if !self.playing || self.sim.is_terminal() {
            if self.sim.is_terminal() {
                self.playing = false;
            }
            return;
        }
        let sim_ms = real_ms
            .saturating_mul(u64::from(self.speed_percent))
            .saturating_div(100);
        if sim_ms == 0 {
            return;
        }
        self.sim.advance_ms(sim_ms);
        self.version = self.version.wrapping_add(1);
        if self.sim.is_terminal() {
            self.playing = false;
        }
    }

    /// Partitions/restores a link.
    pub fn set_link_up(&mut self, link: u32, up: bool) -> stack_sim::SimResult<()> {
        self.sim.set_link_up(stack_sim::LinkId(link), up)?;
        self.version = self.version.wrapping_add(1);
        Ok(())
    }

    /// Sets link loss in parts per million.
    pub fn set_link_loss(&mut self, link: u32, ppm: u32) -> stack_sim::SimResult<()> {
        self.sim.set_link_loss_ppm(stack_sim::LinkId(link), ppm)?;
        self.version = self.version.wrapping_add(1);
        Ok(())
    }

    /// Builds a JSON snapshot. `trace_limit` bounds the packet-log section.
    pub fn snapshot(&self, trace_limit: usize) -> Value {
        let sim = &self.sim;
        let mut names: BTreeMap<u32, &str> = BTreeMap::new();
        for node in sim.topology().nodes() {
            names.insert(node.id.0, &node.name);
        }
        let mut nodes = Vec::new();
        let mut connections = Vec::new();
        let mut leases = Vec::new();
        let mut dns_answers = 0u64;
        let mut client_status: Option<stack_sim::ClientStatus> = None;
        let count = sim.topology().nodes().len().max(1);
        let cols = if count <= 3 { count } else { 4 };
        for (index, node) in sim.topology().nodes().iter().enumerate() {
            let Some(host) = sim.host(node.id) else {
                continue;
            };
            let mut interfaces = Vec::new();
            for (iface_index, iface) in host.interfaces.iter().enumerate() {
                interfaces.push(Value::object([
                    ("index", Value::from(iface_index)),
                    ("mac", Value::String(iface.mac.to_string())),
                    (
                        "ip",
                        iface
                            .ip
                            .map(|ip| Value::String(ip.to_string()))
                            .unwrap_or(Value::Null),
                    ),
                    ("prefix_len", Value::from(iface.prefix_len)),
                    ("link", Value::from(iface.link.0)),
                    ("arp_requests", Value::from(iface.arp_requests())),
                    ("arp_pending", Value::from(iface.pending())),
                ]));
            }
            for snapshot in host.tcp_snapshots() {
                let history: Vec<Value> = snapshot
                    .cwnd_history
                    .iter()
                    .map(|sample| {
                        Value::array(vec![
                            Value::from(sample.time_us / 1000),
                            Value::from(sample.cwnd),
                            Value::from(sample.ssthresh),
                            Value::String(sample.state.name().to_string()),
                        ])
                    })
                    .collect();
                connections.push(Value::object([
                    ("node", Value::from(node.id.0)),
                    ("node_name", Value::String(node.name.clone())),
                    ("id", Value::from(snapshot.id.0)),
                    ("state", Value::String(snapshot.state.name().to_string())),
                    ("local_ip", Value::String(snapshot.local_ip.to_string())),
                    ("local_port", Value::from(snapshot.local_port)),
                    ("remote_ip", Value::String(snapshot.remote_ip.to_string())),
                    ("remote_port", Value::from(snapshot.remote_port)),
                    ("cwnd", Value::from(snapshot.cwnd)),
                    ("ssthresh", Value::from(snapshot.ssthresh)),
                    (
                        "congestion_state",
                        Value::String(snapshot.congestion_state.to_string()),
                    ),
                    ("snd_wnd", Value::from(snapshot.snd_wnd)),
                    ("snd_una", Value::from(snapshot.snd_una)),
                    ("snd_nxt", Value::from(snapshot.snd_nxt)),
                    ("rcv_nxt", Value::from(snapshot.rcv_nxt)),
                    ("readable", Value::from(snapshot.readable)),
                    ("queued_send", Value::from(snapshot.queued_send)),
                    ("srtt_us", Value::from(snapshot.srtt_us)),
                    ("rto_us", Value::from(snapshot.rto_us)),
                    ("retransmissions", Value::from(snapshot.retransmissions)),
                    ("fast_retransmits", Value::from(snapshot.fast_retransmits)),
                    ("timeouts", Value::from(snapshot.timeouts)),
                    ("bytes_sent", Value::from(snapshot.bytes_sent)),
                    ("bytes_received", Value::from(snapshot.bytes_received)),
                    ("peer_closed", Value::Bool(snapshot.peer_closed)),
                    ("passive", Value::Bool(snapshot.passive)),
                    ("cwnd_history", Value::Array(history)),
                ]));
            }
            let mut app_object = Vec::new();
            if let Some(status) = host.apps().client_status() {
                let result = status.result.as_ref().map(|result| {
                    Value::object([
                        ("bytes", Value::from(result.bytes)),
                        ("checksum", Value::from(result.checksum)),
                        ("completed_us", Value::from(result.completed_us)),
                        ("duration_us", Value::from(result.duration_us)),
                    ])
                });
                app_object.push((
                    "client",
                    Value::object([
                        ("phase", Value::String(status.phase.name().to_string())),
                        ("dhcp_state", Value::String(status.dhcp_state.to_string())),
                        (
                            "lease_ip",
                            status
                                .lease_ip
                                .map(|ip| Value::String(ip.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        (
                            "target_ip",
                            status
                                .target_ip
                                .map(|ip| Value::String(ip.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        (
                            "transfer_state",
                            Value::String(status.transfer_state.to_string()),
                        ),
                        ("result", result.unwrap_or(Value::Null)),
                        (
                            "error",
                            status
                                .error
                                .clone()
                                .map(Value::String)
                                .unwrap_or(Value::Null),
                        ),
                    ]),
                ));
                client_status = Some(status);
            }
            let host_leases = host.apps().dhcp_lease_list();
            for lease in &host_leases {
                leases.push(Value::object([
                    ("node", Value::from(node.id.0)),
                    ("mac", Value::String(lease.mac.clone())),
                    ("ip", Value::String(lease.ip.to_string())),
                    ("expires_us", Value::from(lease.expires_us)),
                ]));
            }
            dns_answers = dns_answers.saturating_add(host.apps().dns_answers());
            app_object.push((
                "dhcp_leases",
                Value::Array(
                    host_leases
                        .iter()
                        .map(|lease| Value::String(lease.ip.to_string()))
                        .collect(),
                ),
            ));
            app_object.push(("dns_answers", Value::from(host.apps().dns_answers())));
            let x = 110 + (index % cols) * 280;
            let y = 170 + (index / cols) * 180;
            nodes.push(Value::object([
                ("id", Value::from(node.id.0)),
                ("name", Value::String(node.name.clone())),
                ("kind", Value::String(node.kind.name().to_string())),
                ("x", Value::from(x)),
                ("y", Value::from(y)),
                ("interfaces", Value::Array(interfaces)),
                (
                    "apps",
                    Value::Object(
                        app_object
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), v))
                            .collect(),
                    ),
                ),
                ("forwarded", Value::from(host.forwarded())),
                ("delivered", Value::from(host.delivered())),
                ("dropped_no_route", Value::from(host.dropped_no_route())),
                ("dropped_bad_frame", Value::from(host.dropped_bad_frame())),
                ("route_count", Value::from(host.route_count())),
                ("socket_count", Value::from(host.socket_count())),
            ]));
        }

        let mut link_values = Vec::new();
        for spec in sim.topology().links() {
            let Some(runtime) = sim.link(spec.id) else {
                continue;
            };
            let stats = runtime.stats();
            let config = runtime.config();
            link_values.push(Value::object([
                ("id", Value::from(spec.id.0)),
                ("a_node", Value::from(spec.a.node.0)),
                ("b_node", Value::from(spec.b.node.0)),
                (
                    "a_name",
                    Value::String(
                        names
                            .get(&spec.a.node.0)
                            .copied()
                            .unwrap_or("?")
                            .to_string(),
                    ),
                ),
                (
                    "b_name",
                    Value::String(
                        names
                            .get(&spec.b.node.0)
                            .copied()
                            .unwrap_or("?")
                            .to_string(),
                    ),
                ),
                (
                    "config",
                    Value::object([
                        ("delay_us", Value::from(config.delay_us)),
                        ("jitter_us", Value::from(config.jitter_us)),
                        ("loss_ppm", Value::from(config.loss_ppm)),
                        ("duplicate_ppm", Value::from(config.duplicate_ppm)),
                        ("reorder_ppm", Value::from(config.reorder_ppm)),
                        ("bandwidth_bps", Value::from(config.bandwidth_bps)),
                        ("mtu", Value::from(config.mtu)),
                        ("up", Value::Bool(runtime.is_up())),
                    ]),
                ),
                (
                    "stats",
                    Value::object([
                        ("tx_frames", Value::from(stats.tx_frames)),
                        ("rx_frames", Value::from(stats.rx_frames)),
                        ("tx_bytes", Value::from(stats.tx_bytes)),
                        ("rx_bytes", Value::from(stats.rx_bytes)),
                        ("dropped_frames", Value::from(stats.dropped_frames)),
                        ("duplicated_frames", Value::from(stats.duplicated_frames)),
                        ("reordered_frames", Value::from(stats.reordered_frames)),
                        ("malformed_frames", Value::from(stats.malformed_frames)),
                    ]),
                ),
                ("in_flight", Value::from(runtime.in_flight())),
                ("in_flight_bytes", Value::from(runtime.in_flight_bytes())),
            ]));
        }

        let trace: Vec<Value> = sim
            .trace()
            .recent(trace_limit)
            .into_iter()
            .map(|event| {
                let packet = event.packet.map(|packet| {
                    Value::object([
                        ("wire_len", Value::from(packet.wire_len)),
                        (
                            "src_mac",
                            packet
                                .src_mac
                                .map(|m| Value::String(m.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        (
                            "dst_mac",
                            packet
                                .dst_mac
                                .map(|m| Value::String(m.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        (
                            "src_ip",
                            packet
                                .src_ip
                                .map(|ip| Value::String(ip.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        (
                            "dst_ip",
                            packet
                                .dst_ip
                                .map(|ip| Value::String(ip.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        ("protocol", Value::String(packet.protocol.clone())),
                        (
                            "src_port",
                            packet.src_port.map(Value::from).unwrap_or(Value::Null),
                        ),
                        (
                            "dst_port",
                            packet.dst_port.map(Value::from).unwrap_or(Value::Null),
                        ),
                        ("flags", Value::String(packet.flags.clone())),
                        ("seq", packet.seq.map(Value::from).unwrap_or(Value::Null)),
                        ("ack", packet.ack.map(Value::from).unwrap_or(Value::Null)),
                        ("payload_len", Value::from(packet.payload_len)),
                        ("preview_hex", Value::String(packet.preview_hex.clone())),
                        ("summary", Value::String(packet.summary())),
                    ])
                });
                Value::object([
                    ("index", Value::from(event.index)),
                    ("time_us", Value::from(event.time_us)),
                    (
                        "node",
                        event.node.map(|n| Value::from(n.0)).unwrap_or(Value::Null),
                    ),
                    (
                        "link",
                        event.link.map(|l| Value::from(l.0)).unwrap_or(Value::Null),
                    ),
                    ("kind", Value::String(event.kind.name().to_string())),
                    ("summary", Value::String(event.summary.clone())),
                    ("packet", packet.unwrap_or(Value::Null)),
                ])
            })
            .collect();

        let metrics = sim.metrics();
        let state_name = if sim.is_terminal() {
            sim.state().name()
        } else if self.playing {
            "running"
        } else {
            sim.state().name()
        };
        let result = client_status.and_then(|status| status.result);
        Value::object([
            ("scenario", Value::String(sim.scenario().to_string())),
            ("seed", Value::from(self.seed)),
            ("version", Value::from(self.version)),
            ("time_us", Value::from(sim.now_us())),
            ("state", Value::String(state_name.to_string())),
            ("playing", Value::Bool(self.playing)),
            ("speed", Value::from(self.speed_percent)),
            ("terminal", Value::Bool(sim.is_terminal())),
            ("nodes", Value::Array(nodes)),
            ("links", Value::Array(link_values)),
            ("connections", Value::Array(connections)),
            ("trace", Value::Array(trace)),
            ("lease_rows", Value::Array(leases)),
            ("dns_answers", Value::from(dns_answers)),
            (
                "transfer",
                result
                    .map(|result| {
                        Value::object([
                            ("file", Value::String(stack_sim::DEMO_FILE.to_string())),
                            ("bytes", Value::from(result.bytes)),
                            ("checksum", Value::from(result.checksum)),
                            ("duration_us", Value::from(result.duration_us)),
                            (
                                "dns_name",
                                Value::String(stack_sim::DEMO_FILE_DNS.to_string()),
                            ),
                        ])
                    })
                    .unwrap_or(Value::Null),
            ),
            (
                "metrics",
                Value::object([
                    ("frames_sent", Value::from(metrics.frames_sent)),
                    ("frames_delivered", Value::from(metrics.frames_delivered)),
                    ("frames_dropped", Value::from(metrics.frames_dropped)),
                    ("bytes_sent", Value::from(metrics.bytes_sent)),
                    ("bytes_delivered", Value::from(metrics.bytes_delivered)),
                    ("drop_ppm", Value::from(metrics.drop_ppm())),
                    ("tcp_connections", Value::from(metrics.tcp_connections)),
                    ("tcp_bytes_sent", Value::from(metrics.tcp_bytes_sent)),
                    (
                        "tcp_bytes_received",
                        Value::from(metrics.tcp_bytes_received),
                    ),
                    (
                        "tcp_retransmissions",
                        Value::from(metrics.tcp_retransmissions),
                    ),
                    (
                        "tcp_fast_retransmits",
                        Value::from(metrics.tcp_fast_retransmits),
                    ),
                    ("tcp_timeouts", Value::from(metrics.tcp_timeouts)),
                    ("udp_delivered", Value::from(metrics.udp_delivered)),
                    ("udp_dropped", Value::from(metrics.udp_dropped)),
                    ("dhcp_acks", Value::from(metrics.dhcp_acks)),
                    ("dns_answers", Value::from(metrics.dns_answers)),
                    ("transfer_bytes", Value::from(metrics.transfer_bytes)),
                    ("transfer_verified", Value::Bool(metrics.transfer_verified)),
                    ("throughput_bps", Value::from(metrics.throughput_bps())),
                ]),
            ),
            ("queued_events", Value::from(sim.queued_events())),
            ("processed_events", Value::from(sim.processed_events())),
        ])
    }
}

/// Helper for parsing a link's source IP for tests.
pub fn addr(value: &str) -> Option<Ipv4Addr> {
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_contains_topology_and_starts_ready() {
        let state = StudioState::new(42).unwrap();
        let snapshot = state.snapshot(50);
        assert_eq!(snapshot.get("state").and_then(Value::as_str), Some("ready"));
        assert_eq!(snapshot.get("seed").and_then(Value::as_u64), Some(42));
        let nodes = snapshot.get("nodes").and_then(Value::as_array).unwrap();
        assert_eq!(nodes.len(), 3);
        let links = snapshot.get("links").and_then(Value::as_array).unwrap();
        assert_eq!(links.len(), 2);
        assert!(snapshot.get("metrics").is_some());
        assert!(snapshot.get("trace").is_some());
    }

    #[test]
    fn stepping_runs_and_completes() {
        let mut state = StudioState::new(1).unwrap();
        state.step_ms(2_000);
        let snapshot = state.snapshot(20);
        assert!(snapshot.get("time_us").and_then(Value::as_u64) >= Some(2_000_000));
        state.set_playing(true);
        for _ in 0..200 {
            state.tick(100);
            if state.simulation().is_terminal() {
                break;
            }
        }
        assert!(state.simulation().is_terminal(), "demo should finish");
        let snapshot = state.snapshot(20);
        assert!(snapshot.get("transfer").is_some());
        assert!(!state.playing());
    }

    #[test]
    fn speed_and_link_controls_are_bounded() {
        let mut state = StudioState::new(7).unwrap();
        state.set_speed(9999);
        assert_eq!(state.speed_percent(), 800);
        state.set_speed(0);
        assert_eq!(state.speed_percent(), 10);
        state.set_link_up(1, false).unwrap();
        state.set_link_loss(1, 2_000_000).unwrap();
        let snapshot = state.snapshot(10);
        let links = snapshot.get("links").and_then(Value::as_array).unwrap();
        let link = links
            .iter()
            .find(|l| l.get("id").and_then(Value::as_u64) == Some(1))
            .unwrap();
        assert_eq!(
            link.get("config")
                .and_then(|c| c.get("loss_ppm"))
                .and_then(Value::as_u64),
            Some(1_000_000)
        );
        assert_eq!(
            link.get("config")
                .and_then(|c| c.get("up"))
                .and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn reset_changes_seed_and_version() {
        let mut state = StudioState::new(3).unwrap();
        let before = state.version();
        state.reset(99);
        assert_eq!(state.seed(), 99);
        assert!(state.version() > before);
        assert_eq!(
            state.snapshot(1).get("seed").and_then(Value::as_u64),
            Some(99)
        );
    }
}
