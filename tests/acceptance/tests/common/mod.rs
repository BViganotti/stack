//! Deterministic endpoint-pair channel used by TCP acceptance tests.
#![allow(dead_code)]

use stack_ip::ipv4::Ipv4Addr;
use stack_sim::Rng;
use stack_tcp::connection::TcpConfig;
use stack_tcp::endpoint::{ConnId, EndpointConfig, EndpointEvent, TcpEndpoint};
use stack_tcp::segment::TcpSegment;

pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 10);
pub const CLIENT_PORT: u16 = 40000;
pub const SERVER_PORT: u16 = 80;

pub fn config(seed: u64) -> EndpointConfig {
    let mss = 600 + (seed % 5) as u16 * 100;
    EndpointConfig {
        tcp: TcpConfig {
            local_mss: mss,
            max_send_buffer: 128 * 1024,
            max_recv_buffer: 128 * 1024,
            initial_rto_us: 60_000,
            min_rto_us: 10_000,
            max_rto_us: 1_000_000,
            time_wait_us: 60_000,
            max_retransmits: 16,
            initial_window_segments: 2,
            ..TcpConfig::default()
        },
        max_connections: 16,
        ..EndpointConfig::default()
    }
}

/// One in-flight segment copy.
#[derive(Debug, Clone)]
pub struct Flight {
    pub at_us: u64,
    pub seq: u64,
    pub to_server: bool,
    pub segment: TcpSegment,
}

/// Deterministic lossy/duplicating channel between two endpoints.
pub struct Network {
    pub flights: Vec<Flight>,
    pub rng: Rng,
    pub loss_ppm: u32,
    pub duplicate_ppm: u32,
    pub base_delay_us: u64,
    pub jitter_us: u64,
    next_seq: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub duplicated: u64,
}

impl Network {
    pub fn new(seed: u64, loss_ppm: u32, duplicate_ppm: u32) -> Self {
        Self {
            flights: Vec::new(),
            rng: Rng::new(seed),
            loss_ppm,
            duplicate_ppm,
            base_delay_us: 2_000,
            jitter_us: 4_000,
            next_seq: 0,
            delivered: 0,
            dropped: 0,
            duplicated: 0,
        }
    }

    pub fn schedule(&mut self, to_server: bool, segment: TcpSegment, now_us: u64) {
        if self.rng.chance_ppm(self.loss_ppm) {
            self.dropped += 1;
            return;
        }
        let delay = self
            .base_delay_us
            .saturating_add(self.rng.jitter_us(self.jitter_us));
        let at = now_us.saturating_add(delay);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.flights.push(Flight {
            at_us: at,
            seq,
            to_server,
            segment: segment.clone(),
        });
        if self.rng.chance_ppm(self.duplicate_ppm) {
            self.duplicated += 1;
            let seq = self.next_seq;
            self.next_seq += 1;
            self.flights.push(Flight {
                at_us: at.saturating_add(1 + self.rng.jitter_us(2_000)),
                seq,
                to_server,
                segment,
            });
        }
    }

    pub fn next_time(&self) -> Option<u64> {
        self.flights.iter().map(|f| f.at_us).min()
    }

    pub fn take_due(&mut self, now_us: u64) -> Vec<Flight> {
        let mut due = Vec::new();
        let mut kept = Vec::with_capacity(self.flights.len());
        for flight in self.flights.drain(..) {
            if flight.at_us <= now_us {
                due.push(flight);
            } else {
                kept.push(flight);
            }
        }
        self.flights = kept;
        due.sort_by_key(|f| (f.at_us, f.seq));
        due
    }

    pub fn schedule_events(
        &mut self,
        events: Vec<EndpointEvent>,
        to_server: bool,
        now_us: u64,
    ) -> usize {
        let mut sends = 0;
        for event in events {
            if let EndpointEvent::Send { send, .. } = event {
                self.schedule(to_server, send.segment, now_us);
                sends += 1;
            }
        }
        sends
    }

    /// Delivers all flights due at `now` and returns how many segments were
    /// handed to endpoints.
    pub fn deliver_due(
        &mut self,
        client: &mut TcpEndpoint,
        server: &mut TcpEndpoint,
        now_us: u64,
    ) -> usize {
        let due = self.take_due(now_us);
        let mut count = 0;
        for flight in due {
            self.delivered += 1;
            count += 1;
            let events = if flight.to_server {
                server.input(SERVER_IP, CLIENT_IP, &flight.segment, now_us)
            } else {
                client.input(CLIENT_IP, SERVER_IP, &flight.segment, now_us)
            };
            self.schedule_events(events, !flight.to_server, now_us);
        }
        count
    }

    /// Processes both endpoints' timers and schedules their sends.
    pub fn poll(&mut self, client: &mut TcpEndpoint, server: &mut TcpEndpoint, now_us: u64) {
        let events = client.poll(now_us);
        self.schedule_events(events, true, now_us);
        let events = server.poll(now_us);
        self.schedule_events(events, false, now_us);
    }

    /// Advances to the next flight/poll and pumps both endpoints.
    pub fn pump(
        &mut self,
        client: &mut TcpEndpoint,
        server: &mut TcpEndpoint,
        now_us: &mut u64,
        poll_interval_us: u64,
        end_us: u64,
        mut observer: impl FnMut(&TcpEndpoint, &TcpEndpoint, u64),
    ) -> bool {
        let next = self
            .next_time()
            .unwrap_or(end_us)
            .min(*now_us + poll_interval_us)
            .min(end_us);
        *now_us = next.max(*now_us);
        self.deliver_due(client, server, *now_us);
        self.poll(client, server, *now_us);
        observer(client, server, *now_us);
        *now_us < end_us
    }
}

pub fn pair(
    seed: u64,
    loss_ppm: u32,
    duplicate_ppm: u32,
) -> (TcpEndpoint, TcpEndpoint, Network, ConnId) {
    let mut client = TcpEndpoint::new(seed, config(seed));
    let mut server = TcpEndpoint::new(seed ^ 0x55aa, config(seed));
    server.listen(SERVER_IP, SERVER_PORT).unwrap();
    let (cid, events) = client
        .connect_from(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, 0)
        .unwrap();
    let mut network = Network::new(seed, loss_ppm, duplicate_ppm);
    network.schedule_events(events, true, 0);
    (client, server, network, cid)
}

pub fn handshake(
    client: &mut TcpEndpoint,
    server: &mut TcpEndpoint,
    network: &mut Network,
    now: &mut u64,
) -> Option<(ConnId, ConnId)> {
    let end = 30_000_000u64;
    while *now < end {
        network.pump(client, server, now, 50_000, end, |_, _, _| {});
        let Some(client_id) = client.ids().next() else {
            continue;
        };
        let Some(server_id) = server.ids().next() else {
            continue;
        };
        if client
            .snapshot(client_id)
            .is_some_and(|s| s.state == stack_tcp::TcpState::Established)
            && server
                .snapshot(server_id)
                .is_some_and(|s| s.state == stack_tcp::TcpState::Established)
        {
            return Some((client_id, server_id));
        }
    }
    None
}
