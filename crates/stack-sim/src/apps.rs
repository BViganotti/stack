//! Built-in host applications: DHCP client/server, DNS resolver/server and the
//! TCP file transfer demo. These are real state machines over the host's socket
//! facade and emit the same frames a user-facing socket would.

use crate::error::{SimError, SimResult};
use crate::host::{Host, HostOutput};
use crate::trace::TraceKind;
use stack_app::dhcp::{
    DhcpClient, DhcpClientEvent, DhcpClientState, DhcpConfig, DhcpMessage, DhcpServer,
};
use stack_app::dns::{DnsAnswer, DnsResolver, DnsServer, DnsType, QueryStart, ResolverEvent};
use stack_app::socket::{SocketEvent, SocketId};
use stack_app::transfer::{
    fnv1a32, FileCatalog, TransferClient, TransferServer, TransferState, MAX_NAME,
};
use stack_ip::ipv4::Ipv4Addr;
use stack_tcp::endpoint::EndpointEvent;
use std::collections::BTreeMap;
use std::fmt;

/// Filename used by the demo client.
pub const DEMO_FILE: &str = "payload.bin";

/// Client application phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPhase {
    /// Initial state before DHCP.
    Booting,
    /// DHCP discovery/request in progress.
    Dhcp,
    /// Resolving the file server name.
    Dns,
    /// TCP connection in progress.
    Connecting,
    /// Request sent, receiving the file.
    Receiving,
    /// File verified and connection closing.
    Closing,
    /// Complete.
    Done,
    /// Failed with an error.
    Failed,
}

impl ClientPhase {
    /// Stable lowercase label for JSON.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Booting => "booting",
            Self::Dhcp => "dhcp",
            Self::Dns => "dns",
            Self::Connecting => "connecting",
            Self::Receiving => "receiving",
            Self::Closing => "closing",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

/// Verified client transfer result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferResult {
    /// Bytes received and verified.
    pub bytes: usize,
    /// FNV-1a checksum of the file.
    pub checksum: u32,
    /// Completion time.
    pub completed_us: u64,
    /// Transfer duration from request to verification.
    pub duration_us: u64,
}

/// A DHCP lease reported to the Studio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSnapshot {
    /// Client MAC in colon form.
    pub mac: String,
    /// Assigned address.
    pub ip: Ipv4Addr,
    /// Expiry time in microseconds.
    pub expires_us: u64,
}

/// Client app diagnostics for the Studio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientStatus {
    /// Phase name.
    pub phase: ClientPhase,
    /// DHCP state name.
    pub dhcp_state: &'static str,
    /// Lease address.
    pub lease_ip: Option<Ipv4Addr>,
    /// Resolved server address.
    pub target_ip: Option<Ipv4Addr>,
    /// Transfer state name.
    pub transfer_state: &'static str,
    /// Verified result.
    pub result: Option<TransferResult>,
    /// Failure text.
    pub error: Option<String>,
}

pub struct ClientApp {
    dhcp: DhcpClient,
    dhcp_socket: SocketId,
    phase: ClientPhase,
    lease: Option<stack_app::dhcp::LeaseConfig>,
    dns: DnsResolver,
    dns_socket: Option<SocketId>,
    dns_target: Option<Ipv4Addr>,
    tcp: Option<SocketId>,
    transfer: TransferClient,
    result: Option<TransferResult>,
    error: Option<String>,
    request_sent_us: Option<u64>,
    started_us: u64,
}

impl fmt::Debug for ClientApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientApp")
            .field("phase", &self.phase)
            .field("lease", &self.lease)
            .field("target", &self.dns_target)
            .field("error", &self.error)
            .finish()
    }
}

struct ServerConn {
    request: Vec<u8>,
    response: Vec<u8>,
    sent: usize,
    responded: bool,
    close_after: bool,
}

pub struct ServerApp {
    dns: DnsServer,
    dns_socket: SocketId,
    transfer: TransferServer,
    listener: SocketId,
    server_ip: Ipv4Addr,
    conns: BTreeMap<SocketId, ServerConn>,
    server_queries: u64,
}

impl fmt::Debug for ServerApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerApp")
            .field("server_ip", &self.server_ip)
            .field("connections", &self.conns.len())
            .field("queries", &self.server_queries)
            .finish()
    }
}

pub struct RouterApp {
    dhcp: DhcpServer,
    dhcp_socket: SocketId,
    server_ip: Ipv4Addr,
}

impl fmt::Debug for RouterApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterApp")
            .field("server_ip", &self.server_ip)
            .field("leases", &self.dhcp.len())
            .finish()
    }
}

/// Installed host applications.
#[derive(Debug, Default)]
pub enum HostApps {
    /// No application layer.
    #[default]
    None,
    /// DHCP + DNS client + TCP transfer client.
    Client(ClientApp),
    /// DNS server + TCP transfer server.
    Server(ServerApp),
    /// DHCP server on a router.
    Router(RouterApp),
}

impl HostApps {
    /// True when a client app is installed.
    pub fn is_client(&self) -> bool {
        matches!(self, Self::Client(_))
    }

    /// Client status, if any.
    pub fn client_status(&self) -> Option<ClientStatus> {
        match self {
            Self::Client(app) => Some(ClientStatus {
                phase: app.phase,
                dhcp_state: match app.dhcp.state() {
                    DhcpClientState::Init => "init",
                    DhcpClientState::Selecting => "selecting",
                    DhcpClientState::Requesting => "requesting",
                    DhcpClientState::Bound => "bound",
                    DhcpClientState::Released => "released",
                },
                lease_ip: app.lease.map(|l| l.ip),
                target_ip: app.dns_target,
                transfer_state: match app.transfer.state() {
                    TransferState::Idle => "idle",
                    TransferState::Receiving => "receiving",
                    TransferState::Done => "done",
                    TransferState::Failed => "failed",
                },
                result: app.result.clone(),
                error: app.error.clone(),
            }),
            _ => None,
        }
    }

    /// DHCP lease count when this host runs a DHCP server.
    pub fn dhcp_leases(&self) -> Option<usize> {
        match self {
            Self::Router(app) => Some(app.dhcp.len()),
            _ => None,
        }
    }

    /// DHCP lease rows when this host runs a DHCP server.
    pub fn dhcp_lease_list(&self) -> Vec<LeaseSnapshot> {
        match self {
            Self::Router(app) => app
                .dhcp
                .leases()
                .map(|lease| LeaseSnapshot {
                    mac: lease.mac.to_string(),
                    ip: lease.ip,
                    expires_us: lease.expires_us,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Server DNS query count.
    pub fn dns_answers(&self) -> u64 {
        match self {
            Self::Server(app) => app.server_queries,
            _ => 0,
        }
    }
}

impl Host {
    /// Installs the demo client app and sends the first DHCP DISCOVER.
    pub fn install_client(&mut self, now_us: u64) -> SimResult<HostOutput> {
        if self.interfaces.is_empty() {
            return Err(SimError::InvalidArgument);
        }
        let mac = stack_app::dhcp::ClientMac(self.interfaces[0].mac.0);
        let dhcp_socket = self.sockets.udp_open(Ipv4Addr::UNSPECIFIED, 68)?;
        let mut dhcp = DhcpClient::new(mac, u64::from(self.id.0));
        let discover = dhcp.start(now_us);
        let wire = discover.encode()?;
        let mut app = ClientApp {
            dhcp,
            dhcp_socket,
            phase: ClientPhase::Dhcp,
            lease: None,
            dns: DnsResolver::new((self.id.0 as u16).wrapping_mul(37)),
            dns_socket: None,
            dns_target: None,
            tcp: None,
            transfer: TransferClient::new(),
            result: None,
            error: None,
            request_sent_us: None,
            started_us: now_us,
        };
        let mut out = self.send_udp_raw(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            68,
            67,
            &wire,
            now_us,
        )?;
        out.trace(
            TraceKind::Dhcp,
            format!("DHCP DISCOVER xid={:08x}", discover.xid),
        );
        app.phase = ClientPhase::Dhcp;
        self.apps = HostApps::Client(app);
        Ok(out)
    }

    /// Installs a DHCP server on this host.
    pub fn install_dhcp_server(
        &mut self,
        config: DhcpConfig,
        now_us: u64,
    ) -> SimResult<HostOutput> {
        let socket = self.sockets.udp_open(Ipv4Addr::UNSPECIFIED, 67)?;
        let server = DhcpServer::new(config.clone());
        let mut out = HostOutput::default();
        out.trace(
            TraceKind::Dhcp,
            format!(
                "DHCP server {} pool {}..{}",
                config.server_ip, config.pool_start, config.pool_end
            ),
        );
        let _ = now_us;
        self.apps = HostApps::Router(RouterApp {
            dhcp: server,
            dhcp_socket: socket,
            server_ip: config.server_ip,
        });
        Ok(out)
    }

    /// Installs DNS and file-transfer services.
    pub fn install_server(
        &mut self,
        zone: stack_app::dns::DnsZone,
        catalog: FileCatalog,
        now_us: u64,
    ) -> SimResult<HostOutput> {
        let Some(server_ip) = self.addresses().next() else {
            return Err(SimError::InvalidArgument);
        };
        let dns_socket = self.sockets.udp_open(server_ip, 53)?;
        let listener = self.sockets.tcp_listen(server_ip, 80)?;
        let mut out = HostOutput::default();
        out.trace(
            TraceKind::App,
            format!("serving DNS :53 and file transfer :80 on {server_ip}"),
        );
        let _ = now_us;
        self.apps = HostApps::Server(ServerApp {
            dns: DnsServer::new(zone),
            dns_socket,
            transfer: TransferServer::new(catalog),
            listener,
            server_ip,
            conns: BTreeMap::new(),
            server_queries: 0,
        });
        Ok(out)
    }

    /// Runs installed application logic against current socket events.
    pub(crate) fn run_apps(&mut self, now_us: u64, out: &mut HostOutput) {
        if matches!(self.apps, HostApps::None) {
            return;
        }
        let mut apps = std::mem::take(&mut self.apps);
        let events = std::mem::take(&mut out.socket_events);
        match &mut apps {
            HostApps::None => {}
            HostApps::Client(app) => self.client_events(app, &events, now_us, out),
            HostApps::Server(app) => self.server_events(app, &events, now_us, out),
            HostApps::Router(app) => self.router_events(app, &events, now_us, out),
        }
        out.socket_events = events;
        self.apps = apps;
    }

    fn client_events(
        &mut self,
        app: &mut ClientApp,
        events: &[SocketEvent],
        now_us: u64,
        out: &mut HostOutput,
    ) {
        for event in events {
            match event {
                SocketEvent::Udp { socket, datagram, .. } if *socket == app.dhcp_socket => {
                    let Ok(message) = DhcpMessage::parse(&datagram.payload) else {
                        continue;
                    };
                    match app.dhcp.on_message(&message, now_us) {
                        DhcpClientEvent::Send(request) => {
                            if let Ok(wire) = request.encode() {
                                let extra = self.send_udp_raw(
                                    Ipv4Addr::UNSPECIFIED,
                                    Ipv4Addr::BROADCAST,
                                    68,
                                    67,
                                    &wire,
                                    now_us,
                                );
                                match extra {
                                    Ok(extra) => merge_out(out, extra),
                                    Err(err) => {
                                        out.trace(TraceKind::Dhcp, format!("request send failed: {err}"))
                                    }
                                }
                                out.trace(TraceKind::Dhcp, request.summary());
                            }
                        }
                        DhcpClientEvent::Bound(lease) => {
                            app.lease = Some(lease);
                            let prefix = mask_prefix(lease.subnet_mask).unwrap_or(24);
                            let extra = self.configure_ipv4(
                                0,
                                lease.ip,
                                prefix,
                                if lease.router.is_unspecified() {
                                    None
                                } else {
                                    Some(lease.router)
                                },
                            );
                            if let Ok(extra) = extra {
                                merge_out(out, extra);
                            }
                            let _ = self.sockets.udp_close(app.dhcp_socket);
                            out.trace(TraceKind::Dhcp, format!("DHCP bound {}", lease.ip));
                            app.phase = ClientPhase::Dns;
                            if let Ok(sock) = self.sockets.udp_open(lease.ip, 0) {
                                app.dns_socket = Some(sock);
                                self.start_dns(app, now_us, out);
                            } else {
                                self.fail_client(app, "cannot bind DNS socket", out);
                            }
                        }
                        DhcpClientEvent::Nak => {
                            self.fail_client(app, "DHCP request refused", out);
                        }
                        DhcpClientEvent::Expired => {
                            self.fail_client(app, "DHCP lease expired", out);
                        }
                        DhcpClientEvent::Ignored => {}
                    }
                }
                SocketEvent::Udp { socket, datagram, .. } if Some(*socket) == app.dns_socket => {
                    match app.dns.on_response(&datagram.payload, now_us) {
                        Ok(answer) => {
                            out.trace(TraceKind::Dns, format!("{} answers", answer.records.len()));
                            if let Some(ip) = answer.first_a() {
                                app.dns_target = Some(ip);
                                self.start_transfer(app, ip, now_us, out);
                            } else {
                                self.fail_client(app, "DNS answer has no A record", out);
                            }
                        }
                        Err(err) => {
                            out.trace(TraceKind::Dns, format!("response rejected: {err}"));
                        }
                    }
                }
                SocketEvent::Tcp { socket, event } if Some(*socket) == app.tcp => {
                    match event {
                        EndpointEvent::Established { .. } => {
                            app.phase = ClientPhase::Receiving;
                            app.request_sent_us = Some(now_us);
                            match app.transfer.request(DEMO_FILE) {
                                Ok(request) => {
                                    let extra = self.tcp_send(*socket, &request, now_us);
                                    if let Ok((accepted, extra)) = extra {
                                        merge_out(out, extra);
                                        out.trace(
                                            TraceKind::Transfer,
                                            format!(
                                                "GET {DEMO_FILE} ({accepted} byte request)"
                                            ),
                                        );
                                    } else if let Err(err) = extra {
                                        self.fail_client(
                                            app,
                                            &format!("request send failed: {err}"),
                                            out,
                                        );
                                    }
                                }
                                Err(err) => self.fail_client(
                                    app,
                                    &format!("request encode failed: {err}"),
                                    out,
                                ),
                            }
                        }
                        EndpointEvent::Data { bytes, .. } => {
                            let state = app.transfer.state();
                            if state == TransferState::Receiving && !bytes.is_empty() {
                                let _ = app.transfer.on_bytes(bytes);
                                if app.transfer.state() == TransferState::Done {
                                    let file = app.transfer.file().unwrap_or(&[]);
                                    let result = TransferResult {
                                        bytes: file.len(),
                                        checksum: fnv1a32(file),
                                        completed_us: now_us,
                                        duration_us: now_us
                                            .saturating_sub(app.request_sent_us.unwrap_or(now_us)),
                                    };
                                    out.trace(
                                        TraceKind::Transfer,
                                        format!(
                                            "verified {} bytes fnv={:08x}",
                                            result.bytes, result.checksum
                                        ),
                                    );
                                    app.result = Some(result);
                                    app.phase = ClientPhase::Closing;
                                    match self.tcp_close(*socket, now_us) {
                                        Ok(extra) => merge_out(out, extra),
                                        Err(err) => out.trace(
                                            TraceKind::Drop,
                                            format!("close failed: {err}"),
                                        ),
                                    }
                                }
                            }
                        }
                        EndpointEvent::PeerClosed { .. } => {
                            if app.transfer.state() == TransferState::Done
                                || app.phase == ClientPhase::Closing
                            {
                                app.phase = ClientPhase::Closing;
                                match self.tcp_close(*socket, now_us) {
                                    Ok(extra) => merge_out(out, extra),
                                    Err(err) => out.trace(
                                        TraceKind::Drop,
                                        format!("close failed: {err}"),
                                    ),
                                }
                            } else if app.transfer.state() != TransferState::Failed {
                                self.fail_client(app, "server closed before file completed", out);
                            }
                        }
                        EndpointEvent::Closed { .. } => {
                            if app.result.is_some() {
                                app.phase = ClientPhase::Done;
                                out.trace(
                                    TraceKind::App,
                                    format!("transfer complete in {} us", now_us.saturating_sub(app.started_us)),
                                );
                            } else {
                                self.fail_client(app, "connection closed without verified file", out);
                            }
                        }
                        EndpointEvent::Reset { .. } => {
                            self.fail_client(app, "connection reset", out);
                        }
                        EndpointEvent::Error { error, .. } => {
                            self.fail_client(app, &format!("TCP error: {error}"), out);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    fn start_dns(&mut self, app: &mut ClientApp, now_us: u64, out: &mut HostOutput) {
        let Some(lease) = app.lease else {
            self.fail_client(app, "no lease before DNS", out);
            return;
        };
        match app.dns.query(DEMO_FILE_DNS, DnsType::A, now_us) {
            Ok(QueryStart::Sent { wire, .. }) => {
                if let Some(socket) = app.dns_socket {
                    match self.send_udp(socket, lease.dns, 53, &wire, now_us) {
                        Ok(extra) => {
                            merge_out(out, extra);
                            out.trace(
                                TraceKind::Dns,
                                format!("query {DEMO_FILE_DNS} A to {}", lease.dns),
                            );
                        }
                        Err(err) => {
                            self.fail_client(app, &format!("DNS send failed: {err}"), out);
                        }
                    }
                }
            }
            Ok(QueryStart::Cached(answer)) => {
                self.on_dns_answer(app, answer, now_us, out);
            }
            Err(err) => {
                self.fail_client(app, &format!("DNS query failed: {err}"), out);
            }
        }
    }

    fn on_dns_answer(
        &mut self,
        app: &mut ClientApp,
        answer: DnsAnswer,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        if let Some(ip) = answer.first_a() {
            app.dns_target = Some(ip);
            self.start_transfer(app, ip, now_us, out);
        } else {
            self.fail_client(app, "DNS answer has no A record", out);
        }
    }

    fn start_transfer(
        &mut self,
        app: &mut ClientApp,
        target: Ipv4Addr,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let Some(lease) = app.lease else {
            self.fail_client(app, "no lease before connect", out);
            return;
        };
        app.phase = ClientPhase::Connecting;
        match self.tcp_connect(lease.ip, target, 80, now_us) {
            Ok((socket, extra)) => {
                app.tcp = Some(socket);
                merge_out(out, extra);
                out.trace(TraceKind::Tcp, format!("connect {}:80", target));
            }
            Err(err) => self.fail_client(app, &format!("TCP connect failed: {err}"), out),
        }
    }

    fn fail_client(&mut self, app: &mut ClientApp, message: &str, out: &mut HostOutput) {
        if app.phase != ClientPhase::Failed {
            app.phase = ClientPhase::Failed;
            app.error = Some(message.to_string());
            out.trace(TraceKind::App, format!("client failed: {message}"));
        }
    }

    fn server_events(
        &mut self,
        app: &mut ServerApp,
        events: &[SocketEvent],
        now_us: u64,
        out: &mut HostOutput,
    ) {
        for event in events {
            match event {
                SocketEvent::Udp {
                    socket,
                    src_ip,
                    datagram,
                } if *socket == app.dns_socket => {
                    match app.dns.handle(&datagram.payload, now_us) {
                        Ok(response) => {
                            app.server_queries = app.server_queries.saturating_add(1);
                            match self.send_udp(
                                *socket,
                                *src_ip,
                                datagram.src_port,
                                &response,
                                now_us,
                            ) {
                                Ok(extra) => {
                                    merge_out(out, extra);
                                    out.trace(
                                        TraceKind::Dns,
                                        format!(
                                            "reply {} bytes to {}:{}",
                                            response.len(),
                                            src_ip,
                                            datagram.src_port
                                        ),
                                    );
                                }
                                Err(err) => {
                                    out.trace(
                                        TraceKind::Dns,
                                        format!("DNS reply failed: {err}"),
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            out.trace(TraceKind::Dns, format!("bad query: {err}"));
                        }
                    }
                }
                SocketEvent::Tcp { socket, event } => match event {
                    EndpointEvent::Established { .. } => {
                        app.conns.entry(*socket).or_insert(ServerConn {
                            request: Vec::new(),
                            response: Vec::new(),
                            sent: 0,
                            responded: false,
                            close_after: false,
                        });
                        let _ = self.sockets.tcp_accept(app.listener);
                        out.trace(TraceKind::Tcp, "incoming transfer connection".to_string());
                    }
                    EndpointEvent::Data { bytes, .. } => {
                        if let Some(conn) = app.conns.get_mut(socket) {
                            if conn.responded || conn.request.len() + bytes.len() > 512 {
                                conn.close_after = true;
                            } else {
                                conn.request.extend_from_slice(bytes);
                                if let Some(request_len) = request_complete(&conn.request) {
                                    conn.response = app.transfer.handle(&conn.request[..request_len]);
                                    conn.responded = true;
                                    out.trace(
                                        TraceKind::Transfer,
                                        format!("serving {} bytes", conn.response.len()),
                                    );
                                }
                            }
                        }
                        self.pump_server_conn(app, *socket, now_us, out);
                    }
                    EndpointEvent::PeerClosed { .. } => {
                        if let Some(conn) = app.conns.get_mut(socket) {
                            conn.close_after = true;
                        }
                        self.pump_server_conn(app, *socket, now_us, out);
                    }
                    EndpointEvent::Closed { .. } => {
                        app.conns.remove(socket);
                    }
                    EndpointEvent::Reset { .. } | EndpointEvent::Error { .. } => {
                        app.conns.remove(socket);
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        let ids: Vec<SocketId> = app.conns.keys().copied().collect();
        for socket in ids {
            self.pump_server_conn(app, socket, now_us, out);
        }
    }

    fn pump_server_conn(
        &mut self,
        app: &mut ServerApp,
        socket: SocketId,
        now_us: u64,
        out: &mut HostOutput,
    ) {
        let Some(conn) = app.conns.get(&socket) else {
            return;
        };
        if conn.responded && conn.sent < conn.response.len() {
            let remaining = conn.response[conn.sent..].to_vec();
            match self.tcp_send(socket, &remaining, now_us) {
                Ok((accepted, extra)) => {
                    merge_out(out, extra);
                    if let Some(conn) = app.conns.get_mut(&socket) {
                        conn.sent += accepted;
                    }
                }
                Err(err) => {
                    out.trace(TraceKind::Drop, format!("server send failed: {err}"));
                    return;
                }
            }
        }
        let should_close = app.conns.get(&socket).is_some_and(|conn| {
            conn.responded && conn.sent >= conn.response.len() && !conn.close_after
        });
        if should_close {
            if let Ok(extra) = self.tcp_close(socket, now_us) {
                merge_out(out, extra);
            }
            if let Some(conn) = app.conns.get_mut(&socket) {
                conn.close_after = true;
            }
        }
    }

    fn router_events(
        &mut self,
        app: &mut RouterApp,
        events: &[SocketEvent],
        now_us: u64,
        out: &mut HostOutput,
    ) {
        for event in events {
            if let SocketEvent::Udp { socket, datagram, .. } = event {
                if *socket != app.dhcp_socket {
                    continue;
                }
                let Ok(request) = DhcpMessage::parse(&datagram.payload) else {
                    continue;
                };
                if let Some(reply) = app.dhcp.handle(&request, now_us) {
                    if let Ok(wire) = reply.encode() {
                        let extra = self.send_udp_raw(
                            app.server_ip,
                            Ipv4Addr::BROADCAST,
                            67,
                            68,
                            &wire,
                            now_us,
                        );
                        match extra {
                            Ok(extra) => {
                                merge_out(out, extra);
                                out.trace(TraceKind::Dhcp, reply.summary());
                            }
                            Err(err) => {
                                out.trace(TraceKind::Dhcp, format!("reply failed: {err}"));
                            }
                        }
                    }
                }
            }
        }
    }

    /// Ticks app timers (DHCP retries, DNS retries, server response pumping).
    pub(crate) fn tick_apps(&mut self, now_us: u64, out: &mut HostOutput) {
        if matches!(self.apps, HostApps::None) {
            return;
        }
        let mut apps = std::mem::take(&mut self.apps);
        match &mut apps {
            HostApps::Client(app) => {
                match app.phase {
                    ClientPhase::Dhcp => match app.dhcp.poll(now_us) {
                        DhcpClientEvent::Send(message) => {
                            if let Ok(wire) = message.encode() {
                                if let Ok(extra) = self.send_udp_raw(
                                    Ipv4Addr::UNSPECIFIED,
                                    Ipv4Addr::BROADCAST,
                                    68,
                                    67,
                                    &wire,
                                    now_us,
                                ) {
                                    merge_out(out, extra);
                                }
                            }
                        }
                        DhcpClientEvent::Expired => {
                            self.fail_client(app, "DHCP lease expired", out)
                        }
                        DhcpClientEvent::Nak => self.fail_client(app, "DHCP refused", out),
                        _ => {}
                    },
                    ClientPhase::Dns => {
                        for event in app.dns.poll(now_us) {
                            match event {
                                ResolverEvent::Send { wire, .. } => {
                                    if let (Some(socket), Some(lease)) =
                                        (app.dns_socket, app.lease)
                                    {
                                        if let Ok(extra) =
                                            self.send_udp(socket, lease.dns, 53, &wire, now_us)
                                        {
                                            merge_out(out, extra);
                                        }
                                    }
                                }
                                ResolverEvent::Timeout { .. } => {
                                    self.fail_client(app, "DNS resolver timed out", out)
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            HostApps::Server(app) => {
                let ids: Vec<SocketId> = app.conns.keys().copied().collect();
                for socket in ids {
                    self.pump_server_conn(app, socket, now_us, out);
                }
                // Expire DHCP leases is a no-op for DNS/file servers.
            }
            HostApps::Router(app) => {
                app.dhcp.expire(now_us);
            }
            HostApps::None => {}
        }
        self.apps = apps;
    }

    /// Installed app state.
    pub fn apps(&self) -> &HostApps {
        &self.apps
    }
}

/// DNS name of the demo file server.
pub const DEMO_FILE_DNS: &str = "files.stack.local";

fn merge_out(out: &mut HostOutput, extra: HostOutput) {
    out.frames.extend(extra.frames);
    out.traces.extend(extra.traces);
    // Socket events from nested operations are already materialized as frames;
    // retaining them would cause the app layer to reprocess its own output.
}

fn mask_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_u32();
    let prefix = bits.count_ones() as u8;
    // Must be contiguous ones followed by zeros.
    if bits == stack_ip::ipv4::prefix_mask(prefix) {
        Some(prefix)
    } else {
        None
    }
}

fn request_complete(buffer: &[u8]) -> Option<usize> {
    if buffer.len() < 7 {
        return None;
    }
    let name_len = usize::from(u16::from_be_bytes([buffer[5], buffer[6]]));
    if name_len == 0 || name_len > MAX_NAME {
        return None;
    }
    let total = 7 + name_len;
    if buffer.len() >= total {
        Some(total)
    } else {
        None
    }
}

