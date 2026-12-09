//! 1,000 deterministic lossy/duplicating/reordering traces must preserve the
//! transferred bytes and protocol checksum exactly.

mod common;

use common::{handshake, pair};
use stack_app::transfer::{FileCatalog, TransferClient, TransferServer, TransferState};
use stack_tcp::endpoint::{ConnId, EndpointEvent, TcpEndpoint};
use stack_tcp::TcpState;

struct App {
    client_conn: Option<ConnId>,
    server_conn: Option<ConnId>,
    request_sent: bool,
    request: Vec<u8>,
    response: Option<Vec<u8>>,
    response_offset: usize,
    server_close_requested: bool,
    client_close_requested: bool,
    transfer: TransferClient,
    verified: Option<Vec<u8>>,
}

impl App {
    fn new() -> Self {
        Self {
            client_conn: None,
            server_conn: None,
            request_sent: false,
            request: Vec::new(),
            response: None,
            response_offset: 0,
            server_close_requested: false,
            client_close_requested: false,
            transfer: TransferClient::new(),
            verified: None,
        }
    }
}

fn schedule_sends(
    network: &mut common::Network,
    events: Vec<EndpointEvent>,
    to_server: bool,
    now: u64,
) -> Vec<EndpointEvent> {
    let mut rest = Vec::new();
    for event in events {
        if matches!(event, EndpointEvent::Send { .. }) {
            network.schedule_events(vec![event], to_server, now);
        } else {
            rest.push(event);
        }
    }
    rest
}

#[allow(clippy::too_many_arguments)]
fn handle_events(
    app: &mut App,
    server_side: bool,
    events: Vec<EndpointEvent>,
    client: &mut TcpEndpoint,
    server: &mut TcpEndpoint,
    network: &mut common::Network,
    transfer_server: &TransferServer,
    now: u64,
) {
    let rest = schedule_sends(network, events, !server_side, now);
    for event in rest {
        if server_side {
            match event {
                EndpointEvent::Established { conn } => {
                    app.server_conn = Some(conn);
                    let _ = server.accept();
                }
                EndpointEvent::Data { conn, bytes } => {
                    if app.response.is_none() {
                        app.request.extend_from_slice(&bytes);
                        if let Some(len) = request_len(&app.request) {
                            app.response = Some(transfer_server.handle(&app.request[..len]));
                        }
                    }
                    app.server_conn = Some(conn);
                }
                EndpointEvent::Closed { .. } | EndpointEvent::Reset { .. } => {}
                _ => {}
            }
        } else {
            match event {
                EndpointEvent::Established { conn } => {
                    app.client_conn = Some(conn);
                }
                EndpointEvent::Data { bytes, .. } => {
                    let _ = app.transfer.on_bytes(&bytes);
                    if app.transfer.state() == TransferState::Done {
                        app.verified = app.transfer.file().map(|f| f.to_vec());
                    }
                }
                EndpointEvent::PeerClosed { .. } => {
                    if app.transfer.state() == TransferState::Receiving {
                        let _ = app.transfer.on_bytes(&[]);
                    }
                }
                _ => {}
            }
        }
    }

    let Some(client_conn) = app.client_conn else {
        return;
    };
    if !app.request_sent {
        app.request = app.transfer.request("file.bin").unwrap_or_default();
        if app.request.is_empty() {
            return;
        }
        if let Ok((accepted, events)) = client.send(client_conn, &app.request, now) {
            if accepted == app.request.len() {
                app.request_sent = true;
                let _ = schedule_sends(network, events, true, now);
            }
        }
    }
    if app.verified.is_some() && !app.client_close_requested {
        app.client_close_requested = true;
        if let Ok(events) = client.close(client_conn, now) {
            let _ = schedule_sends(network, events, true, now);
        }
    }
    let Some(server_conn) = app.server_conn else {
        return;
    };
    if let Some(response) = &app.response {
        if app.response_offset < response.len() {
            let remaining = response[app.response_offset..].to_vec();
            if let Ok((accepted, events)) = server.send(server_conn, &remaining, now) {
                app.response_offset += accepted;
                let _ = schedule_sends(network, events, false, now);
            }
        } else if !app.server_close_requested {
            app.server_close_requested = true;
            if let Ok(events) = server.close(server_conn, now) {
                let _ = schedule_sends(network, events, false, now);
            }
        }
    }
}

fn request_len(buffer: &[u8]) -> Option<usize> {
    if buffer.len() < 7 {
        return None;
    }
    let name_len = usize::from(u16::from_be_bytes([buffer[5], buffer[6]]));
    if name_len == 0 || name_len > 255 {
        return None;
    }
    let total = 7 + name_len;
    if buffer.len() >= total {
        Some(total)
    } else {
        None
    }
}

fn run_case(seed: u64, loss: u32, dup: u32, size: usize) -> Result<(Vec<u8>, u64, u64), String> {
    let (mut client, mut server, mut network, _cid) = pair(seed, loss, dup);
    let mut now = 0u64;
    let (client_id, server_id) = handshake(&mut client, &mut server, &mut network, &mut now)
        .ok_or_else(|| format!("{seed}: handshake failed"))?;
    let mut app = App::new();
    app.client_conn = Some(client_id);
    app.server_conn = Some(server_id);
    let mut catalog = FileCatalog::new(2, 64 * 1024);
    catalog
        .add_generated("file.bin", size)
        .map_err(|e| format!("{seed}: catalog: {e}"))?;
    let expected = catalog.get("file.bin").unwrap().to_vec();
    let transfer_server = TransferServer::new(catalog);
    // Trigger the request immediately.
    let request = app
        .transfer
        .request("file.bin")
        .map_err(|e| format!("{seed}: request: {e}"))?;
    let (accepted, events) = client
        .send(client_id, &request, now)
        .map_err(|e| format!("{seed}: send request: {e}"))?;
    if accepted != request.len() {
        return Err(format!("{seed}: request buffer full"));
    }
    app.request_sent = true;
    schedule_sends(&mut network, events, true, now);
    let end = now + 60_000_000;
    while now < end {
        let next = network
            .next_time()
            .unwrap_or(now + 20_000)
            .min(now + 20_000)
            .min(end);
        now = next;
        let due = network.take_due(now);
        for flight in due {
            let events = if flight.to_server {
                server.input(common::SERVER_IP, common::CLIENT_IP, &flight.segment, now)
            } else {
                client.input(common::CLIENT_IP, common::SERVER_IP, &flight.segment, now)
            };
            handle_events(
                &mut app,
                flight.to_server,
                events,
                &mut client,
                &mut server,
                &mut network,
                &transfer_server,
                now,
            );
        }
        let client_events = client.poll(now);
        handle_events(
            &mut app,
            false,
            client_events,
            &mut client,
            &mut server,
            &mut network,
            &transfer_server,
            now,
        );
        let server_events = server.poll(now);
        handle_events(
            &mut app,
            true,
            server_events,
            &mut client,
            &mut server,
            &mut network,
            &transfer_server,
            now,
        );
        if let Some(file) = &app.verified {
            if file == &expected {
                // Let FINs drain briefly, but the bytes are already proven.
                let retransmissions = client
                    .snapshot(client_id)
                    .map_or(0, |snapshot| snapshot.retransmissions);
                return Ok((file.clone(), network.dropped, retransmissions));
            }
            return Err(format!(
                "{seed}: bytes differ ({} vs {})",
                file.len(),
                expected.len()
            ));
        }
        if app.transfer.state() == TransferState::Failed {
            return Err(format!(
                "{seed}: transfer failed: {:?}",
                app.transfer.error()
            ));
        }
        if client
            .snapshot(client_id)
            .is_some_and(|s| s.state == TcpState::Closed)
            && app.verified.is_none()
        {
            let cs = client.snapshot(client_id).unwrap();
            let ss = server.snapshot(server_id).unwrap();
            return Err(format!(
                "{seed}: closed without verified file; client={:?} retrans={} timeouts={} srtt={} rto={} server={:?} srv_retrans={} srv_timeouts={} req={} resp={:?} off={} transfer={:?}/{:?} net d/r = {}/{}",
                cs.state, cs.retransmissions, cs.timeouts, cs.srtt_us, cs.rto_us,
                ss.state, ss.retransmissions, ss.timeouts,
                app.request.len(), app.response.as_ref().map(Vec::len), app.response_offset,
                app.transfer.state(), app.transfer.error(), network.delivered, network.dropped
            ));
        }
    }
    Err(format!(
        "{seed}: timeout loss={loss} dup={dup} size={size} got={}",
        app.verified.as_ref().map_or(0, Vec::len)
    ))
}

#[test]
fn thousand_lossy_transfers_preserve_bytes() {
    let mut completed = 0u32;
    let mut total_dropped = 0u64;
    let mut total_retransmissions = 0u64;
    for case in 0..1000u64 {
        let seed = 0x5eed_0000 + case * 104_729;
        let loss = ((case % 9) as u32) * 5_000; // 0..4.0%
        let dup = ((case % 5) as u32) * 3_000; // 0..1.2%
        let size = 256 + ((case % 8) as usize) * 256;
        match run_case(seed, loss, dup, size) {
            Ok((file, dropped, retransmissions)) => {
                assert_eq!(file.len(), size);
                total_dropped += dropped;
                total_retransmissions += retransmissions;
                completed += 1;
            }
            Err(err) => panic!("trace {case}: {err}"),
        }
    }
    assert_eq!(completed, 1000);
    assert!(total_dropped > 0, "the traces must actually drop packets");
    assert!(
        total_retransmissions > 0,
        "lossy traces must actually trigger retransmission"
    );
}
