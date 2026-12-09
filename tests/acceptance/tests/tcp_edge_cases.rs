//! TCP edge behaviour beyond the happy path: SYN retransmission, invalid
//! acknowledgements, challenge ACKs, zero-window blocking and resets.

mod common;

use common::{handshake, pair};
use stack_tcp::endpoint::{EndpointConfig, EndpointEvent, TcpEndpoint};
use stack_tcp::segment::{TcpFlags, TcpSegment};
use stack_tcp::TcpState;

fn sends(events: &[EndpointEvent]) -> Vec<TcpSegment> {
    events
        .iter()
        .filter_map(|event| match event {
            EndpointEvent::Send { send, .. } => Some(send.segment.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn unacknowledged_syn_retransmits_with_backoff() {
    let mut client = TcpEndpoint::new(1, EndpointConfig::default());
    let (id, events) = client
        .connect_from(
            common::CLIENT_IP,
            common::CLIENT_PORT,
            common::SERVER_IP,
            common::SERVER_PORT,
            0,
        )
        .unwrap();
    let first = sends(&events).pop().unwrap();
    assert!(first.flags.contains(TcpFlags::SYN));
    let mut retransmissions = 0;
    let mut now = 0;
    for _ in 0..20 {
        now += 1_000_000;
        let events = client.poll(now);
        for segment in sends(&events) {
            assert_eq!(segment.seq, first.seq);
            assert!(segment.flags.contains(TcpFlags::SYN));
            retransmissions += 1;
        }
        if client
            .snapshot(id)
            .is_some_and(|s| s.state == TcpState::Closed)
        {
            break;
        }
    }
    assert!(retransmissions >= 1, "SYN should be retried");
    let snapshot = client.snapshot(id).unwrap();
    assert!(snapshot.timeouts >= 1);
    assert!(snapshot.retransmissions >= 1);
}

#[test]
fn established_connection_challenges_bad_ack_and_syn() {
    let (mut client, mut server, mut network, _) = pair(55, 0, 0);
    let mut now = 0;
    let (client_id, server_id) =
        handshake(&mut client, &mut server, &mut network, &mut now).unwrap();
    let client_snap = client.snapshot(client_id).unwrap();
    let server_snap = server.snapshot(server_id).unwrap();
    let bad_ack = TcpSegment::new(
        common::SERVER_PORT,
        common::CLIENT_PORT,
        server_snap.snd_nxt,
        client_snap.snd_nxt.wrapping_add(10_000),
        TcpFlags::ACK,
        4096,
    );
    let events = client.input(common::CLIENT_IP, common::SERVER_IP, &bad_ack, now);
    let replies = sends(&events);
    assert_eq!(
        client.snapshot(client_id).unwrap().state,
        TcpState::Established
    );
    assert!(!replies.is_empty(), "invalid ACK must be challenged");
    assert!(replies[0].flags.contains(TcpFlags::ACK));

    let syn = TcpSegment::new(
        common::SERVER_PORT,
        common::CLIENT_PORT,
        server_snap.snd_nxt,
        0,
        TcpFlags::SYN,
        4096,
    );
    let events = client.input(common::CLIENT_IP, common::SERVER_IP, &syn, now + 1);
    let replies = sends(&events);
    assert!(!replies.is_empty(), "stray SYN must be challenged");
    assert!(replies[0].flags.contains(TcpFlags::ACK));
    assert!(!replies[0].flags.contains(TcpFlags::SYN));
}

#[test]
fn zero_peer_window_blocks_data_until_update() {
    let (mut client, mut server, mut network, _) = pair(77, 0, 0);
    let mut now = 0;
    let (client_id, server_id) =
        handshake(&mut client, &mut server, &mut network, &mut now).unwrap();
    let client_snap = client.snapshot(client_id).unwrap();
    let server_snap = server.snapshot(server_id).unwrap();
    let close_window = TcpSegment::new(
        common::SERVER_PORT,
        common::CLIENT_PORT,
        server_snap.snd_nxt,
        client_snap.snd_nxt,
        TcpFlags::ACK,
        0,
    );
    let _ = client.input(common::CLIENT_IP, common::SERVER_IP, &close_window, now);
    now += 1_000;
    let (accepted, events) = client
        .send(client_id, b"blocked by zero window", now)
        .unwrap();
    assert_eq!(accepted, 22);
    assert!(
        sends(&events).is_empty(),
        "zero window must block transmission"
    );
    assert!(client.snapshot(client_id).unwrap().queued_send >= 22);

    let open_window = TcpSegment::new(
        common::SERVER_PORT,
        common::CLIENT_PORT,
        server_snap.snd_nxt,
        client.snapshot(client_id).unwrap().snd_nxt,
        TcpFlags::ACK,
        8192,
    );
    let events = client.input(
        common::CLIENT_IP,
        common::SERVER_IP,
        &open_window,
        now + 1_000,
    );
    let data = sends(&events);
    assert!(!data.is_empty(), "window update should release queued data");
    assert!(data.iter().any(|segment| !segment.payload.is_empty()));
}

#[test]
fn reset_tears_down_only_the_matching_connection() {
    let (mut client, mut server, mut network, _) = pair(99, 0, 0);
    let mut now = 0;
    let (client_id, server_id) =
        handshake(&mut client, &mut server, &mut network, &mut now).unwrap();
    let rst = TcpSegment::new(
        common::CLIENT_PORT,
        common::SERVER_PORT,
        0,
        0,
        TcpFlags::RST,
        0,
    );
    let events = server.input(common::SERVER_IP, common::CLIENT_IP, &rst, now);
    assert!(events
        .iter()
        .any(|event| matches!(event, EndpointEvent::Reset { .. })));
    assert_eq!(server.snapshot(server_id).unwrap().state, TcpState::Closed);
    assert_eq!(
        client.snapshot(client_id).unwrap().state,
        TcpState::Established
    );
}
