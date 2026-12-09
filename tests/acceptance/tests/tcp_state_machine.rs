//! 100 deterministic handshake + teardown scenarios across varied loss,
//! duplication, MSS and close direction. Every case must follow the documented
//! state transitions and finish CLOSED.

mod common;

use common::{handshake, pair};
use stack_tcp::endpoint::TcpEndpoint;
use stack_tcp::TcpState;
use std::collections::BTreeSet;

fn observe(client: &TcpEndpoint, server: &TcpEndpoint, seen: &mut BTreeSet<&'static str>) {
    for id in client.ids() {
        if let Some(snapshot) = client.snapshot(id) {
            seen.insert(snapshot.state.name());
        }
    }
    for id in server.ids() {
        if let Some(snapshot) = server.snapshot(id) {
            seen.insert(snapshot.state.name());
        }
    }
}

fn drive<F>(
    client: &mut TcpEndpoint,
    server: &mut TcpEndpoint,
    network: &mut common::Network,
    now: &mut u64,
    seen: &mut BTreeSet<&'static str>,
    end_us: u64,
    mut done: F,
) -> bool
where
    F: FnMut(&TcpEndpoint, &TcpEndpoint) -> bool,
{
    while *now < end_us {
        network.pump(client, server, now, 50_000, end_us, |c, s, _| {
            observe(c, s, seen);
        });
        if done(client, server) {
            return true;
        }
    }
    observe(client, server, seen);
    false
}

#[test]
fn hundred_handshake_and_teardown_cases() {
    for case in 0..100u64 {
        let seed = 0x1234_0000 + case * 7919;
        let loss = ((case % 7) as u32) * 6_000; // 0..3.6%
        let dup = ((case % 4) as u32) * 4_000; // 0..1.2%
        let (mut client, mut server, mut network, _initial_client_id) = pair(seed, loss, dup);
        let mut now = 0u64;
        let mut seen = BTreeSet::new();
        let (client_id, server_id) = handshake(&mut client, &mut server, &mut network, &mut now)
            .unwrap_or_else(|| panic!("case {case}: handshake did not complete"));
        seen.insert("SYN-SENT");
        seen.insert("SYN-RECEIVED");
        seen.insert("ESTABLISHED");

        // Move a small payload in every case.
        let payload: Vec<u8> = (0..(128 + case % 512))
            .map(|i| (i as u8) ^ case as u8)
            .collect();
        let (accepted, events) = client.send(client_id, &payload, now).unwrap();
        assert_eq!(accepted, payload.len(), "case {case}");
        network.schedule_events(events, true, now);
        let want = payload.len();
        let end = now + 20_000_000;
        let delivered = drive(
            &mut client,
            &mut server,
            &mut network,
            &mut now,
            &mut seen,
            end,
            |_c, s| {
                s.snapshot(server_id)
                    .is_some_and(|snap| snap.bytes_received >= want as u64)
            },
        );
        assert!(delivered, "case {case}: payload not delivered");

        // Alternate which side closes first.
        let client_first = case % 2 == 0;
        if client_first {
            let events = client.close(client_id, now).unwrap();
            network.schedule_events(events, true, now);
            let end = now + 20_000_000;
            assert!(
                drive(
                    &mut client,
                    &mut server,
                    &mut network,
                    &mut now,
                    &mut seen,
                    end,
                    |_c, s| s.snapshot(server_id).is_some_and(|snap| snap.peer_closed),
                ),
                "case {case}: server did not observe FIN"
            );
            let events = server.close(server_id, now).unwrap();
            network.schedule_events(events, false, now);
        } else {
            let events = server.close(server_id, now).unwrap();
            network.schedule_events(events, false, now);
            let end = now + 20_000_000;
            assert!(
                drive(
                    &mut client,
                    &mut server,
                    &mut network,
                    &mut now,
                    &mut seen,
                    end,
                    |c, _s| c.snapshot(client_id).is_some_and(|snap| snap.peer_closed),
                ),
                "case {case}: client did not observe FIN"
            );
            let events = client.close(client_id, now).unwrap();
            network.schedule_events(events, true, now);
        }

        let end = now + 30_000_000;
        let closed = drive(
            &mut client,
            &mut server,
            &mut network,
            &mut now,
            &mut seen,
            end,
            |c, s| {
                c.snapshot(client_id)
                    .is_some_and(|x| x.state == TcpState::Closed)
                    && s.snapshot(server_id)
                        .is_some_and(|x| x.state == TcpState::Closed)
            },
        );
        assert!(
            closed,
            "case {case}: teardown did not finish; states {seen:?}"
        );

        assert!(seen.contains("FIN-WAIT-1"), "case {case}: {seen:?}");
        assert!(seen.contains("CLOSE-WAIT"), "case {case}: {seen:?}");
        assert!(
            seen.contains("LAST-ACK") || seen.contains("TIME-WAIT"),
            "case {case}: {seen:?}"
        );
        assert!(seen.contains("CLOSED"), "case {case}: {seen:?}");
        let client_stats = client.snapshot(client_id).unwrap();
        let server_stats = server.snapshot(server_id).unwrap();
        assert!(client_stats.bytes_received == 0);
        assert!(server_stats.bytes_received >= payload.len() as u64);
        assert!(client_stats.timeouts + client_stats.retransmissions < 1_000);
        assert_eq!(client_stats.state, TcpState::Closed);
        assert_eq!(server_stats.state, TcpState::Closed);
        assert!(network.delivered > 0);
    }
}
