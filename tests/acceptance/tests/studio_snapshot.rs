//! Studio snapshot contract: the UI receives a complete, bounded, parseable
//! view derived from the same deterministic simulation.

use stack_studio::json;
use stack_studio::StudioState;
use stack_studio::Value;

fn run_to_complete(state: &mut StudioState) {
    state.set_playing(true);
    for _ in 0..2_000 {
        state.tick(100);
        if state.simulation().is_terminal() {
            break;
        }
    }
    assert!(state.simulation().is_terminal());
}

#[test]
fn ready_snapshot_is_parseable_and_complete() {
    let state = StudioState::new(4242).unwrap();
    let snapshot = state.snapshot(260);
    let text = snapshot.to_string();
    assert!(text.len() > 1_000);
    let parsed = json::parse(&text).unwrap();
    assert_eq!(parsed.get("seed").and_then(Value::as_u64), Some(4242));
    assert_eq!(parsed.get("state").and_then(Value::as_str), Some("ready"));
    let nodes = parsed.get("nodes").and_then(Value::as_array).unwrap();
    assert_eq!(nodes.len(), 3);
    let links = parsed.get("links").and_then(Value::as_array).unwrap();
    assert_eq!(links.len(), 2);
    for node in nodes {
        assert!(node.get("name").and_then(Value::as_str).is_some());
        assert!(node.get("interfaces").and_then(Value::as_array).is_some());
        assert!(node.get("apps").is_some());
        assert!(node.get("x").and_then(Value::as_i64).is_some());
        assert!(node.get("y").and_then(Value::as_i64).is_some());
    }
    for link in links {
        let config = link.get("config").unwrap();
        assert!(config.get("loss_ppm").and_then(Value::as_u64).is_some());
        assert!(link.get("stats").is_some());
    }
}

#[test]
fn completed_snapshot_contains_transfer_cwnd_and_metrics() {
    let mut state = StudioState::new(7).unwrap();
    run_to_complete(&mut state);
    let snapshot = state.snapshot(260);
    assert_eq!(
        snapshot.get("state").and_then(Value::as_str),
        Some("complete")
    );
    assert_eq!(
        snapshot.get("terminal").and_then(Value::as_bool),
        Some(true)
    );
    let transfer = snapshot.get("transfer").unwrap();
    assert_eq!(
        transfer.get("file").and_then(Value::as_str),
        Some("payload.bin")
    );
    assert_eq!(
        transfer.get("bytes").and_then(Value::as_u64),
        Some(24 * 1024)
    );
    assert!(transfer.get("checksum").and_then(Value::as_u64).is_some());
    let metrics = snapshot.get("metrics").unwrap();
    assert_eq!(
        metrics.get("transfer_verified").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        metrics
            .get("tcp_retransmissions")
            .and_then(Value::as_u64)
            .unwrap()
            > 0
    );
    assert!(metrics.get("frames_sent").and_then(Value::as_u64).unwrap() > 0);
    let connections = snapshot
        .get("connections")
        .and_then(Value::as_array)
        .unwrap();
    assert!(connections.len() >= 2);
    let mut saw_history = false;
    for conn in connections {
        let history = conn.get("cwnd_history").and_then(Value::as_array).unwrap();
        if !history.is_empty() {
            saw_history = true;
            for sample in history {
                let sample = sample.as_array().unwrap();
                assert_eq!(sample.len(), 4);
                assert!(sample[1].as_u64().unwrap() > 0);
                assert!(matches!(
                    sample[3].as_str(),
                    Some("slow-start" | "congestion-avoidance" | "fast-recovery")
                ));
            }
        }
    }
    assert!(saw_history, "completed demo should have cwnd samples");
    let leases = snapshot
        .get("lease_rows")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(
        leases[0].get("ip").and_then(Value::as_str),
        Some("10.0.0.100")
    );
    let dns = snapshot.get("dns_answers").and_then(Value::as_u64).unwrap();
    assert!(dns >= 1);
    let trace = snapshot.get("trace").and_then(Value::as_array).unwrap();
    assert!(!trace.is_empty() && trace.len() <= 260);
}

#[test]
fn studio_controls_keep_snapshot_consistent() {
    let mut state = StudioState::new(99).unwrap();
    state.set_speed(250);
    assert_eq!(state.speed_percent(), 250);
    state.set_link_up(1, false).unwrap();
    state.set_link_loss(1, 250_000).unwrap();
    let snapshot = state.snapshot(10);
    let links = snapshot.get("links").and_then(Value::as_array).unwrap();
    let link = links
        .iter()
        .find(|l| l.get("id").and_then(Value::as_u64) == Some(1))
        .unwrap();
    assert_eq!(
        link.get("config")
            .and_then(|c| c.get("up"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        link.get("config")
            .and_then(|c| c.get("loss_ppm"))
            .and_then(Value::as_u64),
        Some(250_000)
    );
    state.step_ms(100);
    assert!(state.simulation().now_us() >= 100_000);
}
