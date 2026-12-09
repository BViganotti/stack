//! Minimal deterministic TCP handshake + data exchange between two endpoints.
use stack_ip::ipv4::Ipv4Addr;
use stack_tcp::endpoint::{EndpointConfig, EndpointEvent, TcpEndpoint};
use stack_tcp::segment::TcpSegment;
use stack_tcp::TcpState;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let mut client = TcpEndpoint::new(1, EndpointConfig::default());
    let mut server = TcpEndpoint::new(2, EndpointConfig::default());
    server.listen(server_ip, 80)?;
    let (client_id, events) = client.connect_from(client_ip, 40000, server_ip, 80, 0)?;
    let mut queue: Vec<(bool, TcpSegment)> = Vec::new();
    for event in events {
        if let EndpointEvent::Send { send, .. } = event {
            queue.push((true, send.segment));
        }
    }
    let mut now = 0u64;
    let mut sent_data = false;
    let mut received = Vec::new();
    while now < 5_000_000 {
        now += 5_000;
        for (to_server, segment) in std::mem::take(&mut queue) {
            let events = if to_server {
                server.input(server_ip, client_ip, &segment, now)
            } else {
                client.input(client_ip, server_ip, &segment, now)
            };
            for event in events {
                match event {
                    EndpointEvent::Send { send, .. } => queue.push((!to_server, send.segment)),
                    EndpointEvent::Data { bytes, .. } => received.extend(bytes),
                    _ => {}
                }
            }
        }
        for event in client.poll(now) {
            if let EndpointEvent::Send { send, .. } = event {
                queue.push((true, send.segment));
            }
        }
        for event in server.poll(now) {
            if let EndpointEvent::Send { send, .. } = event {
                queue.push((false, send.segment));
            }
        }
        let established = client
            .snapshot(client_id)
            .is_some_and(|s| s.state == TcpState::Established);
        if established && !sent_data {
            sent_data = true;
            let (_, events) = client.send(client_id, b"hello from the TCP workbench", now)?;
            for event in events {
                if let EndpointEvent::Send { send, .. } = event {
                    queue.push((true, send.segment));
                }
            }
        }
        if received == b"hello from the TCP workbench" {
            break;
        }
    }
    let state = client.snapshot(client_id).map(|s| s.state);
    println!(
        "client_state={:?} received={:?} bytes={}",
        state,
        String::from_utf8_lossy(&received),
        received.len()
    );
    Ok(())
}
