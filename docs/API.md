# Library and Studio API

## Rust workspace

| Crate | Key public APIs |
|---|---|
| `stack-link` | `MacAddr`, `EthernetFrame`, `crc32`, `ArpPacket`, `ArpCache`, `MacTable`, `FrameQueue`, `LinkConfig`, `LinkStats` |
| `stack-ip` | `Ipv4Addr/Prefix`, `Ipv4Header/Packet`, `fragment`, `Reassembler`, `IcmpPacket`, `RoutingTable`, `DistanceVector`, checksums |
| `stack-tcp` | `TcpSegment`, `TcpFlags/TcpOption`, `RttEstimator`, `OooBuffer`, `CongestionController`, `TcpConnection`, `TcpEndpoint` |
| `stack-app` | `UdpDatagram/UdpEndpoint`, `DnsMessage/Zone/Server/Resolver`, `DhcpMessage/Client/Server`, `TransferClient/Server`, `SocketSet` |
| `stack-sim` | `Simulation`, `Topology`, `Host`, `LinkRuntime`, `EventQueue`, `TraceLog`, `Metrics`, `ClientStatus` |
| `stack-studio` | `StudioState`, `ServerConfig`, `start`, `ServerHandle`, `json::Value`, HTTP parser, assets |

The protocol crates do not depend on the simulator or the Studio. Network time
is always an explicit `now_us` argument. Owned buffers are bounded by
configuration and return typed errors rather than panicking.

### Minimal TCP endpoint example

```rust
let mut server = TcpEndpoint::new(2, EndpointConfig::default());
server.listen(server_ip, 80)?;
let mut client = TcpEndpoint::new(1, EndpointConfig::default());
let (conn, events) = client.connect_from(
    client_ip, 40000, server_ip, 80, 0,
)?;
for event in events {
    if let EndpointEvent::Send { send, .. } = event {
        // hand `send.segment` to the remote endpoint / IP stack
    }
}
```

`TcpEndpoint::input(local_ip, remote_ip, segment, now_us)` returns
`EndpointEvent`s. A host must encode segments into IPv4 and transmit them; the
endpoint does not perform routing itself.

## Studio HTTP

The launcher binds `127.0.0.1` on a free port and opens
`http://127.0.0.1:<port>/?token=<32 hex chars>`. All routes require the token:
query parameter, `stack_token` cookie, or `X-Stack-Token` header. POST control
requests require the header and `Content-Type: application/json`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | embedded workbench shell; sets `Set-Cookie: stack_token=...; HttpOnly; SameSite=Strict` |
| GET | `/assets/style.css`, `/assets/app.js` | embedded assets |
| GET | `/api/state` | full JSON snapshot (260 trace events) |
| GET | `/api/stream` | SSE `event: state` snapshots (120 trace events), bounded to 6 clients |
| GET | `/api/health` | version/ok |
| POST | `/api/control` | play, pause, step, reset, speed, link |

### Control actions

```json
{"action":"play"}
{"action":"pause"}
{"action":"step","ms":50}
{"action":"reset","seed":12345}
{"action":"speed","percent":100}
{"action":"link","link":1,"up":false}
{"action":"link","link":1,"loss_ppm":12000}
```

Values are clamped (step 1–2000 ms, speed 10–800%, loss 0–1,000,000 ppm). Every
response is the same snapshot shape as `/api/state`.

### Snapshot shape

```
{
  "scenario", "seed", "version", "time_us", "state", "playing", "speed",
  "terminal",
  "nodes": [{ "id","name","kind","x","y",
              "interfaces":[{index,mac,ip,prefix_len,link,arp_* }],
              "apps": { "client": {phase, dhcp_state, lease_ip, target_ip,
                                    transfer_state, result, error},
                        "dhcp_leases", "dns_answers" },
              "forwarded","delivered","dropped_*","route_count","socket_count"}],
  "links": [{ "id","a_node","b_node","a_name","b_name",
              "config":{delay_us,jitter_us,loss_ppm,duplicate_ppm,
                        reorder_ppm,bandwidth_bps,mtu,up},
              "stats":{tx_frames,rx_frames,tx_bytes,rx_bytes,dropped_frames,
                       duplicated_frames,reordered_frames,malformed_frames},
              "in_flight","in_flight_bytes"}],
  "connections": [{ "node","node_name","id","state",local/remote ip+port,
                    "cwnd","ssthresh","congestion_state","snd_wnd",
                    "srtt_us","rto_us","retransmissions","fast_retransmits",
                    "timeouts","bytes_sent","bytes_received",
                    "cwnd_history":[[time_ms,cwnd,ssthresh,state],...] }],
  "trace": [{ index,time_us,node,link,kind,summary,packet }],
  "lease_rows":[{node,mac,ip,expires_us}],
  "dns_answers",
  "transfer": {file,bytes,checksum,duration_us,dns_name} | null,
  "metrics": {frames_*,bytes_*,drop_ppm,tcp_*,udp_*,dhcp_acks,dns_answers,
              transfer_bytes,transfer_verified,throughput_bps},
  "queued_events","processed_events"
}
```

Trace categories: `frame`, `delivery`, `drop`, `arp`, `ip`, `icmp`, `udp`,
`tcp`, `dns`, `dhcp`, `transfer`, `app`, `system`. Packet digests are optional
and bounded to a 96-byte hex preview.

### Limits

* HTTP header block ≤16 KiB, request line ≤8 KiB, ≤64 headers, body ≤64 KiB.
* Only `Content-Length` bodies; chunked encoding is rejected.
* Request read/write timeouts are 5 seconds; at most 32 concurrent HTTP
  connections and 6 SSE clients.
* The server never serves files from disk; assets are `include_bytes!`.
* The SSE stream ends after 900 seconds and is polled at 120 ms intervals.
