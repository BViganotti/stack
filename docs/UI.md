# Studio UI

The Studio is an original single-page application embedded in the Rust binary.
There are no external fonts, scripts, styles, images or CDNs, and no asset
requests leave loopback.

## Layout

* **Top bar**: brand, Run/Pause, Step, Reset, seed input, speed selector,
  live/connection state, run state and simulated clock.
* **Live topology**: canvas with nodes, links, impairment labels, animated
  packet dots and a link control strip.
* **Metric cards**: time/events, frames/drops, transfer/checksum, congestion,
  retransmissions and throughput/loss.
* **Packet & event log**: newest events, kind filter, follow toggle; a row opens
  the packet inspector.
* **Inspector**: Packet, TCP, Transfer and Node tabs.
* **Footer**: local-tool/no-external statement and authentication mode.

## Data flow

1. The page loads with `?token=...`; the server sets an HttpOnly cookie.
2. The JS calls `/api/state` once for an initial snapshot.
3. An `EventSource` connects to `/api/stream?token=...`. The server sends
   `event: state` snapshots whenever its version changes (120 trace events).
4. If SSE is unavailable, a polling fallback fetches `/api/state` every 1.2 s.
5. Controls POST `/api/control` with `X-Stack-Token` and JSON. The response is
   the same snapshot shape, applied immediately.
6. The presentation ticker advances the simulation at the selected speed when
   Play is enabled. Pausing stops advancement, not the HTTP server.

## Rendering

* The topology canvas redraws every animation frame. Node coordinates come from
  the snapshot; packet dots are created only from actual `frame` trace events
  whose node/link identify the endpoints.
* Packet dots are presentation-only; they are never used to compute metrics.
* The packet inspector decodes the digest fields and formats the bounded hex
  preview into a 16-byte-per-line dump. The full wire is not stored in browser
  memory.
* The cwnd chart plots `cwnd_history` samples recorded by the TCP connection on
  Reno state changes. The dashed line is `ssthresh`.
* The TCP state strip highlights the state reported by the endpoint; it is not a
  local guess.
* The transfer tab shows the checksum and byte count only after
  `TransferClient` verified the body; otherwise it shows the current phase.

## Controls and shortcuts

| Input | Effect |
|---|---|
| Run demo / Pause | toggles deterministic auto-advance |
| Step | advances 50 ms and pauses |
| Reset | restarts with the seed field |
| speed | 0.10×…4× presentation speed |
| link slider | set loss in ppm; applied as a real impairment draw |
| cut/heal | partition/restore a link |
| Space | toggle run (outside inputs) |
| → | step |
| R | reset |

## Accessibility and safety

* All controls are native buttons/selects/inputs with labels and focus rings.
* Log rows are keyboard-focusable through the table; tab roles and
  `aria-selected` are maintained.
* Color is supplemented by text labels and state names.
* Canvas has an accessible label; the inspector exposes the same evidence in
  text form.
* The page uses a strict CSP, no inline script, no external images/fonts and no
  `innerHTML` with server-provided strings. Snapshot text is inserted with
  `textContent`.
* The browser cannot make cross-origin requests: `connect-src 'self'` and the
  token header/POST content-type checks prevent CSRF.
* `prefers-reduced-motion` disables CSS transitions/animations; JavaScript packet
  animation remains bounded but can be paused by pausing the simulation.

## Failure states

If the token is missing, the API fails, or the SSE stream drops, a banner and
the connection pill report it. The page never silently displays stale results as
if new. Simulation failure (for example, a partitioned link left cut until the
TCP budget expires) is shown as `failed` with the client app error.
