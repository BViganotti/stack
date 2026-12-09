# TCP subset

Stack's TCP is a deterministic, testable implementation of the classic state
machine and reliability loop. It is not a kernel TCP replacement. The intent is
that every reliability and congestion result shown in the Studio is produced by
real sequence numbers, real acknowledgements and real loss — never simulated
curves.

## Wire format and options

The header codec accepts data offset 5..15, flags FIN/SYN/RST/PSH/ACK/URG/ECE/
CWR, 16-bit window, urgent pointer and up to 40 bytes of options. The parser
recognises MSS, window scale, SACK-permitted, SACK blocks, timestamps and
preserves unknown options. Encoding recomputes the pseudo-header checksum.
Only MSS is negotiated and advertised; window scaling, SACK recovery and
timestamps are intentionally not applied.

MSS is clamped to 536..65495 and to the local configuration. Path MTU discovery
is not implemented; the advertised MSS is the sender's segment cap.

## States

```
CLOSED ──active open──▶ SYN-SENT ──SYN+ACK──▶ ESTABLISHED
   ▲                        │
   │                  SYN (simultaneous)
   │                        ▼
   └──RST/abort──── SYN-RECEIVED ──ACK──▶ ESTABLISHED
```

| State | Meaning |
|---|---|
| CLOSED | no connection / endpoint after teardown |
| LISTEN | endpoint listener only; not a TCB |
| SYN-SENT | active open, SYN retransmitted by RTO |
| SYN-RECEIVED | passive open, SYN-ACK retransmitted |
| ESTABLISHED | data in both directions |
| FIN-WAIT-1 | our FIN sent, not yet acked |
| FIN-WAIT-2 | our FIN acked, waiting for peer FIN |
| CLOSE-WAIT | peer FIN received, app may still send |
| CLOSING | both FINs sent, ours not yet acked |
| LAST-ACK | peer closed and our FIN waiting for ACK |
| TIME-WAIT | both FINs acked, 2MSL timer |

All sequence comparisons use serial-number arithmetic helpers. A SYN or FIN
consumes exactly one sequence number. ACKs are cumulative and piggybacked on
data. Pure ACKs carry `snd_nxt` as the sequence.

## Send path

Application bytes enter a bounded `VecDeque`. The sender keeps:

* `snd_una` — first unacknowledged byte
* `snd_nxt` — next byte/sequence to send
* `snd_wnd` — peer's most recent advertised window
* `cwnd` — Reno congestion window

In-flight bytes are `snd_nxt - snd_una`. New data is sent only when
`in_flight < min(cwnd, snd_wnd)`, in chunks no larger than the negotiated MSS.
Every ACK that advances `snd_una` pops acknowledged bytes from the send buffer
and opens window space for more data.

A single retransmission timer covers the oldest unacknowledged data. On expiry
the sender retransmits from `snd_una`, collapses `cwnd` to one MSS, halves
`ssthresh`, doubles the RTO up to its cap and counts the event. ACKs clear the
retransmit counter and the RTO is sampled only when the ACK covers data that was
not retransmitted (Karn's rule). Three duplicate ACKs trigger fast retransmit:
`ssthresh = max(cwnd/2, 2*MSS)`, `cwnd = ssthresh + 3*MSS`, and the recovery
point is `snd_nxt`. The first new ACK covering the recovery point returns to
congestion avoidance at `ssthresh`.

Slow start adds acknowledged bytes to `cwnd` until `ssthresh`. Congestion
avoidance adds one MSS for each congestion window of data acknowledged, using
an integer accumulator. Every cwnd/ssthresh/phase transition is recorded as a
`CwndSample` with the simulation time, bounded to 512 points per connection.

## Receive path

Segments are accepted only if they overlap the receive window. Data before
`rcv_nxt` is trimmed; exact duplicates are ACKed without delivery. In-order data
is appended to the receive buffer, `rcv_nxt` advances, and contiguous bytes from
an out-of-order gap buffer are drained. Out-of-order pieces are stored by
relative offset in a bounded map; overlapping/conflicting pieces are rejected
rather than merged. If the receive buffer is full, the advertised window is zero
and new data is not accepted until the application reads.

ACKs are sent immediately for data and FIN (no delayed-ACK timer). FIN is
accepted only when its sequence immediately follows all accepted payload, so a
reordered FIN cannot truncate the stream. FIN consumes one sequence number.
The advertised window is capped at 65,535 bytes and excludes buffered
out-of-order bytes from free memory.

## Close and reset

`close` is graceful: queued data is sent first, then FIN. FIN can be sent while
earlier data is still unacknowledged, because TCP sequence space orders it.
The close direction determines FIN-WAIT-1/CLOSE-WAIT and the eventual
LAST-ACK/TIME-WAIT path. TIME-WAIT lasts the configured 2MSL, then the connection
reports CLOSED. RST tears down immediately and is reported as a reset. A
connection that exhausts its retransmission budget emits an error plus RST and
closes, never loops forever.

## Bounds

* send buffer and receive buffer default to 256 KiB each, hard-clamped to
  16 MiB; zero-copy is not attempted.
* out-of-order receive data defaults to 256 KiB/128 pieces, hard-clamped.
* cwnd is capped by configuration (default 4 MiB).
* cwnd history is capped at 512 samples per connection.
* connections per endpoint default to 512; listeners default to 64.
* RTO starts at 1 s (demo 200 ms), min 200 ms (demo 50 ms), max 60 s.

## Deliberate gaps

Window scaling, SACK recovery, timestamps, delayed ACKs, SYN cookies, TCP Fast
Open and path-MTU discovery are not implemented. There is no simultaneous-close
data truncation, no urgent-data delivery (URG is parsed but ignored), and no
user timeout beyond the bounded retransmission budget. See `LIMITATIONS.md`.
These omissions are visible rather than hidden: the advertised SYN options
contain only MSS.
