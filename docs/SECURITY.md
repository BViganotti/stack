# Security model

Stack is a local developer workbench. It is not intended to be exposed to a
network and does not contain authentication beyond a loopback capability token.

## Loopback only

The Studio listener is created with `TcpListener::bind(("127.0.0.1", port))`.
There is no `0.0.0.0` option, no proxy support and no outbound connection.
The default port is 0, so the OS picks a free loopback port.

## Capability token

At startup the Studio reads 16 bytes from `/dev/urandom` (with a mixed
time/pid/address fallback only if the device cannot be read) and prints/opens a
URL containing 32 hex characters. The token is checked in constant time.

* GET/SSE accept the token from the query, `stack_token` cookie, or header.
* POST `/api/control` requires the `X-Stack-Token` header in addition to the
  token check. This is a CSRF defence: a cross-origin form cannot set that
  header, and the server rejects non-JSON content types.
* Cookies are `HttpOnly`, `SameSite=Strict`, `Path=/`; no `Secure` flag because
  the server is loopback HTTP by design.
* The token is redacted from Debug output and never logged by the server.

The token is a local capability, not an authentication system. Anyone with the
URL and local access can control the simulation. That is the intended threat
model.

## HTTP hardening

* Only GET/POST/HEAD/OPTIONS methods are accepted by the parser; the router
  returns 405 for unsupported method/path combinations.
* Header block ≤16 KiB, request line ≤8 KiB, ≤64 headers, body ≤64 KiB.
* Transfer-Encoding is rejected; only Content-Length bodies are accepted.
* Header names are restricted to ASCII alphanumeric/-/_; values cannot contain
  CR, LF or NUL.
* Request read/write timeouts are 5 seconds.
* Concurrency is capped at 32 HTTP clients, 6 SSE clients, and 900 seconds per
  SSE connection.
* Responses include:
  * `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src
    'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';
    base-uri 'none'`
  * `X-Content-Type-Options: nosniff`
  * `X-Frame-Options: DENY`
  * `Referrer-Policy: no-referrer`
  * `Cache-Control: no-store`
  * `Connection: close` for ordinary responses
* There is no file serving from disk and no path traversal surface. `/` and two
  exact asset paths are the only static resources.
* JSON parsing is depth/item/byte bounded; HTTP query percent-decoding rejects
  malformed escapes.

## Protocol parsers

Every wire parser:

* takes `&[u8]` and checks lengths before indexing,
* validates versions, lengths, counts and checksums,
* has explicit nesting/record/pointer limits,
* returns typed errors rather than panicking,
* never allocates from an untrusted declared length without a cap.

The 1,000-input malformed sweep and the fuzz harness exercise every parser with
truncated, mutated and random data. Overlapping IPv4 fragments are rejected,
not merged. TCP out-of-order overlaps are rejected. DNS compression pointers
must point strictly backwards with a hop cap. DHCP and DNS counts are capped.

## Simulation isolation

The simulator never opens sockets, resolves hostnames, reads files from the
network, or executes external commands. The only process spawn is the optional
browser opener (`open`/`xdg-open`/`cmd start`) with the generated URL. No
external fonts, scripts, CDNs or images are referenced.

## Reporting

This is a development tool; if you find a security issue, open an issue in the
public repository with a minimal reproducer. Do not include a live token from a
running instance.
