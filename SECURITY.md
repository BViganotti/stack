# Security

Stack is a loopback-only developer workbench. Please read
[`docs/SECURITY.md`](docs/SECURITY.md) for the full threat model.

Quick summary:

* The Studio binds `127.0.0.1` only and uses a 128-bit random capability token.
* There is no external network access, no CDN, no runtime downloads and no file
  serving from disk.
* POST controls require the token header plus `Content-Type: application/json`.
* Every protocol parser is bounded and covered by a 1,000-input malformed sweep
  and a deterministic fuzz harness.
* The token is a local capability, not multi-user authentication. Do not expose
  the loopback port to a network.

To report a vulnerability, open a non-public security advisory on
GitHub (`BViganotti/stack`) or contact the maintainer with a minimal reproducer.
Do not include a live capability token.
