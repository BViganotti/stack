# Studio Playwright acceptance

Requires Node and the Playwright Chromium browser (development tooling only;
the product itself has no runtime dependencies):

```
cd tests/ui
npm install
npx playwright install chromium
npm test
```

The test starts the release Studio binary on an ephemeral loopback port with
`STACK_NO_OPEN=1`, runs the lossy DHCP → DNS → 24 KiB transfer demo, checks the
verified checksum evidence, exercises the TCP/cwnd view, packet inspector and
node inspector, then resets with a new seed. It fails on any console/page error.
