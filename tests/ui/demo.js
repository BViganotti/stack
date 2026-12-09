/* Playwright acceptance: run the lossy DHCP → DNS → transfer demo in the
 * real Studio. Starts the Rust binary, drives the browser, verifies the file
 * checksum evidence, and fails on console/page errors. */
"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");
const assert = require("node:assert/strict");
const { chromium } = require("playwright");

const ROOT = path.resolve(__dirname, "..", "..");

function startServer() {
  const child = spawn(
    "cargo",
    ["run", "--release", "-q", "-p", "stack-studio"],
    {
      cwd: ROOT,
      env: Object.assign({}, process.env, {
        STACK_NO_OPEN: "1",
        STACK_PORT: "0",
        STACK_SEED: "424242",
      }),
      stdio: ["ignore", "pipe", "pipe"],
    }
  );
  const url = new Promise((resolve, reject) => {
    let output = "";
    const timer = setTimeout(() => reject(new Error(`server timeout:\n${output}`)), 180000);
    const onData = (chunk) => {
      output += chunk.toString();
      const match = output.match(/Stack Studio listening on (http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited ${code}:\n${output}`));
    });
  });
  return { child, url };
}

async function main() {
  const { child, url } = startServer();
  let browser;
  try {
    const target = await url;
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: 1500, height: 1000 } });
    const errors = [];
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(`console: ${message.text()}`);
    });
    page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));

    await page.goto(target, { waitUntil: "networkidle" });
    await page.waitForFunction(() => {
      const el = document.getElementById("conn-status");
      return el && (el.textContent === "live" || el.textContent === "polling");
    }, null, { timeout: 15000 });
    assert.equal(await page.title(), "Stack — TCP/IP Workbench");
    assert.match(await page.locator("#run-state").textContent(), /ready|running/);
    assert.equal((await page.locator("#link-bar .link-chip").count()), 2);

    // Start the deterministic demo and wait for a verified transfer.
    await page.click("#btn-run");
    await page.waitForFunction(() => {
      const el = document.getElementById("run-state");
      return el && el.textContent === "complete";
    }, null, { timeout: 45000 });

    assert.match(await page.locator("#metric-transfer").textContent(), /24\.0 KiB/);
    assert.match(await page.locator("#metric-checksum").textContent(), /fnv 0x[0-9a-f]{8}/);
    assert.ok((await page.locator("#metric-frames").textContent()).length > 0);

    // Impairment controls mutate the running link and restore it.
    const cut = page.locator("#link-bar .link-chip").first().locator("button");
    assert.equal(await cut.textContent(), "cut");
    await cut.click();
    await page.waitForFunction(() => document.querySelector("#link-bar .link-chip").classList.contains("down"), null, { timeout: 10000 });
    await page.locator("#link-bar .link-chip").first().locator("button").click();
    await page.waitForFunction(() => !document.querySelector("#link-bar .link-chip").classList.contains("down"), null, { timeout: 10000 });

    // Application evidence tab: lease, DNS and checksum.
    await page.click('[data-tab="transfer"]');
    assert.match(await page.locator("#transfer-bytes").textContent(), /24,576 \/ 24 KiB/);
    assert.match(await page.locator("#transfer-meta").textContent(), /checksum/);
    assert.ok((await page.locator("#lease-body tr").count()) >= 1);
    assert.match(await page.locator("#dns-kv").textContent(), /10\.0\.1\.10/);

    // TCP connection state and cwnd plot.
    await page.click('[data-tab="tcp"]');
    const rows = await page.locator(".conn-row").count();
    assert.ok(rows >= 2, `expected at least two TCP endpoints, got ${rows}`);
    await page.locator(".conn-row").first().click();
    assert.ok(await page.locator("#conn-detail").isVisible());
    assert.match(await page.locator("#conn-kv").textContent(), /cwnd/);
    const cwndPixels = await page.locator("#cwnd-canvas").evaluate((canvas) => {
      const ctx = canvas.getContext("2d");
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
      let lit = 0;
      for (let i = 3; i < data.length; i += 4) if (data[i] > 0) lit += 1;
      return lit;
    });
    assert.ok(cwndPixels > 200, "cwnd canvas should contain a drawn plot");

    // Packet inspector: choose a log row that carries a packet digest.
    await page.selectOption("#kind-filter", "frame");
    await page.locator("#log-body tr").first().click();
    assert.ok(await page.locator("#packet-view").isVisible());
    assert.ok((await page.locator("#layer-stack .layer-row").count()) >= 2);
    const hex = await page.locator("#hex-dump").textContent();
    assert.notEqual(hex.trim(), "—");

    // Topology node click opens node evidence.
    const box = await page.locator("#topology").boundingBox();
    const w = box.width;
    const h = box.height;
    await page.mouse.click(box.x + 55 + (110 / 780) * (w - 110), box.y + 30 + (170 / 340) * (h - 60));
    assert.equal(await page.locator("#node-title").textContent(), "client");
    assert.match(await page.locator("#node-dynamic").textContent(), /10\.0\.0\.100/);

    // Reset and run-again controls.
    await page.fill("#seed-input", "777");
    await page.click("#btn-reset");
    await page.waitForFunction(() => document.getElementById("seed-badge").textContent.includes("777"), null, { timeout: 10000 });
    assert.equal(await page.locator("#run-state").textContent(), "ready");
    await page.click("#btn-step");
    await page.waitForFunction(() => {
      const readout = document.getElementById("clock");
      return readout && readout.textContent !== "0.000 s";
    }, null, { timeout: 10000 });

    await page.screenshot({ path: "/tmp/stack_playwright.png", fullPage: true });
    assert.deepEqual(errors, [], `browser errors: ${errors.join("\n")}`);
    console.log("Playwright demo acceptance passed");
  } finally {
    if (browser) await browser.close();
    child.kill("SIGTERM");
    await new Promise((resolve) => child.once("exit", resolve));
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
