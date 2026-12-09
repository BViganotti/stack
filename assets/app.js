/* Stack Studio browser application. Original code, no dependencies. */
(() => {
  "use strict";

  const TOKEN = new URLSearchParams(window.location.search).get("token") || "";
  const $ = (id) => document.getElementById(id);
  const KIND_ORDER = [
    "CLOSED", "SYN-SENT", "SYN-RECEIVED", "ESTABLISHED", "FIN-WAIT-1",
    "FIN-WAIT-2", "CLOSE-WAIT", "CLOSING", "LAST-ACK", "TIME-WAIT"
  ];
  const COLORS = {
    client: "#5eead4", router: "#60a5fa", server: "#fbbf24",
    tcp: "#5eead4", udp: "#fbbf24", arp: "#a78bfa", icmp: "#60a5fa",
    ip: "#60a5fa", dns: "#f0abfc", dhcp: "#fcd34d", transfer: "#4ade80",
  };

  let snapshot = null;
  let selectedTrace = null;
  let selectedConn = null;
  let selectedNode = null;
  let activeTab = "packet";
  let autoPacket = true;
  let traceCursor = -1;
  let traceInitialized = false;
  let packets = [];
  let lastMessageAt = 0;
  let sse = null;
  let bannerTimer = null;
  let linkSignature = "";
  let lastCwndDraw = 0;

  /* ------------------------------------------------------------------ API */
  async function api(path, options = {}) {
    const sep = path.includes("?") ? "&" : "?";
    const url = `${path}${sep}token=${encodeURIComponent(TOKEN)}`;
    const headers = Object.assign(
      { "x-stack-token": TOKEN },
      options.headers || {}
    );
    const response = await fetch(url, {
      method: options.method || "GET",
      headers,
      body: options.body,
      cache: "no-store",
    });
    if (!response.ok) {
      const text = (await response.text()).slice(0, 300);
      throw new Error(`${response.status}: ${text || response.statusText}`);
    }
    return await response.json();
  }

  async function control(action, extra = {}) {
    try {
      const next = await api("/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.assign({ action }, extra)),
      });
      setSnapshot(next);
      showBanner("", true);
      return next;
    } catch (error) {
      showBanner(`Control failed — ${error.message}`, false);
      return null;
    }
  }

  function setConnStatus(text, cls) {
    const el = $("conn-status");
    el.textContent = text;
    el.className = `status-pill ${cls}`;
  }

  function showBanner(message, ok) {
    const banner = $("banner");
    if (!message) {
      banner.classList.add("hidden");
      return;
    }
    banner.textContent = message;
    banner.classList.toggle("ok", !!ok);
    banner.classList.remove("hidden");
    if (bannerTimer) clearTimeout(bannerTimer);
    if (ok) bannerTimer = setTimeout(() => banner.classList.add("hidden"), 2800);
  }

  /* -------------------------------------------------------------- snapshot */
  function setSnapshot(next) {
    if (!next || typeof next !== "object") return;
    const previous = snapshot;
    if (previous && (next.seed !== previous.seed || next.time_us < previous.time_us)) {
      clearTransient();
    }
    snapshot = next;
    lastMessageAt = Date.now();
    if (selectedNode && !next.nodes.some((n) => n.id === selectedNode)) selectedNode = null;
    if (selectedConn) {
      const alive = next.connections.some(
        (c) => c.node === selectedConn.node && c.id === selectedConn.id
      );
      if (!alive) selectedConn = null;
    }
    ingestTrace(next);
    if (autoPacket) {
      const latest = [...next.trace].reverse().find((event) => event.packet);
      if (latest) selectedTrace = latest;
    }
    render();
  }

  function clearTransient() {
    selectedTrace = null;
    selectedConn = null;
    selectedNode = null;
    autoPacket = true;
    traceCursor = -1;
    traceInitialized = false;
    packets = [];
    linkSignature = "";
  }

  function ingestTrace(next) {
    const trace = next.trace || [];
    if (!traceInitialized) {
      traceCursor = trace.length ? trace[trace.length - 1].index : -1;
      traceInitialized = true;
      return;
    }
    for (const event of trace) {
      if (event.index <= traceCursor) continue;
      traceCursor = Math.max(traceCursor, event.index);
      if (event.kind !== "frame" || event.node == null || event.link == null) continue;
      const link = (next.links || []).find((l) => l.id === event.link);
      if (!link) continue;
      const from = event.node;
      const to = link.a_node === from ? link.b_node : link.a_node;
      if (to == null || to === from) continue;
      const protocol = event.packet ? event.packet.protocol : "";
      packets.push({
        from, to,
        started: performance.now(),
        duration: 950,
        protocol,
        kind: event.kind,
      });
    }
    if (packets.length > 90) packets = packets.slice(packets.length - 90);
  }

  /* ---------------------------------------------------------------- render */
  function render() {
    if (!snapshot) return;
    renderHeader();
    renderMetrics();
    renderLinkBar();
    renderLog();
    renderActiveTab();
    const seedInput = $("seed-input");
    if (document.activeElement !== seedInput) seedInput.value = String(snapshot.seed);
  }

  function renderHeader() {
    const stateName = snapshot.terminal
      ? snapshot.state
      : snapshot.playing ? "running" : snapshot.state;
    const chip = $("run-state");
    chip.textContent = stateName;
    chip.className = `status-pill status-${stateName}`;
    $("scenario-badge").textContent = snapshot.scenario;
    $("seed-badge").textContent = `seed ${snapshot.seed}`;
    $("clock").textContent = `${(snapshot.time_us / 1e6).toFixed(3)} s`;
    const label = $("run-label");
    const icon = $("btn-run").querySelector(".btn-icon");
    if (snapshot.playing) {
      label.textContent = "Pause";
      icon.textContent = "❚❚";
    } else if (snapshot.terminal) {
      label.textContent = "Run again";
      icon.textContent = "↺";
    } else if (snapshot.time_us > 0) {
      label.textContent = "Resume";
      icon.textContent = "▶";
    } else {
      label.textContent = "Run demo";
      icon.textContent = "▶";
    }
    const speed = $("speed-select");
    if (document.activeElement !== speed) speed.value = String(snapshot.speed);
  }

  function renderMetrics() {
    const m = snapshot.metrics || {};
    const time = (snapshot.time_us / 1e6).toFixed(3);
    $("metric-time").textContent = `${time} s`;
    $("metric-events").textContent = `${fmtInt(snapshot.processed_events)} events · ${fmtInt(snapshot.queued_events)} queued`;
    $("metric-frames").textContent = fmtInt(m.frames_sent || 0);
    $("metric-drops").textContent = `${fmtInt(m.frames_dropped || 0)} dropped · ${((m.drop_ppm || 0) / 10000).toFixed(3)}%`;
    const transfer = snapshot.transfer;
    $("metric-transfer").textContent = transfer ? fmtBytes(transfer.bytes) : "—";
    $("metric-checksum").textContent = transfer
      ? `fnv 0x${(transfer.checksum >>> 0).toString(16).padStart(8, "0")}`
      : "awaiting";
    const conn = pickPrimaryConnection();
    $("metric-cwnd").textContent = conn ? fmtBytes(conn.cwnd) : "—";
    $("metric-retrans").textContent = `${fmtInt(m.tcp_retransmissions || 0)} retrans · ${fmtInt(m.tcp_fast_retransmits || 0)} fast`;
    $("metric-throughput").textContent = transfer
      ? `${Math.round((m.throughput_bps || 0) / 1000)} kbps`
      : "—";
    $("metric-loss").textContent = `${((m.drop_ppm || 0) / 10000).toFixed(3)}% loss · ${fmtInt(m.frames_delivered || 0)} rx`;
  }

  function pickPrimaryConnection() {
    const list = snapshot.connections || [];
    return list.find((c) => c.node === 1) || list[0] || null;
  }

  function renderLinkBar() {
    const links = snapshot.links || [];
    const signature = links
      .map((l) => `${l.id}:${l.config.up}:${l.config.loss_ppm}:${l.a_name}:${l.b_name}`)
      .join("|");
    if (signature === linkSignature && $("link-bar").childElementCount === links.length) return;
    linkSignature = signature;
    const bar = $("link-bar");
    bar.textContent = "";
    for (const link of links) {
      const chip = document.createElement("div");
      chip.className = "link-chip" + (link.config.up ? "" : " down");
      const label = document.createElement("strong");
      label.textContent = `L${link.id}`;
      const names = document.createElement("span");
      names.textContent = `${link.a_name} ↔ ${link.b_name}`;
      const loss = document.createElement("span");
      loss.className = "loss";
      loss.textContent = `${(link.config.loss_ppm / 10000).toFixed(2)}% loss`;
      const slider = document.createElement("input");
      slider.type = "range";
      slider.min = "0";
      slider.max = "50000";
      slider.step = "250";
      slider.value = String(Math.min(50000, link.config.loss_ppm));
      slider.setAttribute("aria-label", `Loss on link ${link.id}`);
      slider.addEventListener("input", () => {
        loss.textContent = `${(Number(slider.value) / 10000).toFixed(2)}% loss`;
      });
      slider.addEventListener("change", () => {
        control("link", { link: link.id, loss_ppm: Number(slider.value) });
      });
      const button = document.createElement("button");
      button.className = "mini-btn";
      button.type = "button";
      button.textContent = link.config.up ? "cut" : "heal";
      button.addEventListener("click", () => {
        control("link", { link: link.id, up: !link.config.up });
      });
      const delay = document.createElement("span");
      delay.textContent = `${(link.config.delay_us / 1000).toFixed(0)}ms`;
      chip.append(label, names, loss, slider, delay, button);
      bar.appendChild(chip);
    }
  }

  function renderLog() {
    const filter = $("kind-filter").value;
    const nodes = new Map((snapshot.nodes || []).map((n) => [n.id, n.name]));
    const events = (snapshot.trace || [])
      .filter((event) => filter === "all" || event.kind === filter)
      .slice(-140)
      .reverse();
    const body = $("log-body");
    body.textContent = "";
    if (!events.length) {
      const row = document.createElement("tr");
      row.className = "empty-row";
      const cell = document.createElement("td");
      cell.colSpan = 4;
      cell.textContent = "Waiting for simulation events…";
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const event of events) {
      const row = document.createElement("tr");
      if (selectedTrace && selectedTrace.index === event.index) row.className = "selected";
      const time = document.createElement("td");
      time.className = "t-time";
      time.textContent = fmtTraceTime(event.time_us);
      const node = document.createElement("td");
      node.className = "t-node";
      node.textContent = event.node != null ? (nodes.get(event.node) || `n${event.node}`) : "·";
      const kind = document.createElement("td");
      const kindSpan = document.createElement("span");
      kindSpan.className = `log-kind k-${event.kind}`;
      kindSpan.textContent = event.kind;
      kind.appendChild(kindSpan);
      const summary = document.createElement("td");
      summary.textContent = event.summary;
      row.append(time, node, kind, summary);
      row.addEventListener("click", () => {
        selectedTrace = event;
        autoPacket = false;
        setTab("packet");
        renderLog();
        renderPacket();
      });
      fragment.appendChild(row);
    }
    body.appendChild(fragment);
    if ($("follow-log").checked) {
      const wrap = document.querySelector(".log-table-wrap");
      wrap.scrollTop = 0;
    }
  }

  function setTab(tab) {
    activeTab = tab;
    document.querySelectorAll(".tab").forEach((button) => {
      const active = button.dataset.tab === tab;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tab}`);
    });
    renderActiveTab();
  }

  function renderActiveTab() {
    if (!snapshot) return;
    if (activeTab === "packet") renderPacket();
    if (activeTab === "tcp") renderTcp();
    if (activeTab === "transfer") renderTransfer();
    if (activeTab === "node") renderNode();
  }

  /* -------------------------------------------------------------- packet UI */
  function renderPacket() {
    const empty = $("packet-empty");
    const view = $("packet-view");
    if (!selectedTrace) {
      empty.classList.remove("hidden");
      view.classList.add("hidden");
      return;
    }
    empty.classList.add("hidden");
    view.classList.remove("hidden");
    const nodes = new Map((snapshot.nodes || []).map((n) => [n.id, n.name]));
    $("packet-title").textContent = `Event #${selectedTrace.index}`;
    $("packet-kind").textContent = selectedTrace.kind;
    $("packet-kind").className = `badge k-${selectedTrace.kind}`;
    const packet = selectedTrace.packet;
    const stack = $("layer-stack");
    stack.textContent = "";
    addLayer(stack, "event", selectedTrace.summary);
    if (selectedTrace.node != null) {
      addLayer(stack, "node", nodes.get(selectedTrace.node) || `n${selectedTrace.node}`);
    }
    if (selectedTrace.link != null) addLayer(stack, "link", `L${selectedTrace.link}`);
    if (packet) {
      if (packet.src_mac || packet.dst_mac) {
        addLayer(stack, "ethernet", `${packet.src_mac || "?"} → ${packet.dst_mac || "?"}`);
      }
      if (packet.src_ip || packet.dst_ip) {
        addLayer(
          stack,
          "ipv4",
          `${packet.src_ip || "?"} → ${packet.dst_ip || "?"} · ${packet.protocol || "IP"}`
        );
      }
      if (packet.src_port != null || packet.dst_port != null) {
        let text = `${packet.src_port ?? "?"} → ${packet.dst_port ?? "?"}`;
        if (packet.flags) text += ` · [${packet.flags}]`;
        if (packet.seq != null) text += ` · seq ${packet.seq}`;
        if (packet.ack != null) text += ` · ack ${packet.ack}`;
        addLayer(stack, "transport", text);
      } else if (packet.flags) {
        addLayer(stack, "control", packet.flags);
      }
      addLayer(stack, "wire", `${packet.wire_len} bytes · payload ${packet.payload_len}`);
      $("hex-len").textContent = `· ${packet.wire_len} bytes`;
      $("hex-dump").textContent = hexDump(packet.preview_hex, packet.wire_len);
      $("packet-summary").textContent = packet.summary || "";
    } else {
      addLayer(stack, "wire", "No packet digest for this event.");
      $("hex-len").textContent = "";
      $("hex-dump").textContent = "—";
      $("packet-summary").textContent = selectedTrace.summary;
    }
  }

  function addLayer(parent, name, value) {
    const row = document.createElement("div");
    row.className = "layer-row";
    const key = document.createElement("div");
    key.className = "layer-name";
    key.textContent = name;
    const val = document.createElement("div");
    val.className = "layer-value";
    val.textContent = value;
    row.append(key, val);
    parent.appendChild(row);
  }

  function hexDump(previewHex, wireLen) {
    if (!previewHex) return "—";
    const bytes = [];
    for (let i = 0; i + 1 < previewHex.length; i += 2) {
      bytes.push(parseInt(previewHex.slice(i, i + 2), 16));
    }
    if (!bytes.length) return "—";
    const lines = [];
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const chunk = bytes.slice(offset, offset + 16);
      const hex = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ");
      const ascii = chunk
        .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
        .join("");
      lines.push(
        `${offset.toString(16).padStart(4, "0")}  ${hex.padEnd(47, " ")}  ${ascii}`
      );
    }
    if (wireLen > bytes.length) {
      lines.push(`… ${wireLen - bytes.length} more bytes (preview capped)`);
    }
    return lines.join("\n");
  }

  /* ----------------------------------------------------------------- TCP UI */
  function renderTcp() {
    const connections = snapshot.connections || [];
    $("conn-count").textContent = String(connections.length);
    const list = $("conn-list");
    list.textContent = "";
    if (!connections.length) {
      const p = document.createElement("p");
      p.className = "empty-state small";
      p.textContent = "No connections yet. Run the demo.";
      list.appendChild(p);
      $("conn-detail").classList.add("hidden");
      return;
    }
    if (!selectedConn) selectedConn = pickPrimaryConnection();
    for (const conn of connections) {
      const row = document.createElement("div");
      row.className = "conn-row";
      if (selectedConn && selectedConn.node === conn.node && selectedConn.id === conn.id) {
        row.classList.add("active");
      }
      const left = document.createElement("div");
      const ep = document.createElement("div");
      ep.className = "ep";
      ep.textContent = `${conn.local_ip}:${conn.local_port} → ${conn.remote_ip}:${conn.remote_port}`;
      const path = document.createElement("div");
      path.className = "path";
      path.textContent = `${conn.node_name} · cwnd ${fmtBytes(conn.cwnd)} · ${conn.passive ? "accepted" : "active"}`;
      left.append(ep, path);
      const state = document.createElement("span");
      state.className = `state-chip ${conn.state.toLowerCase().replace(/-/g, "")}`;
      state.textContent = conn.state;
      row.append(left, state);
      row.addEventListener("click", () => {
        selectedConn = conn;
        setTab("tcp");
        renderTcp();
      });
      list.appendChild(row);
    }
    const conn = selectedConn || connections[0];
    if (!conn) return;
    $("conn-detail").classList.remove("hidden");
    $("conn-endpoints").textContent = `${conn.local_ip}:${conn.local_port} → ${conn.remote_ip}:${conn.remote_port}`;
    $("conn-state").textContent = conn.state;
    $("conn-state").className = `state-chip ${conn.state.toLowerCase().replace(/-/g, "")}`;
    const kv = $("conn-kv");
    kv.textContent = "";
    addKv(kv, "congestion", conn.congestion_state);
    addKv(kv, "cwnd", fmtBytes(conn.cwnd));
    addKv(kv, "ssthresh", fmtBytes(conn.ssthresh));
    addKv(kv, "peer window", fmtBytes(conn.snd_wnd));
    addKv(kv, "srtt / rto", `${(conn.srtt_us / 1000).toFixed(1)} / ${(conn.rto_us / 1000).toFixed(0)} ms`);
    addKv(kv, "sent / recv", `${fmtBytes(conn.bytes_sent)} / ${fmtBytes(conn.bytes_received)}`);
    addKv(kv, "retrans / fast", `${conn.retransmissions} / ${conn.fast_retransmits}`);
    addKv(kv, "timeouts", String(conn.timeouts));
    addKv(kv, "queued send", fmtBytes(conn.queued_send));
    addKv(kv, "seq una / nxt", `${conn.snd_una} / ${conn.snd_nxt}`);
    $("cwnd-now").textContent = fmtBytes(conn.cwnd);
    renderFsm(conn.state);
    drawCwnd(conn);
  }

  function renderFsm(current) {
    const host = $("conn-fsm");
    host.textContent = "";
    for (const state of KIND_ORDER) {
      const span = document.createElement("span");
      span.textContent = state;
      if (state === current) span.className = "current";
      else if (stateReached(state, current)) span.className = "reached";
      host.appendChild(span);
    }
  }

  function stateReached(state, current) {
    const order = KIND_ORDER.indexOf(state);
    const currentOrder = KIND_ORDER.indexOf(current);
    if (currentOrder < 0) return false;
    if (current === "TIME-WAIT" || current === "CLOSED") return order <= currentOrder;
    return order < currentOrder;
  }

  function drawCwnd(conn) {
    const canvas = $("cwnd-canvas");
    if (!canvas || !canvas.clientWidth) return;
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const pad = { left: 42, right: 10, top: 14, bottom: 22 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    const samples = conn.cwnd_history || [];
    ctx.strokeStyle = "#1b2a37";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
    }
    ctx.fillStyle = "#586a7a";
    ctx.font = "9px ui-monospace, monospace";
    if (!samples.length) {
      ctx.fillText("no cwnd samples yet", pad.left + 8, pad.top + 20);
      return;
    }
    const times = samples.map((s) => s[0]);
    const minT = Math.min(...times);
    const maxT = Math.max(...times, minT + 1);
    const values = samples.flatMap((s) => [s[1], s[2]]);
    const maxV = Math.max(...values, 1);
    const xFor = (t) => pad.left + ((t - minT) / (maxT - minT || 1)) * plotW;
    const yFor = (v) => pad.top + plotH - (v / maxV) * plotH;
    ctx.strokeStyle = "#8b6b2f";
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    for (let i = 0; i < samples.length; i += 1) {
      const x = xFor(samples[i][0]);
      const y = yFor(samples[i][2]);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.setLineDash([]);
    const gradient = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
    gradient.addColorStop(0, "rgba(94,234,212,.28)");
    gradient.addColorStop(1, "rgba(94,234,212,0)");
    ctx.beginPath();
    for (let i = 0; i < samples.length; i += 1) {
      const x = xFor(samples[i][0]);
      const y = yFor(samples[i][1]);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.lineTo(xFor(samples[samples.length - 1][0]), pad.top + plotH);
    ctx.lineTo(xFor(samples[0][0]), pad.top + plotH);
    ctx.closePath();
    ctx.fillStyle = gradient;
    ctx.fill();
    ctx.strokeStyle = "#5eead4";
    ctx.lineWidth = 2;
    ctx.beginPath();
    for (let i = 0; i < samples.length; i += 1) {
      const x = xFor(samples[i][0]);
      const y = yFor(samples[i][1]);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.fillStyle = "#9fb6c7";
    ctx.font = "9px ui-monospace, monospace";
    ctx.fillText(fmtBytes(maxV), 4, pad.top + 8);
    ctx.fillText(fmtBytes(0), 12, pad.top + plotH);
    ctx.fillText(`${((minT || 0) / 1000).toFixed(1)}s`, pad.left, height - 5);
    ctx.textAlign = "right";
    ctx.fillText(`${(maxT / 1000).toFixed(2)}s`, width - pad.right, height - 5);
    ctx.textAlign = "left";
    lastCwndDraw = performance.now();
  }

  function addKv(parent, key, value) {
    const wrap = document.createElement("div");
    wrap.className = "kv";
    const k = document.createElement("span");
    k.textContent = key;
    const v = document.createElement("strong");
    v.textContent = value;
    wrap.append(k, v);
    parent.appendChild(wrap);
  }

  /* ----------------------------------------------------------- transfer UI */
  function renderTransfer() {
    const clientNode = (snapshot.nodes || []).find((n) => n.apps && n.apps.client);
    const app = clientNode ? clientNode.apps.client : null;
    const badge = $("transfer-state");
    badge.textContent = app ? app.phase : "idle";
    badge.className = `badge ${app && app.phase === "failed" ? "badge-muted" : ""}`;
    const result = app && app.result ? app.result : snapshot.transfer;
    const bytes = result ? result.bytes : 0;
    $("transfer-bytes").textContent = `${fmtInt(bytes)} / 24 KiB`;
    $("transfer-progress").value = Math.min(bytes, 24576);
    const meta = [];
    if (app) {
      meta.push(`phase ${app.phase}`);
      meta.push(`dhcp ${app.dhcp_state}`);
      if (app.lease_ip) meta.push(`lease ${app.lease_ip}`);
      if (app.target_ip) meta.push(`target ${app.target_ip}`);
      meta.push(`tcp ${app.transfer_state}`);
      if (app.error) meta.push(`error: ${app.error}`);
      if (result) {
        meta.push(`checksum 0x${(result.checksum >>> 0).toString(16).padStart(8, "0")}`);
        meta.push(`duration ${(result.duration_us / 1000).toFixed(1)} ms`);
      }
    } else {
      meta.push("waiting for the DHCP/DNS client");
    }
    $("transfer-meta").textContent = meta.join(" · ");
    const leaseBody = $("lease-body");
    leaseBody.textContent = "";
    const leases = snapshot.lease_rows || [];
    if (!leases.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 3;
      td.className = "muted";
      td.textContent = "no leases";
      tr.appendChild(td);
      leaseBody.appendChild(tr);
    } else {
      for (const lease of leases) {
        const tr = document.createElement("tr");
        const mac = document.createElement("td");
        mac.textContent = lease.mac.slice(0, 17);
        const ip = document.createElement("td");
        ip.textContent = lease.ip;
        const expires = document.createElement("td");
        const remaining = Math.max(0, (lease.expires_us - snapshot.time_us) / 1e6);
        expires.textContent = `${remaining.toFixed(1)} s`;
        tr.append(mac, ip, expires);
        leaseBody.appendChild(tr);
      }
    }
    const dns = $("dns-kv");
    dns.textContent = "";
    addKv(dns, "name", "files.stack.local");
    addKv(dns, "answers", String(snapshot.dns_answers || 0));
    addKv(dns, "target", app && app.target_ip ? app.target_ip : "—");
    addKv(dns, "transfer", result ? "verified" : "pending");
  }

  /* --------------------------------------------------------------- node UI */
  function renderNode() {
    const empty = $("node-view");
    const dynamic = $("node-dynamic");
    if (!selectedNode) {
      empty.classList.remove("hidden");
      if (dynamic) dynamic.classList.add("hidden");
      $("node-title").textContent = "Node";
      $("node-kind").textContent = "—";
      return;
    }
    const node = (snapshot.nodes || []).find((n) => n.id === selectedNode);
    if (!node) {
      empty.classList.remove("hidden");
      if (dynamic) dynamic.classList.add("hidden");
      return;
    }
    empty.classList.add("hidden");
    $("node-title").textContent = node.name;
    $("node-kind").textContent = node.kind;
    const host = $("node-view");
    // Keep the empty-state paragraph node in the DOM but hide the container.
    host.classList.add("hidden");
    let view = $("node-dynamic");
    if (!view) {
      view = document.createElement("div");
      view.id = "node-dynamic";
      $("tab-node").appendChild(view);
    }
    view.textContent = "";
    view.classList.remove("hidden");
    (node.interfaces || []).forEach((iface) => {
      const card = document.createElement("div");
      card.className = "node-interface";
      const head = document.createElement("div");
      head.className = "if-head";
      head.textContent = `if${iface.index} · ${iface.mac}`;
      const meta = document.createElement("div");
      meta.className = "if-meta";
      meta.textContent = `${iface.ip || "unassigned"} /${iface.prefix_len} · link L${iface.link} · arp ${iface.arp_requests} req / ${iface.arp_pending} pending`;
      card.append(head, meta);
      view.appendChild(card);
    });
    const stats = document.createElement("div");
    stats.className = "kv-grid";
    addKv(stats, "forwarded", String(node.forwarded));
    addKv(stats, "delivered", String(node.delivered));
    addKv(stats, "no route", String(node.dropped_no_route));
    addKv(stats, "bad frames", String(node.dropped_bad_frame));
    addKv(stats, "routes", String(node.route_count));
    addKv(stats, "sockets", String(node.socket_count));
    view.appendChild(stats);
    if (node.apps && node.apps.client) {
      const card = document.createElement("div");
      card.className = "app-card";
      const title = document.createElement("h3");
      title.textContent = "client application";
      card.appendChild(title);
      const app = node.apps.client;
      addAppLine(card, "phase", app.phase);
      addAppLine(card, "dhcp", app.dhcp_state);
      addAppLine(card, "lease", app.lease_ip || "—");
      addAppLine(card, "target", app.target_ip || "—");
      addAppLine(card, "transfer", app.transfer_state);
      if (app.result) {
        addAppLine(card, "result", `${fmtInt(app.result.bytes)} B · fnv ${(app.result.checksum >>> 0).toString(16)}`);
      }
      if (app.error) addAppLine(card, "error", app.error);
      view.appendChild(card);
    }
    if (node.apps && node.apps.dhcp_leases && node.apps.dhcp_leases.length) {
      const card = document.createElement("div");
      card.className = "app-card";
      const title = document.createElement("h3");
      title.textContent = "dhcp leases";
      card.appendChild(title);
      for (const ip of node.apps.dhcp_leases) addAppLine(card, "address", ip);
      view.appendChild(card);
    }
    if (node.kind === "server") {
      const card = document.createElement("div");
      card.className = "app-card";
      const title = document.createElement("h3");
      title.textContent = "dns service";
      card.appendChild(title);
      addAppLine(card, "answers", String(node.apps.dns_answers || 0));
      addAppLine(card, "zone", "stack.local");
      view.appendChild(card);
    }
    const nodeConns = (snapshot.connections || []).filter((c) => c.node === node.id);
    if (nodeConns.length) {
      const card = document.createElement("div");
      card.className = "app-card";
      const title = document.createElement("h3");
      title.textContent = "tcp connections";
      card.appendChild(title);
      for (const conn of nodeConns) {
        addAppLine(card, `${conn.local_port}→${conn.remote_port}`, `${conn.state} · cwnd ${fmtBytes(conn.cwnd)}`);
      }
      view.appendChild(card);
    }
  }

  function addAppLine(parent, key, value) {
    const line = document.createElement("div");
    line.className = "app-line";
    const k = document.createElement("span");
    k.textContent = key;
    const v = document.createElement("strong");
    v.textContent = value;
    line.append(k, v);
    parent.appendChild(line);
  }

  /* ------------------------------------------------------------- topology */
  const canvas = $("topology");
  const ctx = canvas.getContext("2d");

  function canvasGeometry() {
    const width = canvas.clientWidth || 900;
    const height = canvas.clientHeight || 330;
    const dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { width, height, dpr };
  }

  function project(node, width, height) {
    return {
      x: 55 + (node.x / 780) * (width - 110),
      y: 30 + (node.y / 340) * (height - 60),
    };
  }

  function drawTopology() {
    const { width, height } = canvasGeometry();
    ctx.clearRect(0, 0, width, height);
    if (!snapshot) {
      ctx.fillStyle = "#586a7a";
      ctx.font = "12px ui-monospace, monospace";
      ctx.fillText("connecting to simulation…", 24, 32);
      requestAnimationFrame(drawTopology);
      return;
    }
    const nodes = snapshot.nodes || [];
    const links = snapshot.links || [];
    const positions = new Map();
    for (const node of nodes) positions.set(node.id, project(node, width, height));
    // links
    for (const link of links) {
      const a = positions.get(link.a_node);
      const b = positions.get(link.b_node);
      if (!a || !b) continue;
      const down = !link.config.up;
      ctx.save();
      ctx.strokeStyle = down ? "#7a3040" : link.config.loss_ppm > 0 ? "#3b6a67" : "#2c4657";
      ctx.lineWidth = down ? 1.5 : 2;
      ctx.setLineDash(down ? [6, 6] : []);
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
      ctx.restore();
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2;
      ctx.fillStyle = down ? "#fb7185" : "#71879a";
      ctx.font = "9px ui-monospace, monospace";
      ctx.textAlign = "center";
      ctx.fillText(
        `L${link.id} · ${(link.config.loss_ppm / 10000).toFixed(2)}% · ${(link.config.delay_us / 1000).toFixed(0)}ms`,
        mx,
        my - 7
      );
      ctx.textAlign = "left";
    }
    // packets
    const now = performance.now();
    packets = packets.filter((packet) => now - packet.started < packet.duration + 100);
    for (const packet of packets) {
      const a = positions.get(packet.from);
      const b = positions.get(packet.to);
      if (!a || !b) continue;
      const t = Math.min(1, Math.max(0, (now - packet.started) / packet.duration));
      const eased = t * t * (3 - 2 * t);
      const x = a.x + (b.x - a.x) * eased;
      const y = a.y + (b.y - a.y) * eased - Math.sin(eased * Math.PI) * 16;
      const color = COLORS[(packet.protocol || "").toLowerCase()] || COLORS[packet.kind] || "#9fb6c7";
      ctx.save();
      ctx.globalAlpha = 0.25;
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x, y, 9, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 0.95;
      ctx.beginPath();
      ctx.arc(x, y, 3.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
    // nodes
    for (const node of nodes) {
      const pos = positions.get(node.id);
      if (!pos) continue;
      const color = COLORS[node.kind] || "#9fb6c7";
      const selected = selectedNode === node.id;
      ctx.save();
      if (selected) {
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.globalAlpha = 0.45;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 33, 0, Math.PI * 2);
        ctx.stroke();
        ctx.globalAlpha = 1;
      }
      ctx.fillStyle = "#0b141c";
      ctx.strokeStyle = color;
      ctx.lineWidth = selected ? 2 : 1.5;
      ctx.beginPath();
      if (node.kind === "router") {
        ctx.moveTo(pos.x, pos.y - 24);
        ctx.lineTo(pos.x + 24, pos.y);
        ctx.lineTo(pos.x, pos.y + 24);
        ctx.lineTo(pos.x - 24, pos.y);
        ctx.closePath();
      } else if (node.kind === "server") {
        const r = 7;
        const s = 21;
        ctx.roundRect(pos.x - s, pos.y - s, s * 2, s * 2, r);
      } else {
        ctx.arc(pos.x, pos.y, 22, 0, Math.PI * 2);
      }
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = color;
      ctx.font = "14px ui-monospace, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(node.kind === "router" ? "⌁" : node.kind === "server" ? "▣" : "◉", pos.x, pos.y + 1);
      ctx.textBaseline = "alphabetic";
      ctx.fillStyle = "#dbe6f0";
      ctx.font = "600 12px ui-monospace, monospace";
      ctx.fillText(node.name, pos.x, pos.y + 42);
      const ip = (node.interfaces || []).map((i) => i.ip).filter(Boolean).join(" · ") || "unassigned";
      ctx.fillStyle = "#71879a";
      ctx.font = "9.5px ui-monospace, monospace";
      ctx.fillText(ip, pos.x, pos.y + 55);
      if (node.apps && node.apps.client) {
        ctx.fillStyle = node.apps.client.phase === "failed" ? "#fb7185" : "#5eead4";
        ctx.font = "9px ui-monospace, monospace";
        ctx.fillText(node.apps.client.phase, pos.x, pos.y + 68);
      }
      ctx.textAlign = "left";
      ctx.restore();
    }
    requestAnimationFrame(drawTopology);
  }

  function nodeAt(x, y) {
    if (!snapshot) return null;
    const width = canvas.clientWidth || 900;
    const height = canvas.clientHeight || 330;
    let best = null;
    let bestDistance = 36;
    for (const node of snapshot.nodes || []) {
      const pos = project(node, width, height);
      const distance = Math.hypot(pos.x - x, pos.y - y);
      if (distance < bestDistance) {
        bestDistance = distance;
        best = node;
      }
    }
    return best;
  }

  canvas.addEventListener("click", (event) => {
    const rect = canvas.getBoundingClientRect();
    const node = nodeAt(event.clientX - rect.left, event.clientY - rect.top);
    if (node) {
      selectedNode = node.id;
      setTab("node");
      renderNode();
    }
  });
  canvas.addEventListener("mousemove", (event) => {
    const rect = canvas.getBoundingClientRect();
    canvas.style.cursor = nodeAt(event.clientX - rect.left, event.clientY - rect.top)
      ? "pointer"
      : "default";
  });

  /* ------------------------------------------------------------ formatting */
  function fmtInt(value) {
    return Number(value || 0).toLocaleString("en-US");
  }
  function fmtBytes(value) {
    const bytes = Number(value || 0);
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${Math.round(bytes)} B`;
  }
  function fmtTraceTime(us) {
    const ms = us / 1000;
    if (ms >= 1000) return `${(ms / 1000).toFixed(3)} s`;
    return `${ms.toFixed(2)} ms`;
  }

  /* --------------------------------------------------------------- controls */
  $("btn-run").addEventListener("click", async () => {
    if (!snapshot) return;
    if (snapshot.playing) {
      await control("pause");
    } else if (snapshot.terminal) {
      const reset = await control("reset", { seed: snapshot.seed });
      if (reset) await control("play");
    } else {
      await control("play");
    }
  });
  $("btn-step").addEventListener("click", () => control("step", { ms: 50 }));
  $("btn-reset").addEventListener("click", () => {
    const seed = Number($("seed-input").value) || 1;
    clearTransient();
    selectedTrace = null;
    control("reset", { seed });
  });
  $("speed-select").addEventListener("change", (event) => {
    control("speed", { percent: Number(event.target.value) });
  });
  $("kind-filter").addEventListener("change", renderLog);
  $("follow-log").addEventListener("change", renderLog);
  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => setTab(button.dataset.tab));
  });
  document.addEventListener("keydown", (event) => {
    const tag = (event.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "select" || tag === "textarea") return;
    if (event.code === "Space") {
      event.preventDefault();
      $("btn-run").click();
    } else if (event.code === "ArrowRight") {
      event.preventDefault();
      $("btn-step").click();
    } else if (event.key === "r" || event.key === "R") {
      $("btn-reset").click();
    }
  });
  window.addEventListener("resize", () => {
    if (selectedConn) drawCwnd(selectedConn);
  });

  /* --------------------------------------------------------------- transport */
  function startPolling() {
    setInterval(async () => {
      if (sse && sse.readyState === 1) return;
      if (Date.now() - lastMessageAt < 2500) return;
      try {
        const next = await api("/api/state");
        setConnStatus("polling", "status-idle");
        setSnapshot(next);
      } catch (error) {
        setConnStatus("offline", "status-failed");
      }
    }, 1200);
  }

  async function boot() {
    if (!TOKEN) {
      showBanner("Missing capability token. Open the URL printed by the Stack launcher.", false);
      setConnStatus("no token", "status-failed");
      return;
    }
    setConnStatus("connecting", "status-idle");
    try {
      const first = await api("/api/state");
      setSnapshot(first);
      setConnStatus(sse ? "live" : "polling", sse ? "status-live" : "status-idle");
    } catch (error) {
      showBanner(`Cannot reach Studio API — ${error.message}`, false);
      setConnStatus("offline", "status-failed");
    }
    if (window.EventSource) {
      sse = new EventSource(`/api/stream?token=${encodeURIComponent(TOKEN)}`);
      sse.addEventListener("state", (event) => {
        try {
          setConnStatus("live", "status-live");
          setSnapshot(JSON.parse(event.data));
        } catch (error) {
          showBanner("Bad SSE snapshot", false);
        }
      });
      sse.addEventListener("open", () => setConnStatus("live", "status-live"));
      sse.addEventListener("error", () => setConnStatus("polling", "status-idle"));
    }
    startPolling();
    requestAnimationFrame(drawTopology);
  }

  boot();
})();
