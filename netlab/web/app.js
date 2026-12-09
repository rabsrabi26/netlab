"use strict";
/* All network-supplied text is inserted as text nodes, never as HTML. */
const $ = s => document.querySelector(s);
function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
function svg(tag, attrs = {}, ...kids) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
const css = (e, vars) => { for (const [k, v] of Object.entries(vars)) e.style.setProperty(k, v); return e; };
const num = v => v == null ? "—" : Number(v).toLocaleString("en", v && Math.abs(v) < 1 ? { maximumSignificantDigits: 2 } : { maximumFractionDigits: 2 });
function bytes(n) { const u = ["B", "kB", "MB", "GB"]; let i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; } return num(+n.toFixed(1)) + " " + u[i]; }

/* ---------- Icons: original 24x24 line drawings ---------- */
const ICONS = {
  home: "M4 11l8-7 8 7M6 10v10h12V10M10 20v-6h4v6",
  devices: "M12 9V5M12 15v4M9 12H5M15 12h4M9 9h6v6H9zM10 3h4v2h-4zM10 19h4v2h-4zM3 10h2v4H3zM19 10h2v4h-2z",
  latency: "M3 12h4l2-6 4 13 3-9 2 2h3",
  dns: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  speed: "M4 18a9 9 0 1116 0M12 14l5-5M11 15a1.5 1.5 0 103 0 1.5 1.5 0 00-3 0",
  snmp: "M3 7h18v10H3zM7 11v2M11 11v2M15 11v2M18 11v2",
  pcap: "M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h5",
  capture: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 8.500a3.500 3.500 0 100 7 3.500 3.500 0 000-7z",
  wifi: "M3 9.500a13 13 0 0118 0M6 13a9 9 0 0112 0M9 16.500a4.500 4.500 0 016 0M12 20h.01",
  survey: "M3 6l6-3 6 3 6-3v15l-6 3-6-3-6 3zM9 3v15M15 6v15",
  history: "M4 12a8 8 0 102.5-5.800L4 8.500M4 4v4.500h4.500M12 8v5l3 2",
  good: "M12 3a9 9 0 100 18 9 9 0 000-18zM8 12.500l3 3 5-6",
  warn: "M12 4l9 16H3zM12 10v4M12 17h.01",
  bad: "M12 3a9 9 0 100 18 9 9 0 000-18zM9 9l6 6M15 9l-6 6",
  info: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v5M12 8h.01",
  run: "M8 5l11 7-11 7z", upload: "M12 16V4M7 9l5-5 5 5M4 20h16", download: "M12 4v12M7 11l5 5 5-5M4 20h16",
  sun: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.500 1.500M17.500 17.500L19 19M19 5l-1.500 1.500M6.500 17.500L5 19",
  moon: "M20 14A8 8 0 1110 4a7 7 0 0010 10z", auto: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 3v18M12 7l6 2M12 12h9M12 17l6-2",
  traceroute: "M5 19a2 2 0 100-4 2 2 0 000 4zM19 9a2 2 0 100-4 2 2 0 000 4zM7 17h7a3 3 0 000-6h-4a3 3 0 010-6h7",
  cellular: "M4 20v-3M9 20v-7M14 20V9M19 20V4",
  coverage: "M12 21s-7-6.500-7-11.500a7 7 0 0114 0C19 14.500 12 21 12 21zM12 12a2.500 2.500 0 100-5 2.500 2.500 0 000 5z",
  internet: "M7 18a5 5 0 01-.5-10A6 6 0 0118 9.500 4.300 4.300 0 0117.500 18M12 11v9M9 17l3 3 3-3",
  usage: "M12 3a9 9 0 109 9h-9zM15 3.500A9 9 0 0120.500 9H15z",
  doctor: "M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5",
  print: "M7 9V3h10v6M7 18H4V9h16v9h-3M7 14h10v7H7z",
  router: "M3 14h18v6H3zM7 17h.01M11 17h.01M12 14v-3M8 8a6 6 0 018 0M5.500 5a10 10 0 0113 0",
  computer: "M4 5h16v11H4zM2 20h20M9 16v4M15 16v4",
  phone: "M8 2h8a1 1 0 011 1v18a1 1 0 01-1 1H8a1 1 0 01-1-1V3a1 1 0 011-1zM11 19h2",
  printer: "M7 9V3h10v6M7 18H4V9h16v9h-3M7 14h10v7H7z",
  camera: "M3 7h12v10H3zM15 11l6-4v10l-6-4",
  server: "M4 4h16v7H4zM4 13h16v7H4zM8 7.500h.01M8 16.500h.01",
  unknown: "M5 5h14v14H5zM10 10a2 2 0 113 2c-1 .500-1 1-1 2M12 17h.01",
};
const icon = name => svg("svg", { class: "i", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[name] || ICONS.unknown }));

/* ---------- Tooltip and charts ---------- */
function tip(node, text) {
  const t = $("#tip");
  node.classList.add("hit");
  node.addEventListener("pointermove", e => {
    t.textContent = text; t.hidden = false;
    t.style.left = Math.min(e.clientX + 12, innerWidth - t.offsetWidth - 8) + "px";
    t.style.top = Math.max(e.clientY - t.offsetHeight - 10, 4) + "px";
  });
  node.addEventListener("pointerleave", () => t.hidden = true);
  return node;
}
function chart(height, label, draw) {
  const box = el("div", { className: "chart" });
  let last = 0;
  new ResizeObserver(() => {
    const w = Math.round(box.clientWidth);
    if (!w || w === last) return;
    last = w;
    const s = svg("svg", { height, viewBox: `0 0 ${w} ${height}`, role: "img", "aria-label": label });
    draw(s, w, height); box.replaceChildren(s);
  }).observe(box);
  return box;
}
const niceMax = v => { if (!(v > 0)) return 1; const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 2.5, 5, 10].find(m => m * p >= v) * p; };
function yAxis(s, w, h, max, pad) {
  for (let i = 0; i <= 4; i++) {
    const y = h - pad.b - (h - pad.b - pad.t) * i / 4;
    s.append(svg("line", { class: "grid", x1: pad.l, x2: w - pad.r, y1: y, y2: y }),
             svg("text", { x: pad.l - 8, y: y + 4, "text-anchor": "end" }, num(+(max * i / 4).toPrecision(3))));
  }
}
/* Line chart. A null value is a gap, marked with a cross on the baseline. */
function lineChart(values, label, unit, xName, area) {
  return chart(230, label, (s, w, h) => {
    const pad = { l: 52, r: 12, t: 10, b: 28 }, max = niceMax(Math.max(0, ...values.filter(v => v != null)));
    const n = values.length, step = (w - pad.l - pad.r) / Math.max(n, 1);
    const x = i => pad.l + step * (i + .5), y = v => h - pad.b - (h - pad.b - pad.t) * v / max;
    yAxis(s, w, h, max, pad);
    let run = [];
    const flush = () => {
      if (!run.length) return;
      const d = "M" + run.map(([a, b]) => `${a},${b}`).join("L");
      if (area) s.append(svg("path", { d: `${d}L${run.at(-1)[0]},${h - pad.b}L${run[0][0]},${h - pad.b}Z`, fill: "var(--s1)", opacity: .14 }));
      s.append(svg("path", { d, fill: "none", stroke: "var(--s1)", "stroke-width": 2, "stroke-linejoin": "round" }));
      run = [];
    };
    values.forEach((v, i) => v == null ? flush() : run.push([x(i), y(v)])); flush();
    values.forEach((v, i) => {
      if (v == null) s.append(svg("text", { x: x(i), y: h - pad.b - 3, "text-anchor": "middle", class: "strong" }, "×"));
      else if (n <= 60) s.append(svg("circle", { cx: x(i), cy: y(v), r: 4, fill: "var(--s1)", stroke: "var(--panel)", "stroke-width": 2 }));
      s.append(tip(svg("rect", { x: pad.l + step * i, y: pad.t, width: step, height: h - pad.t - pad.b, fill: "transparent" }),
        `${xName(i)}\n${v == null ? "Lost" : num(v) + " " + unit}`));
    });
    const every = Math.ceil(n / Math.max(1, Math.floor((w - pad.l) / 70)));
    for (let i = 0; i < n; i += every) s.append(svg("text", { x: x(i), y: h - 8, "text-anchor": "middle" }, xName(i)));
  });
}
/* Horizontal bars with direct labels: [{name, value, text}] */
function barList(items, label) {
  const row = 34;
  return chart(items.length * row + 4, label, (s, w) => {
    const left = Math.min(170, w * .38), right = 82, max = Math.max(...items.map(i => i.value), 1e-9), chars = Math.floor(left / 7);
    items.forEach((it, i) => {
      const y = i * row + 6, len = it.value > 0 ? Math.max(3, (w - left - right) * it.value / max) : 0, r = Math.min(4, len);
      const name = it.name.length > chars ? it.name.slice(0, chars - 1) + "…" : it.name;
      s.append(svg("text", { x: 0, y: y + 15, class: "strong" }, name),
        svg("path", { d: `M${left},${y + 2}h${len - r}q${r},0 ${r},${r}v${18 - 2 * r}q0,${r} ${-r},${r}h${r - len}z`, fill: it.color || "var(--s1)" }),
        svg("text", { x: left + len + 8, y: y + 15 }, it.text),
        tip(svg("rect", { x: 0, y: y - 4, width: w, height: row, fill: "transparent" }), `${it.name}\n${it.text}`));
    });
  });
}
/* Wi-Fi spectrum: one hump per access point, spanning its channel width. */
const RANGES = { "2.4": [2400, 2484], "5": [5160, 5845], "6": [5935, 7125] };
function spectrum(aps, band, best) {
  const chFreq = c => band === "2.4" ? 2407 + 5 * c : (band === "6" ? 5950 : 5000) + 5 * c;
  return chart(250, `${band} GHz signal by frequency`, (s, w, h) => {
    const pad = { l: 44, r: 8, t: 18, b: 28 };
    let [lo, hi] = RANGES[band];
    for (const a of aps) { lo = Math.min(lo, a.freq_mhz - (a.width_mhz || 20) / 2); hi = Math.max(hi, a.freq_mhz + (a.width_mhz || 20) / 2); }
    const x = f => pad.l + (w - pad.l - pad.r) * (f - lo) / (hi - lo);
    const y = d => h - pad.b - (h - pad.b - pad.t) * (Math.max(-100, Math.min(-20, d)) + 100) / 80;
    for (const d of [-100, -80, -60, -40, -20]) s.append(svg("line", { class: "grid", x1: pad.l, x2: w - pad.r, y1: y(d), y2: y(d) }),
      svg("text", { x: pad.l - 8, y: y(d) + 4, "text-anchor": "end" }, d));
    if (best) s.append(svg("rect", { x: x(chFreq(best) - 10), y: pad.t, width: x(chFreq(best) + 10) - x(chFreq(best) - 10), height: h - pad.t - pad.b, fill: "var(--good)", opacity: .13 }),
      svg("text", { x: x(chFreq(best)), y: 12, "text-anchor": "middle", class: "strong" }, "Suggested " + best));
    const taken = [];
    for (const a of [...aps].sort((p, q) => q.signal_dbm - p.signal_dbm)) {
      const half = (a.width_mhz || (band === "2.4" ? 22 : 20)) / 2, a0 = x(a.freq_mhz - half), a1 = x(a.freq_mhz + half), mid = x(a.freq_mhz);
      const base = y(-100), top = y(a.signal_dbm);
      s.append(tip(svg("path", { d: `M${a0},${base}Q${mid},${2 * top - base} ${a1},${base}`, fill: "var(--wifi)", "fill-opacity": .14, stroke: "var(--wifi)", "stroke-width": 2 }),
        `${a.ssid}\nChannel ${a.channel}, ${a.signal_dbm} dBm\n${a.bssid}`));
      const name = a.ssid.slice(0, 16), wide = name.length * 7;
      if (!taken.some(t => Math.abs(t.x - mid) < (t.w + wide) / 2 && Math.abs(t.y - top) < 14)) {
        taken.push({ x: mid, y: top, w: wide });
        s.append(svg("text", { x: mid, y: top - 5, "text-anchor": "middle", class: "strong" }, name));
      }
    }
    const marks = band === "2.4" ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] : band === "5" ? [36, 44, 52, 60, 100, 116, 132, 149, 161] : [5, 37, 69, 101, 133, 165, 197, 229];
    let prev = -99;
    for (const c of marks) { const px = x(chFreq(c)); if (px - prev >= 24) { s.append(svg("text", { x: px, y: h - 8, "text-anchor": "middle" }, c)); prev = px; } }
  });
}

/* ---------- Shared pieces ---------- */
const panel = (title, ...kids) => el("div", { className: "panel" }, title && el("h2", { textContent: title }), ...kids);
function findings(list) {
  return panel("Findings", el("ul", { className: "findings" }, list.map(f =>
    el("li", { className: f.level }, icon(f.level), el("b", { textContent: f.level === "bad" ? "Problem" : f.level === "warn" ? "Warning" : f.level }), el("span", { textContent: f.text })))));
}
function tile(label, value, unit, ico, level, note) {
  return el("div", { className: "tile " + (level || "") }, el("div", { className: "label" }, icon(ico), label),
    el("div", { className: "big" }, value, unit && el("small", { textContent: unit })),
    note && el("div", { className: "note", textContent: note }));
}
const tiles = (...t) => el("div", { className: "tiles" }, t);
function dataTable(rows, title, open) {
  if (!rows || !rows.length) return null;
  const keys = Object.keys(rows[0]);
  return el("details", { className: "panel", open: !!open }, el("summary", { textContent: title }),
    el("div", { className: "scroll" }, el("table", {}, el("tr", {}, keys.map(k => el("th", { textContent: k.replaceAll("_", " ") }))),
      rows.map(r => el("tr", {}, keys.map(k => el("td", { textContent: r[k] ?? "—" })))))));
}
function empty(ico, title, text, action) {
  return el("div", { className: "panel empty" }, icon(ico), el("h2", { textContent: title }), el("p", { textContent: text }), action);
}
const grade = (v, good, warn) => v == null ? "bad" : v < good ? "good" : v < warn ? "warn" : "bad";
const WORD = { good: "Good", warn: "Fair", bad: "Poor" };
function rated(label, v, unit, ico, good, warn) { const g = grade(v, good, warn); return tile(label, num(v), v == null ? "" : unit, ico, g, WORD[g]); }

/* ---------- Devices ---------- */
function deviceType(r) {
  const p = r.open_ports || "";
  if (/\.(1|254)$/.test(r.ip) || p.includes("winbox")) return ["router", "Router or gateway"];
  if (/9100|631|515/.test(p)) return ["printer", "Printer"];
  if (p.includes("rtsp")) return ["camera", "Camera"];
  if (/rdp|smb|netbios/.test(p)) return ["computer", "Computer"];
  if (/ssh|http|dns/.test(p)) return ["server", "Server or appliance"];
  if ((r.vendor || "").startsWith("Private")) return ["phone", "Phone or laptop"];
  return ["unknown", "Unknown type"];
}
function networkMap(rows, me, onPick) {
  const others = rows.filter(r => r.ip !== me), shown = others.slice(0, 24);
  return chart(420, `${rows.length} devices found`, (s, w, h) => {
    const cx = w / 2, cy = h / 2, rx = Math.max(60, Math.min(w / 2 - 44, 420)), ry = h / 2 - 44;
    shown.forEach((r, i) => {
      const a = -Math.PI / 2 + 2 * Math.PI * i / shown.length, k = shown.length > 12 && i % 2 ? .62 : 1;
      const x = cx + rx * k * Math.cos(a), y = cy + ry * k * Math.sin(a), [type, typeName] = deviceType(r);
      const risky = /telnet|\/ftp/.test(r.open_ports || ""), ring = risky ? "var(--warn)" : type === "router" ? "var(--wifi)" : "var(--wired)";
      const g = svg("g", { tabindex: 0, role: "button", "aria-label": `${typeName} ${r.ip}` });
      const art = icon(type); art.setAttribute("x", x - 11); art.setAttribute("y", y - 11); art.setAttribute("width", 22); art.setAttribute("height", 22);
      art.style.color = "var(--ink)";
      g.append(svg("circle", { cx: x, cy: y, r: 21, fill: "var(--panel)", stroke: ring, "stroke-width": 2.5 }), art);
      if (risky) { const m = icon("warn"); Object.entries({ x: x + 10, y: y - 28, width: 18, height: 18 }).forEach(([a, b]) => m.setAttribute(a, b)); m.style.color = "var(--warn)"; m.style.fill = "var(--panel)"; g.append(m); }
      if (shown.length <= 12 || w > 560) g.append(svg("text", { x, y: y + 36, "text-anchor": "middle" }, r.ip));
      g.onclick = onPick; g.onkeydown = e => { if (e.key === "Enter") onPick(); };
      s.append(svg("line", { class: "grid", x1: cx, y1: cy, x2: x, y2: y, "stroke-width": 1.5 }));
      s.prepend(s.lastChild);
      s.append(tip(g, `${typeName} (guess)\n${r.ip}${r.name ? "\n" + r.name : ""}${r.open_ports ? "\nOpen: " + r.open_ports : ""}`));
    });
    const mine = icon("computer"); Object.entries({ x: cx - 16, y: cy - 16, width: 32, height: 32 }).forEach(([a, b]) => mine.setAttribute(a, b)); mine.style.color = "#fff";
    s.append(svg("circle", { cx, cy, r: 31, fill: "var(--wired)" }), mine,
      svg("text", { x: cx, y: cy + 48, "text-anchor": "middle", class: "strong" }, "This device"));
    if (others.length > shown.length) s.append(svg("text", { x: w - 4, y: h - 4, "text-anchor": "end" }, `+${others.length - shown.length} more in the list`));
  });
}
function deviceCards(rows) {
  return el("div", { className: "cards" }, rows.map(r => {
    const [type, typeName] = deviceType(r);
    return el("article", { className: "item" },
      el("header", {}, icon(type), el("div", {}, el("h3", { textContent: r.ip }), el("small", { textContent: typeName + " (guess)" }))),
      r.name && el("div", { textContent: r.name }),
      r.mac && el("small", { textContent: [r.mac, r.vendor].filter(Boolean).join(", ") }),
      r.open_ports && el("div", { className: "chips" }, r.open_ports.split(", ").map(p =>
        el("span", { className: "chip" + (/telnet|\/ftp/.test(p) ? " warn" : ""), textContent: p }))));
  }));
}

/* ---------- Result views, one per kind ---------- */
function signalBars(dbm) {
  const n = dbm >= -55 ? 4 : dbm >= -67 ? 3 : dbm >= -75 ? 2 : 1;
  return svg("svg", { class: "bars", viewBox: "0 0 38 30", role: "img", "aria-label": `${n} of 4 bars` },
    [0, 1, 2, 3].map(i => svg("rect", { x: i * 10, y: 22 - i * 7, width: 7, height: 8 + i * 7, rx: 2, class: i < n ? "on" : "" })));
}
const VIEWS = {
  discovery: d => [
    tiles(tile("Devices found", num(d.rows.length), "", "devices"),
      tile("With open ports", num(d.rows.filter(r => r.open_ports).length), "", "server"),
      tile("Subnet", d.subnet, "", "dns")),
    findings(d.findings), deviceCards(d.rows), dataTable(d.rows, "Data table")],
  latency: d => {
    const m = d.summary;
    return [tiles(rated("Average latency", m.avg_ms, "ms", "latency", 50, 150), rated("Jitter", m.jitter_ms, "ms", "latency", 15, 30),
        rated("Packet loss", m.loss_pct, "%", "bad", 0.001, 2.5), tile("95th percentile", num(m.p95_ms), m.p95_ms == null ? "" : "ms", "speed")),
      panel("Latency per probe, ms (× means lost)", lineChart(d.rows.map(r => r.ms), "Latency per probe", "ms", i => "#" + (i + 1))),
      findings(d.findings), dataTable([m], "Summary statistics"), dataTable(d.rows, "Data table")];
  },
  dns: d => [panel("Lookup time per try", barList(d.rows.map(r => ({ name: "Try " + r.try, value: r.ms || 0, text: r.ms == null ? "Failed" : num(r.ms) + " ms" })), "DNS lookup times")),
    findings(d.findings), dataTable(d.rows, "Answers", true)],
  throughput: d => [tiles(...d.rows.map(r => tile(r.direction === "upload" ? "Upload" : "Download", num(r.Mbps), "Mbps", r.direction === "upload" ? "upload" : "download"))),
    panel("Throughput", barList(d.rows.map(r => ({ name: r.direction, value: r.Mbps, text: num(r.Mbps) + " Mbps" })), "Throughput")),
    findings(d.findings), dataTable(d.rows, "Data table")],
  wifi: d => {
    const out = [findings(d.findings)];
    for (const [band, scores] of Object.entries(d.channels || {}).sort((a, b) => a[0] - b[0])) {
      const best = [...scores].sort((a, b) => a.score - b.score || a.overlapping_aps - b.overlapping_aps)[0];
      out.push(panel(`${band} GHz spectrum (dBm)`, spectrum(d.rows.filter(r => r.band === band), band, best.channel)),
        panel(`${band} GHz interference by channel (shorter is better)`, barList(scores.map(c => ({ name: "Channel " + c.channel, value: Math.log10(1 + c.score), text: `${c.overlapping_aps} AP(s)` })), "Channel interference")));
    }
    out.push(panel("Access points", d.rows.map(r => el("div", { className: "ap" }, signalBars(r.signal_dbm),
      el("div", {}, el("h3", { textContent: r.ssid }), el("small", { textContent: `${r.bssid}, ${r.band} GHz channel ${r.channel}, ${r.security}` })),
      el("strong", { textContent: r.signal_dbm + " dBm" })))), dataTable(d.rows, "Data table"));
    return out;
  },
  traceroute: d => [tiles(tile("Hops", num(d.rows.length), "", "traceroute"), tile("Destination", d.address, "", "dns")),
    panel("Path", el("ol", { className: "hops" }, d.rows.map(r => el("li", { className: r.address === "*" ? "silent" : "" },
      el("b", { textContent: r.hop }), el("span", { textContent: r.address === "*" ? "No reply" : r.address }),
      el("span", { textContent: r.ms == null ? "" : num(r.ms) + " ms" }))))),
    panel("Time to each hop", barList(d.rows.filter(r => r.ms != null).map(r => ({ name: `${r.hop}. ${r.address}`, value: r.ms, text: num(r.ms) + " ms" })), "Hop times")),
    findings(d.findings), dataTable(d.rows, "Data table")],
  internet: d => [tiles(...d.rows.map(r => tile(r.direction === "upload" ? "Upload" : "Download", num(r.Mbps), "Mbps", r.direction === "upload" ? "upload" : "download")),
      tile("Request time", num(d.request_ms), "ms", "latency"), d.network_type && tile("Network", d.network_type.toUpperCase(), "", "cellular", "", d.operator)),
    findings(d.findings), dataTable(d.rows, "Data table")],
  cellular: d => {
    const s = d.rows.find(r => r.serving === "yes"), power = s?.rsrp ?? s?.dbm;
    const rated2 = (label, v, unit, good, fair) => { const g = v == null ? "" : v >= good ? "good" : v >= fair ? "warn" : "bad";
      return tile(label, v == null ? "—" : num(v), v == null ? "" : unit, "cellular", g, v == null ? "Not reported" : WORD[g]); };
    return [tiles(tile("Network", s?.type || "None", "", "cellular", "", d.operator),
        rated2("Signal power", power, "dBm", -90, -105), rated2("Quality (RSRQ)", s?.rsrq, "dB", -10, -15), rated2("SINR", s?.sinr, "dB", 13, 0)),
      findings(d.findings),
      panel("Cells in range", d.rows.map(r => el("div", { className: "ap" }, signalBars((r.rsrp ?? r.dbm ?? -140) + 30),
        el("div", {}, el("h3", { textContent: `${r.type}${r.serving === "yes" ? " (connected)" : ""}` }),
          el("small", { textContent: [["Cell", r.cell_id], ["PCI", r.pci], ["Area", r.area_code], ["Band", r.band]].filter(x => x[1] != null).map(x => x.join(" ")).join(", ") })),
        el("strong", { textContent: (r.rsrp ?? r.dbm ?? "—") + " dBm" })))),
      dataTable(d.rows, "Data table")];
  },
  usage: d => {
    const sum = k => d.rows.reduce((a, r) => a + r[k], 0);
    return [tiles(tile("Downloading now", num(+sum("down_Mbps").toFixed(3)), "Mbps", "download"), tile("Uploading now", num(+sum("up_Mbps").toFixed(3)), "Mbps", "upload"),
        tile("Received", bytes(sum("received_MB") * 1e6), "", "usage"), tile("Sent", bytes(sum("sent_MB") * 1e6), "", "usage")),
      findings(d.findings),
      panel("Total traffic per interface", barList(d.rows.slice(0, 10).map(r => ({ name: r.interface, value: r.received_MB + r.sent_MB, text: bytes((r.received_MB + r.sent_MB) * 1e6) })), "Data per interface")),
      dataTable(d.rows, "Data table", true)];
  },
  coverage: d => [panel("Saved walk", trackPlot(d.rows), coverageLegend()), dataTable(d.rows, "Data table")],
  doctor: d => {
    const text = d.rows.map(r => `${r.status.toUpperCase()}  ${r.check}: ${r.detail}`).join("\n");
    const copy = el("button", { type: "button" }, icon("pcap"), "Copy report"), box = el("textarea", { readOnly: true, rows: 10, value: text, ariaLabel: "Setup report" });
    copy.onclick = async () => { box.select(); try { await navigator.clipboard.writeText(text); } catch { document.execCommand("copy"); } copy.replaceChildren(icon("good"), "Copied"); };
    return [findings(d.findings), panel("Report to share when asking for help", box, el("p", { className: "row" }, copy),
      el("p", { className: "hint", textContent: "It can include your local IP address. Remove anything private before sharing." }))];
  },
  pcap: d => {
    const m = d.summary, top = d.rows.slice(0, 8), rest = d.rows.slice(8).reduce((a, r) => a + r.packets, 0);
    if (rest) top.push({ protocol: "Other", packets: rest });
    const last = d.timeline.at(-1)?.second || 0, width = Math.max(1, Math.ceil((last + 1) / 120)), bins = Array(Math.floor(last / width) + 1).fill(0);
    for (const t of d.timeline) bins[Math.floor(t.second / width)] += t.bytes * 8 / width / 1e6;
    return [d.saved_to && panel("", el("p", { textContent: "Capture saved to " + d.saved_to })),
      tiles(tile("Packets", num(m.packets), "", "pcap"), tile("Data", bytes(m.bytes), "", "download"),
        tile("Duration", num(m.duration_s), "s", "history"), tile("Average rate", num(m.avg_mbps), m.avg_mbps == null ? "" : "Mbps", "speed")),
      findings(d.findings),
      d.access_points?.length && panel("Wi-Fi access points in this capture", barList(d.access_points.map(a => ({ name: a.ssid, value: a.beacons || 1,
        text: `ch ${a.channel ?? "?"}, ${a.security}${a.avg_signal_dbm == null ? "" : ", " + a.avg_signal_dbm + " dBm"}` })), "Access points by beacons")),
      d.wifi_senders?.length && panel("Busiest Wi-Fi transmitters (frames)", barList(d.wifi_senders.map(r => ({ name: r.station, value: r.frames, text: num(r.frames) })), "Wi-Fi transmitters")),
      dataTable(d.access_points, "Access point table"), dataTable(d.deauths, "Deauthentication and disassociation frames", true),
      panel(`Traffic over time, Mbps (${width} s per point)`, lineChart(bins.map(v => +v.toFixed(4)), "Traffic over time", "Mbps", i => i * width + " s", true)),
      panel("Packets by protocol", barList(top.map(r => ({ name: r.protocol, value: r.packets, text: num(r.packets) })), "Protocols")),
      d.talkers.length && panel("Top senders", barList(d.talkers.map(r => ({ name: r.source, value: r.bytes, text: bytes(r.bytes) })), "Top senders")),
      dataTable(d.flows, "Top flows"), dataTable(d.rows, "Protocol table")];
  },
  snmp: d => [findings(d.findings),
    el("div", { className: "cards" }, d.rows.map(r => el("article", { className: "item" },
      el("header", {}, icon("snmp"), el("div", {}, el("h3", { textContent: r.name }), el("small", { textContent: num(r.speed_mbps) + " Mbps link" }))),
      el("div", { className: "chips" }, el("span", { className: "chip " + (r.status === "up" ? "good" : "bad"), textContent: "Link " + r.status }),
        (r.in_errors_new || r.out_errors_new) ? el("span", { className: "chip bad", textContent: "New errors" }) : null),
      [["In", "in", "var(--s1)"], ["Out", "out", "var(--s2)"]].map(([label, k, colour]) => {
        const fill = el("i"); css(fill, { width: Math.min(100, r[k + "_util_pct"] || 0) + "%" });
        return css(el("div", { className: "meter" }, el("span", { textContent: label }), el("div", {}, fill),
          el("span", { textContent: `${num(r[k + "_mbps"])} Mbps${r[k + "_util_pct"] == null ? "" : `, ${r[k + "_util_pct"]}%`}` })), { "--k": colour });
      })))),
    dataTable([d.device], "Device details"), dataTable(d.rows, "Data table")],
  survey: d => { const c = el("canvas", { className: "plan", width: 900, height: 550 }); drawHeat(c, null, d.rows);
    return [panel("Saved survey (floor plan images are not stored)", c, heatLegend()), dataTable(d.rows, "Data table")]; },
};
VIEWS.capture = VIEWS.pcap;
const render = (kind, data) => (VIEWS[kind] ? VIEWS[kind](data) : [dataTable(data.rows, "Results", true)]).filter(Boolean);

/* ---------- Server calls ---------- */
async function api(path, opts) {
  const r = await fetch(path, opts);
  const j = await r.json();
  if (!r.ok) {
    const error = Error(j.error || r.statusText);
    error.status = r.status;
    throw error;
  }
  return j;
}
const post = (path, body, raw) => api(path, { method: "POST", headers: { "X-NetLab": "1" }, body: raw ? body : JSON.stringify(body) });
let busy = false;
async function task(button, status, message, fn) {
  if (busy) { status.className = "status"; status.textContent = "Another test is still running. Wait for it to finish."; return; }
  busy = true; button.disabled = true;
  const started = Date.now(), clock = el("span");
  status.className = "status"; status.replaceChildren(el("span", { textContent: message }), clock, el("progress"));
  const timer = setInterval(() => clock.textContent = Math.round((Date.now() - started) / 1000) + " s", 500);
  try { await fn(); status.replaceChildren(); }
  catch (e) { status.className = "status error"; status.replaceChildren(icon("bad"), el("span", { textContent: e.message })); }
  finally { clearInterval(timer); busy = false; button.disabled = !!(button.classList.contains("go") && button.closest(".page")?.querySelector(".platform")); }
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const terminalTaskStates = new Set(["completed", "failed", "cancelled"]);

async function backgroundTask(button, status, kind, params, out) {
  if (busy) {
    status.className = "status";
    status.textContent = "Another test is still running. Wait for it to finish.";
    return;
  }

  busy = true;
  button.disabled = true;

  const started = Date.now();
  const label = params.label || "";
  delete params.label;

  const cancel = el("button", { type: "button" }, "Cancel");
  let taskId = null;
  let cancelPending = false;

  const showError = message => {
    status.className = "status error";
    status.replaceChildren(icon("bad"), el("span", { textContent: message }));
  };

  cancel.onclick = async () => {
    if (!taskId || cancelPending || cancel.disabled) return;
    cancelPending = true;
    cancel.disabled = true;
    try {
      await post("/api/tasks/cancel?id=" + encodeURIComponent(taskId), {});
      cancel.textContent = "Cancellation requested";
    } catch (e) {
      cancel.textContent = "Checking task…";
    }
  };

  const updateStatus = snapshot => {
    const elapsed = Math.round((Date.now() - started) / 1000);
    const progress = el("progress");
    if (typeof snapshot.progress === "number") {
      progress.max = 100;
      progress.value = snapshot.progress;
    }

    const description = snapshot.message || snapshot.state;
    cancel.disabled = cancelPending || terminalTaskStates.has(snapshot.state);
    status.className = "status";
    status.replaceChildren(
      el("span", { textContent: description }),
      el("span", { textContent: elapsed + " s" }),
      progress,
      cancel
    );
  };

  try {
    let snapshot = await post("/api/tasks", {
      action: kind,
      params,
      label
    });

    taskId = snapshot.task_id;
    if (!taskId) throw Error("The server did not return a task ID.");

    updateStatus(snapshot);

    let pollDelay = 750;
    let pollErrors = 0;

    while (!terminalTaskStates.has(snapshot.state)) {
      await delay(pollDelay);

      try {
        snapshot = await api("/api/tasks?id=" + encodeURIComponent(taskId));
        pollErrors = 0;
        pollDelay = 750;
        updateStatus(snapshot);
      } catch (e) {
        if (e.status && e.status < 500 && e.status !== 408 && e.status !== 429) {
          throw e;
        }

        pollErrors += 1;
        pollDelay = Math.min(5000, 750 * (2 ** Math.min(pollErrors, 3)));

        status.className = "status";
        status.replaceChildren(
          el("span", { textContent: "Connection interrupted. Reconnecting…" }),
          el("span", { textContent: Math.round((Date.now() - started) / 1000) + " s" }),
          el("span", { textContent: "Task ID: " + taskId }),
          cancel
        );
      }
    }

    if (snapshot.state === "completed") {
      status.replaceChildren();
      out.replaceChildren(...render(kind, snapshot.result));
    } else if (snapshot.state === "failed") {
      throw Error(snapshot.error?.message || "The task failed.");
    } else {
      status.className = "status";
      status.textContent = "Task cancelled.";
    }
  } catch (e) {
    showError(e.message || "The task could not be completed.");
  } finally {
    busy = false;
    button.disabled = !!(button.classList.contains("go") && button.closest(".page")?.querySelector(".platform"));
  }
}

/* ---------- Pages ---------- */
const PAGES = {
  overview: { title: "Overview", ico: "home", group: "home", about: "Your latest results at a glance." },
  discovery: { title: "Devices", ico: "devices", group: "wired", about: "Find hosts on your subnet and spot new ones.", action: "Scan network",
    fields: [["subnet", "Subnet (CIDR)", ""], ["ports", "Check common ports", ["yes", "no"]]], hint: "Enter a subnet in CIDR notation. NetLab detects it automatically when possible; otherwise, enter it manually. Pings every address, reads the ARP table and compares with earlier scans." },
  latency: { title: "Latency", ico: "latency", group: "wired", about: "Delay, jitter and packet loss to any host.", action: "Test latency",
    fields: [["host", "Host", "1.1.1.1"], ["count", "Probes", "20"], ["method", "Method", ["ping", "tcp"]], ["port", "TCP port", "443"]], hint: "Use the tcp method if ping is blocked." },
  dns: { title: "DNS", ico: "dns", group: "wired", about: "Time name lookups through your system resolver.", action: "Test lookup", fields: [["host", "Name", "example.com"]] },
  traceroute: { title: "Traceroute", ico: "traceroute", group: "wired", about: "See each router between you and a host.", action: "Trace route",
    fields: [["host", "Host", "1.1.1.1"], ["max_hops", "Maximum hops", "30"]], hint: "Can take a minute or two when routers stay silent." },
  throughput: { title: "Speed", ico: "speed", group: "wired", about: "Upload and download between two NetLab devices.", action: "Test speed",
    fields: [["host", "Other device's IP", ""], ["port", "Port", "5301"], ["seconds", "Seconds per direction", "5"]],
    hint: "Start the receiver on the other device first. For your internet connection, use Internet speed.", extra: receiverPanel },
  snmp: { title: "SNMP", ico: "snmp", group: "wired", about: "Traffic and errors on switch and router ports.", action: "Read interfaces",
    fields: [["host", "Device IP", ""], ["version", "SNMP version", ["2c", "3"]], ["community", "Community", "", "password", "2c"],
      ["user", "User name", "", "text", "3"], ["auth_protocol", "Authentication", ["SHA", "SHA256", "MD5"], null, "3"],
      ["auth_password", "Authentication password", "", "password", "3"], ["priv_password", "Privacy password (AES-128)", "", "password", "3"],
      ["seconds", "Interval seconds", "10"]], hint: "Read-only. Passwords are not saved in results. Leave both v3 passwords blank for no authentication." },
  pcap: { title: "Packets", ico: "pcap", group: "wired", about: "Open a capture file and see what is wrong.", custom: pcapPage },
  capture: { title: "Capture", ico: "capture", group: "wired", about: "Record live traffic on Linux (root) or Windows (administrator).", action: "Start capture",
    fields: [["interface", "Interface (blank for all)", ""], ["seconds", "Seconds", "10"]] },
  wifi: { title: "Wi-Fi", ico: "wifi", group: "wifi", about: "Nearby networks, signal strength and channel choice.", action: "Scan Wi-Fi", fields: [] },
  survey: { title: "Heatmap", ico: "survey", group: "wifi", about: "Map signal strength across a floor plan.", custom: surveyPage },
  cellular: { title: "Signal", ico: "cellular", group: "mobile", about: "Mobile network type, signal strength and cells in range.", action: "Read signal", fields: [],
    hint: "Android only. Needs Termux:API with Phone and Location permission.", android: true },
  coverage: { title: "Coverage", ico: "coverage", group: "mobile", about: "Record mobile signal along a walk or ride.", custom: coveragePage },
  internet: { title: "Internet speed", ico: "internet", group: "mobile", about: "Download and upload speed of your current internet connection.", action: "Test internet speed",
    fields: [["limit_mb", "Data limit, MB", "25"], ["seconds", "Seconds per direction", "8"]], hint: "Sends test traffic to speed.cloudflare.com. It counts against your data plan, up to about the limit you set." },
  usage: { title: "Data usage", ico: "usage", group: "mobile", about: "Traffic counted by this device's network interfaces.", action: "Measure usage",
    fields: [["seconds", "Seconds to watch", "10"]], hint: "Windows and Linux. Most Android phones block these counters without root." },
  history: { title: "History", ico: "history", group: "data", about: "Every saved run, ready to reopen, export or print.", custom: historyPage },
  doctor: { title: "Setup check", ico: "doctor", group: "help", about: "Find out what works on this device and how to fix the rest.", action: "Check this device", fields: [], noLabel: true,
    hint: "Takes up to a minute. Nothing from this check is saved." },
};
function formPage(kind, page) {
  const inputs = {}, status = el("div", { className: "status", role: "status" }), out = el("div", { className: "out" });
  out.append(empty(page.ico, "No results yet", `Set the options and choose “${page.action}”.`));
  const conditional = [];
  const specs = page.noLabel ? page.fields : [...page.fields, ["label", "Label for your research log", ""]];
  const fields = specs.map(([key, label, def, type, version]) => {
    inputs[key] = Array.isArray(def) ? el("select", { name: key }, def.map(v => el("option", { textContent: v }))) : el("input", { value: def, type: type || "text", name: key });
    const node = el("label", {}, label, inputs[key]);
    if (version) conditional.push([node, version]);
    return node;
  });
  if (inputs.version) {
    const update = () => conditional.forEach(([node, v]) => node.hidden = v !== inputs.version.value);
    inputs.version.onchange = update; update();
  }
  const button = el("button", { className: "go", type: "submit" }, icon("run"), page.action);
  const form = el("form", { className: "form" }, fields, button);
  form.onsubmit = e => {
    e.preventDefault();
    const p = Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.value]));
    if ("ports" in p) p.ports = p.ports === "yes";
    out.replaceChildren();
    backgroundTask(button, status, kind, p, out);
  };
  return [el("div", { className: "panel controls" }, form, page.hint && el("p", { className: "hint", textContent: page.hint })),
    page.extra && page.extra(), status, out].filter(Boolean);
}
function dropZone(text, accept, onFile) {
  const input = el("input", { type: "file", accept }), name = el("strong", { textContent: text });
  const zone = el("label", { className: "drop" }, icon("upload"), name, el("span", { textContent: "Drop a file here or choose one" }), input);
  const take = f => { if (f) { name.textContent = f.name; onFile(f); } };
  input.onchange = () => { take(input.files[0]); input.value = ""; };
  zone.ondragover = e => { e.preventDefault(); zone.classList.add("over"); };
  zone.ondragleave = () => zone.classList.remove("over");
  zone.ondrop = e => { e.preventDefault(); zone.classList.remove("over"); take(e.dataTransfer.files[0]); };
  return zone;
}
function pcapPage() {
  let file = null;
  const status = el("div", { className: "status", role: "status" }), out = el("div", { className: "out" });
  const button = el("button", { className: "go", disabled: true }, icon("run"), "Analyze file");
  button.onclick = () => task(button, status, "Analyzing.", async () => {
    out.replaceChildren(); out.replaceChildren(...render("pcap", await post("/api/pcap?label=" + encodeURIComponent(file.name), file, true)));
  });
  return [el("div", { className: "panel controls" }, dropZone("Capture file (.pcap or .pcapng)", ".pcap,.pcapng,.cap", f => { file = f; button.disabled = busy; }),
    el("p", { className: "hint", textContent: "Works with Wireshark, tcpdump, Windows pktmon and PCAPdroid files up to 100 MB." }), el("p", { className: "row hint" }, button)), status, out];
}
function receiverPanel() {
  const status = el("div", { className: "status", role: "status" });
  const text = el("p", { textContent: "Make this device the far end of a speed test." });
  const button = el("button", { type: "button" }, icon("download"), "Start receiver");
  let running = false;

  const show = r => {
    running = r.running;
    text.textContent = running
      ? `Listening on ${r.ip}:${r.port}. On the other device, enter this IP address and port. This receiver is bound only to the detected network interface. Stops automatically after 10 minutes. Use only on a trusted network.`
      : (r.subnet_note
          ? `${r.subnet_note} The receiver is not running.`
          : "Make this device the far end of a speed test.");

    button.replaceChildren(
      icon(running ? "bad" : "download"),
      running ? "Stop receiver" : "Start receiver"
    );
  };

  button.onclick = () => task(
    button,
    status,
    "Working.",
    async () => show(await post("/api/receiver", {
      command: running ? "stop" : "start"
    }))
  );

  post("/api/receiver", {}).then(show).catch(() => {});
  return panel("Receive a test here", text, el("p", { className: "row" }, button), status);
}
/* Walk plot: positions in metres from the first point, coloured by signal power. */
const strength = p => p.rsrp ?? p.dbm;
const coverageColor = p => strength(p) == null ? "#999" : heat((strength(p) + 120) / 50 * 40 - 85);
const coverageLegend = () => el("div", { className: "row hint" }, "-120 dBm, weak", el("div", { className: "ramp" }), "-70 dBm, strong. North is up. No background map.");
function trackPlot(points) {
  return chart(380, "Signal strength along the route", (s, w, h) => {
    const good = points.filter(p => p.lat != null && p.lon != null);
    if (!good.length) { s.append(svg("text", { x: w / 2, y: h / 2, "text-anchor": "middle" }, "No points yet")); return; }
    const lat0 = good[0].lat, lon0 = good[0].lon, k = 111320;
    const xy = good.map(p => [(p.lon - lon0) * k * Math.cos(lat0 * Math.PI / 180), (p.lat - lat0) * k]);
    const xs = xy.map(p => p[0]), ys = xy.map(p => p[1]);
    const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
    const scale = Math.min((w - 60) / Math.max(maxX - minX, 20), (h - 60) / Math.max(maxY - minY, 20));
    const X = v => w / 2 + (v - (minX + maxX) / 2) * scale, Y = v => h / 2 - (v - (minY + maxY) / 2) * scale;
    s.append(svg("path", { d: "M" + xy.map(([x, y]) => `${X(x)},${Y(y)}`).join("L"), fill: "none", class: "grid", "stroke-width": 2 }));
    good.forEach((p, i) => s.append(tip(svg("circle", { cx: X(xs[i]), cy: Y(ys[i]), r: 8, fill: coverageColor(p), stroke: "var(--ink)", "stroke-width": 1 }),
      `${p.type || "No cell"}, ${strength(p) ?? "—"} dBm\n${p.time || ""}\nLocation accuracy ${p.accuracy_m ?? "?"} m`)));
    const metres = niceMax(80 / scale);
    s.append(svg("path", { d: `M12,${h - 14}h${metres * scale}`, stroke: "var(--ink)", "stroke-width": 3 }), svg("text", { x: 12, y: h - 22 }, metres + " m"));
  });
}
function saveFile(name, text, type) {
  const a = el("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
}
function coveragePage() {
  let points = [], recording = false, unsaved = false;
  const status = el("div", { className: "status", role: "status" }), plot = el("div");
  const provider = el("select", { name: "provider" }, el("option", { textContent: "gps" }), el("option", { textContent: "network" }));
  const every = el("input", { type: "number", value: 5, min: 2, name: "every" }), label = el("input", { name: "label", placeholder: "For example, campus walk" });
  const start = el("button", { className: "go", type: "button" }, icon("run"), "Start recording"), save = el("button", { type: "button" }, icon("download"), "Save walk");
  const geo = el("button", { type: "button" }, icon("coverage"), "Download GeoJSON"), clear = el("button", { type: "button" }, "Clear");
  const draw = () => plot.replaceChildren(trackPlot(points));
  const say = (text, error) => { status.className = "status" + (error ? " error" : ""); status.replaceChildren(error ? icon("bad") : "", el("span", { textContent: text })); };
  const label2 = on => start.replaceChildren(icon(on ? "bad" : "run"), on ? "Stop recording" : "Start recording");
  start.onclick = async () => {
    if (recording) { recording = false; label2(false); say(`Stopped with ${points.length} point(s). Save the walk to keep it.`); return; }
    recording = true; label2(true); let failures = 0;
    while (recording) {
      say(`Measuring point ${points.length + 1}. Keep this screen open.`);
      try { const p = await post("/api/coverage_sample", { provider: provider.value }); if (!recording) break; points.push(p); unsaved = true; failures = 0; draw(); }
      catch (e) { say(e.message, true); if (++failures >= 3) { recording = false; label2(false); break; } }
      await new Promise(r => setTimeout(r, Math.max(2, +every.value || 5) * 1000));
    }
  };
  save.onclick = () => task(save, status, "Saving.", async () => {
    if (!points.length) throw Error("Record at least one point first.");
    await post("/api/coverage", { label: label.value, rows: points }); unsaved = false; setTimeout(() => say("Saved. Export it from History."));
  });
  geo.onclick = () => points.length ? saveFile("netlab-coverage.geojson", JSON.stringify({ type: "FeatureCollection",
    features: points.map(({ lat, lon, ...properties }) => ({ type: "Feature", geometry: { type: "Point", coordinates: [lon, lat] }, properties })) }), "application/geo+json") : say("Record at least one point first.", true);
  clear.onclick = () => { if (!unsaved || confirm("Discard the unsaved points?")) { points = []; unsaved = false; draw(); status.replaceChildren(); status.className = "status"; } };
  addEventListener("beforeunload", e => { if (unsaved) e.preventDefault(); });
  draw();
  return [el("div", { className: "panel controls" }, el("div", { className: "form" }, el("label", {}, "Location source", provider), el("label", {}, "Seconds between points", every), el("label", {}, "Label", label), start),
    el("p", { className: "row hint" }, save, geo, clear),
    el("p", { className: "hint", textContent: "Android only. Use gps outdoors and network indoors. Each GPS point can take several seconds." })),
    status, el("div", { className: "panel" }, plot, coverageLegend())];
}
/* Heatmap: one hue, darker means stronger (readable with colour-vision differences). */
const STOPS = [[205, 226, 251], [110, 168, 234], [42, 120, 214], [13, 54, 107]];
function heat(dbm) {
  const t = Math.max(0, Math.min(1, (dbm + 85) / 40)) * 3, i = Math.min(2, Math.floor(t)), f = t - i;
  return `rgb(${STOPS[i].map((v, k) => Math.round(v + (STOPS[i + 1][k] - v) * f))})`;
}
const heatLegend = () => el("div", { className: "row hint" }, "-85 dBm, weak", el("div", { className: "ramp" }), "-45 dBm, strong");
function drawHeat(c, img, points) {
  const g = c.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
  if (img) g.drawImage(img, 0, 0, c.width, c.height);
  if (points.length) {
    g.globalAlpha = .62;
    for (let x = 0; x < c.width; x += 6) for (let y = 0; y < c.height; y += 6) {
      let s = 0, w = 0, near = 1e9;
      for (const p of points) { const d = (p.x * c.width - x - 3) ** 2 + (p.y * c.height - y - 3) ** 2; near = Math.min(near, d); const k = 1 / (d + 1); s += k * p.dbm; w += k; }
      if (near < 150 ** 2) { g.fillStyle = heat(s / w); g.fillRect(x, y, 6, 6); }
    }
    g.globalAlpha = 1;
  }
  g.font = "bold 14px system-ui"; g.lineWidth = 4; g.strokeStyle = "#fff";
  for (const p of points) {
    const x = p.x * c.width, y = p.y * c.height;
    g.beginPath(); g.arc(x, y, 6, 0, 7); g.stroke(); g.fillStyle = "#132033"; g.fill();
    g.strokeText(p.dbm + " dBm", x + 10, y + 5); g.fillText(p.dbm + " dBm", x + 10, y + 5);
  }
}
function surveyPage() {
  let img = null, points = [];
  const status = el("div", { className: "status", role: "status" });
  const names = el("datalist", { id: "ssids" }), find = el("button", { type: "button" }, icon("wifi"), "Find networks");
  const ssid = el("input", { placeholder: "Choose or type a name", name: "ssid" }), manual = el("input", { placeholder: "Blank to scan", type: "number", name: "manual" });
  const label = el("input", { placeholder: "For example, Floor 2", name: "label" }), count = el("span", { className: "chip" });
  const c = el("canvas", { className: "plan", width: 900, height: 550 }), save = el("button", { className: "go" }, icon("download"), "Save survey"), undo = el("button", {}, "Undo point");
  const draw = () => { drawHeat(c, img, points); count.textContent = points.length + " point(s)"; };
  ssid.setAttribute("list", "ssids");
  find.onclick = () => task(find, status, "Scanning.", async () => {
    const d = await post("/api/wifi", { label: "survey sample" }), list = [...new Set(d.rows.map(a => a.ssid))];
    names.replaceChildren(...list.map(v => el("option", { value: v })));
    if (!ssid.value && list.length) ssid.value = list[0];
  });
  const zone = dropZone("Floor plan image", "image/*", f => {
    const i = new Image(); i.onload = () => { img = i; points = []; c.height = Math.round(c.width * i.height / i.width); draw(); }; i.src = URL.createObjectURL(f);
  });
  c.onclick = e => {
    const r = c.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
    task(save, status, "Measuring. Stay still.", async () => {
      let dbm = manual.value === "" ? null : Number(manual.value), bssid = "";
      if (dbm === null) {
        if (!ssid.value) throw Error("Enter the Wi-Fi name, or type a dBm value.");
        const wanted = ssid.value.trim().toLowerCase();
        const d = await post("/api/wifi", { label: "survey sample" }), hit = d.rows.find(a => a.ssid.toLowerCase() === wanted);
        if (!hit) throw Error("That network was not seen here. Visible now: " + ([...new Set(d.rows.map(a => a.ssid))].slice(0, 8).join(", ") || "none")); dbm = hit.signal_dbm; bssid = hit.bssid;
      }
      points.push({ x: +x.toFixed(4), y: +y.toFixed(4), dbm, ssid: ssid.value, bssid }); draw();
    });
  };
  undo.onclick = () => { points.pop(); draw(); };
  save.onclick = () => task(save, status, "Saving.", async () => {
    if (!points.length) throw Error("Add at least one point first.");
    await post("/api/survey", { label: label.value, rows: points }); count.textContent = "Saved. Export it from History.";
  });
  draw();
  return [el("div", { className: "panel controls" }, zone, el("p", { className: "hint", textContent: "Stand at a spot, then tap that spot on the plan. Colours between points are estimates. Android limits how often apps may scan; if values never change, turn off 'Wi-Fi scan throttling' in Developer options." }),
    el("div", { className: "form" }, el("label", {}, "Wi-Fi name (SSID)", ssid), find, el("label", {}, "Manual dBm", manual), el("label", {}, "Label", label), undo, save), names),
    status, el("div", { className: "panel" }, el("div", { className: "row" }, count, heatLegend()), el("p", {}, " "), c)];
}
function historyPage() {
  const status = el("div", { className: "status", role: "status" }), list = el("div", { className: "out noprint" }), out = el("div", { className: "out" });
  api("/api/history").then(rows => {
    if (!rows.length) return list.replaceChildren(empty("history", "Nothing saved yet", "Run any test and it appears here."));
    const kinds = [...new Set(rows.map(r => r.kind))], title = k => PAGES[k]?.title || k;
    const report = el("button", { type: "button" }, icon("print"), "Print latest results as a report");
    report.onclick = () => task(report, status, "Building the report.", async () => {
      const parts = [el("div", { className: "panel" }, el("h2", { textContent: "NetLab report" }),
        el("p", { textContent: `Created ${new Date().toLocaleString()} with NetLab ${info.version || ""}. Latest saved run of each test.` }))];
      for (const kind of kinds) {
        const run = rows.find(r => r.kind === kind);
        parts.push(el("h2", { textContent: `${title(kind)}, ${run.ts.replace("T", " ").slice(0, 19)}${run.label ? ", " + run.label : ""}` }),
          ...render(kind, (await api("/api/run?id=" + run.id)).data));
      }
      out.replaceChildren(...parts); printSoon();
    });
    list.replaceChildren(panel("Report", el("p", { className: "hint", textContent: "Choose 'Save as PDF' in the print window. Open one run below to print only that." }), el("p", { className: "row" }, report)), panel("Export all runs as CSV", el("div", { className: "row" }, kinds.map(k => {
        const b = el("button", {}, icon("download"), title(k)); b.onclick = () => location.assign("/api/export?kind=" + k); return b; }))),
      panel("Saved runs", el("ul", { className: "runs" }, rows.map(r => {
        const b = el("button", {}, "Open");
        b.onclick = () => task(b, status, "Loading.", async () => {
          const print = el("button", { type: "button", className: "noprint" }, icon("print"), "Print this result"); print.onclick = printSoon;
          out.replaceChildren(el("h2", { textContent: `${title(r.kind)}, ${r.ts.replace("T", " ").slice(0, 19)}${r.label ? ", " + r.label : ""}` }), print,
            ...render(r.kind, (await api("/api/run?id=" + r.id)).data)); out.scrollIntoView(); });
        return el("li", {}, icon(PAGES[r.kind]?.ico),
          el("div", {}, el("strong", { textContent: title(r.kind) + (r.label ? ": " + r.label : "") }), el("small", { textContent: r.ts.replace("T", " ").slice(0, 19) })), b);
      }))));
  }).catch(e => { status.className = "status error"; status.textContent = e.message; });
  return [list, status, out];
}
let info = {};
// Wait for charts to lay out, then open the print window.
const printSoon = () => setTimeout(() => window.print(), 400);
addEventListener("beforeprint", () => document.querySelectorAll("#page-history details").forEach(d => d.open = true));
let capabilityRequest = null;
let capabilityData = null;
let capabilityError = null;

function renderCapabilityList(data) {
  const labels = {
    available: ["Available", "good"],
    permission_required: ["Permission required", "warn"],
    limited: ["Limited", "info"],
    unsupported: ["Unsupported", "bad"],
    unavailable: ["Temporarily unavailable", "warn"]
  };

  const rows = Array.isArray(data.capabilities) ? data.capabilities : [];

  return el("div", {},
    el("p", {
      className: "hint",
      textContent: "Detected on " + (data.platform || "this device") +
        ". These checks identify prerequisites; they do not guarantee that every operation will succeed."
    }),
    el("div", { className: "capability-grid" },
      rows.map(item => {
        const state = labels[item.status] || ["Unknown status", "info"];
        const details = [
          item.reason,
          ...(item.requirements || []).map(x => "Requires: " + x),
          ...(item.limitations || []).map(x => "Limitation: " + x)
        ].filter(Boolean).join(" ");

        return el("article", { className: "capability-item" },
          el("div", { className: "capability-head" },
            el("strong", { textContent: item.name || item.id || "Unknown capability" }),
            el("span", {
              className: "capability-status " + state[1],
              textContent: state[0]
            })
          ),
          details && el("p", {
            className: "capability-detail",
            textContent: details
          })
        );
      })
    )
  );
}

function loadCapabilities() {
  if (!capabilityRequest) {
    capabilityRequest = api("/api/capabilities").then(
      data => {
        capabilityData = data;
        return data;
      },
      error => {
        capabilityError = error;
        return null;
      }
    );
  }
  return capabilityRequest;
}

function deviceCapabilitiesPanel() {
  const loading = el("p", {
    className: "hint",
    textContent: "Checking this device's capabilities..."
  });

  const box = panel("Device capabilities", loading);

  if (capabilityData) {
    loading.replaceWith(renderCapabilityList(capabilityData));
    return box;
  }

  if (capabilityError) {
    loading.replaceWith(el("p", {
      className: "hint capability-error",
      textContent: "Could not load device capabilities: " + capabilityError.message
    }));
    return box;
  }

  loadCapabilities();

  capabilityRequest.then(data => {
    if (!loading.isConnected) return;

    loading.replaceWith(data
      ? renderCapabilityList(data)
      : el("p", {
          className: "hint capability-error",
          textContent: "Could not load device capabilities: " +
            (capabilityError?.message || "Unknown error")
        })
    );
  });

  return box;
}
function overviewPage() {
  const body = el("div", { className: "out" });
  const mainNavigation = capabilityData?.tools?.main_navigation;
  const shortcuts = [["discovery", "Find devices"], ["latency", "Check latency"], ["wifi", "Scan Wi-Fi"],
    info.platform === "android" ? ["cellular", "Check mobile signal"] : ["pcap", "Analyze a capture file"],
    ["internet", "Test internet speed"], ["doctor", "Something not working?"]]
    .filter(([key]) => !Array.isArray(mainNavigation) || mainNavigation.includes(key));
  const quick = el("div", { className: "quick" }, shortcuts.map(([k, text]) => {
    const b = el("button", { className: PAGES[k].group }, icon(PAGES[k].ico), el("strong", { textContent: text }), el("small", { textContent: PAGES[k].about }));
    b.onclick = () => go(k); return b;
  }));
  (async () => {
    const [meta, runs] = await Promise.all([api("/api/info"), api("/api/history")]);
    const latest = async (...kinds) => { const r = runs.find(x => kinds.includes(x.kind)); return r && { ...r, ...(await api("/api/run?id=" + r.id)) }; };
    const [dev, lat, wf, cap] = await Promise.all([latest("discovery"), latest("latency"), latest("wifi"), latest("pcap", "capture")]);
    const start = el("button", { className: "go" }, icon("run"), "Scan my network"); start.onclick = () => go("discovery");
    const map = dev && dev.data.rows.length
      ? panel("Devices on " + dev.data.subnet, networkMap(dev.data.rows, meta.ip, () => go("discovery")),
          el("p", { className: "hint", textContent: `From the scan of ${dev.ts.replace("T", " ").slice(0, 16)}. Lines show which devices were found, not physical cabling. Device types are guesses.` }))
      : css(empty("devices", "Your network map appears here", "Scan your subnet to see every device found.", start), { "--c": "var(--wired)" });
    const when = r => r ? r.ts.replace("T", " ").slice(5, 16) : "Not run yet";
    const m = lat?.data.summary;
    body.replaceChildren(map, tiles(
      tile("This device", meta.ip || "No network", "", "computer", "", meta.subnet),
      tile("Latency", m ? num(m.avg_ms) : "—", m?.avg_ms != null ? "ms" : "", "latency", m ? ["bad", "warn", "good"].find(g => [grade(m.avg_ms, 50, 150), grade(m.loss_pct, .001, 2.5)].includes(g)) : "", lat ? `${lat.data.host}, ${m.loss_pct}% loss` : "Not run yet"),
      tile("Wi-Fi radios", wf ? num(wf.data.rows.length) : "—", "", "wifi", "", when(wf)),
      tile("Last capture", cap ? num(cap.data.summary.packets) : "—", cap ? "packets" : "", "pcap", "", when(cap))), deviceCapabilitiesPanel());
  })().catch(e => body.replaceChildren(empty("bad", "Could not load the overview", e.message)));
  return [body, quick];
}
PAGES.overview.custom = overviewPage;

/* ---------- Navigation and theme ---------- */
const built = {};
function go(key) {
  for (const b of $("#nav").querySelectorAll("button")) b.toggleAttribute("aria-current", false);
  const current = $(`#nav-${key}`); current.setAttribute("aria-current", "page"); current.scrollIntoView({ block: "nearest", inline: "nearest" });
  const page = PAGES[key];
  if (!page) return;
  if (!built[key]) {
    built[key] = el("section", { id: "page-" + key, className: "page " + page.group },
      el("header", { className: "title " + page.group }, el("div", { className: "badge" }, icon(page.ico)),
        el("div", {}, el("h1", { textContent: page.title }), el("p", { textContent: page.about }))));
    $("#pages").append(built[key]);
    if (!page.custom) built[key].append(...formPage(key, page));
    else if (key !== "overview" && key !== "history") built[key].append(...page.custom());
    applyInfo();
  }
  if (key === "overview" || key === "history") built[key].replaceChildren(built[key].firstChild, ...page.custom());
  for (const [k, s] of Object.entries(built)) s.hidden = k !== key;
  $("#tip").hidden = true; scrollTo(0, 0);
}
/* Fill in details of this device, and say up front when something cannot work here. */
function applyInfo() {
  if (!info.version) return;
  const subnet = $("#page-discovery [name=subnet]");
  if (subnet && !subnet.dataset.filled) {
    if (info.subnet) {
      subnet.value = info.subnet;
      subnet.dataset.filled = "1";
    } else {
      subnet.placeholder = "e.g. 192.168.1.0/24";
      subnet.dataset.filled = "1";
      const note = el("p", {
        className: "hint",
        textContent: info.subnet_note || "Subnet detection unavailable. Enter your subnet manually in CIDR notation."
      });
      subnet.parentElement.after(note);
    }
  }
  for (const [key, page] of Object.entries(PAGES)) {
    const section = built[key];
    if (!section) continue;
    if (!section.querySelector(".platform")) {
      let note = "";
      if (key === "capture" && !info.capture) note = info.capture_note;
      if ((page.android || key === "coverage") && info.platform !== "android") note = "This needs an Android phone running NetLab in Termux. It cannot work on this computer.";
      if (note) {
        section.children[0].after(el("div", { className: "panel platform" }, icon("info"), el("p", { textContent: note })));
        section.querySelectorAll(".go").forEach(b => b.disabled = true);
      }
    }

    const tool = capabilityData?.tools?.tools?.find(item => item.id === key);
    if (tool && !["available", "limited"].includes(tool.status) &&
        !section.querySelector(".availability-note")) {
      const heading = tool.status === "unsupported" ? "Unsupported on this device" : "Setup required";
      const note = el("div", { className: "panel availability-note", role: "note" },
        el("strong", { textContent: heading }),
        el("p", { textContent: tool.reason || "This tool's prerequisites are not currently available." }));
      section.children[0].after(note);
      if (tool.status === "unsupported") {
        section.querySelectorAll(".go").forEach(b => b.disabled = true);
      }
    }
  }
}
const GROUPS = { wired: "Wired", wifi: "Wi-Fi", mobile: "Mobile", data: "Research data", help: "Help" };
function renderNavigation() {
  const nav = $("#nav");
  nav.replaceChildren();

  const evaluated = capabilityData?.tools;
  const statusById = new Map((evaluated?.tools || []).map(item => [item.id, item]));
  const mainIds = evaluated?.main_navigation || Object.keys(PAGES);
  const unavailableIds = evaluated
    ? evaluated.all_tools.filter(id => !mainIds.includes(id) && PAGES[id])
    : [];

  const addGroup = (name, groupClass) => nav.append(
    el("div", { className: "group " + (groupClass || "all-tools"), textContent: name })
  );

  const addTool = (key, unavailable = false) => {
    const page = PAGES[key];
    if (!page) return;
    const status = statusById.get(key);
    const b = el("button", {
      id: "nav-" + key,
      className: page.group + (unavailable ? " unavailable-tool" : ""),
      type: "button",
      title: unavailable && status ? status.reason : page.about
    }, icon(page.ico), page.title);

    if (unavailable && status) {
      const label = status.status === "unsupported" ? "Unsupported" : "Setup needed";
      b.append(el("small", { className: "nav-status", textContent: label }));
    }
    b.onclick = () => go(key);
    nav.append(b);
  };

  let group = "";
  for (const key of mainIds) {
    const page = PAGES[key];
    if (!page) continue;
    if (page.group !== group && GROUPS[page.group]) {
      addGroup(GROUPS[page.group], page.group);
    }
    group = page.group;
    addTool(key);
  }

  if (unavailableIds.length) {
    addGroup("All tools", "all-tools");
    for (const key of unavailableIds) addTool(key, true);
  }
}
const store = { get() { try { return localStorage.getItem("netlab-theme"); } catch { return null; } }, set(v) { try { localStorage.setItem("netlab-theme", v); } catch { /* optional */ } } };
function setTheme(t) {
  if (t === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
  const names = { auto: "Theme: follow system", light: "Theme: light", dark: "Theme: dark" };
  $("#theme").replaceChildren(icon({ auto: "auto", light: "sun", dark: "moon" }[t]));
  $("#theme").title = names[t]; $("#theme").setAttribute("aria-label", names[t]); store.set(t);
}
let theme = ["light", "dark"].includes(store.get()) ? store.get() : "auto";
setTheme(theme);
$("#theme").onclick = () => { theme = { auto: "light", light: "dark", dark: "auto" }[theme]; setTheme(theme); };
Promise.all([loadCapabilities(), api("/api/info")]).then(([detected, i]) => {
  info = i;
  $("#ver").textContent = "v" + i.version;
  renderNavigation();
  go("overview");
  applyInfo();
}).catch(() => {
  // Keep the full interface usable if capability detection or metadata fails.
  renderNavigation();
  go("overview");
});
