/* Results explorer. Reads window.RESULTS (web/data/results.js, written by src/export_web_data.py).
   Plain JavaScript and hand-drawn SVG: no libraries, nothing loaded from the network.
   Every sentence with a number in it is built from the exported results, never typed by hand. */
(function () {
  "use strict";
  const R = window.RESULTS;
  if (!R) { document.getElementById("load-error").hidden = false; return; }

  const SVGNS = "http://www.w3.org/2000/svg";
  // label, CSS colour variable, dash. Ours carries the accent; baselines are neutral steps told
  // apart by dash pattern and a direct label, so colour is never the only cue.
  const STRATS = {
    disruption: ["Path disruption (ours)", "--accent", ""],
    cvss: ["CVSS-first", "--s-1", "6 4"],
    epss: ["EPSS-first", "--s-2", "2 4"],
    random: ["Random", "--s-3", "10 3 2 3"],
    mincut: ["Min-cut", "--s-2", "10 4"],
    chokepoint: ["Chokepoint", "--s-4", "1 4"],
  };
  const name = (s) => STRATS[s][0];
  const bare = (s) => name(s).replace(" (ours)", "");
  const $ = (id) => document.getElementById(id);
  const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const f1 = (x) => (Math.round(x * 10) / 10).toFixed(1);
  const signed = (x) => (x < 0 ? "−" : "+") + f1(Math.abs(x));
  const pval = (p) => (p < 0.001 ? Number(p).toExponential(1).replace("e-", "e−") : Number(p).toFixed(3));
  const short = (c) => c.replace("CVE-", "");
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const zoneName = (z) => (z.length <= 3 ? z.toUpperCase() : z[0].toUpperCase() + z.slice(1).toLowerCase());
  const msfBy = Object.fromEntries(R.msf.map((m) => [m.cve, m]));
  const E = R.experiments;
  const K = Math.max(...Object.values(Object.values(E.curves)[0])[0].map((p) => p.k));  // experiment patch budget
  const kText = (k) => (k > K ? `more than ${K}` : String(k));
  const kCell = (k) => (k > K ? `<span aria-hidden="true">&gt; ${K}</span><span class="sr-only">more than ${K}</span>` : String(k));
  function el(tag, attrs, parent) {
    const n = document.createElementNS(SVGNS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function segmented(container, group, options, value, onChange) {
    let track = container.querySelector(".seg-track");  // the options sit on their own track, below the legend
    if (!track) { track = document.createElement("div"); track.className = "seg-track"; container.appendChild(track); }
    track.innerHTML = "";
    options.forEach(([val, text]) => {
      const lab = document.createElement("label");
      lab.innerHTML = `<input type="radio" name="${group}" value="${esc(val)}"${val === value ? " checked" : ""}><span>${esc(text)}</span>`;
      lab.querySelector("input").addEventListener("change", () => onChange(val));
      track.appendChild(lab);
    });
  }
  const cveTag = (cve, patched) => (patched ? `<span class="mono patched">${esc(cve)}</span><span class="sr-only"> (patched)</span>` : `<span class="mono">${esc(cve)}</span>`);

  /* ---------------- tooltip ---------------- */
  const tip = $("tip");
  function showTip(html, x, y) {
    tip.innerHTML = html; tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(window.innerWidth - w - 8, x + 16) + "px";
    tip.style.top = Math.max(8, y - h - 12) + "px";
  }
  const hideTip = () => { tip.hidden = true; };

  /* ---------------- line chart ---------------- */
  // series: [{key, pts:[{x, y, lo?, hi?}]}]; opts: {yMax, xTitle, yTitle, unit}
  function lineChart(host, tableHost, series, opts) {
    host.innerHTML = "";
    const W = 640, H = 320, m = { l: 44, r: 132, t: 8, b: 44 };
    const xs = series[0].pts.map((p) => p.x), xMax = Math.max(...xs);
    const X = (x) => m.l + (x / (xMax || 1)) * (W - m.l - m.r);
    const Y = (y) => H - m.b - (y / opts.yMax) * (H - m.t - m.b);
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: "img",
      "aria-label": `${opts.yTitle} by ${opts.xTitle}. Use the left and right arrow keys to read values` }, host);

    const grid = el("g", { class: "grid" }, svg), axis = el("g", { class: "axis" }, svg);
    for (let i = 0; i <= 4; i++) {
      const v = (opts.yMax * i) / 4, y = Y(v);
      el("line", { x1: m.l, x2: W - m.r, y1: y, y2: y }, grid);
      el("text", { x: m.l - 8, y: y + 4, "text-anchor": "end" }, axis).textContent = Math.round(v);
    }
    xs.forEach((x) => { el("text", { x: X(x), y: H - m.b + 20, "text-anchor": "middle" }, axis).textContent = x; });
    el("text", { class: "axis-title", x: (m.l + W - m.r) / 2, y: H - 4, "text-anchor": "middle" }, svg).textContent = opts.xTitle;
    el("text", { class: "axis-title", x: -(m.t + H - m.b) / 2, y: 12, transform: "rotate(-90)", "text-anchor": "middle" }, svg).textContent = opts.yTitle;

    // baselines first so ours is drawn on top
    const ordered = series.filter((s) => s.key !== "disruption").concat(series.filter((s) => s.key === "disruption"));
    const labels = [];
    ordered.forEach((s) => {
      const [label, cvar, dash] = STRATS[s.key], color = css(cvar), ours = s.key === "disruption" ? " ours" : "";
      if (s.pts[0].lo !== undefined) {
        const up = s.pts.map((p) => `${X(p.x)},${Y(p.hi)}`), dn = s.pts.slice().reverse().map((p) => `${X(p.x)},${Y(p.lo)}`);
        el("polygon", { class: "band" + ours, points: up.concat(dn).join(" "), fill: color }, svg);
      }
      el("polyline", { class: "series" + ours, stroke: color, "stroke-dasharray": dash,
        points: s.pts.map((p) => `${X(p.x)},${Y(p.y)}`).join(" ") }, svg);
      labels.push({ y: Y(s.pts[s.pts.length - 1].y), text: label, color, ours });
    });
    // direct labels at the line ends, pushed apart and kept inside the plot
    labels.sort((a, b) => a.y - b.y);
    for (let i = 1; i < labels.length; i++) labels[i].y = Math.max(labels[i].y, labels[i - 1].y + 14);
    for (let i = labels.length - 1; i >= 0; i--) labels[i].y = Math.min(labels[i].y, i === labels.length - 1 ? H - m.b - 2 : labels[i + 1].y - 14);
    labels.forEach((l) => { el("text", { class: "dlabel" + l.ours, x: W - m.r + 8, y: l.y + 4, fill: l.color }, svg).textContent = l.text; });

    // crosshair and tooltip, by mouse or keyboard
    const cross = el("line", { class: "cross", y1: m.t, y2: H - m.b, visibility: "hidden" }, svg);
    let cur = -1;
    function show(i, cx, cy) {
      cur = Math.max(0, Math.min(xs.length - 1, i));
      const x = X(xs[cur]); cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      const rows = series.map((s) => { const p = s.pts[cur];
        const band = p.lo !== undefined ? ` <span class="tip-range">${f1(p.lo)} to ${f1(p.hi)}</span>` : "";
        return `${esc(name(s.key))} <b>${f1(p.y)}${opts.unit}</b>${band}`; }).join("<br>");
      const r = svg.getBoundingClientRect();
      showTip(`${esc(opts.xTitle)} <b>${xs[cur]}</b><br>${rows}`, cx ?? r.left + (x / W) * r.width, cy ?? r.top + 24);
    }
    svg.addEventListener("mousemove", (e) => {
      const r = svg.getBoundingClientRect(), px = ((e.clientX - r.left) / r.width) * W;
      show(Math.round(((px - m.l) / (W - m.l - m.r)) * xMax), e.clientX, e.clientY);
    });
    svg.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); show(cur + (e.key === "ArrowRight" ? 1 : -1)); }
    });
    svg.addEventListener("focus", () => show(cur < 0 ? 0 : cur));
    const off = () => { cross.setAttribute("visibility", "hidden"); hideTip(); };
    svg.addEventListener("mouseleave", off); svg.addEventListener("blur", off);

    // accessible fallback: the same numbers as a table
    const head = `<tr><th class="num">${esc(opts.xTitle)}</th>${series.map((s) => `<th class="num">${esc(name(s.key))}</th>`).join("")}</tr>`;
    const body = xs.map((x, i) => `<tr><td class="num">${x}</td>${series.map((s) => `<td class="num">${f1(s.pts[i].y)}</td>`).join("")}</tr>`).join("");
    tableHost.innerHTML = `<div class="table-card"><table class="data"><thead>${head}</thead><tbody>${body}</tbody></table></div>`;
  }

  /* ---------------- verdict sentences (computed from the summary rows) ---------------- */
  function summaryRows(size) { return E.summary.filter((r) => String(r.size) === String(size)); }
  function verdictText(size) {
    const rows = summaryRows(size), ours = rows.find((r) => r.strategy === "disruption");
    const base = rows.filter((r) => r.strategy !== "disruption");
    const n = E.networks / Object.keys(E.curves).length;
    const clean = base.filter((r) => r.disruption_losses === 0 && r.sign_test_p < 0.05);
    const mixed = base.filter((r) => r.disruption_losses > 0 && r.sign_test_p < 0.05 && r.auc_mean > ours.auc_mean);
    const not = base.filter((r) => !(r.sign_test_p < 0.05 && r.auc_mean > ours.auc_mean));
    const list = (rs) => rs.map((r) => `${bare(r.strategy)} ${r.disruption_wins} of ${r.disruption_wins + r.disruption_losses}`).join(", ");
    let t = `Across ${n} networks of ${size} hosts, path disruption left less Monte Carlo risk than `;
    t += not.length ? `${base.length - not.length} of ${base.length} baselines` : "every baseline";
    t += `. Paired networks won: ${list(clean.concat(mixed))}`;
    t += ` (sign test, largest p = ${pval(Math.max(...clean.concat(mixed).map((r) => r.sign_test_p)))})`;
    if (not.length) t += `. No significant win over ${not.map((r) => bare(r.strategy)).join(", ")}`;
    return t;
  }

  /* ---------------- overview ---------------- */
  function overview() {
    const s = R.datasets[0], k = s.plan.length, cv = s.curves.cvss[Math.min(k, s.curves.cvss.length - 1)];
    const big = String(Math.max(...Object.keys(E.curves).map(Number)));
    const row = (st) => summaryRows(big).find((r) => r.strategy === st);
    const n = E.networks / Object.keys(E.curves).length;
    const kpis = [
      ["Attack paths in the sample network", s.paths, "", `from ${s.entry.join(", ")} to ${Object.keys(s.targets).join(" and ")}`],
      ["Patches to close every path", k, "", "path-disruption order", true],
      ["Path risk CVSS-first still leaves", f1(cv.risk), "%", `after the same ${k} patches`],
      [`Patches to cut risk by 90% at ${big} hosts`, row("disruption").median_k90, "",
        `${kText(row("cvss").median_k90)} for CVSS-first, median of ${n} networks`],
    ];
    $("kpis").innerHTML = kpis.map(([l, v, unit, c, key]) =>
      `<div class="kpi${key ? " key" : ""}"><div class="l">${esc(l)}</div><div class="v">${esc(v)}${unit ? `<small>${esc(unit)}</small>` : ""}</div><div class="c">${esc(c)}</div></div>`).join("");
    $("headline-verdict").textContent = verdictText(big);
  }

  /* ---------------- explorer ---------------- */
  let ds = R.datasets[0], budget = 0, metric = "risk";

  function hopsOf(d) {  // group edge records (one per CVE) into host-pair hops
    const m = new Map();
    d.edges.forEach((e) => { const k = e.src + "\u0000" + e.dst; if (!m.has(k)) m.set(k, { src: e.src, dst: e.dst, cves: [] }); m.get(k).cves.push(e); });
    return [...m.values()];
  }
  function patchedSet() { return new Set(ds.plan.slice(0, budget).map((r) => r.cve)); }
  function reachable(hops, patched) {
    const adj = {};
    hops.forEach((h) => { if (h.cves.some((c) => !patched.has(c.cve))) (adj[h.src] = adj[h.src] || []).push(h.dst); });
    const seen = new Set(ds.entry), stack = [...ds.entry];
    while (stack.length) { const u = stack.pop(); (adj[u] || []).forEach((v) => { if (!seen.has(v)) { seen.add(v); stack.push(v); } }); }
    return seen;
  }

  function drawGraph() {
    const svg = $("graph"); svg.innerHTML = "";
    const hosts = ds.hosts, names = Object.keys(hosts), hops = hopsOf(ds), patched = patchedSet();
    const xsP = names.map((n) => hosts[n].pos[0]), ysP = names.map((n) => hosts[n].pos[1]);
    const minX = Math.min(...xsP), maxX = Math.max(...xsP), minY = Math.min(...ysP), maxY = Math.max(...ysP);
    const W = 1000, padX = 72, padTop = 48, padBot = 36;
    const sx = (W - 2 * padX) / ((maxX - minX) || 1);
    const H = Math.max(360, Math.round((maxY - minY) * sx * 0.55) + padTop + padBot);
    const sy = (H - padTop - padBot) / ((maxY - minY) || 1);
    const P = (n) => [padX + (hosts[n].pos[0] - minX) * sx, padTop + (maxY - hosts[n].pos[1]) * sy];
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);

    const defs = el("defs", {}, svg);
    [["arrow", "--text-2"], ["arrow-idle", "--text-3"]].forEach(([id, c]) => {
      const mk = el("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" }, defs);
      el("path", { d: "M0,0 L10,5 L0,10 z", fill: css(c) }, mk);
    });

    const zones = {};
    names.forEach((n) => (zones[hosts[n].zone] = zones[hosts[n].zone] || []).push(P(n)[0]));
    Object.keys(zones).forEach((z) => { const x = zones[z].reduce((a, b) => a + b, 0) / zones[z].length;
      el("text", { class: "zone-label", x, y: 20, "text-anchor": "middle" }, svg).textContent = zoneName(z); });

    const live = reachable(hops, patched), showLabels = hops.length <= 26, R0 = 12;
    const radius = (n) => (n in ds.targets ? R0 + 4 : ds.entry.includes(n) ? R0 + 2 : R0 - 2);
    const gEdges = el("g", {}, svg), gNodes = el("g", {}, svg);
    hops.forEach((h) => {
      const [x1, y1] = P(h.src), [x2, y2] = P(h.dst), dx = x2 - x1, dy = y2 - y1, L = Math.hypot(dx, dy) || 1;
      const r1 = radius(h.src) + 3, r2 = radius(h.dst) + (h.dst in ds.targets ? 9 : 4);
      const a = [x1 + (dx / L) * r1, y1 + (dy / L) * r1], b = [x2 - (dx / L) * r2, y2 - (dy / L) * r2];
      const cut = h.cves.every((c) => patched.has(c.cve));
      const idle = !cut && !live.has(h.src);  // still exploitable, but the attacker cannot get to its start
      const state = cut ? "closed by patching" : idle ? "open, but its source is cut off" : "open";
      const g = el("g", { class: "hop", tabindex: 0, role: "button", "data-src": h.src, "data-dst": h.dst,
        "aria-label": `${h.src} to ${h.dst}: ${h.cves.map((c) => c.cve + (patched.has(c.cve) ? " patched" : "")).join(", ")}; ${state}` }, gEdges);
      const d = `M${a[0]},${a[1]} L${b[0]},${b[1]}`;
      el("path", { class: "edge" + (cut ? " cut" : idle ? " idle" : ""), d, "marker-end": cut ? "" : `url(#${idle ? "arrow-idle" : "arrow"})` }, g);
      el("path", { class: "edge-hit", d }, g);
      const nx = -dy / L, ny = dx / L, side = ny > 0 ? -1 : 1;
      const lx = (a[0] + b[0]) / 2 + side * nx * 10, ly = (a[1] + b[1]) / 2 + side * ny * 10 + 3;
      const clear = names.every((n) => { const [px, py] = P(n); return Math.abs(px - lx) > 44 || Math.abs(py + 20 - ly) > 26; });
      if (showLabels && L > 90 && clear) {  // no label where it would sit on a host or its name; details stay on hover
        const t = el("text", { class: "elabel", x: lx, y: ly, "text-anchor": "middle" }, g);
        h.cves.forEach((c, i) => {  // signature: each patched CVE is struck through
          if (i) el("tspan", {}, t).textContent = " / ";
          el("tspan", { class: patched.has(c.cve) ? "elabel patched" : "" }, t).textContent = short(c.cve);
        });
      }
      const pick = () => selectHop(h, patched, g);
      g.addEventListener("mouseenter", (e) => { pick(); showTip(hopTip(h, patched), e.clientX, e.clientY); });
      g.addEventListener("mousemove", (e) => showTip(hopTip(h, patched), e.clientX, e.clientY));
      g.addEventListener("mouseleave", hideTip); g.addEventListener("focus", pick); g.addEventListener("click", pick);
    });
    names.forEach((n) => {
      const [x, y] = P(n), entry = ds.entry.includes(n), target = n in ds.targets, reach = live.has(n);
      const cls = entry ? "entry" : target ? (reach ? "jewel" : "safe") : reach ? "host" : "lost";
      const state = entry ? "attacker start" : target ? (reach ? `crown jewel worth ${ds.targets[n]}, reachable` : `crown jewel worth ${ds.targets[n]}, safe`) : reach ? "reachable" : "cut off";
      const g = el("g", { class: "node " + cls, tabindex: 0, role: "button", "data-node": n, "aria-label": `${n}, ${zoneName(hosts[n].zone)}, ${state}` }, gNodes);
      if (target) el("circle", { class: "ring", cx: x, cy: y, r: radius(n) + 6 }, g);
      el("circle", { class: "dot", cx: x, cy: y, r: radius(n) }, g);
      el("text", { x, y: y + radius(n) + (target ? 22 : 16), "text-anchor": "middle" }, g).textContent = n;
      const pick = () => selectNode(n, live);
      g.addEventListener("mouseenter", pick); g.addEventListener("focus", pick); g.addEventListener("click", pick);
    });

    $("graph-legend").innerHTML = `<span><i class="entry"></i>Attacker start</span><span><i class="host"></i>Reachable host</span>`
      + `<span><i class="lost"></i>Cut off</span><span><i class="jewel"></i>Crown jewel at risk</span><span><i class="safe"></i>Crown jewel safe</span>`
      + `<span><i class="line"></i>Open hop</span><span><i class="line cut"></i>Patched hop</span>`
      + (showLabels ? "" : `<span class="muted">${hops.length} hops, so CVE labels are hidden: hover or tab for details</span>`);
    return live;
  }
  function hopTip(h, patched) {
    return `${esc(h.src)} → ${esc(h.dst)}<br>` + h.cves.map((c) =>
      `<b>${esc(c.cve)}</b> CVSS ${c.cvss}, EPSS ${c.epss.toFixed(2)}${c.kev ? ", in KEV" : ""}${patched.has(c.cve) ? ", patched" : ""}`).join("<br>");
  }
  function selectHop(h, patched, g) {
    document.querySelectorAll("#graph g.hop.sel").forEach((x) => x.classList.remove("sel")); g.classList.add("sel");
    const open = h.cves.filter((c) => !patched.has(c.cve));
    $("detail").innerHTML = `<p><b>${esc(h.src)} → ${esc(h.dst)}</b>, ${open.length ? `open through ${open.length} of ${h.cves.length} CVE${h.cves.length > 1 ? "s" : ""}` : "closed"}</p>
      <table>${h.cves.map((c) => { const m = msfBy[c.cve];
        return `<tr><td>${cveTag(c.cve, patched.has(c.cve))}</td><td class="mono">CVSS ${c.cvss}</td><td class="mono">p ${c.p.toFixed(2)}</td><td>${c.kev ? '<span class="badge">KEV</span> ' : ""}${m && m.exploit_modules ? `<span class="badge" title="Metasploit exploit modules">MSF ${m.exploit_modules}</span>` : ""}</td></tr>`; }).join("")}</table>`;
  }
  function selectNode(n, live) {
    const h = ds.hosts[n], inbound = [...new Set(ds.edges.filter((e) => e.dst === n).map((e) => e.cve))], patched = patchedSet();
    $("detail").innerHTML = `<p><b>${esc(n)}</b>, ${esc(zoneName(h.zone))}${n in ds.targets ? `, crown jewel worth ${ds.targets[n]}` : ""}</p>
      ${h.desc ? `<p>${esc(h.desc)}</p>` : ""}
      <p>${live.has(n) ? "Reachable by the attacker at this budget" : "Cut off at this budget"}</p>
      ${inbound.length ? `<p class="small">Exposed by ${inbound.map((c) => cveTag(c, patched.has(c))).join(", ")}</p>` : ""}`;
  }

  function updateBudget() {
    $("budget-out").textContent = budget;
    const live = drawGraph();
    const c = ds.curves.disruption[Math.min(budget, ds.curves.disruption.length - 1)];
    const tReach = Object.keys(ds.targets).filter((t) => live.has(t));
    $("budget-stats").innerHTML = `<dt>Path risk left</dt><dd class="key">${f1(c.risk)}%</dd>
      <dt>Attack paths open</dt><dd>${Math.round(c.paths)} of ${ds.paths}</dd>
      <dt>Monte Carlo compromise</dt><dd>${f1(c.mc)}%</dd>
      <dt>Crown jewels reachable</dt><dd>${tReach.length} of ${Object.keys(ds.targets).length}</dd>
      <dt class="full">Patched</dt><dd class="full">${budget ? ds.plan.slice(0, budget).map((r) => cveTag(r.cve, true)).join(", ") : "Nothing yet"}</dd>`;
    $("budget-compare").innerHTML = `<div class="bars" role="list">` + Object.keys(ds.curves).map((s) => {
      const r = ds.curves[s][Math.min(budget, ds.curves[s].length - 1)];
      return `<div class="bar${s === "disruption" ? " ours" : ""}" role="listitem"><span>${esc(bare(s))}</span><span class="track" aria-hidden="true"><span class="fill" style="transform:scaleX(${Math.min(100, r.risk) / 100})"></span></span><b>${f1(r.risk)}%</b></div>`;
    }).join("") + `</div><p class="muted small" style="margin-top:8px">Path risk left after ${budget} patch${budget === 1 ? "" : "es"}</p>`;
    planTable();
  }

  function setDataset(id) {
    ds = R.datasets.find((d) => d.id === id);
    const slider = $("budget"); slider.max = ds.plan.length; budget = Math.min(budget, ds.plan.length); slider.value = budget;
    $("dataset-note").textContent = "Data: " + ds.note;
    $("detail").innerHTML = '<p class="muted">Hover or focus a hop or host</p>';
    updateBudget(); planChart();
  }

  /* ---------------- plan ---------------- */
  function planTable() {
    const rows = ds.plan.map((r) => { const m = msfBy[r.cve];
      return `<tr><td class="num">${r.step}</td><td class="mono">${cveTag(r.cve, r.step <= budget)}</td><td class="num">${r.cvss}</td>
        <td class="num">${r.paths_closed}</td><td class="num"><span class="mini" style="width:${Math.max(4, r.risk_removed_pct * 0.6)}px"></span>${f1(r.risk_removed_pct)}%</td>
        <td class="num">${f1(r.risk_left_pct)}%</td><td>${esc(String(r.hosts_affected).replace(/;/g, ","))}</td>
        <td class="num">${m ? (m.exploit_modules ? `${m.exploit_modules}, ${esc(m.best_rank)}` : "none") : "not checked"}</td></tr>`; }).join("");
    $("plan-table").innerHTML = `<caption class="sr-only">Remediation plan; rows up to the current budget are patched</caption><thead><tr><th class="num">Step</th><th>Patch</th><th class="num">CVSS</th>
      <th class="num">Paths closed</th><th class="num">Risk removed</th><th class="num">Risk left</th><th>Hosts</th><th class="num">Metasploit exploits</th></tr></thead><tbody>${rows}</tbody>`;
  }
  function planChart() {
    const opts = { risk: ["Path risk left (%)", 100, "%"], mc: ["Monte Carlo compromise (%)", 100, "%"], paths: ["Attack paths open", ds.paths, ""] };
    segmented($("metric-picker"), "metric", [["risk", "Path risk"], ["mc", "Monte Carlo"], ["paths", "Paths"]], metric, (v) => { metric = v; planChart(); });
    const [title, yMax, unit] = opts[metric];
    $("cmp-title").textContent = `${title.replace(" (%)", "")} after each patch, by strategy`;
    lineChart($("cmp-chart"), $("cmp-table"), Object.keys(ds.curves).map((s) => ({ key: s, pts: ds.curves[s].map((r) => ({ x: r.k, y: r[metric] })) })),
      { yMax: Math.max(yMax, 1), xTitle: "Patches applied", yTitle: title, unit });
  }

  /* ---------------- experiments ---------------- */
  function experiments(size) {
    const cur = E.curves[size];
    lineChart($("exp-chart"), $("exp-table"), Object.keys(cur).map((s) => ({ key: s, pts: cur[s].map((p) => ({ x: p.k, y: p.mean, lo: p.lo, hi: p.hi })) })),
      { yMax: 100, xTitle: "Patches applied", yTitle: "Monte Carlo risk left (%)", unit: "%" });
    const rows = summaryRows(size);
    $("exp-summary").innerHTML = `<caption class="sr-only">Summary for ${size} hosts</caption><thead><tr><th>Strategy</th><th class="num">AUC ± 95% CI</th><th class="num">k50</th><th class="num">k90</th><th class="num">Ours won</th></tr></thead><tbody>`
      + rows.map((r) => `<tr class="${r.strategy === "disruption" ? "ours" : ""}"><td>${esc(bare(r.strategy))}</td><td class="num">${f1(r.auc_mean)} ± ${f1(r.auc_ci95)}</td><td class="num">${kCell(r.median_k50)}</td><td class="num">${kCell(r.median_k90)}</td><td class="num">${r.strategy === "disruption" ? "" : `${r.disruption_wins} of ${r.disruption_wins + r.disruption_losses}`}</td></tr>`).join("") + "</tbody>";
    $("exp-verdict").textContent = verdictText(size);
    $("exp-timing").textContent = `${(E.timing[size] || "").replace(/\.$/, "")}. AUC is the mean risk left over the ${K}-patch budget, lower is better; k50 and k90 are the patches needed to cut risk by 50% and 90%`;
  }

  // "- dead-end share 0.3: path disruption beats cvss (AUC -71.8 pts, 30-0, p=...); ..." -> table rows
  function parseSens(line) {
    const [setting, rest] = line.split(/:\s(.+)/);
    const cells = {};
    rest.replace(/(beats|LOSES to|no clear win over)\**\s*(\w+)\**\s*\(AUC ([-+\d.]+) pts, (\d+)-(\d+), p=([\d.e+-]+)\)/g, (_, kind, s, d, w, l, p) => {
      cells[s] = { win: kind === "beats", d: +d, w: +w, l: +l, p: +p };
    });
    return { setting, cells };
  }
  function experimentsStatic() {
    $("exp-settings").textContent = E.settings;
    const sizes = Object.keys(E.curves).sort((a, b) => a - b);
    segmented($("size-picker"), "size", sizes.map((s) => [s, `${s} hosts`]), sizes[sizes.length - 1], experiments);
    experiments(sizes[sizes.length - 1]);

    const sens = E.sensitivity.map(parseSens), cols = [...new Set(sens.flatMap((r) => Object.keys(r.cells)))];
    $("sens").innerHTML = `<caption class="sr-only">Sensitivity at 50 hosts</caption><thead><tr><th>Setting</th>${cols.map((c) => `<th class="num">vs ${esc(bare(c))}</th>`).join("")}</tr></thead><tbody>`
      + sens.map((r) => `<tr><td>${esc(r.setting[0].toUpperCase() + r.setting.slice(1))}</td>${cols.map((c) => { const x = r.cells[c];
        return x ? `<td class="num${x.win ? "" : " neg"}" title="p = ${pval(x.p)}">${signed(x.d)} <span class="muted">(${x.w} of ${x.w + x.l})</span></td>` : "<td></td>"; }).join("")}</tr>`).join("") + "</tbody>";

    $("gap").textContent = E.gap.replace(/\.$/, "");
    // where it does not win: individual losses, the closest baseline per size, and the short-cutoff case
    const losses = E.summary.filter((r) => r.strategy !== "disruption" && r.disruption_losses > 0);
    const closest = sizes.map((s) => { const rows = summaryRows(s), ours = rows.find((r) => r.strategy === "disruption");
      const b = rows.filter((r) => r.strategy !== "disruption").sort((a, z) => a.auc_mean - z.auc_mean)[0];
      return `${bare(b.strategy)} at ${s} hosts (${f1(b.auc_mean - ours.auc_mean)} points behind)`; });
    const flagged = sens.filter((r) => Object.values(r.cells).some((x) => !x.win));
    const def = sens.find((r) => /KEV floor 0\.9\b/.test(r.setting)), cut3 = sens.find((r) => /cutoff 3/.test(r.setting));
    let t = flagged.length ? `${flagged.length} sensitivity settings show no significant win. ` : "No tested setting removes the average win. ";
    if (losses.length) t += `It still loses on single networks: ${losses.map((r) => `${r.disruption_losses} of ${r.disruption_wins + r.disruption_losses} against ${bare(r.strategy)} at ${r.size} hosts`).join("; ")}. `;
    t += `The closest baseline is ${closest.join(", ")}. `;
    if (def && cut3 && def.cells.epss && cut3.cells.epss) t += `When greedy only sees paths of up to 3 hops, its lead over EPSS-first falls from ${f1(-def.cells.epss.d)} to ${f1(-cut3.cells.epss.d)} points. `;
    $("losses").textContent = t + "All experiment networks are synthetic";
  }

  /* ---------------- exploits ---------------- */
  function exploits() {
    const yes = (v) => v === "True" || v === true;
    $("msf-table").innerHTML = `<caption class="sr-only">Metasploit modules per CVE</caption><thead><tr><th>CVE</th><th>In KEV</th><th class="num">Exploit modules</th><th>Best rank</th><th>Has check</th><th>Hops in the sample network</th></tr></thead><tbody>`
      + R.msf.map((m) => `<tr><td class="mono">${esc(m.cve)}</td><td>${yes(m.kev) ? '<span class="badge">KEV</span>' : '<span class="muted">no</span>'}</td><td class="num">${m.exploit_modules}</td><td>${m.best_rank ? esc(m.best_rank) : '<span class="muted">none</span>'}</td><td>${yes(m.has_check) ? "yes" : '<span class="muted">no</span>'}</td><td class="small">${esc(String(m.hops).replace(/->/g, " → ").replace(/;/g, ","))}</td></tr>`).join("") + "</tbody>";
  }

  /* ---------------- replay: the attack spreads, then the plan closes it ----------------
     An explainer the page plays from its own data (after Prompt Motion's scene-by-scene
     explainers). Each step is a state change the user can stop at any time; with reduced
     motion the states still change, without the fades. */
  const replayBtn = $("replay"), say = (t) => { $("replay-status").textContent = t; };
  let timers = [];
  const later = (ms, fn) => timers.push(setTimeout(fn, ms));
  function stopReplay(message) {
    timers.forEach(clearTimeout); timers = [];
    replayBtn.setAttribute("aria-pressed", "false");
    replayBtn.querySelector("span").textContent = "Replay the attack";
    if (message) say(message);
  }
  function replay() {
    if (replayBtn.getAttribute("aria-pressed") === "true") { stopReplay("Replay stopped"); return; }
    replayBtn.setAttribute("aria-pressed", "true");
    replayBtn.querySelector("span").textContent = "Stop";
    budget = 0; $("budget").value = 0; updateBudget(); syncUrl();

    // layers of the attacker's spread from the entry points, breadth first, before any patch
    const open = hopsOf(ds), layers = [new Set(ds.entry)], seen = new Set(ds.entry);
    for (;;) {
      const next = new Set();
      open.forEach((h) => { if (layers[layers.length - 1].has(h.src) && !seen.has(h.dst)) next.add(h.dst); });
      if (!next.size) break;
      next.forEach((n) => seen.add(n)); layers.push(next);
    }
    const svg = $("graph");
    svg.querySelectorAll(".node, g.hop").forEach((e) => e.classList.add("dim"));
    const reached = new Set();
    layers.forEach((layer, i) => later(250 + i * 650, () => {
      layer.forEach((n) => reached.add(n));
      svg.querySelectorAll(".node").forEach((e) => { if (layer.has(e.dataset.node)) e.classList.remove("dim"); });
      svg.querySelectorAll("g.hop").forEach((e) => { if (reached.has(e.dataset.src) && reached.has(e.dataset.dst)) e.classList.remove("dim"); });
      const jewels = [...layer].filter((n) => n in ds.targets);
      say(i === 0 ? `The attacker starts at ${[...layer].join(", ")}`
        : `Step ${i}: the attacker reaches ${[...layer].join(", ")}${jewels.length ? `, including crown jewel ${jewels.join(" and ")}` : ""}`);
    }));

    // then the plan, one patch at a time: the hops it closes fade first, then the graph settles
    const t0 = 250 + layers.length * 650 + 500;
    ds.plan.forEach((row, i) => {
      const at = t0 + i * 1400;
      later(at, () => {
        const done = new Set(ds.plan.slice(0, i + 1).map((r) => r.cve));
        open.forEach((h) => {
          if (h.cves.every((c) => done.has(c.cve))) {
            svg.querySelectorAll(`g.hop[data-src="${CSS.escape(h.src)}"][data-dst="${CSS.escape(h.dst)}"]`).forEach((e) => e.classList.add("closing"));
          }
        });
      });
      later(at + 450, () => {
        budget = i + 1; $("budget").value = budget; updateBudget(); syncUrl();
        say(`Patch ${row.step}: ${row.cve} closes ${row.paths_closed} attack path${row.paths_closed === 1 ? "" : "s"}; path risk left ${f1(row.risk_left_pct)}%`);
      });
    });
    later(t0 + ds.plan.length * 1400 + 300, () => {
      const last = ds.plan[ds.plan.length - 1];
      stopReplay(`Replay finished: ${ds.plan.length} patches leave ${f1(last.risk_left_pct)}% of path risk`);
    });
  }
  replayBtn.addEventListener("click", replay);

  /* ---------------- theme and nav ---------------- */
  function isDark() { const t = document.documentElement.dataset.theme; return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; }
  function syncThemeLabel() { $("theme-btn").setAttribute("aria-label", isDark() ? "Switch to light theme" : "Switch to dark theme"); }
  $("theme-btn").addEventListener("click", () => {
    const next = isDark() ? "light" : "dark"; document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (e) { /* storage blocked: the theme still switches for this visit */ }
    syncThemeLabel(); redraw();
  });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", redraw);
  function redraw() { stopReplay(); updateBudget(); planChart(); const s = document.querySelector('input[name="size"]:checked'); if (s) experiments(s.value); }
  const links = [...document.querySelectorAll(".nav a")];
  const io = new IntersectionObserver((entries) => entries.forEach((en) => {
    if (en.isIntersecting) links.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === "#" + en.target.id));
  }), { rootMargin: "-40% 0px -55% 0px" });  // a section is current when it crosses the middle band
  document.querySelectorAll("main section").forEach((s) => io.observe(s));

  /* ---------------- start ---------------- */
  $("kev-floor").textContent = R.kev_floor;
  $("generated").textContent = "Exported " + R.generated.replace("T", " ");
  // deep link: ?net=scan&k=3 opens the explorer in that state, and the URL follows the controls
  const q = new URLSearchParams(location.search);
  if (R.datasets.some((d) => d.id === q.get("net"))) ds = R.datasets.find((d) => d.id === q.get("net"));
  budget = Math.max(0, parseInt(q.get("k"), 10) || 0);
  const syncUrl = () => history.replaceState(null, "", `?net=${ds.id}&k=${budget}${location.hash}`);
  segmented($("dataset-picker"), "dataset", R.datasets.map((d) => [d.id, d.label]), ds.id, (id) => { stopReplay(); setDataset(id); syncUrl(); });
  $("budget").addEventListener("input", (e) => { stopReplay(); budget = +e.target.value; updateBudget(); syncUrl(); });
  replayBtn.disabled = !ds.plan.length;
  overview(); setDataset(ds.id); experimentsStatic(); exploits(); syncThemeLabel();
})();
