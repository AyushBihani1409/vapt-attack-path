/* Results explorer. Reads window.RESULTS (web/data/results.js, written by src/export_web_data.py).
   Plain JavaScript and hand-drawn SVG: no libraries, nothing loaded from the network. */
(function () {
  "use strict";
  const R = window.RESULTS;
  if (!R) { document.getElementById("load-error").hidden = false; return; }

  const SVGNS = "http://www.w3.org/2000/svg";
  const STRATS = {  // label, CSS colour variable, dash pattern (so colour is never the only cue)
    disruption: ["Path disruption (ours)", "--s-disruption", ""],
    cvss: ["CVSS-first", "--s-cvss", "7 4"],
    epss: ["EPSS-first", "--s-epss", "2 3"],
    random: ["Random", "--s-random", "9 3 2 3"],
    mincut: ["Min-cut", "--s-mincut", "4 2"],
    chokepoint: ["Chokepoint", "--s-chokepoint", "1 3"],
  };
  const $ = (id) => document.getElementById(id);
  const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const f1 = (x) => (Math.round(x * 10) / 10).toFixed(1);
  const short = (c) => c.replace("CVE-", "");
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const plain = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");
  const msfBy = Object.fromEntries(R.msf.map((m) => [m.cve, m]));
  function el(tag, attrs, parent) {
    const n = document.createElementNS(SVGNS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function segmented(container, name, options, value, onChange) {
    container.querySelectorAll("label").forEach((l) => l.remove());
    options.forEach(([val, text]) => {
      const lab = document.createElement("label");
      lab.innerHTML = `<input type="radio" name="${name}" value="${esc(val)}"${val === value ? " checked" : ""}><span>${esc(text)}</span>`;
      lab.querySelector("input").addEventListener("change", () => onChange(val));
      container.appendChild(lab);
    });
  }

  /* ---------------- tooltip ---------------- */
  const tip = $("tip");
  function showTip(html, x, y) {
    tip.innerHTML = html; tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(window.innerWidth - w - 8, x + 14) + "px";
    tip.style.top = Math.max(8, y - h - 12) + "px";
  }
  const hideTip = () => { tip.hidden = true; };

  /* ---------------- generic line chart ---------------- */
  // series: [{key, pts:[{x, y, lo?, hi?}]}]; opts: {yMax, xTitle, yTitle, unit}
  function lineChart(host, tableHost, series, opts) {
    host.innerHTML = "";
    const W = 640, H = 320, m = { l: 46, r: 128, t: 10, b: 42 };
    const xs = series[0].pts.map((p) => p.x), xMax = Math.max(...xs);
    const X = (x) => m.l + (x / (xMax || 1)) * (W - m.l - m.r);
    const Y = (y) => H - m.b - (y / opts.yMax) * (H - m.t - m.b);
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: "img",
      "aria-label": `${opts.yTitle} by ${opts.xTitle}. Use left and right arrow keys to read values.` }, host);

    const grid = el("g", { class: "grid" }, svg), axis = el("g", { class: "axis" }, svg);
    for (let i = 0; i <= 4; i++) {
      const v = (opts.yMax * i) / 4, y = Y(v);
      el("line", { x1: m.l, x2: W - m.r, y1: y, y2: y }, grid);
      el("text", { x: m.l - 8, y: y + 4, "text-anchor": "end" }, axis).textContent = Math.round(v);
    }
    xs.forEach((x) => { el("text", { x: X(x), y: H - m.b + 16, "text-anchor": "middle" }, axis).textContent = x; });
    el("line", { x1: m.l, x2: W - m.r, y1: H - m.b, y2: H - m.b }, axis);
    el("text", { class: "axis-title", x: (m.l + W - m.r) / 2, y: H - 6, "text-anchor": "middle" }, svg).textContent = opts.xTitle;
    el("text", { class: "axis-title", x: -(m.t + H - m.b) / 2, y: 12, transform: "rotate(-90)", "text-anchor": "middle" }, svg).textContent = opts.yTitle;

    const labels = [];
    series.forEach((s) => {
      const [label, cvar, dash] = STRATS[s.key]; const color = css(cvar);
      if (s.pts[0].lo !== undefined) {
        const up = s.pts.map((p) => `${X(p.x)},${Y(p.hi)}`), dn = s.pts.slice().reverse().map((p) => `${X(p.x)},${Y(p.lo)}`);
        el("polygon", { class: "band", points: up.concat(dn).join(" "), fill: color }, svg);
      }
      el("polyline", { class: "series" + (s.key === "disruption" ? " ours" : ""), stroke: color, "stroke-dasharray": dash,
        points: s.pts.map((p) => `${X(p.x)},${Y(p.y)}`).join(" ") }, svg);
      const last = s.pts[s.pts.length - 1];
      labels.push({ y: Y(last.y), text: label, color });
    });
    // direct labels at the line ends, pushed apart so they never overlap
    labels.sort((a, b) => a.y - b.y);
    for (let i = 1; i < labels.length; i++) labels[i].y = Math.max(labels[i].y, labels[i - 1].y + 13);
    const floor = H - m.b - 2;  // keep labels inside the plot: if the stack ran off the bottom, push it back up
    for (let i = labels.length - 1; i >= 0; i--) labels[i].y = Math.min(labels[i].y, i === labels.length - 1 ? floor : labels[i + 1].y - 13);
    labels.forEach((l) => { el("text", { class: "dlabel", x: W - m.r + 8, y: l.y + 4, fill: l.color }, svg).textContent = l.text; });

    // crosshair + tooltip, by mouse or keyboard
    const cross = el("line", { class: "cross", y1: m.t, y2: H - m.b, visibility: "hidden" }, svg);
    let cur = -1;
    function show(i, cx, cy) {
      cur = Math.max(0, Math.min(xs.length - 1, i));
      const x = X(xs[cur]); cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      const rows = series.map((s) => { const p = s.pts[cur];
        const band = p.lo !== undefined ? ` <span style="opacity:.7">(${f1(p.lo)}–${f1(p.hi)})</span>` : "";
        return `${esc(STRATS[s.key][0])}: <b>${f1(p.y)}${opts.unit}</b>${band}`; }).join("<br>");
      const r = svg.getBoundingClientRect();
      showTip(`<b>${esc(opts.xTitle)}: ${xs[cur]}</b><br>${rows}`, cx ?? r.left + (x / W) * r.width, cy ?? r.top + 20);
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
    const head = `<tr><th class="num">${esc(opts.xTitle)}</th>${series.map((s) => `<th class="num">${esc(STRATS[s.key][0])}</th>`).join("")}</tr>`;
    const body = xs.map((x, i) => `<tr><td class="num">${x}</td>${series.map((s) => `<td class="num">${f1(s.pts[i].y)}</td>`).join("")}</tr>`).join("");
    tableHost.innerHTML = `<table class="data"><thead>${head}</thead><tbody>${body}</tbody></table>`;
  }

  /* ---------------- overview ---------------- */
  function overview() {
    const s = R.datasets[0], k = s.plan.length, cv = s.curves.cvss[Math.min(k, s.curves.cvss.length - 1)];
    const big = String(Math.max(...Object.keys(R.experiments.curves).map(Number)));
    const row = (st) => R.experiments.summary.find((r) => String(r.size) === big && r.strategy === st);
    const ours = row("disruption"), cvss = row("cvss");
    $("kpis").innerHTML = [
      [s.paths, "", "attack paths in the sample network"],
      [k, " patches", "close every path with path disruption", true],
      [f1(cv.risk), "%", `path risk CVSS-first still leaves after ${k} patches`],
      [`${ours.median_k90} vs ${cvss.median_k90}`, "", `median patches to cut Monte Carlo risk by 90% (ours vs CVSS, ${big} hosts, ${R.experiments.networks / Object.keys(R.experiments.curves).length} networks)`],
    ].map(([v, unit, l, hl]) => `<div class="kpi${hl ? " hl" : ""}"><div class="v">${esc(v)}<small>${esc(unit)}</small></div><div class="l">${esc(l)}</div></div>`).join("");
    $("headline-verdict").innerHTML = `<b>${big} hosts:</b> ${plain(R.experiments.verdicts[big].replace(/^\d+ hosts: /, ""))}`;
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
    const W = 1000, padX = 70, padTop = 46, padBot = 34;
    const sx = (W - 2 * padX) / ((maxX - minX) || 1);
    const H = Math.max(360, Math.round((maxY - minY) * sx * 0.55) + padTop + padBot);
    const sy = (H - padTop - padBot) / ((maxY - minY) || 1);
    const P = (n) => [padX + (hosts[n].pos[0] - minX) * sx, padTop + (maxY - hosts[n].pos[1]) * sy];
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);

    const defs = el("defs", {}, svg);
    [["arrow", "--edge"], ["arrow-cut", "--edge-cut"], ["arrow-sel", "--primary"]].forEach(([id, c]) => {
      const mk = el("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
      el("path", { d: "M0,0 L10,5 L0,10 z", fill: css(c) }, mk);
    });

    // zone captions over each column
    const zones = {};
    names.forEach((n) => (zones[hosts[n].zone] = zones[hosts[n].zone] || []).push(P(n)[0]));
    const zoneList = Object.keys(zones).sort((a, b) => Math.min(...zones[a]) - Math.min(...zones[b]));
    zoneList.forEach((z) => { const x = zones[z].reduce((a, b) => a + b, 0) / zones[z].length;
      el("text", { class: "zone-label", x, y: 18, "text-anchor": "middle" }, svg).textContent = z; });

    const live = reachable(hops, patched), showLabels = hops.length <= 26, R0 = 15;
    const gEdges = el("g", {}, svg), gNodes = el("g", {}, svg);
    hops.forEach((h) => {
      const [x1, y1] = P(h.src), [x2, y2] = P(h.dst), dx = x2 - x1, dy = y2 - y1, L = Math.hypot(dx, dy) || 1;
      const r1 = ds.entry.includes(h.src) || h.src in ds.targets ? R0 + 5 : R0, r2 = ds.entry.includes(h.dst) || h.dst in ds.targets ? R0 + 9 : R0 + 3;
      const a = [x1 + (dx / L) * r1, y1 + (dy / L) * r1], b = [x2 - (dx / L) * r2, y2 - (dy / L) * r2];
      const cut = h.cves.every((c) => patched.has(c.cve));
      const label = `${h.src} to ${h.dst}: ${h.cves.map((c) => c.cve).join(", ")}${cut ? ", closed by patching" : ""}`;
      const g = el("g", { class: "hop", tabindex: 0, role: "button", "aria-label": label }, gEdges);
      const d = `M${a[0]},${a[1]} L${b[0]},${b[1]}`;
      el("path", { class: "edge" + (cut ? " cut" : ""), d, "marker-end": `url(#${cut ? "arrow-cut" : "arrow"})` }, g);
      el("path", { class: "edge-hit", d }, g);
      if (showLabels && L > 90) {  // short hops sit between stacked hosts: no room for a label
        const nx = -dy / L, ny = dx / L, side = ny > 0 ? -1 : 1;  // offset the label to the upper side of the line
        const t = el("text", { class: "elabel", x: (a[0] + b[0]) / 2 + side * nx * 9, y: (a[1] + b[1]) / 2 + side * ny * 9 + 3, "text-anchor": "middle" }, g);
        t.textContent = h.cves.map((c) => short(c.cve)).join(" / ");
      }
      const pick = (e) => { selectHop(h, patched, g); if (e && e.clientX) showTip(hopTip(h, patched), e.clientX, e.clientY); };
      g.addEventListener("mouseenter", pick); g.addEventListener("mousemove", (e) => showTip(hopTip(h, patched), e.clientX, e.clientY));
      g.addEventListener("mouseleave", hideTip); g.addEventListener("focus", () => selectHop(h, patched, g)); g.addEventListener("click", () => selectHop(h, patched, g));
    });
    names.forEach((n) => {
      const [x, y] = P(n), entry = ds.entry.includes(n), target = n in ds.targets;
      const zi = zoneList.indexOf(hosts[n].zone);
      const lost = !live.has(n);
      const g = el("g", { class: "node" + (lost ? " lost" : ""), tabindex: 0, role: "button",
        "aria-label": `${n}, zone ${hosts[n].zone}${entry ? ", entry point" : ""}${target ? `, crown jewel value ${ds.targets[n]}` : ""}${lost ? ", unreachable" : ", reachable by the attacker"}` }, gNodes);
      if (target) el("circle", { class: "ring", cx: x, cy: y, r: R0 + 6 }, g);
      el("circle", { class: "dot", cx: x, cy: y, r: entry || target ? R0 + 2 : R0 - 2, fill: css(entry ? "--primary" : `--z-${Math.min(zi, 4)}`) }, g);
      el("text", { x, y: y + R0 + (target ? 22 : 16), "text-anchor": "middle" }, g).textContent = n;
      const pick = () => selectNode(n, live);
      g.addEventListener("mouseenter", pick); g.addEventListener("focus", pick); g.addEventListener("click", pick);
    });

    $("graph-legend").innerHTML = zoneList.map((z, i) => `<span><i style="background:${css(`--z-${Math.min(i, 4)}`)}"></i>${esc(z)}</span>`).join("")
      + `<span><i style="background:transparent;border:3px solid ${css("--accent")}"></i>crown jewel</span>`
      + `<span><i class="line"></i>exploitable hop</span><span><i class="line cut"></i>closed by patching</span>`
      + (showLabels ? "" : `<span>CVE labels hidden (${hops.length} hops): hover or tab for details</span>`);
    return live;
  }
  function hopTip(h, patched) {
    return `<b>${esc(h.src)} → ${esc(h.dst)}</b><br>` + h.cves.map((c) =>
      `${esc(c.cve)} · CVSS ${c.cvss} · EPSS ${c.epss.toFixed(2)}${c.kev ? " · KEV" : ""}${patched.has(c.cve) ? " · patched" : ""}`).join("<br>");
  }
  function selectHop(h, patched, g) {
    document.querySelectorAll("#graph g.hop.sel").forEach((x) => x.classList.remove("sel")); g.classList.add("sel");
    const open = h.cves.filter((c) => !patched.has(c.cve));
    $("detail").innerHTML = `<p><b>${esc(h.src)} → ${esc(h.dst)}</b> · ${open.length ? `open via ${open.length} of ${h.cves.length} CVE(s)` : "closed"}</p>
      <table>${h.cves.map((c) => { const m = msfBy[c.cve];
        return `<tr><td class="cve">${esc(c.cve)}</td><td>CVSS ${c.cvss}</td><td>p ${c.p.toFixed(2)}</td><td>${c.kev ? '<span class="badge kev">KEV</span>' : ""}${patched.has(c.cve) ? ' <span class="badge patched">patched</span>' : ""}${m && m.exploit_modules ? ` <span class="badge" title="Metasploit exploit modules">MSF ${m.exploit_modules}</span>` : ""}</td></tr>`; }).join("")}</table>`;
  }
  function selectNode(n, live) {
    const h = ds.hosts[n], inbound = ds.edges.filter((e) => e.dst === n).map((e) => e.cve);
    $("detail").innerHTML = `<p><b>${esc(n)}</b> · zone ${esc(h.zone)}${n in ds.targets ? ` · <span class="badge kev">crown jewel ${ds.targets[n]}</span>` : ""}</p>
      <p class="muted">${esc(h.desc || "")}</p>
      <p>${live.has(n) ? "Reachable by the attacker at this budget." : "<b>Unreachable</b> at this budget."}</p>
      ${inbound.length ? `<p class="muted small">Exposed by: ${[...new Set(inbound)].map((c) => `<span class="mono">${esc(c)}</span>`).join(", ")}</p>` : ""}`;
  }

  function updateBudget() {
    $("budget-out").textContent = budget;
    const live = drawGraph();
    const c = ds.curves.disruption[Math.min(budget, ds.curves.disruption.length - 1)];
    const tReach = Object.keys(ds.targets).filter((t) => live.has(t));
    $("budget-stats").innerHTML = `<dt>Attack paths open</dt><dd>${Math.round(c.paths)} / ${ds.paths}</dd>
      <dt>Path risk left</dt><dd>${f1(c.risk)}%</dd><dt>Monte Carlo compromise</dt><dd>${f1(c.mc)}%</dd>
      <dt>Crown jewels reachable</dt><dd>${tReach.length} / ${Object.keys(ds.targets).length}</dd>
      <dt class="full">Patched</dt><dd class="full">${budget ? ds.plan.slice(0, budget).map((r) => esc(r.cve)).join(", ") : "none"}</dd>`;
    $("budget-compare").innerHTML = `<div class="bars" role="list">` + Object.keys(ds.curves).map((s) => {
      const r = ds.curves[s][Math.min(budget, ds.curves[s].length - 1)];
      return `<div class="bar" role="listitem"><span>${esc(STRATS[s][0].replace(" (ours)", ""))}</span><span class="track" aria-hidden="true"><span class="fill" style="display:block;width:${Math.min(100, r.risk)}%;background:${css(STRATS[s][1])}"></span></span><b>${f1(r.risk)}%</b></div>`;
    }).join("") + `</div><p class="muted small">Path risk left after ${budget} patch(es).</p>`;
  }

  function setDataset(id) {
    ds = R.datasets.find((d) => d.id === id);
    const slider = $("budget"); slider.max = ds.plan.length; budget = Math.min(budget, ds.plan.length); slider.value = budget;
    $("dataset-note").textContent = "Data: " + ds.note;
    $("detail").innerHTML = '<p class="muted">Hover or focus a hop or host.</p>';
    updateBudget(); planSection();
  }

  /* ---------------- plan ---------------- */
  function planSection() {
    const rows = ds.plan.map((r) => { const m = msfBy[r.cve];
      return `<tr><td class="num">${r.step}</td><td class="mono">${esc(r.cve)}</td><td class="num">${r.cvss}</td>
        <td class="num">${r.paths_closed}</td><td class="num"><span class="mini" style="width:${Math.max(2, r.risk_removed_pct * 0.6)}px"></span>${f1(r.risk_removed_pct)}%</td>
        <td class="num">${f1(r.risk_left_pct)}%</td><td>${esc(String(r.hosts_affected).replace(/;/g, ","))}</td>
        <td class="num">${m ? (m.exploit_modules ? `${m.exploit_modules} (${esc(m.best_rank)})` : "none") : "n/a"}</td></tr>`; }).join("");
    $("plan-table").innerHTML = `<caption class="sr-only">Remediation plan</caption><thead><tr><th class="num">#</th><th>Patch</th><th class="num">CVSS</th>
      <th class="num">Paths closed</th><th class="num">Risk removed</th><th class="num">Risk left</th><th>Hosts</th><th class="num">MSF exploits</th></tr></thead><tbody>${rows}</tbody>`;
    const opts = { risk: ["Path risk left (%)", 100, "%"], mc: ["Monte Carlo compromise (%)", 100, "%"], paths: ["Attack paths open", ds.paths, ""] };
    segmented($("metric-picker"), "metric", [["risk", "Path risk"], ["mc", "Monte Carlo"], ["paths", "Paths"]], metric, (v) => { metric = v; planSection(); });
    const [title, yMax, unit] = opts[metric];
    $("cmp-title").textContent = `${title} after each patch, by strategy`;
    lineChart($("cmp-chart"), $("cmp-table"), Object.keys(ds.curves).map((s) => ({ key: s, pts: ds.curves[s].map((r) => ({ x: r.k, y: r[metric] })) })),
      { yMax: Math.max(yMax, 1), xTitle: "Patches applied", yTitle: title, unit });
  }

  /* ---------------- experiments ---------------- */
  const E = R.experiments;
  function experiments(size) {
    const cur = E.curves[size];
    lineChart($("exp-chart"), $("exp-table"), Object.keys(cur).map((s) => ({ key: s, pts: cur[s].map((p) => ({ x: p.k, y: p.mean, lo: p.lo, hi: p.hi })) })),
      { yMax: 100, xTitle: "Patches applied", yTitle: "Monte Carlo risk left (%)", unit: "%" });
    const rows = E.summary.filter((r) => String(r.size) === size);
    $("exp-summary").innerHTML = `<caption class="sr-only">Summary for ${size} hosts</caption><thead><tr><th>Strategy</th><th class="num">AUC ± 95% CI</th><th class="num">Median k50</th><th class="num">Median k90</th><th class="num">Ours W–L</th></tr></thead><tbody>`
      + rows.map((r) => `<tr class="${r.strategy === "disruption" ? "ours" : ""}"><td>${esc(STRATS[r.strategy][0])}</td><td class="num">${f1(r.auc_mean)} ± ${f1(r.auc_ci95)}</td><td class="num">${r.median_k50}</td><td class="num">${r.median_k90}</td><td class="num">${r.strategy === "disruption" ? "–" : `${r.disruption_wins}–${r.disruption_losses}`}</td></tr>`).join("") + "</tbody>";
    $("exp-verdict").innerHTML = plain(E.verdicts[size] || "");
    $("exp-timing").textContent = (E.timing[size] || "") + ". AUC = mean risk left over the budget, lower is better. k50/k90 = patches to cut risk by 50%/90%.";
  }
  function experimentsStatic() {
    $("exp-settings").textContent = E.settings;
    const sizes = Object.keys(E.curves).sort((a, b) => a - b);
    segmented($("size-picker"), "size", sizes.map((s) => [s, `${s} hosts`]), sizes[sizes.length - 1], experiments);
    experiments(sizes[sizes.length - 1]);
    $("sens").innerHTML = E.sensitivity.map((l) => `<li class="${/LOSES|no clear win/.test(l) ? "bad" : ""}">${plain(l)}</li>`).join("");
    $("gap").textContent = E.gap;
    const losses = E.summary.filter((r) => r.strategy !== "disruption" && r.disruption_losses > 0);
    const flagged = E.sensitivity.filter((l) => /LOSES|no clear win/.test(l));
    $("losses").innerHTML = (flagged.length ? `${flagged.length} sensitivity setting(s) show no clear win. ` : "No setting shows a significant loss on average. ")
      + (losses.length ? `It does lose on individual networks: ${losses.map((r) => `${r.disruption_losses} of ${r.disruption_wins + r.disruption_losses} vs ${STRATS[r.strategy][0]} at ${r.size} hosts`).join("; ")}. ` : "")
      + "The margin over EPSS-first is smallest, and shrinks further when greedy only sees short paths (3-hop cutoff). All networks here are synthetic.";
  }

  /* ---------------- exploits ---------------- */
  function exploits() {
    $("msf-table").innerHTML = `<caption class="sr-only">Metasploit modules per CVE</caption><thead><tr><th>CVE</th><th>KEV</th><th class="num">Exploit modules</th><th>Best rank</th><th>Check</th><th>Hops in sample network</th></tr></thead><tbody>`
      + R.msf.map((m) => `<tr><td class="mono">${esc(m.cve)}</td><td>${m.kev === "True" || m.kev === true ? '<span class="badge kev">KEV</span>' : "–"}</td><td class="num">${m.exploit_modules}</td><td>${esc(m.best_rank || "–")}</td><td>${m.has_check === "True" || m.has_check === true ? "yes" : "–"}</td><td class="small">${esc(m.hops)}</td></tr>`).join("") + "</tbody>";
  }

  /* ---------------- theme + nav ---------------- */
  function isDark() { const t = document.documentElement.dataset.theme; return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; }
  function syncThemeLabel() { $("theme-btn").setAttribute("aria-label", isDark() ? "Switch to light theme" : "Switch to dark theme"); }
  $("theme-btn").addEventListener("click", () => {
    const next = isDark() ? "light" : "dark"; document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (e) { /* storage blocked: theme still switches for this visit */ }
    syncThemeLabel(); redraw();
  });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", redraw);
  function redraw() { updateBudget(); planSection(); const s = document.querySelector('input[name="size"]:checked'); if (s) experiments(s.value); }
  const links = [...document.querySelectorAll(".nav a")];
  const io = new IntersectionObserver((entries) => entries.forEach((en) => {
    if (en.isIntersecting) links.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === "#" + en.target.id));
  }), { rootMargin: "-40% 0px -55% 0px" });  // a section is "current" when it crosses the middle band
  document.querySelectorAll("main section").forEach((s) => io.observe(s));

  /* ---------------- start ---------------- */
  $("kev-floor").textContent = R.kev_floor;
  $("generated").textContent = "Exported " + R.generated.replace("T", " ") + ".";
  // deep link: ?net=scan&k=3 opens the explorer in that state (and the URL follows the controls)
  const q = new URLSearchParams(location.search);
  if (R.datasets.some((d) => d.id === q.get("net"))) ds = R.datasets.find((d) => d.id === q.get("net"));
  budget = Math.max(0, parseInt(q.get("k"), 10) || 0);
  const syncUrl = () => history.replaceState(null, "", `?net=${ds.id}&k=${budget}${location.hash}`);
  segmented($("dataset-picker"), "dataset", R.datasets.map((d) => [d.id, d.label]), ds.id, (id) => { setDataset(id); syncUrl(); });
  $("budget").addEventListener("input", (e) => { budget = +e.target.value; updateBudget(); syncUrl(); });
  overview(); setDataset(ds.id); experimentsStatic(); exploits(); syncThemeLabel();
})();
