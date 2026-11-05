"""
run_demo.py - end-to-end demo. Run it with:   python src/run_demo.py

Outputs (in results/):
  network_before.png      the attack graph before any patching
  network_after.png       the graph after the first K_SHOW patches of our method
  comparison.png          our method vs CVSS-first vs EPSS-first vs random
  strategy_curves.csv     numbers behind the comparison chart
  remediation_plan.csv    ordered patch list from our method
  remediation_report.md   the same plan explained in words (generated)
  network_interactive.html  hover/zoom attack graph (pyvis, works offline)
"""

import argparse
import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw to files, no window needed
import matplotlib.pyplot as plt
import networkx as nx

from attack_graph import (
    all_attack_paths,
    best_subset,
    build_graph,
    cve_table,
    evaluate_order,
    load_network,
    make_samples,
    mc_compromise,
    path_probability,
    rank_cvss,
    rank_disruption,
    rank_epss,
    rank_random,
    surviving_paths,
    weighted_risk,
)
from report import write_interactive, write_report

ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "network.json"
OUT = ROOT / "results"  # main() points this at results/<name>/ when --data is not the default

K_MAX = 8        # how many patches to simulate on the comparison chart
K_SHOW = 3       # how many patches to apply in the "after" picture
RANDOM_RUNS = 100

# Chart colours (validated default palette, light mode)
SURFACE, INK, INK2, MUTED, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "text.color": INK, "axes.labelcolor": INK2, "xtick.color": MUTED, "ytick.color": MUTED,
})


def hr(title):
    print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78)


# ----------------------------------------------------------------------------
# Drawing helpers
# ----------------------------------------------------------------------------
def layout(data):
    """Host positions come from the 'pos' field in network.json (drawing only)."""
    return {h: tuple(info["pos"]) for h, info in data["hosts"].items()}


def draw_network(data, patched, title, filename):
    pos = layout(data)
    full = build_graph(data)
    live = build_graph(data, patched)
    fig, ax = plt.subplots(figsize=(14, 8.5))

    # zone captions, centred over each zone's hosts
    zones = {}
    for h, info in data["hosts"].items():
        zones.setdefault(info["zone"], []).append(pos[h][0])
    for zone, xs in zones.items():
        ax.text(sum(xs) / len(xs), 7.5, zone.upper(), ha="center", fontsize=10, color=MUTED,
                fontweight="bold")

    removed = [(u, v) for u, v in full.edges if not live.has_edge(u, v)]
    nx.draw_networkx_edges(full, pos, edgelist=list(live.edges), ax=ax, edge_color=INK2, width=1.6,
                           arrows=True, arrowsize=14, node_size=2300, min_source_margin=28,
                           min_target_margin=28)
    if removed:
        nx.draw_networkx_edges(full, pos, edgelist=removed, ax=ax, edge_color=MUTED, width=1.2,
                               style="dashed", arrows=True, arrowsize=10, node_size=2300,
                               min_source_margin=28, min_target_margin=28)

    colors = []
    for h in full.nodes:
        if h in data["entry_points"]:
            colors.append(BLUE)
        elif h in data["targets"]:
            colors.append(ORANGE)
        else:
            colors.append("#e1e0d9")
    nx.draw_networkx_nodes(full, pos, ax=ax, node_color=colors, node_size=2300,
                           edgecolors=SURFACE, linewidths=2).set_zorder(3)
    for h, (x, y) in pos.items():
        on_color = h in data["entry_points"] or h in data["targets"]
        ax.text(x, y, h, ha="center", va="center", fontsize=9, fontweight="bold", zorder=4,
                color="#ffffff" if on_color else INK)

    # edge labels: CVE ids (greyed when the hop has been patched away)
    for u, v, d in full.edges(data=True):
        x = 0.5 * pos[u][0] + 0.5 * pos[v][0]
        y = 0.5 * pos[u][1] + 0.5 * pos[v][1]
        is_removed = (u, v) in removed
        ax.text(x, y, d["cve"].replace("CVE-", ""), fontsize=7, ha="center", va="center", zorder=2,
                color=MUTED if is_removed else INK2,
                bbox=dict(boxstyle="round,pad=0.18", fc=SURFACE, ec="none", alpha=0.95))

    # legend
    from matplotlib.lines import Line2D
    handles = [
        Line2D([0], [0], marker="o", color="none", markerfacecolor=BLUE, markersize=11, label="Entry point"),
        Line2D([0], [0], marker="o", color="none", markerfacecolor=ORANGE, markersize=11, label="Crown jewel (target)"),
        Line2D([0], [0], color=INK2, lw=1.6, label="Exploitable hop (label = CVE)"),
    ]
    if removed:
        handles.append(Line2D([0], [0], color=MUTED, lw=1.2, ls="--", label="Removed by patching"))
    ax.legend(handles=handles, loc="lower left", frameon=False, fontsize=9, labelcolor=INK2)

    ax.set_title(title, fontsize=13, fontweight="bold", loc="left", color=INK)
    ax.set_xlim(-1.5, 14.5)
    ax.set_ylim(-5.6, 8.2)
    ax.axis("off")
    fig.tight_layout()
    fig.savefig(OUT / filename, dpi=150)
    plt.close(fig)


def style_axes(ax, ylabel):
    ax.set_xlabel("Patches applied", fontsize=10)
    ax.set_ylabel(ylabel, fontsize=10)
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#c3c2b7")
    ax.set_xticks(range(0, K_MAX + 1))


def draw_comparison(curves, filename):
    styles = [  # (key, label, colour, linestyle, width)
        ("disruption", "Path disruption (ours)", BLUE, "-", 2.6),
        ("cvss", "CVSS-first", ORANGE, "-", 2.0),
        ("epss", "EPSS-first", AQUA, "-", 2.0),
        ("random", f"Random (avg of {RANDOM_RUNS})", MUTED, "--", 1.8),
    ]
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
    for ax, field, ylabel, ttl in [
        (axes[0], "paths", "Attack paths remaining", "Attack paths still open"),
        (axes[1], "risk_pct", "Risk remaining (% of baseline)", "Weighted path risk remaining"),
    ]:
        for key, label, color, ls, lw in styles:
            ys = [r[field] for r in curves[key]]
            ax.plot(range(len(ys)), ys, color=color, ls=ls, lw=lw, marker="o", ms=5.5,
                    markeredgecolor=SURFACE, markeredgewidth=1.5, label=label)
        style_axes(ax, ylabel)
        ax.set_title(ttl, fontsize=12, fontweight="bold", loc="left")
        ax.set_ylim(bottom=0)
        ax.legend(frameon=False, fontsize=9, labelcolor=INK2)
    fig.suptitle("Same patch budget, different order: which strategy cuts risk fastest?",
                 fontsize=13, fontweight="bold", x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(OUT / filename, dpi=150)
    plt.close(fig)


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DATA_FILE), help="network JSON (default: data/network.json)")
    args = ap.parse_args()
    data_file = Path(args.data)
    if data_file.resolve() != DATA_FILE.resolve():
        OUT = ROOT / "results" / data_file.stem  # keep the sample-data results untouched
    OUT.mkdir(parents=True, exist_ok=True)
    data = load_network(data_file)
    edges = data["edges"]
    paths = all_attack_paths(data)
    samples = make_samples(data)

    hr("1. NETWORK SUMMARY")
    print(f"Hosts: {len(data['hosts'])}   Edges (exploitable hops): {len(edges)}")
    print(f"Entry points: {', '.join(data['entry_points'])}")
    print(f"Targets (criticality): {', '.join(f'{t} ({w})' for t, w in data['targets'].items())}")
    print(f"Attack paths from entry to targets: {len(paths)}")
    print(f"Baseline weighted risk: {weighted_risk(data, paths):.2f}   "
          f"Baseline Monte Carlo compromise: {100 * mc_compromise(data, samples):.1f}% of target value")

    hr("2. VULNERABILITIES (sorted by CVSS - the traditional view)")
    print(f"{'CVE':<16}{'CVSS':>5}{'EPSS':>6}{'KEV':>5}{'p':>6}{'edges':>7}{'paths through':>15}")
    for r in cve_table(data, paths):
        print(f"{r['cve']:<16}{r['cvss']:>5.1f}{r['epss']:>6.2f}{'yes' if r['kev'] else '-':>5}"
              f"{r['p']:>6.2f}{r['edges']:>7}{r['paths']:>15}")
    print("\nNote: a CVE with a high CVSS but 0 paths through it cannot reach any crown jewel.")

    hr("3. TOP 5 RISKIEST ATTACK PATHS")
    ranked = sorted(paths, key=lambda p: -data["targets"][p["target"]] * path_probability(p, edges))
    for p in ranked[:5]:
        hops = " -> ".join(p["nodes"])
        cves = ", ".join(edges[i]["cve"].replace("CVE-", "") for i in p["edge_ids"])
        print(f"p={path_probability(p, edges):.2f}  {hops}\n        via {cves}")

    hr("4. COMPARING PATCH ORDERS")
    orders = {
        "disruption": rank_disruption(data, paths),
        "cvss": rank_cvss(data, paths),
        "epss": rank_epss(data, paths),
    }
    curves = {k: evaluate_order(data, paths, o, samples, K_MAX) for k, o in orders.items()}

    # random baseline: average many shuffles
    acc = [dict(k=k, paths=0.0, risk_pct=0.0, mc_pct=0.0) for k in range(K_MAX + 1)]
    for seed in range(RANDOM_RUNS):
        for row, new in zip(acc, evaluate_order(data, paths, rank_random(data, paths, seed), samples[:500], K_MAX)):
            for f in ("paths", "risk_pct", "mc_pct"):
                row[f] += new[f] / RANDOM_RUNS
    curves["random"] = acc

    print("Patch order chosen by each strategy (first %d):" % K_MAX)
    for name in ("disruption", "cvss", "epss"):
        print(f"  {name:<11} " + ", ".join(c.replace("CVE-", "") for c in orders[name][:K_MAX]))

    print("\nRisk remaining (% of baseline)  |  attack paths still open  |  Monte Carlo compromise %")
    print(f"{'k':>3} | " + " | ".join(f"{n:^22}" for n in ("disruption", "cvss", "epss", "random")))
    for k in range(K_MAX + 1):
        cells = []
        for n in ("disruption", "cvss", "epss", "random"):
            r = curves[n][k]
            cells.append(f"{r['risk_pct']:5.1f}% {r['paths']:5.1f}p {r['mc_pct']:5.1f}%")
        print(f"{k:>3} | " + " | ".join(f"{c:^22}" for c in cells))

    hr("5. REMEDIATION PLAN (path disruption order)")
    plan_rows = []
    prev_paths, prev_risk = len(paths), 100.0
    print(f"{'#':<3}{'Patch CVE':<18}{'Hops fixed':<30}{'Paths closed':>13}{'Risk left':>11}")
    for k, cve in enumerate(orders["disruption"][:K_MAX], start=1):
        patched = frozenset(orders["disruption"][:k])
        n_live = len(surviving_paths(paths, edges, patched))
        risk_pct = 100 * weighted_risk(data, paths, patched) / weighted_risk(data, paths)
        hops = "; ".join(f"{e['src']}->{e['dst']}" for e in edges if e["cve"] == cve)
        cvss = next(e["cvss"] for e in edges if e["cve"] == cve)
        print(f"{k:<3}{cve:<18}{hops[:28]:<30}{prev_paths - n_live:>13}{risk_pct:>10.1f}%")
        plan_rows.append({"step": k, "cve": cve, "cvss": cvss, "hops_fixed": hops,
                          "hosts_affected": "; ".join(sorted({e["dst"] for e in edges if e["cve"] == cve})),
                          "paths_closed": prev_paths - n_live,
                          "risk_removed_pct": round(prev_risk - risk_pct, 1),
                          "risk_left_pct": round(risk_pct, 1)})
        prev_paths, prev_risk = n_live, risk_pct
        if n_live == 0:
            print("   -> no attack path to any crown jewel remains.")
            break

    hr("6. SANITY CHECK: greedy vs exact optimum (brute force)")
    base = weighted_risk(data, paths)
    for k in (1, 2, 3):
        greedy_set = set(orders["disruption"][:k])
        opt_set, opt_risk = best_subset(data, paths, k)
        g_risk = weighted_risk(data, paths, frozenset(greedy_set))
        verdict = "same risk" if abs(g_risk - opt_risk) < 1e-9 else "greedy is worse"
        print(f"k={k}: greedy leaves {100 * g_risk / base:5.1f}%   optimum leaves {100 * opt_risk / base:5.1f}%   -> {verdict}")

    # ---- save files ----
    with open(OUT / "remediation_plan.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(plan_rows[0]))
        w.writeheader()
        w.writerows(plan_rows)
    with open(OUT / "strategy_curves.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["strategy", "k", "paths_open", "risk_pct", "mc_compromise_pct"])
        for name, rows in curves.items():
            for r in rows:
                w.writerow([name, r["k"], round(r["paths"], 2), round(r["risk_pct"], 2), round(r["mc_pct"], 2)])

    draw_network(data, frozenset(), "Attack graph - before patching", "network_before.png")
    draw_network(data, frozenset(orders["disruption"][:K_SHOW]),
                 f"Attack graph - after {K_SHOW} patches chosen by path disruption", "network_after.png")
    draw_comparison(curves, "comparison.png")
    write_report(data, paths, plan_rows, curves, OUT / "remediation_report.md")
    write_interactive(data, frozenset(orders["disruption"][:K_SHOW]), OUT / "network_interactive.html")

    hr("DONE")
    print(f"Charts and CSVs saved in: {OUT}")


if __name__ == "__main__":
    sys.exit(main())
