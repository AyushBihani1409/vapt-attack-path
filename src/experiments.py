"""
experiments.py - does path disruption win across MANY networks, not just one?

    python src/experiments.py            (full run: sizes 20/50/100 x 30 seeds + sensitivity)
    python src/experiments.py --quick    (3 seeds, for a fast check)

Every strategy is run on the SAME networks with the SAME Monte Carlo draws (paired design).
Headline metric = Monte Carlo compromise (independent of what greedy optimises).
Path-sum risk and open paths are reported as secondary metrics.

Outputs in results/:
  experiments.csv            one row per (size, seed, strategy, k)
  experiments_summary.csv    per size and strategy: AUC, patches to 50% / 90% reduction, wins
  experiments_summary.md     the same in words, incl. sensitivity and where the method does NOT win
  experiments_curves.png     mean Monte Carlo risk curve with a 95% band, per size
  experiments_box90.png      box plot of patches needed for a 90% Monte Carlo reduction
"""

import argparse
import csv
import statistics as st
import sys
import time
from math import comb
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

import attack_graph as ag
from generate_network import generate

OUT = Path(__file__).resolve().parent.parent / "results"
K = 10           # patch budget simulated
CUTOFF = 6       # max hops per enumerated path (scaling, Phase 4)
MAX_PATHS = 50000
MC_TRIALS = 2000
STRATEGIES = {   # name -> function(data, paths) returning a full patch order
    "disruption": ag.rank_disruption,
    "cvss": ag.rank_cvss,
    "epss": ag.rank_epss,
    "random": None,  # filled per network with the network's seed
    "mincut": ag.rank_mincut,
    "chokepoint": ag.rank_chokepoint,
}
# shortcut: cost-aware greedy is left out because generated networks have unit costs
# (it equals greedy there); add per-CVE costs to the generator to study it.


def run_one(net: dict, seed: int, strategies: dict = STRATEGIES) -> tuple[dict, float]:
    """All strategies on one network. Returns ({strategy: rows}, seconds for paths + greedy)."""
    data = ag.prepare(net)
    t0 = time.perf_counter()
    paths = ag.all_attack_paths(data, cutoff=CUTOFF, max_paths=MAX_PATHS)
    samples = ag.make_samples(data, n=MC_TRIALS, seed=seed)  # common random numbers
    curves, secs = {}, 0.0
    for name, fn in strategies.items():
        order = ag.rank_random(data, paths, seed) if name == "random" else fn(data, paths)
        if name == "disruption":
            secs = time.perf_counter() - t0
        curves[name] = ag.evaluate_order(data, paths, order, samples, K)
        base = curves[name][0]["mc_pct"] or 1e-12
        for r in curves[name]:
            r["mc_rel"] = 100 * r["mc_pct"] / base  # % of THIS network's starting MC risk
    return curves, secs


def patches_to(rows: list[dict], pct_left: float) -> int:
    """Smallest k with Monte Carlo risk <= pct_left % of baseline; K+1 if never (censored)."""
    return next((r["k"] for r in rows if r["mc_rel"] <= pct_left + 1e-9), K + 1)


def auc(rows: list[dict]) -> float:
    """Mean relative MC risk over k = 0..K (lower is better)."""
    return st.mean(r["mc_rel"] for r in rows)


def sign_test(diffs: list[float]) -> tuple[int, int, float]:
    """Two-sided exact sign test on paired differences (ties dropped). Returns (wins, losses, p)."""
    wins = sum(d < -1e-9 for d in diffs)
    losses = sum(d > 1e-9 for d in diffs)
    n = wins + losses
    if n == 0:
        return wins, losses, 1.0
    tail = sum(comb(n, i) for i in range(min(wins, losses) + 1)) / 2 ** n
    return wins, losses, min(1.0, 2 * tail)


def ci95(xs: list[float]) -> tuple[float, float]:
    """Mean and half-width of a normal-approximation 95% interval."""
    m = st.mean(xs)
    return m, (1.96 * st.stdev(xs) / len(xs) ** 0.5 if len(xs) > 1 else 0.0)


def compare(results: list, against: str = "disruption") -> dict:
    """Per strategy: AUC mean +- CI, patches to 50/90%, paired sign test vs `against` on AUC."""
    out = {}
    names = list(results[0][0])
    for name in names:
        aucs = [auc(c[name]) for c, _ in results]
        diffs = [auc(c[against]) - auc(c[name]) for c, _ in results]
        w, lo, p = sign_test(diffs)
        out[name] = {"auc": ci95(aucs), "k50": st.median(patches_to(c[name], 50) for c, _ in results),
                     "k90": st.median(patches_to(c[name], 10) for c, _ in results),
                     "k90_all": [patches_to(c[name], 10) for c, _ in results],
                     "wins": w, "losses": lo, "p": p}
    return out


def greedy_gap(seeds: list[int]) -> list[float]:
    """Greedy vs brute-force optimum (true path-sum risk) on 20-host networks, k = 1..3."""
    gaps = []
    for s in seeds:
        data = ag.prepare(generate(20, s))
        paths = ag.all_attack_paths(data, cutoff=CUTOFF)
        base = ag.weighted_risk(data, paths)
        order = ag.rank_disruption(data, paths)
        for k in (1, 2, 3):
            g = ag.weighted_risk(data, paths, frozenset(order[:k]))
            _, opt = ag.best_subset(data, paths, k)
            gaps.append(100 * (g - opt) / base)  # percentage points of baseline risk
    return gaps


def verdict(cmp: dict, label: str) -> str:
    """One honest sentence: does disruption beat each baseline here?"""
    parts = []
    for name, r in cmp.items():
        if name == "disruption":
            continue
        d = cmp["disruption"]["auc"][0] - r["auc"][0]
        if r["p"] < 0.05 and d < 0:
            parts.append(f"beats {name} (AUC {d:+.1f} pts, {r['wins']}-{r['losses']}, p={r['p']:.3g})")
        elif r["p"] < 0.05 and d > 0:
            parts.append(f"**LOSES to {name}** (AUC {d:+.1f} pts, {r['wins']}-{r['losses']}, p={r['p']:.3g})")
        else:
            parts.append(f"**no clear win over {name}** (AUC {d:+.1f} pts, {r['wins']}-{r['losses']}, p={r['p']:.3g})")
    return f"- {label}: path disruption " + "; ".join(parts) + "."


def sensitivity(seeds: list[int], size: int = 50) -> list[str]:
    """Vary the KEV floor, target weights and dead-end share. Returns markdown lines."""
    lines = []
    small = {k: STRATEGIES[k] for k in ("disruption", "cvss", "epss", "chokepoint")}

    def run(label, **gen):
        res = [run_one(generate(size, s, **gen), s, small) for s in seeds]
        lines.append(verdict(compare(res), label))

    for floor in (0.5, 0.9, 0.99):
        ag.KEV_FLOOR = floor
        run(f"KEV floor {floor}")
    ag.KEV_FLOOR = 0.90
    for share in (0.0, 0.15, 0.3, 0.5):
        run(f"dead-end share {share}", dead_end_share=share)

    # greedy only sees enumerated paths; a short cutoff hides longer routes from it (MC still sees them)
    global CUTOFF
    for cut in (3, 4):
        CUTOFF = cut
        run(f"path cutoff {cut} hops (greedy partly blind)")
    CUTOFF = 6

    # unequal target value: rebuild networks with the second target worth 1 instead of 8/10
    res = []
    for s in seeds:
        net = generate(size, s)
        t = sorted(net["targets"])
        net["targets"] = {t[0]: 10, t[1]: 1}
        res.append(run_one(net, s, small))
    lines.append(verdict(compare(res), "target weights 10 / 1"))
    return lines


def write_outputs(all_res, summary, gaps, sens, seeds, secs):
    OUT.mkdir(exist_ok=True)
    with open(OUT / "experiments.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["size", "seed", "strategy", "k", "mc_pct", "mc_rel_pct", "risk_pct", "paths"])
        for size, res in all_res.items():
            for seed, (curves, _) in zip(seeds, res):
                for name, rows in curves.items():
                    for r in rows:
                        w.writerow([size, seed, name, r["k"], f"{r['mc_pct']:.3f}", f"{r['mc_rel']:.3f}",
                                    f"{r['risk_pct']:.3f}", r["paths"]])
    with open(OUT / "experiments_summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["size", "strategy", "auc_mean", "auc_ci95", "median_k50", "median_k90",
                    "disruption_wins", "disruption_losses", "sign_test_p"])
        for size, cmp in summary.items():
            for name, r in cmp.items():
                w.writerow([size, name, f"{r['auc'][0]:.2f}", f"{r['auc'][1]:.2f}", r["k50"], r["k90"],
                            r["wins"], r["losses"], f"{r['p']:.4g}"])

    md = ["# Experiment summary (generated by src/experiments.py - do not edit by hand)", "",
          f"Networks: sizes {list(all_res)} x {len(seeds)} seeds, patch budget K={K}, "
          f"{MC_TRIALS} Monte Carlo trials (same draws for every strategy), path cutoff {CUTOFF} hops.",
          "Headline metric: Monte Carlo risk as % of each network's starting risk. "
          "AUC = mean over k=0..K (lower is better). k90 = patches to cut MC risk by 90% "
          f"({K + 1} = not reached within K). Paired two-sided sign test on AUC.", ""]
    for size, cmp in summary.items():
        md += [f"## {size} hosts", "", "| strategy | AUC (mean +- 95% CI) | median k50 | median k90 |",
               "|---|---|---|---|"]
        for name, r in cmp.items():
            md.append(f"| {name} | {r['auc'][0]:.1f} +- {r['auc'][1]:.1f} | {r['k50']} | {r['k90']} |")
        md += ["", verdict(cmp, f"{size} hosts"),
               f"- Time for path enumeration + greedy (mean): {st.mean(secs[size]):.2f} s", ""]
    md += ["## Greedy vs exact optimum (brute force, 20 hosts, k = 1..3)", "",
           f"Gap in percentage points of baseline path-sum risk: mean {st.mean(gaps):.2f}, "
           f"max {max(gaps):.2f}, exact match in {sum(g < 1e-9 for g in gaps)} of {len(gaps)} cases.", "",
           "## Sensitivity (50 hosts)", ""] + sens
    md += ["", "## Where the method does not win", "",
           "Read every line above marked **LOSES** or **no clear win**. If there are none, the honest "
           "statement is that within these synthetic settings no losing case was found; the threats to "
           "validity (synthetic data, independent hops, static snapshot) still apply."]
    (OUT / "experiments_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # charts
    colors = {"disruption": "#2a78d6", "cvss": "#eb6834", "epss": "#1baf7a", "random": "#898781",
              "mincut": "#8a5cd1", "chokepoint": "#c9a227"}
    plt.rcParams.update({"font.family": "DejaVu Sans"})
    fig, axes = plt.subplots(1, len(all_res), figsize=(5 * len(all_res), 4.4), squeeze=False)
    for ax, (size, res) in zip(axes[0], all_res.items()):
        for name in res[0][0]:
            ms, lo, hi = [], [], []
            for k in range(K + 1):
                m, h = ci95([c[name][k]["mc_rel"] for c, _ in res])
                ms.append(m)
                lo.append(m - h)
                hi.append(m + h)
            ax.plot(range(K + 1), ms, color=colors[name], lw=2.4 if name == "disruption" else 1.6, label=name)
            ax.fill_between(range(K + 1), lo, hi, color=colors[name], alpha=0.12)
        ax.set_title(f"{size} hosts ({len(res)} networks)", loc="left", fontweight="bold")
        ax.set_xlabel("Patches applied")
        ax.set_ylabel("Monte Carlo risk left (% of start)")
        ax.set_ylim(0, 105)
        ax.grid(axis="y", color="#e1e0d9")
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
    axes[0][0].legend(frameon=False, fontsize=8)
    fig.suptitle("Mean risk curve with 95% band (same networks, same random draws)", x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(OUT / "experiments_curves.png", dpi=140)
    plt.close(fig)

    fig, axes = plt.subplots(1, len(summary), figsize=(5 * len(summary), 4), squeeze=False)
    for ax, (size, cmp) in zip(axes[0], summary.items()):
        names = list(cmp)
        ax.boxplot([cmp[n]["k90_all"] for n in names], tick_labels=names)
        ax.set_title(f"{size} hosts", loc="left", fontweight="bold")
        ax.set_ylabel(f"Patches to 90% reduction ({K + 1} = not reached)")
        ax.tick_params(axis="x", rotation=30)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
    fig.tight_layout()
    fig.savefig(OUT / "experiments_box90.png", dpi=140)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="3 seeds only")
    ap.add_argument("--sizes", type=int, nargs="+", default=[20, 50, 100])
    args = ap.parse_args()
    seeds = list(range(3 if args.quick else 30))
    all_res, summary, secs = {}, {}, {}
    for size in args.sizes:
        t = time.perf_counter()
        all_res[size] = [run_one(generate(size, s), s) for s in seeds]
        secs[size] = [x for _, x in all_res[size]]
        summary[size] = compare(all_res[size])
        print(verdict(summary[size], f"{size} hosts") + f"  [{time.perf_counter() - t:.0f} s]")
    gaps = greedy_gap(seeds)
    sens = sensitivity(seeds)
    print("\n".join(sens))
    write_outputs(all_res, summary, gaps, sens, seeds, secs)
    print(f"\nWrote results/experiments*.csv|md|png. Greedy gap vs optimum: mean {st.mean(gaps):.2f} pts")


if __name__ == "__main__":
    sys.exit(main())
