"""
attack_graph.py - core logic for Attack-Path Disruption / Risk-Aware Remediation.

Idea in one paragraph
---------------------
Hosts are nodes. An edge A -> B means "an attacker who controls A can compromise B
using vulnerability <CVE>". Each edge gets an exploit probability p. An *attack path*
is a chain of edges from an entry point (Internet) to a crown-jewel target (DB, DC).
Patching a CVE removes EVERY edge labelled with that CVE (one fix, many edges).
We pick the patches that remove the most risk, instead of just the highest CVSS.
"""

import json
import random
from math import prod

import networkx as nx


# ----------------------------------------------------------------------------
# 1. Load data and build the graph
# ----------------------------------------------------------------------------
def exploit_probability(edge):
    """Per-edge probability that the attacker succeeds.

    - Default: the EPSS score (probability of exploitation in the next 30 days).
    - If the CVE is in CISA KEV (known to be exploited in the wild), floor it at 0.90.
    """
    if edge.get("kev"):
        return max(edge["epss"], 0.90)
    return edge["epss"]


def load_network(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    seen = set()
    for i, e in enumerate(data["edges"]):
        e["id"] = i
        e["p"] = exploit_probability(e)
        pair = (e["src"], e["dst"])
        assert pair not in seen, f"duplicate edge {pair}: this demo keeps one edge per host pair"
        seen.add(pair)
        assert e["src"] in data["hosts"] and e["dst"] in data["hosts"], f"unknown host in {pair}"
    return data


def build_graph(data, patched=frozenset()):
    """NetworkX DiGraph of the network, leaving out edges whose CVE is patched."""
    G = nx.DiGraph()
    G.add_nodes_from(data["hosts"])
    for e in data["edges"]:
        if e["cve"] in patched:
            continue
        G.add_edge(e["src"], e["dst"], id=e["id"], cve=e["cve"], cvss=e["cvss"],
                   epss=e["epss"], kev=e["kev"], p=e["p"])
    return G


# ----------------------------------------------------------------------------
# 2. Attack paths and risk scoring
# ----------------------------------------------------------------------------
def all_attack_paths(data):
    """Every simple path from an entry point to a target, on the UNPATCHED graph.

    Each path stores its edge ids, so we can later ask "does it survive patch set X?"
    without rebuilding the graph.
    """
    G = build_graph(data)
    paths = []
    for s in data["entry_points"]:
        for t in data["targets"]:
            for nodes in nx.all_simple_paths(G, s, t):
                eids = [G[u][v]["id"] for u, v in zip(nodes, nodes[1:])]
                paths.append({"nodes": nodes, "edge_ids": eids, "target": t})
    return paths


def path_probability(path, edges):
    """Probability the attacker gets through every hop (hops treated as independent)."""
    return prod(edges[i]["p"] for i in path["edge_ids"])


def surviving_paths(paths, edges, patched):
    """Paths that still work after patching the CVEs in `patched`."""
    return [p for p in paths if all(edges[i]["cve"] not in patched for i in p["edge_ids"])]


def weighted_risk(data, paths, patched=frozenset()):
    """Sum over surviving paths of  target_criticality x path_probability."""
    edges, crit = data["edges"], data["targets"]
    live = surviving_paths(paths, edges, patched)
    return sum(crit[p["target"]] * path_probability(p, edges) for p in live)


# ----------------------------------------------------------------------------
# 3. Independent check: Monte Carlo "expected compromise"
#    Each trial: every edge succeeds with probability p. Then see which targets
#    the attacker can reach. Same random draws are reused for every patch set,
#    so strategies are compared fairly.
# ----------------------------------------------------------------------------
def make_samples(data, n=20000, seed=7):
    rng = random.Random(seed)
    return [[rng.random() < e["p"] for e in data["edges"]] for _ in range(n)]


def mc_compromise(data, samples, patched=frozenset()):
    """Expected fraction of total target value the attacker compromises (0..1)."""
    edges, crit = data["edges"], data["targets"]
    total_value = sum(crit.values())
    adj = {}
    for e in edges:
        if e["cve"] not in patched:
            adj.setdefault(e["src"], []).append((e["id"], e["dst"]))

    acc = 0.0
    for open_edges in samples:
        seen = set(data["entry_points"])
        stack = list(seen)
        while stack:
            u = stack.pop()
            for eid, v in adj.get(u, ()):
                if open_edges[eid] and v not in seen:
                    seen.add(v)
                    stack.append(v)
        acc += sum(w for t, w in crit.items() if t in seen)
    return acc / (len(samples) * total_value)


# ----------------------------------------------------------------------------
# 4. Per-CVE summary and chokepoint view
# ----------------------------------------------------------------------------
def cve_table(data, paths):
    """One row per CVE: how severe it is, how likely, and how many paths run through it."""
    edges = data["edges"]
    rows = {}
    for e in edges:
        r = rows.setdefault(e["cve"], {"cve": e["cve"], "cvss": e["cvss"], "epss": e["epss"],
                                        "kev": e["kev"], "p": e["p"], "edges": 0, "paths": 0})
        r["edges"] += 1
    for p in paths:
        for cve in {edges[i]["cve"] for i in p["edge_ids"]}:
            rows[cve]["paths"] += 1
    return sorted(rows.values(), key=lambda r: (-r["cvss"], r["cve"]))


# ----------------------------------------------------------------------------
# 5. Patch-ordering strategies. Each returns ALL CVEs in the order to patch them.
# ----------------------------------------------------------------------------
def rank_cvss(data, paths):
    """Traditional approach: highest CVSS first (ties broken by CVE id)."""
    return [r["cve"] for r in cve_table(data, paths)]


def rank_epss(data, paths):
    """Highest exploit probability first."""
    rows = cve_table(data, paths)
    return [r["cve"] for r in sorted(rows, key=lambda r: (-r["p"], r["cve"]))]


def rank_random(data, paths, seed):
    cves = [r["cve"] for r in cve_table(data, paths)]
    random.Random(seed).shuffle(cves)
    return cves


def rank_disruption(data, paths):
    """Greedy attack-path disruption (our method).

    Repeatedly pick the CVE whose patch removes the most remaining weighted path risk.
    Ties are broken by fewer surviving paths, then CVE id. Once no path is left,
    the remaining CVEs are appended by CVSS (they no longer matter for the targets).
    """
    edges = data["edges"]
    remaining = [r["cve"] for r in cve_table(data, paths)]  # CVSS order = fallback order
    chosen = []
    while remaining:
        base = weighted_risk(data, paths, frozenset(chosen))
        if base == 0:
            chosen.extend(remaining)
            break
        best = None
        for c in sorted(remaining):
            patched = frozenset(chosen + [c])
            risk = weighted_risk(data, paths, patched)
            n_live = len(surviving_paths(paths, edges, patched))
            key = (risk, n_live, c)
            if best is None or key < best[0]:
                best = (key, c)
        chosen.append(best[1])
        remaining.remove(best[1])
    return chosen


def best_subset(data, paths, k):
    """Exact optimum by brute force: the k CVEs whose patching leaves the least risk.

    Fine for small networks (C(14,3) = 364 combinations). Use it to check how close
    the greedy answer is. For big networks this is too slow, which is why greedy is used.
    """
    from itertools import combinations
    cves = [r["cve"] for r in cve_table(data, paths)]
    best = min(combinations(sorted(cves), k),
               key=lambda s: (weighted_risk(data, paths, frozenset(s)), s))
    return list(best), weighted_risk(data, paths, frozenset(best))


# ----------------------------------------------------------------------------
# 6. Evaluate an ordering for k = 0..K patches
# ----------------------------------------------------------------------------
def evaluate_order(data, paths, order, samples, K):
    edges = data["edges"]
    base_risk = weighted_risk(data, paths)
    rows = []
    for k in range(K + 1):
        patched = frozenset(order[:k])
        live = surviving_paths(paths, edges, patched)
        risk = weighted_risk(data, paths, patched)
        rows.append({
            "k": k,
            "paths": len(live),
            "risk_pct": 100 * risk / base_risk,
            "mc_pct": 100 * mc_compromise(data, samples, patched),
        })
    return rows
