"""
attack_graph.py - core logic for Attack-Path Disruption / Risk-Aware Remediation.

Idea in one paragraph
---------------------
Hosts are nodes. An edge A -> B means "an attacker who controls A can compromise B
using vulnerability <CVE>". Each edge gets an exploit probability p. An *attack path*
is a chain of edges from an entry point (Internet) to a crown-jewel target (DB, DC).
Patching a CVE removes EVERY edge labelled with that CVE (one fix, many edges).
If two hosts are linked by several CVEs, the hop stays open until all of them are patched.
We pick the patches that remove the most risk, instead of just the highest CVSS.
"""

import json
import random
from math import prod
from pathlib import Path

import networkx as nx

# Plain dicts keep the code easy to read; these names only document what is passed around.
Network = dict        # the network.json structure (entry_points, targets, hosts, edges)
AttackPath = dict     # {"nodes", "hops", "edge_ids", "target"}
CveSet = frozenset    # CVE ids that are patched


# ----------------------------------------------------------------------------
# 1. Load data and build the graph
# ----------------------------------------------------------------------------
def exploit_probability(edge: dict) -> float:
    """Per-edge probability that the attacker succeeds.

    - Default: the EPSS score (probability of exploitation in the next 30 days).
    - If the CVE is in CISA KEV (known to be exploited in the wild), floor it at KEV_FLOOR (0.90).
    """
    if edge.get("kev"):
        return max(edge["epss"], KEV_FLOOR)
    return edge["epss"]


KEV_FLOOR = 0.90  # change only for the sensitivity analysis in experiments.py


def load_network(path: str | Path) -> Network:
    with open(path, encoding="utf-8") as f:
        return prepare(json.load(f))


def prepare(data: Network) -> Network:
    """Validate a network dict and add per-edge id, probability p and cost (in place)."""
    # Several CVEs between the same two hosts are allowed (one edge record per CVE).
    # The hop A->B stays open while ANY of its CVEs is unpatched.
    seen = set()
    for i, e in enumerate(data["edges"]):
        e["id"] = i
        e["p"] = exploit_probability(e)
        e.setdefault("cost", 1)  # patch effort; 1 unless network.json says otherwise
        key = (e["src"], e["dst"], e["cve"])
        assert key not in seen, f"duplicate edge {key}"
        seen.add(key)
        assert e["src"] in data["hosts"] and e["dst"] in data["hosts"], f"unknown host in {key}"
    return data


def build_graph(data: Network, patched: CveSet = frozenset()) -> nx.DiGraph:
    """NetworkX DiGraph of the network, leaving out patched CVEs.

    One graph edge per host pair. Its attribute `ids` lists the unpatched edge records
    (one per CVE) on that pair, and `cve` is their CVE ids joined by "/" (for labels).
    """
    G = nx.DiGraph()
    G.add_nodes_from(data["hosts"])
    for e in data["edges"]:
        if e["cve"] in patched:
            continue
        if G.has_edge(e["src"], e["dst"]):
            d = G[e["src"]][e["dst"]]
            d["ids"].append(e["id"])
            d["cve"] += "/" + e["cve"]
        else:
            G.add_edge(e["src"], e["dst"], ids=[e["id"]], cve=e["cve"])
    return G


# ----------------------------------------------------------------------------
# 2. Attack paths and risk scoring
# ----------------------------------------------------------------------------
def all_attack_paths(data: Network, cutoff: int | None = None, max_paths: int | None = None) -> list[AttackPath]:
    """Every simple path from an entry point to a target, on the UNPATCHED graph.

    Each path stores `hops`: for every hop, the edge ids (one per CVE) that can be used
    on it, plus `edge_ids` (all of them, flat). So we can later ask "does it survive
    patch set X?" without rebuilding the graph.
    cutoff:    ignore paths longer than this many hops (None = no limit).
    max_paths: stop after this many paths and print a warning (None = no limit).
    Both exist because the number of simple paths grows exponentially with network size.
    """
    G = build_graph(data)
    paths = []
    for s in data["entry_points"]:
        for t in data["targets"]:
            for nodes in nx.all_simple_paths(G, s, t, cutoff=cutoff):
                hops = [G[u][v]["ids"] for u, v in zip(nodes, nodes[1:])]
                paths.append({"nodes": nodes, "hops": hops,
                              "edge_ids": [i for h in hops for i in h], "target": t})
                if max_paths and len(paths) >= max_paths:
                    print(f"WARNING: path cap {max_paths} reached; risk is computed on a subset")
                    return paths
    return paths


def hop_probability(hop: list[int], edges: list[dict], patched: CveSet = frozenset()) -> float:
    """Chance the attacker gets across one hop: 1 - prod(1 - p) over its UNPATCHED CVEs."""
    return 1 - prod(1 - edges[i]["p"] for i in hop if edges[i]["cve"] not in patched)


def path_probability(path: AttackPath, edges: list[dict], patched: CveSet = frozenset()) -> float:
    """Probability the attacker gets through every hop (hops treated as independent)."""
    return prod(hop_probability(h, edges, patched) for h in path["hops"])


def surviving_paths(paths: list[AttackPath], edges: list[dict], patched: CveSet) -> list[AttackPath]:
    """Paths that still work after patching: every hop keeps at least one unpatched CVE."""
    return [p for p in paths
            if all(any(edges[i]["cve"] not in patched for i in h) for h in p["hops"])]


def weighted_risk(data: Network, paths: list[AttackPath], patched: CveSet = frozenset()) -> float:
    """Sum over surviving paths of  target_criticality x path_probability."""
    edges, crit = data["edges"], data["targets"]
    live = surviving_paths(paths, edges, patched)
    return sum(crit[p["target"]] * path_probability(p, edges, patched) for p in live)


# ----------------------------------------------------------------------------
# 3. Independent check: Monte Carlo "expected compromise"
#    Each trial: every edge succeeds with probability p. Then see which targets
#    the attacker can reach. Same random draws are reused for every patch set,
#    so strategies are compared fairly.
# ----------------------------------------------------------------------------
def make_samples(data: Network, n: int = 20000, seed: int = 7) -> list[list[bool]]:
    rng = random.Random(seed)
    return [[rng.random() < e["p"] for e in data["edges"]] for _ in range(n)]


def mc_compromise(data: Network, samples: list[list[bool]], patched: CveSet = frozenset()) -> float:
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
def cve_table(data: Network, paths: list[AttackPath]) -> list[dict]:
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
def rank_cvss(data: Network, paths: list[AttackPath]) -> list[str]:
    """Traditional approach: highest CVSS first (ties broken by CVE id)."""
    return [r["cve"] for r in cve_table(data, paths)]


def rank_epss(data: Network, paths: list[AttackPath]) -> list[str]:
    """Highest exploit probability first."""
    rows = cve_table(data, paths)
    return [r["cve"] for r in sorted(rows, key=lambda r: (-r["p"], r["cve"]))]


def rank_random(data: Network, paths: list[AttackPath], seed: int) -> list[str]:
    cves = [r["cve"] for r in cve_table(data, paths)]
    random.Random(seed).shuffle(cves)
    return cves


def cve_costs(data: Network) -> dict[str, float]:
    """Patch cost per CVE (the `cost` field of its edges, default 1)."""
    return {e["cve"]: e["cost"] for e in data["edges"]}


def rank_disruption(data: Network, paths: list[AttackPath], cost_aware: bool = False) -> list[str]:
    """Greedy attack-path disruption (our method).

    Repeatedly pick the CVE whose patch removes the most remaining weighted path risk
    (cost_aware=True: the most risk removed PER UNIT OF PATCH COST).
    Ties are broken by fewer surviving paths, then CVE id. Once no path is left,
    the remaining CVEs are appended by CVSS (they no longer matter for the targets).
    Why greedy is reasonable: "path weight removed" is a monotone submodular function
    of the patch set, so greedy is guaranteed at least (1 - 1/e) ~ 63% of the optimum
    (for single-CVE hops and unit costs; brute force / ILP measure the real gap).
    """
    edges = data["edges"]
    cost = cve_costs(data)
    remaining = [r["cve"] for r in cve_table(data, paths)]  # CVSS order = fallback order
    chosen = []
    while remaining:
        live = surviving_paths(paths, edges, frozenset(chosen))  # dead paths cannot change
        base = weighted_risk(data, live, frozenset(chosen))
        if base == 0:
            chosen.extend(remaining)
            break
        best = None
        for c in sorted(remaining):
            patched = frozenset(chosen + [c])
            risk = weighted_risk(data, live, patched)
            n_live = len(surviving_paths(live, edges, patched))
            key = ((-(base - risk) / cost[c],) if cost_aware else ()) + (risk, n_live, c)
            if best is None or key < best[0]:
                best = (key, c)
        chosen.append(best[1])
        remaining.remove(best[1])
    return chosen


def rank_cost_aware(data: Network, paths: list[AttackPath]) -> list[str]:
    """Cost-aware greedy: risk removed per unit of patch cost."""
    return rank_disruption(data, paths, cost_aware=True)


def _then_rest(data, paths, first):
    """Full ordering: `first`, then every other CVE in CVSS order."""
    return first + [c for c in rank_cvss(data, paths) if c not in first]


def rank_mincut(data: Network, paths: list[AttackPath]) -> list[str]:
    """Min-cut baseline: patch the CVEs on a minimum cut between entry points and targets.

    Capacity of a host-pair edge = number of CVEs on it (patches needed to close it).
    Caveat: one CVE can sit on many edges, so the true "fewest patches" problem is a
    minimum LABEL cut (NP-hard); the edge min-cut is only an approximation of it.
    CVEs on the cut come first (most cut edges first), then the rest by CVSS.
    """
    G = build_graph(data)
    for _u, _v, d in G.edges(data=True):
        d["capacity"] = len(d["ids"])
    for s in data["entry_points"]:
        G.add_edge("_SRC", s)  # no capacity attribute = infinite
    for t in data["targets"]:
        G.add_edge(t, "_SNK")
    _, (reach, _) = nx.minimum_cut(G, "_SRC", "_SNK")
    count = {}
    for u in reach:
        for v in G.successors(u):
            if v not in reach and v != "_SNK" and u != "_SRC":
                for i in G[u][v]["ids"]:
                    c = data["edges"][i]["cve"]
                    count[c] = count.get(c, 0) + 1
    first = sorted(count, key=lambda c: (-count[c], c))
    return _then_rest(data, paths, first)


def rank_chokepoint(data: Network, paths: list[AttackPath]) -> list[str]:
    """Chokepoint baseline: CVEs on the most central edges first (edge betweenness, summed per CVE).

    Needs no path enumeration, so it scales to big graphs.
    """
    G = build_graph(data)
    score = {}
    for (u, v), b in nx.edge_betweenness_centrality(G).items():
        for i in G[u][v]["ids"]:
            c = data["edges"][i]["cve"]
            score[c] = score.get(c, 0) + b
    return sorted((r["cve"] for r in cve_table(data, paths)), key=lambda c: (-score.get(c, 0), c))


def best_subset_ilp(data: Network, paths: list[AttackPath], k: float) -> tuple[list[str], float]:
    """Exact optimum by integer programming (PuLP + HiGHS): best patch set of total cost <= k.

    Model (a weighted path cover): x_c = 1 if CVE c is patched; a hop is closed only if
    ALL its CVEs are patched; a path is closed if ANY hop is closed. Maximise the
    unpatched weight (criticality x probability) of closed paths.
    Scope: exact for the path-sum risk when every hop has one CVE. With several CVEs per
    hop a partly patched hop only gets weaker, which this linear model ignores; and it
    cannot optimise Monte Carlo risk. Returns (patch list, remaining weighted risk).
    """
    import pulp
    edges, crit, cost = data["edges"], data["targets"], cve_costs(data)
    cves = sorted({edges[i]["cve"] for p in paths for i in p["edge_ids"]})
    prob = pulp.LpProblem("patch", pulp.LpMaximize)
    x = {c: prob.add_variable(f"x_{n}", cat="Binary") for n, c in enumerate(cves)}
    hop_var, y = {}, []
    for pi, p in enumerate(paths):
        zs = []
        for h in p["hops"]:
            key = frozenset(edges[i]["cve"] for i in h)
            if key not in hop_var:
                z = hop_var[key] = prob.add_variable(f"z_{len(hop_var)}", lowBound=0, upBound=1)
                for c in key:
                    prob += z <= x[c]
            zs.append(hop_var[key])
        yp = prob.add_variable(f"y_{pi}", lowBound=0, upBound=1)
        prob += yp <= pulp.lpSum(zs)
        y.append((yp, crit[p["target"]] * path_probability(p, edges)))
    prob += pulp.lpSum(w * yp for yp, w in y)
    prob += pulp.lpSum(cost[c] * x[c] for c in cves) <= k
    prob.solve(pulp.HiGHS(msg=False))
    chosen = [c for c in cves if x[c].value() > 0.5]
    return chosen, weighted_risk(data, paths, frozenset(chosen))


def best_subset(data: Network, paths: list[AttackPath], k: int) -> tuple[list[str], float]:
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
def evaluate_order(data: Network, paths: list[AttackPath], order: list[str], samples: list[list[bool]], K: int) -> list[dict]:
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
