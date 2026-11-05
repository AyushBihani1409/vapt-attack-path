"""
generate_network.py - seeded random networks, so results are not an accident of one example.

    python src/generate_network.py                 (writes data/generated/net_<size>_s<seed>.json for 20/50/100 hosts)
    python src/generate_network.py --sizes 30 --seeds 0 1 2

What the generator builds (all values SYNTHETIC, drawn from rough real-world shapes):
- Zones external -> dmz -> internal -> restricted. Edges mostly go one zone forward, plus a few
  lateral edges inside a zone. "Internet" (external) is the only entry point.
- A shared CVE pool: popular CVEs are picked more often, so one CVE labels many edges
  (this is what lets one patch close many paths).
- Dead ends: a share of hosts get a severe (CVSS 9-10) CVE but have no onward edges, so
  patching them never protects a target. This is the case CVSS-first gets wrong.
- EPSS is heavily skewed towards 0 (most CVEs are rarely exploited); a few are in KEV.
"""

import argparse
import json
import random
from pathlib import Path

ZONES = ["external", "dmz", "internal", "restricted"]
SHARES = {"dmz": 0.25, "internal": 0.55, "restricted": 0.20}  # how hosts are split over zones


def _cve(rng, i, dead_end=False):
    """One synthetic CVE. Ids are fake (CVE-9999-...) so nobody mistakes them for real data."""
    if dead_end:
        cvss, epss = round(rng.uniform(9.0, 10.0), 1), round(rng.betavariate(0.3, 12), 4)
    else:
        cvss = round(rng.uniform(7.0, 10.0) if rng.random() < 0.6 else rng.uniform(4.0, 7.0), 1)
        epss = round(rng.betavariate(0.35, 3.5), 4)  # mean ~0.09, mostly near 0
    kev = (not dead_end) and rng.random() < (0.5 if epss > 0.3 else 0.04)
    return {"cve": f"CVE-9999-{i:05d}", "cvss": cvss, "epss": epss, "kev": kev}


def generate(n_hosts: int, seed: int, dead_end_share: float = 0.15, lateral_deg: float = 1.5,
             pool_ratio: float = 0.5, n_targets: int = 2, target_cves: int = 3) -> dict:
    """Return a network dict in the network.json schema. Same arguments -> identical output."""
    assert n_hosts >= 8, "need at least 8 hosts for 3 zones plus targets"
    rng = random.Random(seed)

    # 1. hosts per zone (Internet alone in "external")
    rest = n_hosts - 1
    counts = {z: max(2, round(rest * s)) for z, s in SHARES.items()}
    counts["internal"] = rest - counts["dmz"] - counts["restricted"]
    hosts, zone_hosts = {"Internet": {"zone": "external"}}, {"external": ["Internet"]}
    for z in ZONES[1:]:
        zone_hosts[z] = [f"{z[:3].upper()}{i:02d}" for i in range(counts[z])]
        for h in zone_hosts[z]:
            hosts[h] = {"zone": z}
    targets = {h: rng.choice([8, 10]) for h in zone_hosts["restricted"][:n_targets]}

    # 2. dead-end hosts: in dmz/internal, never a stepping stone (at least one live host per zone)
    dead = set()
    for z in ("dmz", "internal"):
        k = min(len(zone_hosts[z]) - 1, round(len(zone_hosts[z]) * dead_end_share))
        dead.update(rng.sample(zone_hosts[z], k))

    # 3. CVE pool with popularity weights (a few CVEs are on many hosts)
    pool = [_cve(rng, i) for i in range(max(4, round(n_hosts * pool_ratio)))]
    weights = [1 / (r + 1) for r in range(len(pool))]  # Zipf-like
    next_id = len(pool)

    def service_cves(host):
        """1-2 CVEs exposed by a host's service (shared from the pool, or a dead-end CVE)."""
        nonlocal next_id
        if host in dead:
            next_id += 1
            return [_cve(rng, next_id, dead_end=True)]
        # crown jewels expose several services, so no single patch protects them outright
        k = target_cves if host in targets else rng.choice([1, 2, 3])
        picks = []
        while len(picks) < k:  # k DISTINCT CVEs
            c = rng.choices(pool, weights=weights)[0]
            if c not in picks:
                picks.append(c)
        return picks

    # 4. edges: every non-Internet host is attacked from 1-3 live hosts one zone back,
    #    and sometimes laterally from a live host in its own zone.
    edges = {}
    for zi, z in enumerate(ZONES[1:], start=1):
        prev_live = [h for h in zone_hosts[ZONES[zi - 1]] if h not in dead]
        for h in zone_hosts[z]:
            cves = service_cves(h)
            srcs = set(rng.sample(prev_live, min(len(prev_live), rng.choice([1, 2, 3]))))
            same = [s for s in zone_hosts[z] if s != h and s not in dead]
            for s in same:  # on average `lateral_deg` lateral attackers per host
                if rng.random() < min(1.0, lateral_deg / len(same)):
                    srcs.add(s)
            for s in sorted(srcs):
                for c in cves:
                    edges[(s, h, c["cve"])] = {"src": s, "dst": h, **c}

    # 5. drawing positions: one column per zone
    for zi, z in enumerate(ZONES):
        members = zone_hosts[z]
        for i, h in enumerate(members):
            y = 6 - i * 11 / (len(members) - 1) if len(members) > 1 else 0.5
            hosts[h]["pos"] = [3.5 * zi, round(y, 2)]
            hosts[h]["desc"] = "dead end" if h in dead else ("target" if h in targets else "")

    return {"_note": f"SYNTHETIC network: generate({n_hosts}, seed={seed}, dead_end_share={dead_end_share})",
            "entry_points": ["Internet"], "targets": targets, "hosts": hosts,
            "edges": list(edges.values())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[20, 50, 100])
    ap.add_argument("--seeds", type=int, nargs="+", default=[0])
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "data" / "generated"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for n in args.sizes:
        for s in args.seeds:
            net = generate(n, s)
            path = out / f"net_{n}_s{s}.json"
            path.write_text(json.dumps(net, indent=1), encoding="utf-8")
            print(f"{path.name}: {len(net['hosts'])} hosts, {len(net['edges'])} edges, "
                  f"{len({e['cve'] for e in net['edges']})} CVEs")


if __name__ == "__main__":
    main()
