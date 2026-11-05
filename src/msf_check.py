"""
msf_check.py - Phase 8 (no lab): which graph edges have a public Metasploit module?

    python src/msf_check.py                                  (data/network.json)
    python src/msf_check.py --data data/network_enriched.json [--refresh]

SAFE BY DESIGN: this only READS Metasploit's public module catalogue
(db/modules_metadata_base.json in the rapid7/metasploit-framework repository) and matches
module references to the CVE ids in our graph. It runs nothing against any host.

What it shows: "a ready-made exploit exists for this edge's CVE", which is independent
evidence that the edge is realistic (alongside EPSS and CISA KEV).
What it does NOT show: that the edge is exploitable in YOUR network. Confirming that needs
an isolated lab you own (PLAN.md Phase 8, Docker lab, not done here).

Output: results/msf_check.csv and a printed table.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

from enrich import CACHE, _cached, _http_get_json

ROOT = Path(__file__).resolve().parent.parent
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"


def build_index() -> dict:
    """Download the module catalogue once and keep only CVE -> [module summary]."""
    index = {}
    for m in _http_get_json(MSF_URL).values():
        for ref in m.get("references") or []:
            if ref.startswith("CVE-"):
                index.setdefault(ref, []).append({
                    "module": m.get("fullname"), "type": m.get("type"), "rank": m.get("rank"),
                    "check": bool(m.get("check")), "disclosed": m.get("disclosure_date")})
    return index


def msf_index(refresh: bool = False) -> dict | None:
    """CVE -> modules, cached in data/cache/msf_index.json (works offline after the first run)."""
    return _cached("msf_index.json", build_index, refresh)


# Metasploit ranks reliability: 600 excellent, 500 great, 400 good, 300 normal, 200 average, 100 low
RANK_NAMES = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data" / "network.json"))
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()

    idx = msf_index(args.refresh)
    if idx is None:
        print("Metasploit catalogue unavailable (offline and no cache).")
        return 1
    data = json.loads(Path(args.data).read_text(encoding="utf-8"))
    rows = []
    for cve in sorted({e["cve"] for e in data["edges"]}):
        mods = idx.get(cve, [])
        exploits = [m for m in mods if m["type"] == "exploit"]
        best = max((m["rank"] or 0 for m in exploits), default=None)
        hops = "; ".join(f"{e['src']}->{e['dst']}" for e in data["edges"] if e["cve"] == cve)
        kev = next(e["kev"] for e in data["edges"] if e["cve"] == cve)
        rows.append({"cve": cve, "hops": hops, "kev": kev, "exploit_modules": len(exploits),
                     "other_modules": len(mods) - len(exploits),
                     "best_rank": RANK_NAMES.get(best, best) if best is not None else "",
                     "has_check": any(m["check"] for m in exploits),
                     "modules": " | ".join(m["module"] for m in exploits)})

    print(f"{'CVE':<16}{'KEV':>5}{'exploits':>9}{'aux':>5}{'best rank':>11}{'check':>7}  hops")
    for r in rows:
        print(f"{r['cve']:<16}{'yes' if r['kev'] else '-':>5}{r['exploit_modules']:>9}{r['other_modules']:>5}"
              f"{r['best_rank']:>11}{'yes' if r['has_check'] else '-':>7}  {r['hops'][:60]}")
    n = sum(r["exploit_modules"] > 0 for r in rows)
    print(f"\n{n} of {len(rows)} CVEs have at least one Metasploit exploit module "
          f"(catalogue fetched: {json.loads((CACHE / 'msf_index.json').read_text())['fetched']}).")
    print("This is public-exploit evidence only; nothing was run against any host.")

    out = ROOT / "results" / "msf_check.csv"
    out.parent.mkdir(exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
