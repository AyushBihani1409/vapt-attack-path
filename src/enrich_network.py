"""
enrich_network.py - replace the illustrative cvss/epss/kev values in a network file with real ones.

    python src/enrich_network.py                       (data/network.json -> data/network_enriched.json)
    python src/enrich_network.py --refresh             (ignore the cache and download again)

The original file is never modified. A CVE that a source has no data for keeps its old
value and is listed in the "MISSING" section and in the output file's _note.
"""

import argparse
import json
from pathlib import Path

from enrich import cache_dates, fetch_cvss, fetch_epss, load_kev

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", default=str(ROOT / "data" / "network.json"))
    ap.add_argument("--out", default=str(ROOT / "data" / "network_enriched.json"))
    ap.add_argument("--refresh", action="store_true", help="bypass the cache")
    args = ap.parse_args()

    data = json.loads(Path(args.src).read_text(encoding="utf-8"))
    cves = sorted({e["cve"] for e in data["edges"]})
    kev = load_kev(args.refresh)
    real, missing, versions = {}, [], {}
    print(f"Enriching {len(cves)} CVEs (NVD fetches are slow without NVD_API_KEY) ...")
    for cve in cves:
        cvss = fetch_cvss(cve, args.refresh)
        epss = fetch_epss(cve, args.refresh)
        if cvss is None:
            missing.append(f"{cve}: no CVSS from NVD")
        else:
            versions[cve] = cvss[1]
        if epss is None:
            missing.append(f"{cve}: no EPSS from FIRST")
        real[cve] = {"cvss": cvss[0] if cvss else None, "epss": epss}
    if kev is None:
        missing.append("KEV feed unavailable (offline, no cache): kev flags left as in the sample")

    print(f"\n{'CVE':<16}{'CVSS old>new':>15}{'EPSS old>new':>16}{'KEV old>new':>14}")
    seen = set()
    for e in data["edges"]:
        if e["cve"] in seen:
            continue
        seen.add(e["cve"])
        old = (e["cvss"], e["epss"], e["kev"])
        new_cvss = real[e["cve"]]["cvss"]
        new_epss = real[e["cve"]]["epss"]
        new_kev = (e["cve"] in kev) if kev is not None else e["kev"]
        cvss_txt = "n/a" if new_cvss is None else f"{new_cvss:.1f}"
        epss_txt = "n/a" if new_epss is None else f"{new_epss:.2f}"
        print(f"{e['cve']:<16}{old[0]:>7.1f}>{cvss_txt:<6}"
              f"{old[1]:>8.2f}>{epss_txt:<6}{str(old[2])[0]:>7}>{str(new_kev)[0]:<4}")

    for e in data["edges"]:  # write real values (fallback to old value only when missing)
        r = real[e["cve"]]
        if r["cvss"] is not None:
            e["cvss"] = r["cvss"]
        if r["epss"] is not None:
            e["epss"] = r["epss"]
        if kev is not None:
            e["kev"] = e["cve"] in kev
    snap = ", ".join(cache_dates()) or "unknown"
    data["_note"] = (f"Enriched from NVD, FIRST EPSS and CISA KEV (cache snapshot dates: {snap}). "
                     f"Missing: {'; '.join(missing) if missing else 'none'}.")
    Path(args.out).write_text(json.dumps(data, indent=2), encoding="utf-8")

    print("\nMISSING:" + ("\n  " + "\n  ".join(missing) if missing else " none"))
    print(f"\nWrote {args.out}  (original untouched)")


if __name__ == "__main__":
    main()
