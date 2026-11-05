"""
enrich.py - fetch real CVSS (NVD), EPSS (FIRST) and KEV (CISA) data, with a local cache.

Every response is saved under data/cache/ with the date it was fetched. If a cache file
exists it is used and no network call is made, so the demo works offline.
Pass refresh=True (or --refresh in enrich_network.py) to download again.
A function returns None when a CVE has no data, so the caller can REPORT it (never guess).
"""

import json
import os
import time
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

CACHE = Path(__file__).resolve().parent.parent / "data" / "cache"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CVSS versions in order of preference (newest first)
CVSS_KEYS = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
             ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]
_last_nvd_call = 0.0


def _http_get_json(url, headers=None, retries=4):
    """GET a URL and parse JSON. Retries with a growing delay (NVD rate-limits)."""
    req = urllib.request.Request(url, headers={"User-Agent": "vapt-attack-path-student", **(headers or {})})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except Exception:  # network down, 403/429 rate limit, bad JSON ...
            if attempt == retries - 1:
                raise
            time.sleep(6 * (attempt + 1))
    return None


def _cached(name, fetch, refresh):
    """Return the cached payload for `name`, or call fetch() and save it with today's date."""
    path = CACHE / name
    if path.exists() and not refresh:
        return json.loads(path.read_text(encoding="utf-8"))["data"]
    try:
        data = fetch()
    except Exception as err:
        print(f"  [offline/failed] {name}: {err}")
        return None
    CACHE.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"fetched": date.today().isoformat(), "data": data}), encoding="utf-8")
    return data


def _nvd_fetch(cve):
    """One NVD call, spaced out: ~5 requests/30 s without a key, ~50/30 s with NVD_API_KEY."""
    global _last_nvd_call
    key = os.environ.get("NVD_API_KEY")
    gap = 0.7 if key else 6.5
    time.sleep(max(0.0, _last_nvd_call + gap - time.time()))
    try:
        return _http_get_json(NVD_URL + urllib.parse.quote(cve), {"apiKey": key} if key else None)
    finally:
        _last_nvd_call = time.time()


def fetch_cvss(cve: str, refresh: bool = False) -> tuple[float, str] | None:
    """Return (base_score, version) from NVD, preferring CVSS v4.0 > 3.1 > 3.0 > 2.0, else None."""
    data = _cached(f"nvd_{cve}.json", lambda: _nvd_fetch(cve), refresh)
    vulns = (data or {}).get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = vulns[0]["cve"].get("metrics", {})
    for key, version in CVSS_KEYS:
        entries = metrics.get(key) or []
        if entries:
            best = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            return float(best["cvssData"]["baseScore"]), version
    return None


def fetch_epss(cve: str, refresh: bool = False) -> float | None:
    """Return the EPSS score (0..1) from FIRST, or None if the CVE has no EPSS entry."""
    data = _cached(f"epss_{cve}.json", lambda: _http_get_json(EPSS_URL + urllib.parse.quote(cve)), refresh)
    rows = (data or {}).get("data") or []
    return float(rows[0]["epss"]) if rows else None


def load_kev(refresh: bool = False) -> set[str] | None:
    """Return the set of CVE ids in the CISA Known Exploited Vulnerabilities catalogue, or None offline."""
    data = _cached("kev.json", lambda: _http_get_json(KEV_URL), refresh)
    if data is None:
        return None
    return {v["cveID"] for v in data["vulnerabilities"]}


def cache_dates() -> list[str]:
    """Dates on which cached files were fetched (to state the data snapshot in reports)."""
    dates = set()
    for f in CACHE.glob("*.json"):
        dates.add(json.loads(f.read_text(encoding="utf-8")).get("fetched"))
    return sorted(d for d in dates if d)
