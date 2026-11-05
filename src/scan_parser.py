"""
scan_parser.py - build a network.json from an Nmap scan plus a firewall topology.

    python src/scan_parser.py data/sample_scan.xml data/topology.json [--out data/network_scan.json]

Scan:      nmap -sV --script vulners -oX scan.xml <YOUR OWN lab range>   (only scan machines you own)
Topology:  JSON with zones (CIDR lists), entry points, targets and a firewall matrix `reach`.

Edge rule: A -> B with CVE X exists only if
  (1) B has an open port whose `vulners` output lists CVE X, and
  (2) the zone of A may reach the zone of B on that port (topology["reach"]).
Several CVEs between the same two hosts become several edges (the hop stays open until all
are patched). EPSS and KEV come from the Phase 1 cache/APIs; anything missing is reported.
"""

import argparse
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def parse_nmap(xml_path: str | Path) -> dict:
    """Return {host_name: {"ip": ip, "ports": {port: {"product": str, "cves": {cve: cvss}}}}}.

    Only open ports, and only real CVE ids (exploit-db and other vulners ids are dropped).
    """
    hosts = {}
    for h in ET.parse(xml_path).getroot().iter("host"):
        addr = h.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        ip = addr.get("addr")
        hn = h.find("hostnames/hostname")
        name = hn.get("name") if hn is not None else ip
        ports = {}
        for p in h.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            cves = {}
            for script in p.iter("script"):
                if script.get("id") != "vulners":
                    continue
                for t in script.iter("table"):
                    vid = t.find("elem[@key='id']")
                    if vid is not None and CVE_RE.match(vid.text or ""):
                        c = t.find("elem[@key='cvss']")
                        cves[vid.text] = float(c.text) if c is not None and c.text else None
            product = svc.get("product", "") if svc is not None else ""
            ports[int(p.get("portid"))] = {"product": product, "cves": cves}
        hosts[name] = {"ip": ip, "ports": ports}
    return hosts


def zone_of(ip: str, topo: dict) -> str | None:
    """The zone whose CIDR contains `ip` (None if outside every zone)."""
    addr = ipaddress.ip_address(ip)
    for zone, cidrs in topo["zones"].items():
        if any(addr in ipaddress.ip_network(c) for c in cidrs):
            return zone
    return None


def port_allowed(topo: dict, from_zone: str, to_zone: str, port: int) -> bool:
    """Firewall check: may traffic from `from_zone` reach `port` in `to_zone`?"""
    allowed = topo["reach"].get(from_zone, {}).get(to_zone, [])
    return allowed == "*" or port in allowed


def build_edges(hosts: dict, topo: dict) -> list[dict]:
    """Apply the reachability rule. Returns a list of {src, dst, cve, cvss, port} (one per CVE)."""
    zone = {n: zone_of(h["ip"], topo) for n, h in hosts.items()}
    zone.update(topo["entry_points"])  # virtual attacker hosts, e.g. Internet
    edges = {}
    for a in zone:
        for b, hb in hosts.items():
            if a == b:
                continue
            for port, info in sorted(hb["ports"].items()):
                if not port_allowed(topo, zone[a], zone[b], port):
                    continue
                for cve, cvss in sorted(info["cves"].items()):
                    edges.setdefault((a, b, cve),
                                     {"src": a, "dst": b, "cve": cve, "cvss": cvss, "port": port})
    return list(edges.values())


def layered_positions(names: list[str], zone: dict, zone_order: list[str]) -> dict:
    """Simple drawing layout: one column per zone, hosts stacked inside the column."""
    pos, cols = {}, {}
    for n in names:
        cols.setdefault(zone[n], []).append(n)
    for z, members in cols.items():
        x = 3.5 * zone_order.index(z)
        step = 11 / max(1, len(members) - 1)
        for i, n in enumerate(sorted(members)):
            pos[n] = [x, round(6 - i * step, 2) if len(members) > 1 else 0.5]
    return pos


def to_network(hosts: dict, topo: dict, enrich: bool = True) -> tuple[dict, list[str]]:
    """Assemble a network.json-style dict. Returns (network, list_of_problems)."""
    problems = []
    edges = build_edges(hosts, topo)
    zone = {n: zone_of(h["ip"], topo) for n, h in hosts.items()}
    for n, z in zone.items():
        if z is None:
            problems.append(f"host {n} ({hosts[n]['ip']}) is in no zone; it gets no inbound edges")
    zone.update(topo["entry_points"])
    missing_t = [t for t in topo["targets"] if t not in hosts]
    if missing_t:
        raise SystemExit(f"targets not found in scan: {missing_t}")
    used = {e["src"] for e in edges} | {e["dst"] for e in edges} | set(topo["targets"])
    names = [n for n in zone if n in used and zone[n] is not None]

    kev = None
    if enrich:
        from enrich import fetch_cvss, fetch_epss, load_kev
        kev = load_kev()
        if kev is None:
            problems.append("KEV unavailable: every kev flag set to false")
    for e in edges:
        epss = fetch_epss(e["cve"]) if enrich else None
        if e["cvss"] is None and enrich:
            got = fetch_cvss(e["cve"])
            e["cvss"] = got[0] if got else None
        if e["cvss"] is None:
            problems.append(f"{e['cve']}: no CVSS; set to 0.0")
            e["cvss"] = 0.0
        if epss is None:
            problems.append(f"{e['cve']}: no EPSS; set to 0.0")
        e["epss"] = epss or 0.0
        e["kev"] = bool(kev and e["cve"] in kev)

    net = {
        "_note": "Generated by scan_parser.py. Problems: " + ("; ".join(sorted(set(problems))) or "none"),
        "entry_points": list(topo["entry_points"]),
        "targets": topo["targets"],
        "hosts": {},
        "edges": edges,
    }
    pos = layered_positions(names, zone, list(topo["zones"]))
    for n in names:
        if n in hosts:
            desc = ", ".join(sorted({i["product"] for i in hosts[n]["ports"].values()}))
            ip = hosts[n]["ip"]
        else:
            desc, ip = "attacker start", None
        net["hosts"][n] = {"zone": zone[n], "pos": pos[n], "desc": desc, "ip": ip}
    return net, sorted(set(problems))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scan")
    ap.add_argument("topology")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "data" / "network_scan.json"))
    args = ap.parse_args()
    topo = json.loads(Path(args.topology).read_text(encoding="utf-8"))
    hosts = parse_nmap(args.scan)
    net, problems = to_network(hosts, topo)
    Path(args.out).write_text(json.dumps(net, indent=2), encoding="utf-8")
    pairs = len({(e["src"], e["dst"]) for e in net["edges"]})
    print(f"Parsed {len(hosts)} hosts, built {len(net['edges'])} edges ({pairs} host pairs).")
    print("Problems:" + ("".join(f"\n  {p}" for p in problems) if problems else " none"))
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
