"""Phase 2 tests: Nmap parsing, the reachability rule, and several CVEs per host pair."""
import json
from pathlib import Path

import pytest

from attack_graph import (all_attack_paths, load_network, path_probability, surviving_paths,
                          weighted_risk)
from scan_parser import build_edges, parse_nmap, to_network

DATA = Path(__file__).resolve().parent.parent / "data"


@pytest.fixture(scope="module")
def scan():
    return parse_nmap(DATA / "sample_scan.xml"), json.loads((DATA / "topology.json").read_text())


def test_parser_keeps_only_open_ports_and_real_cves(scan):
    hosts, _ = scan
    assert "CVE-2021-41773" in hosts["web1"]["ports"][80]["cves"]
    assert not any(k.startswith("EDB") for k in hosts["web1"]["ports"][80]["cves"])  # exploit-db dropped
    assert hosts["10.0.2.99"]["ports"] == {}  # closed port ignored, host without name keyed by IP


def test_reachability_rule(scan):
    hosts, topo = scan
    pairs = {(e["src"], e["dst"]) for e in build_edges(hosts, topo)}
    assert ("Internet", "web1") in pairs          # internet -> dmz:80 allowed
    assert ("Internet", "db") not in pairs        # internet -> restricted blocked
    assert ("web1", "db") not in pairs            # dmz -> restricted blocked
    assert ("jump", "db") in pairs                # internal -> restricted:3306 allowed
    assert ("Internet", "jump") not in pairs      # internet -> internal blocked


def test_two_cves_on_one_pair_become_two_edges(scan):
    hosts, topo = scan
    cves = {e["cve"] for e in build_edges(hosts, topo) if (e["src"], e["dst"]) == ("jump", "filesrv")}
    assert cves == {"CVE-2017-0144", "CVE-2020-0796"}


def test_output_loads_as_a_network(scan, tmp_path):
    hosts, topo = scan
    net, _ = to_network(hosts, topo, enrich=False)
    f = tmp_path / "net.json"
    f.write_text(json.dumps(net))
    data = load_network(f)
    assert all("pos" in h for h in data["hosts"].values())
    assert all_attack_paths(data)


def _toy(tmp_path):
    """Internet -> A -> T, where the A -> T hop has two CVEs."""
    net = {"entry_points": ["Internet"], "targets": {"T": 10},
           "hosts": {h: {"zone": "z", "pos": [0, 0]} for h in ("Internet", "A", "T")},
           "edges": [{"src": "Internet", "dst": "A", "cve": "C1", "cvss": 5, "epss": 0.5, "kev": False},
                     {"src": "A", "dst": "T", "cve": "C2", "cvss": 9, "epss": 0.5, "kev": False},
                     {"src": "A", "dst": "T", "cve": "C3", "cvss": 3, "epss": 0.5, "kev": False}]}
    f = tmp_path / "toy.json"
    f.write_text(json.dumps(net))
    return load_network(f)


def test_hop_stays_open_until_all_its_cves_are_patched(tmp_path):
    data = _toy(tmp_path)
    paths = all_attack_paths(data)
    assert len(paths) == 1
    # A->T: 1 - (1-0.5)(1-0.5) = 0.75; times Internet->A 0.5
    assert path_probability(paths[0], data["edges"]) == pytest.approx(0.375)
    assert surviving_paths(paths, data["edges"], {"C2"})          # C3 still open
    assert weighted_risk(data, paths, frozenset({"C2"})) == pytest.approx(10 * 0.25)
    assert not surviving_paths(paths, data["edges"], {"C2", "C3"})
