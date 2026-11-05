"""Phase 3 tests: generator determinism, loader validity, connectivity, dead ends."""
import json

import networkx as nx
import pytest

from attack_graph import build_graph, load_network
from generate_network import generate


def _load(net, tmp_path):
    f = tmp_path / "n.json"
    f.write_text(json.dumps(net))
    return load_network(f)


def test_same_seed_same_network():
    assert generate(30, seed=4) == generate(30, seed=4)
    assert generate(30, seed=4) != generate(30, seed=5)


@pytest.mark.parametrize("n", [20, 50, 100])
def test_valid_and_connected(n, tmp_path):
    data = _load(generate(n, seed=1), tmp_path)
    assert len(data["hosts"]) == n
    G = build_graph(data)
    assert any(nx.has_path(G, "Internet", t) for t in data["targets"])


def test_dead_ends_have_severe_cves_and_no_way_out(tmp_path):
    data = _load(generate(50, seed=2), tmp_path)
    dead = [h for h, i in data["hosts"].items() if i["desc"] == "dead end"]
    assert dead
    for h in dead:
        assert not any(e["src"] == h for e in data["edges"])
        assert all(e["cvss"] >= 9 for e in data["edges"] if e["dst"] == h)


def test_cves_are_shared_across_edges():
    net = generate(50, seed=3)
    counts = {}
    for e in net["edges"]:
        counts[e["cve"]] = counts.get(e["cve"], 0) + 1
    assert max(counts.values()) >= 5
