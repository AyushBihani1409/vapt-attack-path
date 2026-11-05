"""Phase 4 tests: every strategy on a hand-made 5-node graph with a known answer.

        C1        C3
   I ------> A ------> C ==(C4,C5,C7)==> T
   |                   ^
   +==(C2,C6)==> B ----+  (B -> C also uses C3)

Patching C3 alone closes both paths: it is the unique best single patch and the unique
minimum cut (I side costs 1+2=3 patches, middle costs C3 on both edges, T side costs 3).
"""
import json
from pathlib import Path

import pytest

from attack_graph import (all_attack_paths, best_subset, best_subset_ilp, load_network,
                          rank_chokepoint, rank_cost_aware, rank_disruption, rank_mincut,
                          weighted_risk)

E = [("I", "A", "C1"), ("I", "B", "C2"), ("I", "B", "C6"), ("A", "C", "C3"), ("B", "C", "C3"),
     ("C", "T", "C4"), ("C", "T", "C5"), ("C", "T", "C7")]


@pytest.fixture
def toy(tmp_path):
    net = {"entry_points": ["I"], "targets": {"T": 10},
           "hosts": {h: {"zone": "z", "pos": [0, 0]} for h in "IABCT"},
           "edges": [{"src": s, "dst": d, "cve": c, "cvss": 5.0, "epss": 0.5, "kev": False}
                     for s, d, c in E]}
    f = tmp_path / "toy.json"
    f.write_text(json.dumps(net))
    data = load_network(f)
    return data, all_attack_paths(data)


def test_toy_has_two_paths(toy):
    assert len(toy[1]) == 2


def test_greedy_picks_the_shared_cve(toy):
    data, paths = toy
    order = rank_disruption(data, paths)
    assert order[0] == "C3"
    assert weighted_risk(data, paths, frozenset(order[:1])) == 0
    assert sorted(order) == sorted({c for _, _, c in E})  # full ordering of all CVEs


def test_cost_aware_avoids_an_expensive_patch(toy):
    data, paths = toy
    for e in data["edges"]:
        if e["cve"] == "C3":
            e["cost"] = 10
    assert rank_disruption(data, paths)[0] == "C3"
    assert rank_cost_aware(data, paths)[0] == "C1"  # cheapest single path closure


def test_mincut_finds_the_middle_cut(toy):
    data, paths = toy
    assert rank_mincut(data, paths)[0] == "C3"


def test_chokepoint_sums_betweenness_per_cve(toy):
    data, paths = toy
    # raw edge betweenness: A->C = B->C = 3 (so C3 gets 6), C->T = 4 (shared by C4, C5, C7)
    order = rank_chokepoint(data, paths)
    assert order[0] == "C3"
    assert set(order[1:4]) == {"C4", "C5", "C7"}


def test_ilp_matches_brute_force_on_the_toy(toy):
    data, paths = toy
    assert best_subset_ilp(data, paths, 1) == (["C3"], 0)


@pytest.mark.parametrize("k", [1, 2, 3])
def test_ilp_matches_brute_force_on_sample_network(k):
    data = load_network(Path(__file__).resolve().parent.parent / "data" / "network.json")
    paths = all_attack_paths(data)
    assert best_subset_ilp(data, paths, k)[1] == pytest.approx(best_subset(data, paths, k)[1])
