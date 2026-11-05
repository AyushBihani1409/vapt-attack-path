"""Phase 7 coverage gaps: probability rule, loader validation, Monte Carlo closed form."""
import pytest

import attack_graph as ag


def _net(edges, targets=None):
    hosts = {h: {"zone": "z", "pos": [0, 0]} for e in edges for h in (e["src"], e["dst"])}
    return ag.prepare({"entry_points": ["I"], "targets": targets or {"T": 1}, "hosts": hosts, "edges": edges})


def _e(src, dst, cve, epss, kev=False):
    return {"src": src, "dst": dst, "cve": cve, "cvss": 5.0, "epss": epss, "kev": kev}


def test_kev_floor():
    assert ag.exploit_probability({"epss": 0.2, "kev": True}) == ag.KEV_FLOOR == 0.90
    assert ag.exploit_probability({"epss": 0.97, "kev": True}) == 0.97  # floor, not a cap
    assert ag.exploit_probability({"epss": 0.2, "kev": False}) == 0.2


def test_loader_rejects_duplicate_edge_and_unknown_host():
    with pytest.raises(AssertionError, match="duplicate"):
        _net([_e("I", "T", "C1", 0.5), _e("I", "T", "C1", 0.5)])
    with pytest.raises(AssertionError, match="unknown host"):
        ag.prepare({"entry_points": ["I"], "targets": {"T": 1}, "hosts": {"I": {}},
                    "edges": [_e("I", "T", "C1", 0.5)]})


def test_monte_carlo_single_hop_gives_p():
    data = _net([_e("I", "T", "C1", 0.3)])
    est = ag.mc_compromise(data, ag.make_samples(data, n=20000, seed=1))
    assert est == pytest.approx(0.3, abs=0.01)
    assert ag.mc_compromise(data, ag.make_samples(data, n=100), frozenset({"C1"})) == 0


def test_monte_carlo_two_parallel_cves_gives_union():
    data = _net([_e("I", "T", "C1", 0.5), _e("I", "T", "C2", 0.5)])
    assert ag.mc_compromise(data, ag.make_samples(data, n=20000, seed=2)) == pytest.approx(0.75, abs=0.01)
