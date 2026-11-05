"""Phase 0 regression tests on the frozen sample network (data/network.json).

These numbers apply ONLY to the sample file, never to enriched or generated data.
"""
from pathlib import Path

import pytest

from attack_graph import (
    all_attack_paths,
    evaluate_order,
    load_network,
    make_samples,
    rank_cvss,
    rank_disruption,
    weighted_risk,
)

DATA = Path(__file__).resolve().parent.parent / "data" / "network.json"


@pytest.fixture(scope="module")
def setup():
    data = load_network(DATA)
    return data, all_attack_paths(data)


def test_eighteen_attack_paths(setup):
    _, paths = setup
    assert len(paths) == 18


def test_greedy_reaches_zero_risk_in_three_patches(setup):
    data, paths = setup
    order = rank_disruption(data, paths)
    assert weighted_risk(data, paths, frozenset(order[:3])) == 0
    assert weighted_risk(data, paths, frozenset(order[:2])) > 0


def test_cvss_first_leaves_about_55_percent_after_three(setup):
    data, paths = setup
    rows = evaluate_order(data, paths, rank_cvss(data, paths), make_samples(data, n=500), 3)
    assert rows[3]["risk_pct"] == pytest.approx(55, abs=3)
