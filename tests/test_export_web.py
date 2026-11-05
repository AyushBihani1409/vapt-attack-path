"""Website data export: produces window.RESULTS with every section filled from generated files."""
import json
from pathlib import Path

import pytest

import export_web_data as ew


@pytest.mark.skipif(not (ew.RES / "experiments.csv").exists(), reason="run `python run_all.py` first")
def test_export_writes_parsable_results(tmp_path, monkeypatch):
    out = tmp_path / "results.js"
    monkeypatch.setattr(ew, "OUT", out)
    assert ew.main() == 0
    text = out.read_text(encoding="utf-8")
    data = json.loads(text[text.index("=") + 1:].rstrip().rstrip(";"))
    assert [d["id"] for d in data["datasets"]] == ["sample", "enriched", "scan"]
    assert data["datasets"][0]["paths"] == 18          # frozen sample network
    assert set(data["experiments"]["curves"]) == {"20", "50", "100"}
    assert data["msf"] and Path(ew.ROOT / "web" / "index.html").exists()
