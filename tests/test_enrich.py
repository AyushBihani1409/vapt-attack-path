"""Phase 1 tests: parsing and cache behaviour of enrich.py, with no real network calls."""
import enrich


def _nvd(metrics):
    return {"vulnerabilities": [{"cve": {"metrics": metrics}}]}


def test_cvss_prefers_newest_version(tmp_path, monkeypatch):
    monkeypatch.setattr(enrich, "CACHE", tmp_path)
    payload = _nvd({"ssvcV203": [{}],
                    "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 9.3}}],
                    "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 10.0}}]})
    monkeypatch.setattr(enrich, "_nvd_fetch", lambda cve: payload)
    assert enrich.fetch_cvss("CVE-X") == (10.0, "3.1")


def test_missing_cve_returns_none_not_a_default(tmp_path, monkeypatch):
    monkeypatch.setattr(enrich, "CACHE", tmp_path)
    monkeypatch.setattr(enrich, "_http_get_json", lambda url, *a, **k: {"data": []})
    assert enrich.fetch_epss("CVE-X") is None


def test_second_call_uses_cache_and_works_offline(tmp_path, monkeypatch):
    monkeypatch.setattr(enrich, "CACHE", tmp_path)
    monkeypatch.setattr(enrich, "_http_get_json", lambda url, *a, **k: {"data": [{"epss": "0.5"}]})
    assert enrich.fetch_epss("CVE-X") == 0.5

    def boom(*a, **k):
        raise AssertionError("network used although cached")
    monkeypatch.setattr(enrich, "_http_get_json", boom)
    assert enrich.fetch_epss("CVE-X") == 0.5


def test_offline_with_no_cache_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(enrich, "CACHE", tmp_path)

    def down(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(enrich, "_http_get_json", down)
    assert enrich.fetch_epss("CVE-X") is None
    assert enrich.load_kev() is None
