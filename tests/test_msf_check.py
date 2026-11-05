"""Phase 8 test: the Metasploit catalogue is reduced to CVE -> modules (no network, no hosts)."""
import msf_check


def test_build_index_keeps_only_cve_references(monkeypatch):
    fake = {"a": {"fullname": "exploit/x", "type": "exploit", "rank": 600, "check": True,
                  "references": ["CVE-2017-0144", "URL-https://example.org"]},
            "b": {"fullname": "auxiliary/y", "type": "auxiliary", "rank": 300, "check": False,
                  "references": ["CVE-2017-0144", "MSB-MS17-010"]},
            "c": {"fullname": "post/z", "type": "post", "rank": 300, "references": None}}
    monkeypatch.setattr(msf_check, "_http_get_json", lambda url: fake)
    idx = msf_check.build_index()
    assert list(idx) == ["CVE-2017-0144"]
    assert [m["module"] for m in idx["CVE-2017-0144"]] == ["exploit/x", "auxiliary/y"]
