"""
run_all.py - one command for the whole pipeline (works on Windows, macOS and Linux).

    python run_all.py            full pipeline (experiments take a few minutes)
    python run_all.py --quick    same, with 3 experiment seeds

Steps: tests -> enrich real CVE data (cache, offline-safe) -> parse sample scan ->
generate synthetic networks -> demo on sample / enriched / scan data ->
Metasploit catalogue cross-check (read-only) -> experiments -> website data.
Stops at the first failing step.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable


def main() -> int:
    quick = ["--quick"] if "--quick" in sys.argv else []
    steps = [
        [PY, "-m", "pytest", "-q"],
        [PY, "src/enrich_network.py"],
        [PY, "src/scan_parser.py", "data/sample_scan.xml", "data/topology.json"],
        [PY, "src/generate_network.py"],
        [PY, "src/run_demo.py"],
        [PY, "src/run_demo.py", "--data", "data/network_enriched.json"],
        [PY, "src/run_demo.py", "--data", "data/network_scan.json"],
        [PY, "src/msf_check.py"],
        [PY, "src/experiments.py", *quick],
        [PY, "src/export_web_data.py"],
    ]
    for cmd in steps:
        print(f"\n>>> {' '.join(cmd[1:])}", flush=True)
        if subprocess.run(cmd, cwd=ROOT).returncode != 0:
            print(f"FAILED: {' '.join(cmd[1:])}")
            return 1
    print("\nPipeline finished. Outputs are in results/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
