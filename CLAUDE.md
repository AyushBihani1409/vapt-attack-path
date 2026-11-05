# CLAUDE.md

Project: **Attack-Path Disruption for Risk-Aware Vulnerability Remediation** (VAPT course project).

## How to work here
- The full build plan is in `PLAN.md`. Work **one phase at a time**, run its acceptance checks, summarise, and stop for review before the next phase.
- Run the demo: `python src/run_demo.py`. Run tests: `pytest`.
- Keep code simple and commented in plain language. The student must be able to explain every line in a viva.
- Use fixed random seeds. Never hard-code result numbers; they must come from running the code.
- Network calls (NVD / EPSS / CISA KEV) must be cached in `data/cache/` and work offline from the cache.
- Add every new dependency to `requirements.txt`.
- Do not silently change what an existing function means. Update its docstring, the README and the tests together.

## Safety
Defensive project. Only scan or test machines the student owns or has written permission to test. No exploit payloads in this repo. Metasploit use is optional, local-lab-only, and only to confirm a graph edge.

## Where things are
- `src/attack_graph.py`: graph, paths, risk, Monte Carlo, strategies.
- `src/run_demo.py`: end-to-end demo and charts (`--data <path>`).
- `src/enrich.py`, `src/enrich_network.py`: NVD/EPSS/KEV fetch + cache, writes `data/network_enriched.json`.
- `data/network.json`: sample network (CVE ids real; CVSS/EPSS/KEV values are illustrative until Phase 1).
- `results/`: generated output.
