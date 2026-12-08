# Attack-Path Disruption for Risk-Aware Vulnerability Remediation

A small, runnable demo for the VAPT project. Everything runs in VS Code with plain Python. No VMs, Docker or scanners are needed for this first test run.

## Install

Requirements: Python 3.10 or newer and Git. No Docker, VMs or scanners needed.

```bash
git clone https://github.com/AyushBihani1409/vapt-attack-path.git
cd vapt-attack-path
python -m venv .venv
# Windows:     .venv\Scripts\activatectivate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Check it works, then run everything:

```bash
pytest                 # run the test suite
python run_all.py      # tests -> enrichment -> scan parser -> generator -> demos -> experiments
```

Optional: set an NVD API key for faster CVE enrichment (never commit it; `.env` is git-ignored):

```bash
# Windows PowerShell: $env:NVD_API_KEY="your-key"
# macOS/Linux:        export NVD_API_KEY=your-key
```

View the results website:

```bash
python src/export_web_data.py
python -m http.server 8000 --bind 127.0.0.1 --directory web   # open http://127.0.0.1:8000
```

## Run it

1. Open this folder in VS Code (`File > Open Folder`).
2. Open a terminal (`Ctrl+` `` ` ``) and install the two libraries:
   ```
   pip install -r requirements.txt
   ```
3. Run the demo, either with the terminal:
   ```
   python src/run_demo.py
   ```
   or press **F5** (the "Run attack-path demo" launch config is already set up).
4. Open the `results/` folder to see the charts and CSVs.

It takes about 15 to 30 seconds.

## What it does

| Step | Where | What happens |
|---|---|---|
| 1 | `data/network.json` | A sample network of 14 hosts and 19 exploitable hops. Each hop is labelled with a real CVE plus CVSS, EPSS and KEV values (**illustrative sample values, not live data**). |
| 2 | `attack_graph.py` | Builds the attack graph with NetworkX and lists every attack path from `Internet` to the crown jewels (`DB`, `DC`). |
| 3 | `attack_graph.py` | Scores risk. Hop probability `p` = EPSS, or at least 0.90 if the CVE is in CISA KEV. Path probability = product of its hop probabilities. Risk = sum of (target criticality x path probability). |
| 4 | `attack_graph.py` | Chooses patches with **greedy path disruption**: repeatedly patch the CVE that removes the most remaining risk. One CVE can appear on many hops, so one patch can close many paths. |
| 5 | `run_demo.py` | Compares it against CVSS-first, EPSS-first and random ordering, using the same patch budget. |
| 6 | `run_demo.py` | Cross-checks greedy against the exact optimum by brute force, and checks the risk with a separate Monte Carlo simulation. |

## Output files (`results/`)

- `network_before.png` and `network_after.png`: the graph before patching, and after the first 3 patches (dashed = hop removed)
- `comparison.png`: attack paths and risk remaining vs patches applied, for each strategy
- `remediation_plan.csv`: the ordered patch list with paths closed at each step
- `strategy_curves.csv`: the numbers behind the comparison chart

## Result on the sample network

Patching the 3 CVEs chosen by path disruption closes all 18 attack paths. The same 3 patches picked by CVSS-first leave 55% of the risk open, because CVSS-first spends its patches on severe bugs that sit on dead-end hosts (Printer, DevBox) and misses the medium-severity bugs at chokepoints (`CVE-2021-3156` on the jump host, `CVE-2012-2122` on the database).

## Two risk numbers

- **Weighted path risk** (sum over paths) is fast and easy to explain, but it can over-count when paths share hops.
- **Monte Carlo compromise %** samples each hop as succeeds/fails and checks which targets are reachable. It is the more faithful measure and is printed beside the first one as an independent check.

## Limitations (mention these in your report)

- The sample network and the CVSS/EPSS/KEV numbers are illustrative. Real data is the next step.
- Hops are treated as independent, and the model is a static snapshot.
- Greedy is not guaranteed optimal on large networks (the exact problem is NP-hard). Here it matches the brute-force optimum.
- Greyed-out (dashed) hops are patched. Solid hops past a cut-off host are still vulnerable but no longer reachable from the Internet.

## Next steps

1. Replace the sample values with live data: NVD API (CVSS), FIRST EPSS API, CISA KEV JSON.
2. Parse real Nmap/OpenVAS output into `network.json` (a `scan_parser.py`).
3. Optional: add a small Docker lab and validate a few edges with Metasploit.
4. Add patch cost per CVE and rank by risk reduced per unit of effort.

## Real vulnerability data (Phase 1)
```
python src/enrich_network.py          # data/network.json -> data/network_enriched.json (original untouched)
python src/enrich_network.py --refresh  # ignore the cache and download again
python src/run_demo.py --data data/network_enriched.json   # results go to results/network_enriched/
```
Sources: NVD (CVSS v4.0 > 3.1 > 3.0 > 2.0), FIRST EPSS, CISA KEV. Responses are cached in `data/cache/` with the fetch date, so reruns work offline. Set `NVD_API_KEY` for faster NVD fetches. A CVE with no data from a source is reported as MISSING and keeps its sample value. `data/network.json` stays frozen as the test fixture; the 18-path / 3-patch baseline applies to it only.

## Scan parser (Phase 2)
```
python src/scan_parser.py data/sample_scan.xml data/topology.json   # -> data/network_scan.json
python src/run_demo.py --data data/network_scan.json
```
Edge `A -> B` (CVE X) exists only if B has an open port whose Nmap `vulners` output lists CVE X **and** the firewall matrix in `topology.json` lets A's zone reach that port. Only `CVE-` ids are kept. Several CVEs between the same two hosts stay as separate edges: the hop's probability is 1 - prod(1 - p) over its unpatched CVEs, and the hop closes only when all of them are patched. `data/sample_scan.xml` is a fictional lab scan for tests.

## Synthetic networks (Phase 3)
```
python src/generate_network.py                 # data/generated/net_{20,50,100}_s0.json
python src/generate_network.py --sizes 30 --seeds 0 1 2
```
Seeded and SYNTHETIC (CVE ids are fake `CVE-9999-*`). Zones external -> dmz -> internal -> restricted with lateral edges, a shared CVE pool (popular CVEs label many edges), dead-end hosts with CVSS 9-10 CVEs that lead nowhere, and EPSS skewed towards 0.

## Strategies and scaling (Phase 4)
All strategies in `src/attack_graph.py` return a full patch ordering:
`rank_disruption` (greedy, ours), `rank_cost_aware` (risk removed per unit `cost`), `rank_mincut` (CVEs on a minimum edge cut; only approximates the NP-hard minimum label cut), `rank_chokepoint` (edge betweenness per CVE), plus `rank_cvss`, `rank_epss`, `rank_random`.
Exact checks: `best_subset` (brute force, true path-sum risk) and `best_subset_ilp` (PuLP + HiGHS). The ILP is an exact weighted path cover; it equals brute force when each hop has one CVE, but it ignores the partial weakening of multi-CVE hops, so on generated networks the greedy gap is measured with brute force.
Scaling: `all_attack_paths(data, cutoff=6, max_paths=...)` caps path length and count (a warning is printed). Measured run times per size are written to `results/experiments_summary.md` by Phase 5.

## Experiments (Phase 5)
`python src/experiments.py` runs every strategy on 30 seeded networks per size (20/50/100 hosts) with the same Monte Carlo draws, then writes `results/experiments.csv`, `experiments_summary.csv`, `experiments_summary.md` (results in words, including where the method does not win), `experiments_curves.png` and `experiments_box90.png`. The headline metric is Monte Carlo risk; path-sum risk is secondary. The statistics use a paired sign test.

## Report and interactive graph (Phase 6)
`run_demo.py` also writes `remediation_report.md` (ranked patches with the reason for each) and `network_interactive.html` (zoom, drag, hover for CVE/CVSS/EPSS/KEV; works offline).

## Quality and one-command run (Phase 7)
`python run_all.py` runs tests -> enrichment -> scan parser -> generator -> demos -> Metasploit cross-check -> experiments. `ruff check .` lints; see `tasks.md`.

## Metasploit cross-check (Phase 8, no lab)
`python src/msf_check.py [--data ...]` matches the graph's CVEs against Metasploit's public module catalogue (cached in `data/cache/msf_index.json`) and writes `results/msf_check.csv`. It is read-only and runs nothing against any host. It shows that a public exploit exists, not that an edge is exploitable in your network. That needs the optional isolated lab, which was not built.

## Results website (localhost)
```
python src/export_web_data.py
python -m http.server 8000 --bind 127.0.0.1 --directory web     # open http://127.0.0.1:8000
```
A static site in `web/` (HTML, CSS, vanilla JS and hand-drawn SVG charts; fonts bundled, so it works offline). Sections: overview, attack-graph explorer with a patch-budget slider (deep links like `?net=scan&k=3`), remediation plan, experiments with 95% bands and sensitivity, Metasploit evidence, method and limitations. Every number is read from `results/` by `export_web_data.py`. Design: built with the UI/UX Pro Max skill, then an unslop pass (ink neutrals, one orange accent, patched CVEs struck through) and a Hallmark polish (its linter `sloplint` reports 0 FAIL, 0 REFLEX in app scope). The explorer's *Replay the attack* button plays the attacker spreading from the Internet, then each patch closing its hops (an explainer in the spirit of the Prompt Motion library); it can be stopped at any time and respects reduced motion.
