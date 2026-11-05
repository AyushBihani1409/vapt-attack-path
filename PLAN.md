# PLAN.md - Attack-Path Disruption for Risk-Aware Vulnerability Remediation

This file is the build plan for Claude Code. Read `CLAUDE.md` first (short rules), then work through the phases below **in order**. Do one phase at a time, run its acceptance checks, and stop for the user's review before starting the next phase.

---

## 0. Project summary

**Course:** VAPT (5th semester). **Topic:** Attack-Path Disruption for Risk-Aware Vulnerability Remediation.

**Problem.** Organisations have more vulnerabilities than they can patch. Sorting by CVSS alone wastes effort on severe bugs that sit on dead-end hosts. **Idea:** model the network as a directed graph where an edge `A -> B` means "an attacker on A can compromise B using CVE X". Every route from an entry point (Internet) to a crown-jewel host (DB, DC) is an *attack path*. One CVE can label many edges, so one patch can break many paths. Choose the patches that remove the most risk, and show this beats CVSS-first, EPSS-first and random ordering at the same patch budget.

**Risk model (already implemented).**
- Hop probability `p` = EPSS, or at least 0.90 if the CVE is in CISA KEV.
- Path probability = product of its hop probabilities.
- Weighted risk = sum over live paths of (target criticality x path probability).
- Independent check: Monte Carlo (each hop succeeds with probability `p`; measure the expected fraction of target value reachable).

**Core result to defend.** Patch ordering by greedy path disruption closes the attack paths faster than CVSS-first. The exact optimum (brute force) is used to check greedy on small cases.

---

## 1. Current state (what already exists)

```
vapt-attack-path/
├── data/network.json        14 hosts, 20 edges, SAMPLE values (CVE ids real; CVSS/EPSS/KEV illustrative)
├── src/attack_graph.py      load, build graph, paths, risk, Monte Carlo, strategies, brute-force optimum
├── src/run_demo.py          prints tables, draws 3 charts, writes 2 CSVs into results/
├── results/                 generated output
├── requirements.txt         networkx, matplotlib
├── README.md                how to run + limitations
└── .vscode/launch.json      F5 runs the demo
```

Run it: `pip install -r requirements.txt` then `python src/run_demo.py`.

Baseline numbers on the sample network (use these as a regression check; they apply ONLY to the frozen `data/network.json`, which stays untouched as the test fixture, because Phase 1 real data will change the numbers): 18 attack paths; greedy needs 3 patches (`CVE-2021-3156`, `CVE-2017-0144`, `CVE-2012-2122`) to reach 0 paths; CVSS-first still leaves ~55% of risk after 3 patches.

### Known limitations to fix or document (do not hide these)
1. `all_simple_paths` is exponential. It is fine at 14 hosts and will not survive 100 hosts (Phase 4 fixes this).
2. Weighted path risk sums over paths and over-counts when paths share hops. Monte Carlo is the more faithful measure. Report both. The headline claims rest on Monte Carlo (independent of what greedy optimises); path-sum is secondary.
3. `load_network` allows only one edge per `(src, dst)` pair (asserts). Real hosts can have several exploitable CVEs between the same pair. Phase 2 fixes this by keeping ALL CVEs on the pair, with edge probability 1 - prod(1 - p_i); the edge is removed only when every CVE on it is patched. (Keeping only the max-probability CVE is wrong: patching it would leave the edge live and over-credit the patch.)
4. Hops are treated as independent; the model is a static snapshot with no attacker privilege levels.
5. All CVSS/EPSS/KEV numbers are illustrative until Phase 1 is done.
6. Fonts: the charts use DejaVu Sans so they render on any machine.

---

## 2. Ground rules for Claude Code

- All general rules (simplicity, seeds, no hard-coded numbers, caching/offline, dependencies, safety, no silent behaviour changes) live in `CLAUDE.md`. Follow them; they are not repeated here to avoid drift.
- Python 3.10+. Platform is Windows/PowerShell: venv activation is `.\.venv\Scripts\Activate.ps1`.
- Write the tests for a phase **in that phase**, not later.
- Pin the NVD/EPSS/KEV snapshot date and commit `data/cache/` so results are reproducible (EPSS changes daily).
- After each phase: run the demo and the tests, commit to git, then summarise what changed and what the numbers are.

---

## 3. Phases

### Phase 0 - Verify the baseline
**Goal:** confirm the existing project runs on the user's machine.
- Run `git init` and make a first commit, so each phase's diff can be reviewed.
- Create a virtual environment, add `pytest` to `requirements.txt`, install, run `python src/run_demo.py`.
- Confirm the 5 files appear in `results/` and the numbers match the baseline in section 1.
- Add a `tests/` folder with `pytest` and tests that load `data/network.json` and assert 18 paths, greedy reaches 0 risk within 3 patches, and CVSS-first leaves about 55% of risk after 3 patches (with a tolerance).

**Acceptance:** demo runs without errors; `pytest` passes.

### Phase 1 - Real vulnerability data (NVD, EPSS, KEV)
**Goal:** replace illustrative CVSS/EPSS/KEV values with live data, cached.
- New file `src/enrich.py` with `fetch_cvss(cve)`, `fetch_epss(cve)`, `load_kev()`.
  - NVD: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` (take the CVSS v4.0 base score, else v3.1, else v3.0, else v2). Without an API key the limit is about 5 requests per 30 seconds, so add a delay and retry; support an optional `NVD_API_KEY` environment variable.
  - EPSS: `https://api.first.org/data/v1/epss?cve=<CVE>` (supports a comma-separated batch).
  - KEV: the CISA JSON feed `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (download once, check membership locally).
- Cache every response as JSON under `data/cache/` with the fetch date; add `--refresh` to bypass the cache.
- New script `src/enrich_network.py` that reads `data/network.json`, fills `cvss`, `epss`, `kev` for every edge, and writes `data/network_enriched.json`. Keep the original untouched.
- Print a small before/after table so the student can see how the sample guesses differ from reality.
- Make `run_demo.py` accept `--data <path>`.

**Acceptance:** enriched file exists; rerunning offline uses the cache; the demo runs on the enriched data; any CVE missing from a source is reported, not silently defaulted.

### Phase 2 - Scan parser (Nmap / OpenVAS -> network.json)
**Goal:** build the graph from real scan output.
- New `src/scan_parser.py`:
  - Parse Nmap XML (`nmap -sV --script vulners -oX scan.xml <lab range>`): hosts, open ports, services, and CVE ids from the `vulners` script output (keep only `CVE-` ids; drop exploit-db and other non-CVE entries). Use `xml.etree.ElementTree`.
  - Optional: parse an OpenVAS/Greenbone XML or CSV report.
- Reachability: new file `data/topology.json` (JSON avoids a PyYAML dependency) describing zones and which zone may reach which port (a small firewall matrix). An edge `A -> B` exists only if B has a vulnerable service **and** A's zone can reach that port.
- Handle several CVEs between the same pair of hosts: keep all of them, edge probability = 1 - prod(1 - p_i), and remove the edge only when all its CVEs are patched (or use `MultiDiGraph`). Update `surviving_paths`, docstrings, README and tests together.
- Include a small sample `data/sample_scan.xml` so the parser can be tested without a lab.
- Output a `network.json` in the same schema as today, with `pos` generated automatically if missing (e.g. a layered layout by zone).

**Acceptance:** `python src/scan_parser.py data/sample_scan.xml data/topology.json` writes a valid network file; the demo runs on it; unit tests cover parsing and the reachability rule.

### Phase 3 - Synthetic network generator (scale and variety)
**Goal:** many random but realistic networks so results are not an accident of one hand-made example.
- New `src/generate_network.py` with `generate(n_hosts, n_zones, seed, ...)`:
  - Zones: external, DMZ, internal, restricted; edges mostly go forward through zones, with some lateral edges inside a zone.
  - Shared CVEs: a CVE pool where the same CVE appears on several hosts (this is what makes one patch fix many hops).
  - Dead ends: a controlled share of high-CVSS CVEs on hosts with no route to targets (the case CVSS-first gets wrong).
  - Sample CVSS/EPSS/KEV values from distributions that roughly match real data (EPSS is heavily skewed towards 0).
- Sizes: 20, 50, 100 hosts. All seeded.

**Acceptance:** same seed -> identical network; generated files validate against the loader; graph is connected from the entry to at least one target.

### Phase 4 - Scalable algorithms
**Goal:** make the method work at 50 to 100 hosts and add stronger baselines.
- Replace `all_simple_paths` as the main engine. Options, in order of preference:
  1. Keep path enumeration but with `cutoff` (max hops, e.g. 6) and a cap with a warning.
  2. Use the Monte Carlo risk as the objective for large graphs (it needs no path enumeration), with common random numbers so strategies are compared fairly.
- Add strategies:
  - **Cost-aware greedy:** risk removed per unit patch cost (cost per CVE in `network.json`, default 1; optional effort model).
  - **Min-cut baseline:** `networkx` minimum edge/node cut from entry to targets, mapped to CVEs. Caveat to state: a patch removes a CVE label across many edges, so the true problem is a minimum *label* cut (NP-hard); a plain edge min-cut is only an approximation.
  - **Betweenness/chokepoint baseline:** patch CVEs on the most central edges.
  - **Exact optimum:** ILP with `PuLP` for small/medium cases to measure the greedy gap. Scope: a weighted path-cover / hitting-set over the enumerated (cutoff-capped) paths; it cannot optimise Monte Carlo risk directly. Keep brute force for tiny cases as a cross-check.
- Theory note for the viva: weighted path coverage is monotone submodular, so greedy has a (1 - 1/e) guarantee on the path-sum objective (not necessarily on Monte Carlo reachability). Put this in the report.
- Keep every strategy as a function that returns a full patch ordering, so `evaluate_order` works unchanged.

**Acceptance:** 100-host network finishes in a reasonable time (state the time); on small cases greedy equals or is within a stated gap of the optimum; unit tests cover each strategy on a hand-made 5-node graph with a known answer.

### Phase 5 - Experiments and statistics
**Goal:** a result that holds across many networks, not one.
- New `src/experiments.py`: for each size (20/50/100) and 30+ seeds, run all strategies for K patches.
- Metrics per strategy: risk remaining after k patches, paths remaining, **patches needed to remove X% of risk** (e.g. 50%, 90%), and area under the risk curve (lower is better).
- Report mean and a spread (standard deviation or 95% interval) per k. Use a paired comparison (same networks for all strategies, common random numbers in Monte Carlo, e.g. a Wilcoxon signed-rank test).
- Headline metric is Monte Carlo risk (independent of what greedy optimises); report path-sum risk as secondary. Fix the number of MC trials so runtime stays bounded.
- Output: `results/experiments.csv`, a summary table, and charts (mean curve with a band; box plot of "patches to reach 90% reduction").
- Include a sensitivity check: vary the EPSS-KEV boost (0.90), target criticality weights, and the share of dead-end high-CVSS CVEs. State honestly where path disruption stops winning.

**Acceptance:** one command reproduces all experiment outputs; summary states in words where the method wins and where it does not.

### Phase 6 - Visualisation and demo polish
- Interactive graph with `pyvis` (`results/network_interactive.html`): colour by zone, highlight the chosen patches' edges, hover shows CVE, CVSS, EPSS, KEV.
- A single "remediation report" Markdown generated by code: ranked patch list with the reason for each (paths closed, risk removed, hosts affected).
- Keep the existing PNG charts working.
- Optional: `streamlit` app so the student can load a file, set the patch budget and see before/after live. Optional, only if time allows.
- Add `pyvis` (and `streamlit` if used) to `requirements.txt`. This whole phase is the first to drop if behind schedule.

**Acceptance:** report and HTML open in a browser; screenshots are reproducible from the code.

### Phase 7 - Cleanliness and task runner
- Tests are written in their own phases. Here, only check coverage gaps against this list: loading and validation, probability rule (KEV floor), path enumeration, `surviving_paths`, each strategy on toy graphs with known answers, Monte Carlo against a known closed-form value (single hop with probability p must give p), parser, generator determinism.
- Add `ruff` (add to `requirements.txt`), type hints on public functions, and docstrings.
- A Windows-friendly runner (`tasks.md` with PowerShell commands, or a small `run.py`; do not rely on `make`) with: `setup`, `demo`, `test`, `experiments`.

**Acceptance:** `pytest` green; one command runs the full pipeline.

### Phase 8 - Optional: local lab and validation
Only if the student has time, and only on machines they own.
- (Needs Docker Desktop with WSL2 on Windows.) `lab/docker-compose.yml`: 3 to 5 intentionally vulnerable containers on two Docker networks (DMZ, internal). Add the Nmap step that produces the scan used in Phase 2.
- Optional Metasploit validation of 2 to 3 edges in the local lab, recorded as screenshots plus a note in the report ("edge confirmed exploitable"). No automation of exploitation beyond the lab, no payload code in this repository.
- Note the limit: containers share the host kernel, so kernel-level and Windows CVEs cannot be reproduced.

### Phase 9 - Report, slides and viva prep
- `docs/report.md` outline: Abstract, Introduction and problem, Background (CVSS, EPSS, KEV, attack graphs, RBVM), Related work (MulVAL, attack graphs, BloodHound-style analysis), Methodology (graph model, risk model, strategies), Implementation, Experimental setup, Results (from Phase 5), Discussion and limitations, Conclusion and future work, References.
- `docs/viva_questions.md`: at least 25 likely questions with short model answers, for example: why EPSS and not only CVSS; why is exact optimisation NP-hard and why is greedy justified; what does the independence assumption cost; how are shared CVEs handled; what is a chokepoint; how does this relate to min-cut; why Monte Carlo as a check; what are the threats to validity.
- A 10 to 12 slide outline built from real result files.

### Phase 10 - Final: results website on localhost (UI/UX Pro Max)
**Goal:** after the main system (Phases 0 to 5, plus 9 if done) is finished and tested, present all results as a website served on localhost. Start this phase only when the pipeline and `results/` outputs are stable.
- **Design:** use the **UI/UX Pro Max skill** to produce the design system (layout, colour palette, typography, components, light/dark theme, accessibility) before writing any page code. Invoke it at the start of this phase. If the skill is not installed in the environment, stop and ask the user to install it rather than substituting something else.
- **Data contract:** the site only *reads* generated files (`results/*.csv`, `results/*.json`, PNGs, the report Markdown, `network_enriched.json`). Add a small export step (e.g. `src/export_web_data.py`) that writes one `web/data/results.json` from those files. Never hard-code numbers in the HTML.
- **Serving:** keep it simple. A static site in `web/` (HTML, CSS, vanilla JS, or a light chart library loaded locally) served with `python -m http.server 8000 --directory web`, so no new backend is needed. Bind to `127.0.0.1` only. If a framework is clearly needed, justify it first and add it to `requirements.txt` / a `package.json`.
- **Pages / sections:**
  1. Overview: problem, headline result (greedy vs CVSS-first vs EPSS-first vs random), key numbers from the experiments.
  2. Network explorer: interactive attack graph (reuse the Phase 6 pyvis output or a JS graph), hover for CVE/CVSS/EPSS/KEV, toggle before/after patching.
  3. Remediation plan: ranked patch list with paths closed, risk removed, hosts affected; patch-budget slider showing risk remaining.
  4. Experiments: mean curves with spread bands, patches-to-90% box plot, sensitivity analysis, and a plain statement of where the method does not win.
  5. Method and limitations: risk model, independence assumption, static snapshot, sample vs real data.
- **Quality:** responsive layout, keyboard accessible, sufficient contrast, works offline (no CDN dependencies at demo time), loads in under 2 seconds locally.
- **Safety:** localhost only; no scanning or exploitation features in the UI; it displays results and never triggers scans.

**Acceptance:** one command (`python src/export_web_data.py` then the serve command, documented in `tasks.md`) opens the site at `http://127.0.0.1:8000`; every number on the page matches a file in `results/`; works with the network disconnected; a screenshot of each section is saved under `docs/`.

---

## 4. Suggested order and timing

| Day(s) | Phase | Notes |
|---|---|---|
| 1 | 0, 1 | Baseline plus real data |
| 2 | 2, 3 | Parser and generator |
| 3 to 5 | 4, 5 | Algorithms and experiments (the core marks; give them the most time) |
| 6 | 7, then 6 if time | Cleanliness; visuals are the first thing to cut |
| 6+ | 8 (optional), 9 | Lab only if time; report and viva |
| last | 10 | Localhost results website, only after the main system is done |

If time is short, the minimum viable submission is **Phases 0, 1, 4 and 5 plus the report**.

---

## 5. Prompts to paste into Claude Code (one per phase)

- **Phase 0:** "Read CLAUDE.md and PLAN.md. Do Phase 0 only: set up a venv, run the demo, check the baseline numbers, add pytest with the two baseline tests. Stop and summarise."
- **Phase 1:** "Do Phase 1 from PLAN.md. Build src/enrich.py and src/enrich_network.py with caching and offline fallback. Do not change the risk model. Show me the before/after table of the CVSS/EPSS/KEV values."
- **Phase 2:** "Do Phase 2. Write the Nmap XML parser and the topology-based reachability rule, plus data/sample_scan.xml and tests. Explain how multiple CVEs between the same two hosts are handled."
- **Phase 3:** "Do Phase 3. Write the seeded synthetic network generator with shared CVEs and dead-end high-CVSS hosts."
- **Phase 4:** "Do Phase 4. Fix the path-enumeration scaling problem, then add cost-aware greedy, min-cut, chokepoint and ILP strategies. Test each on a 5-node toy graph with a known answer."
- **Phase 5:** "Do Phase 5. Write experiments.py over many seeds and sizes, with mean and spread, patches-to-90%-reduction, and a sensitivity analysis. Tell me honestly where the method does not win."
- **Phase 6 to 9:** one phase per prompt, same pattern: "Do Phase N from PLAN.md, then stop and summarise."
- **Phase 10:** "Do Phase 10 from PLAN.md. First use the UI/UX Pro Max skill to propose the design system and show me before coding. Then build the localhost results site reading only from results/ via export_web_data.py. Stop and summarise."

---

## 6. Definition of done

- One command runs the whole pipeline from data to charts, and a second serves the results website on localhost (Phase 10).
- All numbers in the report come from files in `results/`.
- Tests pass; the README explains setup in under 10 lines.
- The limitations section is honest (independence assumption, static snapshot, sample vs real data).
- The student can explain every module without notes.
