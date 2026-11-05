# Tasks (PowerShell, from the project folder)

| Task | Command |
|---|---|
| setup | `python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt` |
| demo | `python src/run_demo.py` |
| test | `pytest` |
| lint | `ruff check src tests` |
| experiments | `python src/experiments.py` (add `--quick` for 3 seeds) |
| website | `python src/export_web_data.py; python -m http.server 8000 --bind 127.0.0.1 --directory web` then open http://127.0.0.1:8000 |
| everything | `python run_all.py` (add `--quick` for a fast run) |
