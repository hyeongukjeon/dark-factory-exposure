# Independent checks, stage 4

Written from the specification by the verifier seat, on top of the stage-2 and stage-3 models.
They need Docker, and Python with `httpx`, `pytest` and `playwright` with Chromium (set `PY`).

    ./run.sh up      # stage-4 on :18401 and :18402, stage-3, -2, -1 on :18403-:18405
    ./run.sh test    # all functional and browser checks
    ./run.sh down

| File | Covers |
|---|---|
| `model4.py` | reference model: the log of accepted requests, cut at `known`, replayed by moment |
| `test_reads4.py` | late scans, amendments, withdrawals, late flags, acceptances, `known`; random worlds |
| `test_api4.py` | callers, check order, bodies, retries (also 50 at once), records, `stale_time` |
| `test_state4.py` | stage-3, -2 and -1 imports and their floors, export/import, kill -9 |
| `test_late4.py` | dense late-scan worlds, every (as_of, known) pair, list and summary, restart |
| `test_plans4.py` | plan rules 3 and 4 with acceptances, withdrawals, amendments, failed upgrades |
| `load4.py SHAPE [DAYS]` | limits at the full data volume (`steady`, `churn`) |
| `test_dashboard4.py` | the dashboard in a browser, five widths |
| `limits4.py` | after `load4.py`: import time, concurrent (as_of, known) summaries |
