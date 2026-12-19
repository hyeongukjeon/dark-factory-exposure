# Independent checks, stage 3

Written from the specification by the verifier seat, on top of the stage-2 model
(`../stage-2/model2.py`). They need Docker, and Python with `httpx`, `pytest` and `playwright`
with Chromium (set `PY` to that interpreter).

    ./run.sh up      # stage-3 on :18301 and :18302, stage-2 on :18303, stage-1 on :18304
    ./run.sh test    # all functional and browser checks
    ./run.sh down

| File | Covers |
|---|---|
| `test_reads3.py` | `requires` validation, record and retries; `via`; `as_of` validation, check order, end-of-day semantics, random histories against the model |
| `test_state3.py` | stage-2 and stage-1 imports, the `as_of` floor, export/import and kill -9 |
| `test_plans3.py` | plan rule 3 and the replaced rule 4 against exhaustive search |
| `load3.py loose\|tight\|tangled` | latency at the full data volume with requirements, 50 in flight |
| `history3.py` | reads of the past, export, import and restart after 54,000 scans |
| `busy3.py SHAPE [READERS]` | a plan beside clients (30 by default, in their own processes) reading without pause |
| `test_dashboard3.py` | the dashboard in a browser: `via`, past days, refused days, narrow widths |
| `as_stage2.py` | pytest plugin to run the `../stage-2` checks against a stage-3 service |
| `fuzz_planner3.py SEED COUNT SHAPE` | rules 3 and 4 against exhaustive search, planner called directly |
| `full_planner3.py SHAPE SLOTS` | planner time and rules on full-volume fleets |
| `stress_planner3.py maze DEPTH \| mid FIRST COUNT` | the planner's node cap and clock against rule 4 |
| `test_concurrent3.py` | reads and changes beside a plan, one plan a day under a burst |

The two scripts run while the containers are up (`python load3.py tight`).

`STAGE_DIR` points the three planner scripts at another copy of the stage-3 folder.
