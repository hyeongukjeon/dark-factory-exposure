# Independent checks, stage 2

Written from the specification by the verifier seat. They need Docker, and Python with `httpx`,
`pytest` and `playwright` with Chromium (set `PY` to that interpreter).

    ./run.sh up        # build stage-2 and stage-1; verify2-a :18181, verify2-b :18182, stage 1 :18183
    ./run.sh test      # all functional and browser checks
    ./run.sh down

| File | Covers |
|---|---|
| `test_versions.py` | the four version grammars and orders, "same version", random pairs against a comparator |
| `test_api2.py` | ecosystem fields, the ecosystem filter, yanks, freezes, check order, retries |
| `test_plans.py` | plan rules 3 and 4 with shared slots, random quarters, packages with many releases |
| `test_state2.py` | a stage-1 export imported into stage 2, export and import, kill -9 |
| `test_dashboard.py` | the dashboard in a browser: test ids, refusals, filter, refresh, widths, no other host |
| `load2.py spread\|heavy` | latency at the full data volume, 50 requests in flight |
| `history2.py` | export, import and restart after 54,000 scans that each change 30 versions |
| `measure2.py SEED...` | quarter loss against the starting policy; `SHAPE=typical\|scarce\|ample\|bursty\|large` |

The last three run as scripts while the containers are up (`python load2.py heavy`).
