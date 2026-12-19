# Independent checks, stage 1

Written from the specification by the verifier seat, separately from the implementation.
They need Docker, and Python with `httpx` and `pytest` (set `PY` to that interpreter).

    ./run.sh up ../stage-1     # build, start verify-a (:18081) and verify-b (:18082), 2 vCPU / 3 GiB
    ./run.sh test              # all functional checks
    ./run.sh down

| File | Covers |
|---|---|
| `test_api.py` | R4-R21, R24, R25, D4-D6: auth, check order, bodies, listing, pagination |
| `test_retries.py` | R26, R28, D1-D4: idempotency keys, 50 requests at once |
| `test_model.py` | R4-R28, R30: random worlds against a reference model, plan rules 3 and 4 |
| `test_state.py` | R3, R26, R27: kill -9, export and import, altered documents |
| `load.py SEED` | R2: latency at the full data volume |
| `history.py` | R2, R3, R27: export, import and restart after 54,000 scans |
| `measure.py SEED...` | R29, R30: quarter loss against the starting policy |

The last three run as scripts while the containers are up. `measure.py` also needs
`EXPOSURE_TESTS` set to the kickoff kit's `challenges/exposure/test` folder, for its simulator;
`VERIFY_LARGE=1` plays the largest quarter.
