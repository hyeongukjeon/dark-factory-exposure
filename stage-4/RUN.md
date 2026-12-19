# Exposure, stage 4

Build and start, from this folder:

    docker build -t exposure-4 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-4

The service is ready when `GET http://127.0.0.1:8080/health` answers `200`. The operations
dashboard is at `http://127.0.0.1:8080/dashboard`; it asks for the ops token.

- `PORT`: port to listen on (default 8080).
- `DATA_DIR`: where state is kept (default `/data`, inside the container, so it survives a
  restart of the same container).

It uses only the Python standard library and needs no network at run time.

Without Docker: `DATA_DIR=/tmp/exposure PORT=8080 python3 -m app.server`.

## Code

- `app/api.py`: the HTTP contract (check order, idempotency, endpoints).
- `app/state.py`: the state, changed only by journal records; exposures now and the summary.
- `app/history.py`: exposures over time: late scans, revised advisories, `as_of` and `known`.
- `app/store.py`: the journal on disk and the export document.
- `app/planner.py`, `app/closure.py`: which upgrades go on a plan.
