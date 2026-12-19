"""pytest plugin: run the stage-3 (or, with STRIP_STAGE2=1, stage-2) checks against a stage-4
service. It hides exactly what stage 4 adds to earlier records: `accepted_until: null` on an
exposure, `amended_day: null` and `withdrawn_day: null` on an advisory.

    cd ../stage-3 && PYTHONPATH=../stage-4 VERIFY_URL=http://127.0.0.1:18401 ... python -m pytest -p as_stage3
"""
import os

import httpx

_json = httpx.Response.json


def _as_before(self, **kwargs):
    body = _json(self, **kwargs)
    if isinstance(body, dict):
        advisory = body.get("advisory")
        if isinstance(advisory, dict):
            for name in ("amended_day", "withdrawn_day"):
                if name in advisory and advisory[name] is None:
                    del advisory[name]
        if isinstance(body.get("exposures"), list):
            for row in body["exposures"]:
                if "accepted_until" in row and row["accepted_until"] is None:
                    del row["accepted_until"]
                if os.environ.get("STRIP_STAGE2"):
                    row.pop("via", None)
        release = body.get("release")
        if os.environ.get("STRIP_STAGE2") and isinstance(release, dict) and release.get("requires") == []:
            del release["requires"]
    return body


httpx.Response.json = _as_before
