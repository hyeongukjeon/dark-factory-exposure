"""pytest plugin: run the stage-2 checks against a stage-3 service. It hides exactly the two
additions stage 3 makes to stage-2 records (`requires: []` on a release, `via` on an exposure).

    cd ../stage-2 && PYTHONPATH=../stage-3 VERIFY_URL=... python -m pytest -p as_stage2
"""
import httpx

_json = httpx.Response.json


def _as_stage2(self, **kwargs):
    body = _json(self, **kwargs)
    if isinstance(body, dict):
        if isinstance(body.get("release"), dict) and body["release"].get("requires") == []:
            del body["release"]["requires"]
        if isinstance(body.get("exposures"), list):
            for row in body["exposures"]:
                row.pop("via", None)      # the stage-1 service has none
    return body


httpx.Response.json = _as_stage2
