"""Shared helpers and an independent reference model of the stage 1 specification.

Written from the specification text, not from the implementation. `Model.expect` says what a
service must answer to a request; `Model.commit` records what an accepted request did.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import uuid

import httpx

URL = os.environ.get("VERIFY_URL", "http://127.0.0.1:18081")
URL2 = os.environ.get("VERIFY_URL2", "http://127.0.0.1:18082")
CONTAINER = os.environ.get("VERIFY_CONTAINER", "verify-a")

FEED, SCANNER, OPS = "feed-tok", "scan-tok", "ops-tok"
CODES = {401: "unauthenticated", 403: "forbidden", 404: "not_found", 422: "validation_failed"}


def key() -> str:
    return uuid.uuid4().hex


def fleet(deployments=3, teams=2, ids=None):
    ids = ids or [f"d{i + 1}" for i in range(deployments)]
    windows = ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
    crit = (3, 5, 1)
    return {"teams": [{"team_id": f"t{i + 1}", "token": f"team-{i + 1}"} for i in range(teams)],
            "deployments": [{"deployment_id": d, "team_id": f"t{i % teams + 1}",
                             "criticality": crit[i % 3], "windows": windows[i % 3]}
                            for i, d in enumerate(ids)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class Svc:
    """A service over HTTP. Records the slowest answer of an ordinary request."""

    def __init__(self, url=URL, timeout=10.0):
        self.url = url
        self.http = httpx.Client(base_url=url, timeout=timeout,
                                 limits=httpx.Limits(max_connections=100))
        self.slowest = (0.0, "")

    def reconnect(self):
        self.http.close()
        self.__init__(self.url)

    def req(self, method, path, token=None, body=None, k=None, raw=None, params=None,
            headers=None):
        h = dict(headers or {})
        if token is not None:
            h["Authorization"] = f"Bearer {token}"
        if k is not None:
            h["Idempotency-Key"] = k
        kwargs = {}
        if raw is not None:
            kwargs["content"] = raw
            h.setdefault("Content-Type", "application/json")
        elif body is not None:
            kwargs["content"] = json.dumps(body)
            h.setdefault("Content-Type", "application/json")
        started = time.monotonic()
        r = self.http.request(method, path, headers=h, params=params, **kwargs)
        took = time.monotonic() - started
        if not path.startswith("/_test/") and took > self.slowest[0]:
            self.slowest = (took, f"{method} {path}")
        return r

    def get(self, path, token=OPS, **params):
        return self.req("GET", path, token, params=params or None)

    def post(self, path, token, body=None, k=None, raw=None):
        return self.req("POST", path, token, body, key() if k is None else k, raw=raw)

    def reset(self, body):
        r = self.req("POST", "/_test/reset", body=body)
        assert r.status_code == 204, (r.status_code, r.text)

    # shorthands -------------------------------------------------------------------------
    def release(self, v, day=0, package="libz", token=FEED, k=None):
        return self.post("/releases", token, {"package": package, "version": v, "day": day}, k)

    def advise(self, aid="A1", day=0, package="libz", ranges=None, severity=50,
               likelihood=100, k=None, token=FEED):
        return self.post("/advisories", token, {
            "advisory_id": aid, "package": package,
            "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": severity, "likelihood": likelihood, "day": day}, k)

    def flag(self, aid="A1", day=0, k=None):
        return self.post(f"/advisories/{aid}/exploited", FEED, {"day": day}, k)

    def scan(self, dep, day=0, pk=None, k=None, token=SCANNER):
        packages = [{"package": p, "version": v} for p, v in (pk or {}).items()]
        return self.post(f"/deployments/{dep}/scans", token, {"day": day, "packages": packages}, k)

    def change(self, dep, day=0, k=None, **what):
        return self.post(f"/deployments/{dep}/changes", OPS, {"day": day, **what}, k)

    def plan(self, day=0, slots=1, k=None):
        return self.post("/plans", OPS, {"day": day, "slots": slots}, k)

    def rotate(self, new, day=0, k=None, **who):
        return self.post("/tokens", OPS, {**who, "token": new, "day": day}, k)

    def exposures(self, token=OPS):
        rows, after = [], None
        while True:
            r = self.get("/exposures", token, limit=500, **({"after": after} if after else {}))
            assert r.status_code == 200, (r.status_code, r.text)
            rows += r.json()["exposures"]
            if not r.json()["has_more"]:
                return rows
            after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def ok(r, status, code=None):
    """Assert the status, and for errors the envelope of the spec."""
    assert r.status_code == status, f"want {status} {code or ''} got {r.status_code} {r.text[:300]}"
    if status >= 400:
        body = r.json()
        assert set(body) >= {"error"} and isinstance(body["error"].get("message"), str), r.text
        want = code or CODES.get(status)
        if want:
            assert body["error"]["code"] == want, f"want {want} got {r.text[:300]}"
        return body
    return r.json() if r.content else None


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def wait_healthy(url, limit=60):
    started = time.monotonic()
    while True:
        try:
            if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                return time.monotonic() - started
        except httpx.HTTPError:
            pass
        assert time.monotonic() - started < limit, "not healthy in time"
        time.sleep(0.1)


def kill_restart(svc, container=CONTAINER):
    """SIGKILL the container and start it again; returns seconds to healthy."""
    docker("kill", "-s", "KILL", container)
    docker("start", container)
    took = wait_healthy(svc.url)
    svc.reconnect()
    return took


# --- reference model ----------------------------------------------------------------------

def vt(v):
    return tuple(int(x) for x in v.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or vt(v) >= vt(r["introduced"]))
               and (r["fixed"] is None or vt(v) < vt(r["fixed"])) for r in ranges)


def fix_by(opened, severity):
    return opened + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40
                     else 180)


class Model:
    """The state a service must hold after the accepted requests."""

    def __init__(self, reset):
        self.tokens = {reset["feed_token"]: "feed", reset["scanner_token"]: "scanner",
                       reset["ops_token"]: "ops"}
        self.tokens.update({t["token"]: f"team:{t['team_id']}" for t in reset["teams"]})
        self.held = set(self.tokens)
        self.teams = {t["team_id"] for t in reset["teams"]}
        self.deps = {d["deployment_id"]: {**d, "windows": list(d["windows"]), "packages": {},
                                          "last_scan_day": None} for d in reset["deployments"]}
        self.releases, self.advisories, self.open = {}, {}, {}
        self.plans, self.keys, self.day = set(), {}, 0

    def token_of(self, caller):
        return next(t for t, c in self.tokens.items() if c == caller)

    # exposures --------------------------------------------------------------------------
    def settle(self, day):
        now = {}
        for d, dep in self.deps.items():
            for aid, a in self.advisories.items():
                v = dep["packages"].get(a["package"])
                if v is not None and inside(v, a["ranges"]):
                    now[(d, aid)] = (a["package"], v)
        self.open = {p: (pk, v, self.open[p][2] if p in self.open else day)
                     for p, (pk, v) in now.items()}

    def rows(self, team=None):
        out = []
        for (d, aid), (pk, v, opened) in sorted(self.open.items()):
            if team and self.deps[d]["team_id"] != team:
                continue
            a = self.advisories[aid]
            due = fix_by(opened, a["severity"])
            out.append({"deployment_id": d, "advisory_id": aid, "package": pk, "version": v,
                        "opened_day": opened, "fix_by": due,
                        "exploited": a["exploited_day"] is not None, "overdue": self.day > due})
        return out

    def weight(self, row):
        return (self.deps[row["deployment_id"]]["criticality"]
                * self.advisories[row["advisory_id"]]["severity"]
                * (10 if row["exploited"] else 1) * (5 if row["overdue"] else 1))

    def summary(self):
        rows = self.rows()
        return {"day": self.day, "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows),
                "risk": sum(self.weight(r) for r in rows)}

    def record(self, d):
        dep = self.deps[d]
        return {"deployment_id": d, "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": dep["windows"],
                "packages": [{"package": p, "version": v}
                             for p, v in sorted(dep["packages"].items())],
                "last_scan_day": dep["last_scan_day"]}

    # plans ------------------------------------------------------------------------------
    def check_plan(self, day, slots, upgrades):
        """Rules 3 and 4 of spec section 1."""
        done = set()
        assert len(upgrades) <= slots, f"{len(upgrades)} upgrades for {slots} slots"
        for u in upgrades:
            d, p, v = u["deployment_id"], u["package"], u["version"]
            dep = self.deps[d]
            assert day % 7 in dep["windows"], f"day {day}: {d} outside its windows"
            assert p in dep["packages"], f"{d} does not run {p}"
            assert v in self.releases.get(p, ()), f"{p} {v} not released"
            assert vt(v) > vt(dep["packages"][p]), f"{p} {v} not newer than {dep['packages'][p]}"
            assert (d, p) not in done, f"{d} {p} upgraded twice"
            done.add((d, p))
        if len(upgrades) < slots:
            for (d, aid), (p, v, _) in self.open.items():
                if day % 7 not in self.deps[d]["windows"] or (d, p) in done:
                    continue
                closers = [t for t in self.releases.get(p, ())
                           if vt(t) > vt(v) and not inside(t, self.advisories[aid]["ranges"])]
                assert not closers, (f"day {day}: {len(upgrades)}/{slots} slots used while "
                                     f"{d} {p} {closers[:3]} would close {aid}")
