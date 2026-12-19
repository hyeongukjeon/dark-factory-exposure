"""Independent reference model of the stage 4 specification, on top of my stage 2 and 3 models.

Written from the specification text only. It keeps nothing but the log of accepted requests and
works every read out from scratch: cut the log at `known`, order what is left by moment
(day, then acceptance order), and replay it up to the day read.
"""
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "stage-3"), os.path.join(HERE, "..", "stage-2"),
                os.path.join(HERE, "..")]
from common import docker, kill_restart, wait_healthy          # noqa: E402,F401
from model2 import FEED, OPS, SCANNER, S2, cmp, fleet2, inside, key, ok   # noqa: E402,F401
from model3 import S3, Model3, reqs                            # noqa: E402,F401

URL = os.environ.get("VERIFY_URL", "http://127.0.0.1:18401")
URL_B = os.environ.get("VERIFY_URL_B", "http://127.0.0.1:18402")
URL_S3 = os.environ.get("VERIFY_URL_STAGE3", "http://127.0.0.1:18403")
URL_S2 = os.environ.get("VERIFY_URL_STAGE2", "http://127.0.0.1:18404")
URL_S1 = os.environ.get("VERIFY_URL_STAGE1", "http://127.0.0.1:18405")
CONTAINER = os.environ.get("VERIFY_CONTAINER", "verify4-a")

LATE_DAYS = 14
ROW_KEYS = {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
            "opened_day", "fix_by", "exploited", "overdue", "accepted_until"}


class S4(S3):
    def __init__(self, url=URL, timeout=10.0):
        super().__init__(url, timeout)

    def amend(self, aid, day=0, ranges=None, severity=None, k=None, token=FEED, **extra):
        body = {"day": day, **extra}
        if ranges is not None:
            body["ranges"] = [{"introduced": a, "fixed": b} for a, b in ranges]
        if severity is not None:
            body["severity"] = severity
        return self.post(f"/advisories/{aid}/amendments", token, body, k)

    def withdraw(self, aid, day=0, k=None, token=FEED):
        return self.post(f"/advisories/{aid}/withdrawal", token, {"day": day}, k)

    def exploit(self, aid, day=0, since=None, k=None, token=FEED):
        body = {"day": day} if since is None else {"day": day, "since": since}
        return self.post(f"/advisories/{aid}/exploited", token, body, k)

    def accept(self, dep, aid, until, day=0, k=None, token=OPS):
        return self.post("/acceptances", token,
                         {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, k)

    def summary_of(self, **params):
        return ok(self.get("/summary", **params), 200)


class View:
    """The fleet on one day, as known at some time."""

    def __init__(self, model, as_of=None, known=None):
        log = model.log
        if known is not None:
            cut = next((i for i, e in enumerate(log) if e["day"] > known), len(log))
            log = log[:cut]
        self.day = model.day if as_of is None else as_of
        self.model = model
        self.releases, exploited, accepted, self.freezes = {}, {}, {}, {}
        timeline = []
        for seq, e in enumerate(log):
            kind = e["kind"]
            if kind == "release":
                self.releases.setdefault(e["pk"], []).append(
                    {"version": e["version"], "day": e["day"], "yanked": False,
                     "requires": e["requires"]})
            elif kind == "yank":
                next(r for r in self.releases[e["pk"]]
                     if cmp(e["pk"][0], r["version"], e["version"]) == 0)["yanked"] = True
            elif kind == "freeze":
                self.freezes.setdefault(e["d"], []).append((e["from"], e["until"]))
            elif kind == "flag":
                exploited[e["aid"]] = e["since"]
            elif kind == "accept":
                if e["day"] <= self.day <= e["until"]:
                    pair = (e["d"], e["aid"])
                    accepted[pair] = max(e["until"], accepted.get(pair, 0))
            elif kind in ("advisory", "amend", "withdraw", "scan", "change"):
                if e["day"] <= self.day:
                    timeline.append((e["day"], seq, e))
        self.accepted, self.exploited = accepted, exploited
        self.deps = {d: {"team_id": x["team_id"], "criticality": x["criticality"],
                         "windows": list(x["windows"]), "packages": {}, "last_scan_day": None}
                     for d, x in model.base.items()}
        self.advisories, self.open = {}, {}
        for day, _, e in sorted(timeline, key=lambda t: t[:2]):
            kind = e["kind"]
            if kind == "scan":
                dep = self.deps[e["d"]]
                dep["packages"], dep["last_scan_day"] = dict(e["packages"]), day
                self._settle(day, deps=[e["d"]])
            elif kind == "change":
                for name in ("criticality", "windows"):
                    if e.get(name) is not None:
                        self.deps[e["d"]][name] = e[name]
            else:
                aid = e["aid"]
                if kind == "advisory":
                    self.advisories[aid] = {
                        "package": e["pk"], "ranges": e["ranges"], "severity": e["severity"],
                        "likelihood": e["likelihood"], "published_day": day,
                        "amended_day": None, "withdrawn_day": None}
                elif kind == "amend":
                    a = self.advisories[aid]
                    if e.get("ranges") is not None:
                        a["ranges"] = e["ranges"]
                    if e.get("severity") is not None:
                        a["severity"] = e["severity"]
                    a["amended_day"] = day
                else:
                    self.advisories[aid]["withdrawn_day"] = day
                self._settle(day, aids=[aid])

    def _settle(self, day, deps=None, aids=None):
        for d in deps or self.deps:
            running = self.deps[d]["packages"]
            for aid in aids or self.advisories:
                a = self.advisories[aid]
                v = running.get(a["package"])
                holds = (v is not None and a["withdrawn_day"] is None
                         and inside(a["package"][0], v, a["ranges"]))
                if holds:
                    self.open.setdefault((d, aid), day)
                else:
                    self.open.pop((d, aid), None)

    # --- reads ------------------------------------------------------------------------------
    def is_exploited(self, aid):
        since = self.exploited.get(aid)
        return since is not None and since <= self.day

    def via(self, running):
        shim = Model3.__new__(Model3)
        shim.releases = self.releases
        return Model3.via(shim, running)

    def row(self, d, aid, via_cache):
        a = self.advisories[aid]
        pk = a["package"]
        opened = self.open[(d, aid)]
        sev = a["severity"]
        due = opened + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)
        until = self.accepted.get((d, aid))
        if d not in via_cache:
            via_cache[d] = self.via(self.deps[d]["packages"])
        return {"deployment_id": d, "advisory_id": aid, "ecosystem": pk[0], "package": pk[1],
                "version": self.deps[d]["packages"][pk], "via": via_cache[d][pk],
                "opened_day": opened, "fix_by": due, "exploited": self.is_exploited(aid),
                "overdue": until is None and self.day > due, "accepted_until": until}

    def rows(self, team=None, eco=None, deployment=None):
        cache, out = {}, []
        for d, aid in sorted(self.open):
            if team and self.deps[d]["team_id"] != team:
                continue
            if eco and self.advisories[aid]["package"][0] != eco:
                continue
            if deployment and d != deployment:
                continue
            out.append(self.row(d, aid, cache))
        return out

    def weight(self, row):
        if row["accepted_until"] is not None:
            return 0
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
        return {"deployment_id": d, "team_id": dep["team_id"], "criticality": dep["criticality"],
                "windows": dep["windows"],
                "packages": [{"ecosystem": e, "package": n, "version": v}
                             for (e, n), v in sorted(dep["packages"].items())],
                "last_scan_day": dep["last_scan_day"]}

    def advisory(self, aid):
        a = self.advisories[aid]
        return {"advisory_id": aid, "ecosystem": a["package"][0], "package": a["package"][1],
                "ranges": a["ranges"], "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["published_day"], "exploited_day": self.exploited.get(aid),
                "amended_day": a["amended_day"], "withdrawn_day": a["withdrawn_day"]}

    # --- plans ------------------------------------------------------------------------------
    def planner_model(self, day):
        """The state a plan for `day` is made from, for the stage-3 rule 3/4 checker. Exposures
        accepted on the plan's day are left out, so rule 4 does not count them."""
        m = Model3.__new__(Model3)
        m.releases = self.releases
        m.advisories = self.advisories
        m.deps = {d: {**x, "freezes": self.freezes.get(d, [])} for d, x in self.deps.items()}
        accepted = {(e["d"], e["aid"]) for e in self.model.log
                    if e["kind"] == "accept" and e["day"] <= day <= e["until"]}
        m.open = {(d, aid): (self.advisories[aid]["package"],
                             self.deps[d]["packages"][self.advisories[aid]["package"]], opened)
                  for (d, aid), opened in self.open.items() if (d, aid) not in accepted}
        return m


class Model4:
    def __init__(self, reset):
        self.base = {d["deployment_id"]: copy.deepcopy(d) for d in reset["deployments"]}
        self.log, self.day = [], 0
        self._cache = {}

    def add(self, kind, day, **data):
        self.log.append({"kind": kind, "day": day, **data})
        self.day = max(self.day, day)
        self._cache.clear()

    def view(self, as_of=None, known=None):
        mark = (as_of, known)
        if mark not in self._cache:
            self._cache[mark] = View(self, as_of, known)
        return self._cache[mark]

    def check_plan(self, day, slots, upgrades):
        return self.view().planner_model(day).check_plan(day, slots, upgrades)
