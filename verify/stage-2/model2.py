"""Independent reference model of the stage 2 specification (with stage 1 beneath it).

Written from the specification text. Version order is a comparator, `cmp`, deliberately unlike
any sort-key implementation. `Model` records what accepted requests did.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import FEED, OPS, SCANNER, Svc, fix_by, key, ok  # noqa: E402,F401

URL = os.environ.get("VERIFY_URL", "http://127.0.0.1:18181")
URL1 = os.environ.get("VERIFY_URL_STAGE1", "http://127.0.0.1:18183")
CONTAINER = os.environ.get("VERIFY_CONTAINER", "verify2-a")
ECOS = ("plain", "wren", "heron", "crane")

# --- versions -------------------------------------------------------------------------------

NUM = r"(?:0|[1-9][0-9]{0,8})"


def parse(eco, t):
    """The parts of a version, or None when the text is not one."""
    if not isinstance(t, str) or len(t) > 64:
        return None
    if eco == "plain":
        m = re.fullmatch(rf"({NUM})\.({NUM})\.({NUM})", t)
        return m and [int(x) for x in m.groups()]
    if eco == "wren":
        body, plus, build = t.partition("+")
        if plus and not all(re.fullmatch(r"[0-9A-Za-z-]+", i) for i in build.split(".")):
            return None
        core, dash, pre = body.partition("-")
        m = re.fullmatch(rf"({NUM})\.({NUM})\.({NUM})", core)
        if not m:
            return None
        ids = None
        if dash:
            ids = pre.split(".")
            for i in ids:
                if not re.fullmatch(r"[0-9A-Za-z-]+", i):
                    return None
                if re.fullmatch(r"[0-9]+", i) and not re.fullmatch(NUM, i):
                    return None
        return [int(x) for x in m.groups()], ids
    if eco == "heron":
        m = re.fullmatch(rf"(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})"
                         rf"(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?", t)
        if not m:
            return None
        rel = [int(x) for x in m[2].split(".")]
        kind = m[3] or m[5]
        return (int(m[1] or 0), rel + [0] * (5 - len(rel)),
                {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[kind],
                int(m[4] or m[6] or 0))
    if eco == "crane":
        epoch, colon, rest = t.partition(":")
        if not colon:
            epoch, rest = "0", t
        elif not re.fullmatch(NUM, epoch):
            return None
        up, dash, rev = rest.partition("-")
        if not dash:
            rev = "0"
        for part in (up, rev):
            if not re.fullmatch(r"[0-9A-Za-z.+~]+", part):
                return None
            if any(len(run) > 9 for run in re.findall(r"[0-9]+", part)):
                return None
        if up[0] not in "0123456789":
            return None
        return int(epoch), up, rev
    raise AssertionError(eco)


def _sign(a, b):
    return (a > b) - (a < b)


def _rank(c):
    """`~` < end of run < letters < `.` < `+`."""
    if c is None:
        return (1, 0)
    if c == "~":
        return (0, 0)
    if c == ".":
        return (3, 0)
    if c == "+":
        return (4, 0)
    return (2, ord(c))


def _cmp_part(a, b):
    while a or b:
        x, y = re.match(r"[^0-9]*", a)[0], re.match(r"[^0-9]*", b)[0]
        a, b = a[len(x):], b[len(y):]
        for i in range(max(len(x), len(y))):
            s = _sign(_rank(x[i] if i < len(x) else None), _rank(y[i] if i < len(y) else None))
            if s:
                return s
        x, y = re.match(r"[0-9]*", a)[0], re.match(r"[0-9]*", b)[0]
        a, b = a[len(x):], b[len(y):]
        s = _sign(int(x or 0), int(y or 0))
        if s:
            return s
    return 0


def cmp(eco, s, t):
    a, b = parse(eco, s), parse(eco, t)
    assert a is not None and b is not None, (eco, s, t)
    if eco == "plain":
        return _sign(a, b)
    if eco == "wren":
        (ca, pa), (cb, pb) = a, b
        if ca != cb:
            return _sign(ca, cb)
        if pa is None or pb is None:
            return _sign(pa is None, pb is None)
        for x, y in zip(pa, pb):
            nx, ny = x.isdigit(), y.isdigit()
            if nx and ny:
                s_ = _sign(int(x), int(y))
            elif not nx and not ny:
                s_ = _sign(x, y)
            else:
                s_ = 1 if nx else -1      # the spec: a numeric identifier is newer
            if s_:
                return s_
        return _sign(len(pa), len(pb))
    if eco == "heron":
        return _sign(a, b)
    return _sign(a[0], b[0]) or _cmp_part(a[1], b[1]) or _cmp_part(a[2], b[2])


def inside(eco, v, ranges):
    return any((r["introduced"] is None or cmp(eco, v, r["introduced"]) >= 0)
               and (r["fixed"] is None or cmp(eco, v, r["fixed"]) < 0) for r in ranges)


# --- state ----------------------------------------------------------------------------------

class Model:
    def __init__(self, reset):
        self.deps = {d["deployment_id"]: {**d, "windows": list(d["windows"]), "packages": {},
                                          "last_scan_day": None, "freezes": []}
                     for d in reset["deployments"]}
        self.releases = {}            # (eco, name) -> [{"version", "day", "yanked"}]
        self.advisories, self.open, self.plans, self.day = {}, {}, set(), 0

    def release_of(self, pk, v):
        return next((r for r in self.releases.get(pk, ()) if cmp(pk[0], r["version"], v) == 0),
                    None)

    def settle(self, day):
        now = {}
        for d, dep in self.deps.items():
            for aid, a in self.advisories.items():
                v = dep["packages"].get(a["package"])
                if v is not None and inside(a["package"][0], v, a["ranges"]):
                    now[(d, aid)] = (a["package"], v)
        self.open = {p: (pk, v, self.open[p][2] if p in self.open else day)
                     for p, (pk, v) in now.items()}

    def rows(self, team=None, eco=None, deployment=None):
        out = []
        for (d, aid), (pk, v, opened) in sorted(self.open.items()):
            if team and self.deps[d]["team_id"] != team:
                continue
            if eco and pk[0] != eco:
                continue
            if deployment and d != deployment:
                continue
            a = self.advisories[aid]
            due = fix_by(opened, a["severity"])
            out.append({"deployment_id": d, "advisory_id": aid, "ecosystem": pk[0],
                        "package": pk[1], "version": v, "opened_day": opened, "fix_by": due,
                        "exploited": a["exploited_day"] is not None, "overdue": self.day > due})
        return out

    def weight(self, pair, day):
        d, aid = pair
        a = self.advisories[aid]
        due = fix_by(self.open[pair][2], a["severity"])
        return (self.deps[d]["criticality"] * a["severity"]
                * (10 if a["exploited_day"] is not None and a["exploited_day"] <= day else 1)
                * (5 if day > due else 1))

    def summary(self):
        rows = self.rows()
        return {"day": self.day, "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows),
                "risk": sum(self.weight((r["deployment_id"], r["advisory_id"]), self.day)
                            for r in rows)}

    def record(self, d):
        dep = self.deps[d]
        return {"deployment_id": d, "team_id": dep["team_id"], "criticality": dep["criticality"],
                "windows": dep["windows"],
                "packages": [{"ecosystem": e, "package": n, "version": v}
                             for (e, n), v in sorted(dep["packages"].items())],
                "last_scan_day": dep["last_scan_day"]}

    # --- plans -------------------------------------------------------------------------------
    def frozen(self, d, day):
        return any(a <= day <= b for a, b in self.deps[d]["freezes"])

    def slot_of(self, d, pk, v):
        """What an upgrade takes a slot as."""
        if pk[0] == "plain":
            return ("plain", d, pk[1])
        r = self.release_of(pk, v)
        return (pk, r["version"])     # one release per version, so this names the version

    def check_plan(self, day, slots, upgrades):
        done, taken = set(), set()
        for u in upgrades:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"}, u
            d, pk, v = u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]
            dep = self.deps[d]
            assert day % 7 in dep["windows"], f"day {day}: {d} outside its windows"
            assert not self.frozen(d, day), f"day {day}: {d} is frozen"
            assert pk in dep["packages"], f"{d} does not run {pk}"
            rel = self.release_of(pk, v)
            assert rel, f"{pk} {v} not released"
            assert not rel["yanked"], f"{pk} {v} is yanked"
            assert cmp(pk[0], v, dep["packages"][pk]) > 0, (
                f"{pk} {v} not newer than {dep['packages'][pk]}")
            assert (d, pk) not in done, f"{d} {pk} upgraded twice"
            done.add((d, pk))
            taken.add(self.slot_of(d, pk, v))
        assert len(taken) <= slots, f"day {day}: {len(taken)} slots used of {slots}"
        if len(taken) < slots:
            for (d, aid), (pk, v, _) in self.open.items():
                if day % 7 not in self.deps[d]["windows"] or self.frozen(d, day) or (d, pk) in done:
                    continue
                closers = [r["version"] for r in self.releases.get(pk, ())
                           if not r["yanked"] and cmp(pk[0], r["version"], v) > 0
                           and not inside(pk[0], r["version"], self.advisories[aid]["ranges"])]
                assert not closers, (f"day {day}: {len(taken)}/{slots} slots used while "
                                     f"{d} {pk} {v} -> {closers[:3]} would close {aid}")
        return len(taken)

    def starting_plan(self, day, slots):
        """The policy of section 14 as stage 2 restates it."""
        ranked = sorted(self.open, key=lambda p: (-self.weight(p, day), p))
        plan, done, taken = [], set(), set()
        for d, aid in ranked:
            pk, v, _ = self.open[(d, aid)]
            if day % 7 not in self.deps[d]["windows"] or self.frozen(d, day) or (d, pk) in done:
                continue
            import functools
            newer = sorted((r["version"] for r in self.releases.get(pk, ())
                            if not r["yanked"] and cmp(pk[0], r["version"], v) > 0),
                           key=functools.cmp_to_key(lambda a, b: cmp(pk[0], a, b)))
            for t in newer:
                if inside(pk[0], t, self.advisories[aid]["ranges"]):
                    continue
                slot = self.slot_of(d, pk, t)
                if len(taken | {slot}) <= slots:
                    plan.append({"deployment_id": d, "ecosystem": pk[0], "package": pk[1],
                                 "version": t})
                    done.add((d, pk))
                    taken.add(slot)
                    break
        return plan


def fleet2(deployments=6, teams=2, windows=None, ids=None):
    ids = ids or [f"d{i + 1}" for i in range(deployments)]
    cyc = windows or ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6], [1, 2, 3, 4, 5, 6])
    return {"teams": [{"team_id": f"t{i + 1}", "token": f"team-{i + 1}"} for i in range(teams)],
            "deployments": [{"deployment_id": d, "team_id": f"t{i % teams + 1}",
                             "criticality": (3, 5, 1, 2, 4)[i % 5],
                             "windows": list(cyc[i % len(cyc)])} for i, d in enumerate(ids)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class S2(Svc):
    """Shorthands with ecosystems. `eco=None` leaves the field out."""

    def __init__(self, url=URL, timeout=10.0):
        super().__init__(url, timeout)

    @staticmethod
    def pkg(eco, **body):
        return body if eco is None else {"ecosystem": eco, **body}

    def rel(self, eco, name, v, day=0, k=None, token=FEED):
        return self.post("/releases", token, self.pkg(eco, package=name, version=v, day=day), k)

    def adv(self, aid, eco, name, ranges, day=0, severity=50, likelihood=100, k=None):
        rr = [{"introduced": a, "fixed": b} for a, b in ranges]
        return self.post("/advisories", FEED, self.pkg(
            eco, advisory_id=aid, package=name, ranges=rr, severity=severity,
            likelihood=likelihood, day=day), k)

    def scan2(self, dep, items, day=0, k=None, token=SCANNER):
        pk = [self.pkg(e, package=n, version=v) for e, n, v in items]
        return self.post(f"/deployments/{dep}/scans", token, {"day": day, "packages": pk}, k)

    def yank(self, eco, name, v, day=0, k=None, token=FEED):
        return self.post("/yanks", token, self.pkg(eco, package=name, version=v, day=day), k)

    def freeze(self, dep, a, b, day=0, k=None, token=OPS):
        return self.post("/freezes", token,
                         {"deployment_id": dep, "from": a, "until": b, "day": day}, k)
