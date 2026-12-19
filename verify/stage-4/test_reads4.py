"""Stage 4 reads against the reference model: moments, late scans, amendments, withdrawals,
late flags, acceptances, `known`. Targeted scenarios first, then random worlds."""
import os
import random

import pytest

from model4 import FEED, OPS, ROW_KEYS, SCANNER, S4, Model4, fleet2, ok

ALL = [list(range(7))]


class World:
    """One fleet kept both on the service and in the model; every accepted request goes to both."""

    scan_floor = known_floor = as_of_floor = 0        # set after an import of an earlier export

    def __init__(self, deps=("d1", "d2"), teams=2, windows=ALL, s=None):
        self.s = s or S4()
        self.reset = fleet2(ids=list(deps), teams=teams, windows=windows)
        self.s.reset(self.reset)
        self.m = Model4(self.reset)

    def rel(self, eco, name, v, day=0, requires=()):
        ok(self.s.rel(eco, name, v, day, requires=list(requires)), 201)
        from model4 import reqs
        self.m.add("release", day, pk=(eco, name), version=v, requires=reqs(requires))

    def adv(self, aid, pk, ranges, day=0, severity=50, likelihood=100):
        got = ok(self.s.adv(aid, pk[0], pk[1], ranges, day, severity=severity,
                            likelihood=likelihood), 201)
        self.m.add("advisory", day, aid=aid, pk=pk, severity=severity, likelihood=likelihood,
                   ranges=[{"introduced": a, "fixed": b} for a, b in ranges])
        assert got == {"advisory": self.m.view().advisory(aid)}

    def amend(self, aid, day, ranges=None, severity=None):
        got = ok(self.s.amend(aid, day, ranges, severity), 200)
        self.m.add("amend", day, aid=aid, severity=severity, ranges=None if ranges is None else
                   [{"introduced": a, "fixed": b} for a, b in ranges])
        assert got == {"advisory": self.m.view().advisory(aid)}

    def withdraw(self, aid, day):
        got = ok(self.s.withdraw(aid, day), 200)
        self.m.add("withdraw", day, aid=aid)
        assert got == {"advisory": self.m.view().advisory(aid)}

    def flag(self, aid, day, since=None):
        got = ok(self.s.exploit(aid, day, since), 200)
        self.m.add("flag", day, aid=aid, since=day if since is None else since)
        assert got == {"advisory": self.m.view().advisory(aid)}

    def scan(self, d, packages, day=0):
        got = ok(self.s.scan2(d, [(e, n, v) for (e, n), v in packages.items()], day), 200)
        self.m.add("scan", day, d=d, packages=dict(packages))
        assert got == {"deployment": self.m.view().record(d)}, (d, day, got)

    def change(self, d, day, criticality=None, windows=None):
        what = {k: v for k, v in (("criticality", criticality), ("windows", windows))
                if v is not None}
        ok(self.s.change(d, day, **what), 200)
        self.m.add("change", day, d=d, **what)

    def accept(self, d, aid, until, day, token=OPS):
        got = ok(self.s.accept(d, aid, until, day, token=token), 201)
        self.m.add("accept", day, d=d, aid=aid, until=until)
        assert got == {"acceptance": {"deployment_id": d, "advisory_id": aid, "from": day,
                                      "until": until}}

    def yank(self, eco, name, v, day):
        ok(self.s.yank(eco, name, v, day), 200)
        self.m.add("yank", day, pk=(eco, name), version=v)

    def freeze(self, d, a, b, day):
        ok(self.s.freeze(d, a, b, day), 201)
        self.m.add("freeze", day, d=d, **{"from": a, "until": b})

    def plan(self, day, slots, check=True):
        got = ok(self.s.plan(day, slots), 201)["plan"]["upgrades"]
        if check:
            self.m.check_plan(day, slots, got)
        self.m.add("plan", day)
        return got

    # --- reads ------------------------------------------------------------------------------
    def check(self, as_of=None, known=None, s=None, team=None, deployments=True):
        s = s or self.s
        q = {}
        if as_of is not None:
            q["as_of"] = as_of
        if known is not None:
            q["known"] = known
        view = self.m.view(as_of, known)
        want = view.rows()
        got = s.rows(**q)
        assert got == want, (q, diff(got, want), self.story())
        assert s.summary_of(**q) == view.summary(), (q, self.story())
        if team:
            tok = f"team-{team[1:]}"
            assert s.rows(tok, **q) == view.rows(team=team), (q, team)
        if deployments and known is None:
            for d in self.m.base:
                params = {} if as_of is None else {"as_of": as_of}
                assert ok(s.get(f"/deployments/{d}", **params), 200) == {
                    "deployment": view.record(d)}, (q, d, self.story())
        return want

    def story(self):
        return "\n" + "\n".join(str(e) for e in self.m.log[-int(os.environ.get("STORY", "400")):])


def diff(got, want):
    g = {(r["deployment_id"], r["advisory_id"]): r for r in got}
    w = {(r["deployment_id"], r["advisory_id"]): r for r in want}
    return {"missing": [w[k] for k in w if k not in g], "extra": [g[k] for k in g if k not in w],
            "differ": [(g[k], w[k]) for k in w if k in g and g[k] != w[k]],
            "order": [(r["deployment_id"], r["advisory_id"]) for r in got] == sorted(g)}


LIB = ("plain", "lib")


def small(**kw):
    w = World(**kw)
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        w.rel("plain", "lib", v)
    return w


def opened(w, **q):
    return [(r["opened_day"], r["fix_by"], r["overdue"]) for r in w.s.rows(**q)]


# --- late scans -----------------------------------------------------------------------------

def test_a_late_scan_moves_opened_day_earlier():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 20)
    assert opened(w) == [(20, 27, False)]
    w.scan("d1", {LIB: "1.0.0"}, 6)                       # exactly highest - 14
    assert opened(w) == [(6, 13, True)]
    assert ok(w.s.get("/deployments/d1"), 200)["deployment"]["last_scan_day"] == 20
    for day in range(21):
        w.check(day)
    for known in range(20, 21):
        for day in range(known + 1):
            w.check(day, known)
    w.check()


def test_a_late_scan_splits_and_removes_an_exposure():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 2)
    w.scan("d1", {LIB: "1.0.0"}, 16)
    w.scan("d1", {LIB: "2.0.0"}, 10)                      # fixed from 10 to 16: splits
    assert opened(w) == [(16, 23, False)]
    assert opened(w, as_of=9) == [(2, 9, False)]
    assert opened(w, as_of=12) == []
    w.scan("d2", {LIB: "1.0.0"}, 16)
    w.scan("d2", {LIB: "2.0.0"}, 16)                      # same day: the later accepted wins
    assert [r["deployment_id"] for r in w.s.rows()] == ["d1"]
    w.scan("d1", {LIB: "2.0.0"}, 16)                      # removes it
    assert w.s.rows() == []
    for day in range(17):
        w.check(day)
    w.check()


def test_a_late_scan_before_publication_opens_at_publication():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 10, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 3)
    assert opened(w) == [(10, 17, False)]
    assert opened(w, as_of=9) == []
    w.check()
    for day in range(11):
        w.check(day)


def test_the_stale_time_boundary_of_scans():
    w = small()
    w.scan("d1", {LIB: "1.0.0"}, 40)
    for day in (0, 25):
        ok(w.s.scan2("d1", [("plain", "lib", "1.0.0")], day), 409, "stale_time")
    w.scan("d1", {LIB: "2.0.0"}, 26)
    ok(w.s.scan2("d1", [("plain", "lib", "1.0.0")], 25), 409, "stale_time")   # did not lower it
    ok(w.s.rel("plain", "x", "1.0.0", 39), 409, "stale_time")                 # others: §3
    ok(w.s.change("d1", 39, criticality=1), 409, "stale_time")
    w.check()


def test_a_scan_no_more_than_fourteen_below_zero():
    w = small()
    w.scan("d1", {LIB: "1.0.0"}, 5)
    w.scan("d2", {LIB: "1.0.0"}, 0)
    w.check()
    w.check(0)


# --- amendments, withdrawals, late flags ------------------------------------------------------

def test_fix_by_follows_the_severity_on_the_day_read():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=10)
    w.scan("d1", {LIB: "1.0.0"}, 1)
    w.amend("A1", 20, severity=95)
    assert opened(w) == [(1, 8, True)]
    assert opened(w, as_of=19) == [(1, 181, False)]
    assert opened(w, as_of=20) == [(1, 8, True)]
    assert opened(w, as_of=19, known=19) == [(1, 181, False)]
    assert opened(w, as_of=8, known=20) == [(1, 181, False)]
    w.amend("A1", 20, ranges=[(None, "1.0.0")])           # no longer covered
    assert w.s.rows() == [] and opened(w, as_of=19) == [(1, 181, False)]
    assert w.s.rows(as_of=20) == []
    w.amend("A1", 21, ranges=[(None, "2.0.0")])
    assert opened(w) == [(21, 28, False)]
    w.withdraw("A1", 30)
    assert w.s.rows() == [] and opened(w, as_of=29) == [(21, 28, True)]
    w.scan("d1", {LIB: "1.0.0"}, 30)
    assert w.s.rows() == []
    w.scan("d2", {LIB: "1.0.0"}, 16)                      # late: exposed until the withdrawal
    assert w.s.rows() == []
    assert [r["deployment_id"] for r in w.s.rows(as_of=29)] == ["d1", "d2"]
    assert opened(w, as_of=29)[1] == (21, 28, True)
    for day in range(31):
        w.check(day)


def test_a_late_flag_counts_from_since():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 2, severity=50)
    w.scan("d1", {LIB: "1.0.0"}, 3)
    w.scan("d1", {LIB: "1.0.0"}, 12)
    ok(w.s.exploit("A1", 12, since=1), 409, "before_publication")
    ok(w.s.exploit("A1", 12, since=13), 422)
    ok(w.s.exploit("A1", 12, since=-1), 422)
    w.flag("A1", 30, since=24)
    assert [r["exploited"] for r in w.s.rows(as_of=23)] == [False]
    assert [r["exploited"] for r in w.s.rows(as_of=24)] == [True]
    assert [r["exploited"] for r in w.s.rows(as_of=24, known=29)] == [False]
    assert [r["exploited"] for r in w.s.rows(as_of=24, known=30)] == [True]
    for day in range(31):
        for known in (day, 29, 30):
            if day <= known:
                w.check(day, known)
    ok(w.s.exploit("A1", 30, since=25), 409, "already_exploited")


# --- acceptances ------------------------------------------------------------------------------

def test_accepted_risk():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 0)
    w.scan("d2", {LIB: "1.0.0"}, 0)
    w.flag("A1", 1)
    w.accept("d1", "A1", 30, 10, token="team-1")
    w.accept("d1", "A1", 20, 11)
    row = w.s.rows(deployment_id="d1")[0]
    assert (row["accepted_until"], row["overdue"]) == (30, False)
    assert w.s.summary_of() == {"day": 11, "open_exposures": 2, "overdue": 1,
                                "exploited_open": 2, "risk": 5 * 95 * 10 * 5}
    assert w.s.rows(deployment_id="d1", as_of=9)[0]["accepted_until"] is None
    assert w.s.rows(deployment_id="d1", as_of=9)[0]["overdue"] is True
    assert w.s.rows(deployment_id="d1", as_of=10)[0]["accepted_until"] == 30
    assert w.s.rows(deployment_id="d1", as_of=10, known=10)[0]["accepted_until"] == 30
    w.scan("d1", {LIB: "2.0.0"}, 12)                      # closes ...
    w.scan("d1", {LIB: "1.0.0"}, 13)                      # ... and reopens, still covered
    assert w.s.rows(deployment_id="d1")[0]["accepted_until"] == 30
    w.scan("d2", {LIB: "1.0.0"}, 30)
    assert w.s.rows(deployment_id="d1")[0]["accepted_until"] == 30
    w.scan("d2", {LIB: "1.0.0"}, 31)
    assert w.s.rows(deployment_id="d1")[0]["accepted_until"] is None
    for day in range(32):
        w.check(day, team="t1")
        w.check(day, max(day, 11))


def test_known_cuts_the_log_at_the_first_request_of_a_later_day():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 5)
    ok(w.s.scan2("d1", [("plain", "nothing", "1.0.0")], 50), 409)     # refused: no cut
    w.scan("d2", {LIB: "1.0.0"}, 5)
    assert len(w.s.rows(as_of=5, known=5)) == 2
    w.plan(8, 0)                                          # a plan of a later day cuts
    w.scan("d1", {LIB: "2.0.0"}, 4)                       # accepted after the cut, day below it
    assert len(w.s.rows(as_of=5, known=7)) == 2
    assert len(w.s.rows(as_of=5, known=8)) == 2           # d1's late scan is before its day-5 scan
    w.scan("d2", {LIB: "2.0.0"}, 8)
    w.scan("d2", {}, 3)
    for day in range(9):
        w.check(day)
        for known in range(day, 9):
            w.check(day, known)


def test_known_validation():
    w = small()
    w.scan("d1", {LIB: "1.0.0"}, 5)
    for path in ("/exposures", "/summary"):
        for q in ({"known": 5}, {"as_of": 3, "known": 2}, {"as_of": 3, "known": 6},
                  {"as_of": 3, "known": ""}, {"as_of": 3, "known": "x"},
                  {"as_of": 3, "known": "-1"}, {"as_of": 3, "known": "4.0"},
                  {"as_of": 3, "known": "+4"}, {"as_of": 3, "known": "9" * 5000},
                  {"as_of": 6, "known": 6}, {"known": ""}):
            ok(w.s.get(path, **q), 422)
        for q in ({"as_of": 3, "known": 3}, {"as_of": 3, "known": 5}, {"as_of": 0, "known": 0},
                  {"as_of": 5, "known": 5}):
            ok(w.s.get(path, **q), 200)
        ok(w.s.get(path, None, known="x"), 401)
        ok(w.s.get(path, FEED, known="x"), 403)
    ok(w.s.get("/exposures", deployment_id="nope", as_of=1, known="x"), 404)
    ok(w.s.get("/exposures", limit=0, as_of=1, known=1), 422)


# --- random worlds ----------------------------------------------------------------------------

def text(eco, i):
    return {"plain": f"{i}.0.0", "wren": f"{i}.0.0", "heron": f"{i}.0", "crane": f"{i}.0-1"}[eco]


class Random(World):
    def __init__(self, seed, s=None, deps=4, ecos=("wren", "plain", "heron", "crane"), names=2):
        self.r = random.Random(seed)
        windows = [sorted(self.r.sample(range(7), self.r.randint(3, 7))) for _ in range(deps)]
        super().__init__(deps=[f"d{i + 1}" for i in range(deps)], windows=windows, s=s)
        self.pks = [(e, f"p{i}") for e in ecos for i in range(names)]
        self.now, self.aids = 0, 0
        self.did = {}

    def bounds(self, eco):
        lo = self.r.choice([None, None, 1, 2])
        hi = self.r.choice([None, 2, 3, 4])
        if lo is not None and hi is not None and hi <= lo:
            hi = lo + 1
        return (None if lo is None else text(eco, lo), None if hi is None else text(eco, hi))

    def ranges(self, eco):
        return [self.bounds(eco) for _ in range(self.r.choice([1, 1, 1, 2]))]

    def releases(self):
        return self.m.view().releases

    def add_release(self, pk):
        n = len(self.releases().get(pk, ())) + 1
        peers = [p for p in self.pks if p[0] == pk[0] and p != pk]
        req = [(p[1], self.r.choice([None, text(pk[0], 1)]), None)
               for p in self.r.sample(peers, self.r.choice([0, 0, 1]))]
        self.rel(pk[0], pk[1], text(pk[0], n), self.now, req)

    def step(self):
        r, m = self.r, self.m
        what = r.choices(["adv", "scan", "late", "change", "flag", "release", "amend",
                          "withdraw", "accept", "plan", "refused"],
                         [4, 9, 7, 2, 2, 1, 3, 1, 4, 1, 1])[0]
        self.did[what] = self.did.get(what, 0) + 1
        view = m.view()
        aids = sorted(view.advisories)
        live = [a for a in aids if view.advisories[a]["withdrawn_day"] is None]
        dead = [a for a in aids if view.advisories[a]["withdrawn_day"] is not None]
        d = r.choice(sorted(m.base))
        if what == "adv":
            pk = r.choice(self.pks)
            self.aids += 1
            self.adv(f"A{self.aids:02}", pk, self.ranges(pk[0]), self.now,
                     severity=r.choice([0, 39, 40, 69, 70, 89, 90, 100, r.randint(0, 100)]))
        elif what in ("scan", "late"):
            day = self.now
            if what == "late" and m.day:
                floor = max(0, m.day - 14, self.scan_floor)
                day = r.choice([floor, m.day, r.randint(floor, m.day)])
                if floor > 0 and r.random() < .1:
                    ok(self.s.scan2(d, [], floor - 1), 409, "stale_time")
            old = view.deps[d]["packages"]
            if old and r.random() < .5:
                packages = dict(old)
                pk = r.choice(list(old))
                rels = self.releases()[pk]
                packages[pk] = r.choice(rels)["version"]
                if r.random() < .2:
                    del packages[pk]
            else:
                packages = {pk: r.choice(self.releases()[pk])["version"]
                            for pk in r.sample(self.pks, r.randint(0, min(6, len(self.pks))))}
            self.scan(d, packages, day)
        elif what == "change":
            self.change(d, self.now, criticality=r.randint(1, 5))
        elif what == "flag" and aids:
            aid = r.choice(aids)
            a = view.advisories[aid]
            since = r.choice([None, r.randint(0, self.now), r.randint(a["published_day"], self.now),
                              a["published_day"]])
            if a["withdrawn_day"] is not None:
                ok(self.s.exploit(aid, self.now, since), 409, "withdrawn")
            elif view.exploited.get(aid) is not None:
                ok(self.s.exploit(aid, self.now, since), 409, "already_exploited")
            elif since is not None and since < a["published_day"]:
                ok(self.s.exploit(aid, self.now, since), 409, "before_publication")
            else:
                self.flag(aid, self.now, since)
        elif what == "release":
            self.add_release(r.choice(self.pks))
        elif what == "amend" and aids:
            aid = r.choice(aids)
            eco = view.advisories[aid]["package"][0]
            kind = r.randrange(3)
            ranges = self.ranges(eco) if kind != 1 else None
            severity = r.randint(0, 100) if kind != 0 else None
            if aid in dead:
                ok(self.s.amend(aid, self.now, ranges, severity), 409, "withdrawn")
            else:
                self.amend(aid, self.now, ranges, severity)
        elif what == "withdraw" and aids:
            aid = r.choice(aids)
            if aid in dead:
                ok(self.s.withdraw(aid, self.now), 409, "withdrawn")
            else:
                self.withdraw(aid, self.now)
        elif what == "accept":
            pairs = sorted(view.open)
            until = self.now + r.choice([0, 1, 3, 9, 30])
            if pairs and r.random() < .9:
                dd, aid = r.choice(pairs)
                self.accept(dd, aid, until, self.now)
            else:
                aid = r.choice(aids + ["nope"])
                if (d, aid) not in view.open:
                    ok(self.s.accept(d, aid, until, self.now), 409, "not_exposed")
        elif what == "plan":
            day = self.now
            if any(e["kind"] == "plan" and e["day"] == day for e in m.log):
                ok(self.s.plan(day, 3), 409, "already_planned")
            else:
                self.plan(day, r.choice([0, 1, 2, 3, 5, 100]))
        elif what == "refused":
            ok(self.s.scan2(d, [("plain", "never-released", "1.0.0")], self.now + 99), 409)

    def play(self, days=30, per_day=8, setup=True):
        for pk in self.pks if setup else ():
            for n in (1, 2):
                self.add_release(pk)
        for _ in range(days):
            self.now += self.r.choice([0, 1, 1, 1, 2, 5, 9, 17])
            for _ in range(self.r.randint(1, per_day)):
                self.step()
            high = self.m.day
            self.check(team=self.r.choice(["t1", "t2"]))
            for _ in range(3):
                a = self.r.randint(self.as_of_floor, high)
                self.check(a, deployments=self.r.random() < .3)
                self.check(a, self.r.randint(max(a, self.known_floor), high))
            a = self.r.randint(max(self.known_floor, high - 14), high)
            self.check(a, a)
            x = self.r.randint(self.as_of_floor, high)
            self.listing(x, self.r.randint(max(x, self.known_floor), high))
        return self

    def listing(self, x, y):
        """Filters and pages of a past list."""
        a, k = min(x, y), max(x, y)
        view = self.m.view(a, k)
        eco = self.r.choice(["wren", "plain", "heron", "crane"])
        assert self.s.rows(as_of=a, known=k, ecosystem=eco) == view.rows(eco=eco)
        d = self.r.choice(sorted(self.m.base))
        assert self.s.rows(as_of=a, known=k, deployment_id=d) == view.rows(deployment=d)
        want = view.rows()
        if want:
            i = self.r.randrange(len(want))
            n = self.r.randint(1, 4)
            after = f"{want[i]['deployment_id']}/{want[i]['advisory_id']}"
            got = ok(self.s.get("/exposures", as_of=a, known=k, limit=n, after=after), 200)
            assert got == {"exposures": want[i + 1:i + 1 + n], "has_more": len(want) > i + 1 + n}
            assert all(set(row) == ROW_KEYS for row in got["exposures"])


SEEDS = int(os.environ.get("SEEDS", "20"))
FIRST = int(os.environ.get("FIRST", "0"))


@pytest.mark.parametrize("seed", range(FIRST, FIRST + SEEDS))
def test_random_world(seed):
    w = Random(seed).play() if seed % 2 else Random(seed, deps=3, ecos=("wren",), names=3).play()
    high = w.m.day
    for a in range(high, -1, -7):
        w.check(a)
        for k in (a, (a + high) // 2, high):
            w.check(a, k, deployments=False)
    print(seed, "day", high, w.did, "open", len(w.m.view().open))
