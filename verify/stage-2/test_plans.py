"""Stage 2 plans (rules 3 and 4 with slots), random quarters against the model, and state."""
import json
import random

import pytest

from model2 import FEED, OPS, S2, Model, cmp, fleet2, key, ok, parse


def plan_of(s, day, slots, k=None):
    return ok(s.plan(day, slots, k), 201)["plan"]["upgrades"]


def shared(s, eco, deps=4):
    ids = [f"d{i + 1}" for i in range(deps)]
    s.reset(fleet2(ids=ids, windows=[list(range(7))]))
    for name in ("libz", "other"):
        for v in ("1.0.0", "2.0.0", "2.1.0", "3.0.0"):
            ok(s.rel(eco, name, v), 201)
    return ids


@pytest.fixture
def s():
    return S2()


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_one_slot_for_one_version_on_many_deployments(s, eco):
    ids = shared(s, eco)
    ok(s.adv("A1", eco, "libz", [(None, "2.0.0")], severity=90), 201)
    for d in ids:
        ok(s.scan2(d, [(eco, "libz", "1.0.0")]), 200)
    got = plan_of(s, 0, 1)
    assert sorted(u["deployment_id"] for u in got) == ids, got
    assert len({u["version"] for u in got}) == 1


def test_plain_takes_a_slot_each(s):
    ids = shared(s, "plain")
    ok(s.adv("A1", "plain", "libz", [(None, "2.0.0")]), 201)
    for d in ids:
        ok(s.scan2(d, [(None, "libz", "1.0.0")]), 200)
    assert len(plan_of(s, 0, 3)) == 3
    assert len(plan_of(s, 1, 0)) == 0
    assert len(plan_of(s, 2, 1000)) == 4


def test_same_name_in_two_ecosystems_takes_two_slots(s):
    s.reset(fleet2(ids=["d1", "d2"], windows=[list(range(7))]))
    for eco in ("wren", "crane"):
        for v in ("1.0.0", "2.0.0"):
            ok(s.rel(eco, "libz", v), 201)
        ok(s.adv(f"A-{eco}", eco, "libz", [(None, "2.0.0")]), 201)
    for d in ("d1", "d2"):
        ok(s.scan2(d, [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")]), 200)
    got = plan_of(s, 0, 1)
    assert len(got) == 2 and len({u["ecosystem"] for u in got}) == 1, got
    assert len(plan_of(s, 1, 2)) == 4


def test_frozen_and_window(s):
    ids = shared(s, "heron")
    ok(s.adv("A1", "heron", "libz", [(None, "2.0.0")]), 201)
    for d in ids:
        ok(s.scan2(d, [("heron", "libz", "1.0.0")]), 200)
    ok(s.freeze("d2", 0, 0), 201)
    ok(s.freeze("d3", 1, 5), 201)
    assert sorted(u["deployment_id"] for u in plan_of(s, 0, 1)) == ["d1", "d3", "d4"]
    assert sorted(u["deployment_id"] for u in plan_of(s, 5, 1)) == ["d1", "d2", "d4"]
    assert sorted(u["deployment_id"] for u in plan_of(s, 6, 1)) == ids


# --- random quarters -----------------------------------------------------------------------

POOL = {"plain": [f"{a}.{b}.0" for a in range(1, 4) for b in range(4)],
        "wren": ["1.0.0-alpha", "1.0.0-rc.1", "1.0.0-0", "1.0.0", "1.0.0+b", "1.1.0-a.1",
                 "1.1.0-1", "1.1.0", "2.0.0-rc.1", "2.0.0", "2.0.0+x", "3.0.0"],
        "heron": ["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.0", "1.0.post1", "1.1", "2.0b2",
                  "2.0", "2.0.0", "1!0.1", "1!1"],
        "crane": ["1.0~rc1", "1.0", "1.00", "1.0-1", "1.0a", "1.0+dfsg", "1.0.1", "1.2-3",
                  "1.10", "2.0", "1:0.9", "0:2.0-0"]}


class World:
    """Random requests sent to the service and mirrored in the model, every answer checked."""

    def __init__(self, s, seed, deps=8, names=3, ecos=("plain", "wren", "heron", "crane")):
        self.s, self.r = s, random.Random(seed)
        reset = fleet2(deps, 2)
        for d in reset["deployments"]:
            d["windows"] = sorted(self.r.sample(range(7), self.r.randint(1, 6)))
        s.reset(reset)
        self.m = Model(reset)
        self.pks = [(e, f"p{i}") for e in ecos for i in range(names)]
        self.seen, self.replays, self.day, self.aids, self.plans = 0, [], 0, 0, 0

    def send(self, r_, status, code=None):
        return ok(r_, status, code)

    def release(self):
        pk = self.r.choice(self.pks)
        v = self.r.choice(POOL[pk[0]])
        r = self.s.rel(pk[0], pk[1], v, self.day)
        if self.m.release_of(pk, v):
            return ok(r, 409, "already_released")
        assert ok(r, 201) == {"release": {"ecosystem": pk[0], "package": pk[1], "version": v,
                                          "day": self.day}}
        self.m.releases.setdefault(pk, []).append({"version": v, "day": self.day, "yanked": False})
        self.m.day = self.day

    def yank(self):
        pk = self.r.choice(self.pks)
        v = self.r.choice(POOL[pk[0]])
        r = self.s.yank(pk[0], pk[1], v, self.day)
        rel = self.m.release_of(pk, v)
        if not rel:
            return ok(r, 409, "unknown_release")
        if rel["yanked"]:
            return ok(r, 409, "already_yanked")
        assert ok(r, 200) == {"yank": {"ecosystem": pk[0], "package": pk[1],
                                       "version": rel["version"], "day": self.day}}
        rel["yanked"] = True
        self.m.day = self.day

    def freeze(self):
        d = self.r.choice(list(self.m.deps))
        a = self.day + self.r.randint(0, 5)
        b = a + self.r.randint(0, 4)
        ok(self.s.freeze(d, a, b, self.day), 201)
        self.m.deps[d]["freezes"].append((a, b))
        self.m.day = self.day

    def advise(self):
        pk = self.r.choice(self.pks)
        ranges = []
        for _ in range(self.r.choice([1, 1, 1, 2, 3])):
            a, b = self.r.choice(POOL[pk[0]] + [None, None]), self.r.choice(POOL[pk[0]] + [None])
            if a is not None and b is not None:
                c = cmp(pk[0], a, b)
                if c == 0:
                    b = None
                elif c > 0:
                    a, b = b, a
            ranges.append((a, b))
        self.aids += 1
        aid, sev, lik = f"A{self.aids}", self.r.randint(0, 100), self.r.randint(0, 1000)
        got = ok(self.s.adv(aid, pk[0], pk[1], ranges, self.day, sev, lik), 201)["advisory"]
        rec = {"advisory_id": aid, "ecosystem": pk[0], "package": pk[1],
               "ranges": [{"introduced": a, "fixed": b} for a, b in ranges], "severity": sev,
               "likelihood": lik, "published_day": self.day, "exploited_day": None}
        assert got == rec
        self.m.advisories[aid] = {**rec, "package": pk}
        self.m.day = self.day
        self.m.settle(self.day)

    def flag(self):
        if not self.m.advisories:
            return
        aid = self.r.choice(list(self.m.advisories))
        a = self.m.advisories[aid]
        r = self.s.flag(aid, self.day)
        if a["exploited_day"] is not None:
            return ok(r, 409, "already_exploited")
        got = ok(r, 200)["advisory"]
        assert got["ecosystem"] == a["package"][0] and got["exploited_day"] == self.day
        a["exploited_day"] = self.day
        self.m.day = self.day

    def scan(self, d=None, packages=None):
        d = d or self.r.choice(list(self.m.deps))
        if packages is None:
            packages = {}
            for pk in self.r.sample(self.pks, self.r.randint(0, len(self.pks))):
                rels = self.m.releases.get(pk)
                if rels:
                    v = self.r.choice(rels)["version"]
                    # sometimes another text of the same version
                    same = [t for t in POOL[pk[0]] if cmp(pk[0], t, v) == 0]
                    packages[pk] = self.r.choice(same + [v])
        got = ok(self.s.scan2(d, [(e, n, v) for (e, n), v in packages.items()], self.day), 200)
        self.m.deps[d]["packages"] = packages
        self.m.deps[d]["last_scan_day"] = self.day
        self.m.day = self.day
        self.m.settle(self.day)
        assert got == {"deployment": self.m.record(d)}

    def change(self):
        d = self.r.choice(list(self.m.deps))
        w = sorted(self.r.sample(range(7), self.r.randint(1, 7)))
        c = self.r.randint(1, 5)
        ok(self.s.change(d, self.day, criticality=c, windows=w), 200)
        self.m.deps[d].update(criticality=c, windows=w)
        self.m.day = self.day

    def plan(self):
        slots = self.r.choice([0, 1, 1, 2, 3, 5, 8, 1000])
        k = key()
        r = self.s.plan(self.day, slots, k)
        if self.day in self.m.plans:
            return ok(r, 409, "already_planned")
        got = ok(r, 201)["plan"]
        assert got["day"] == self.day and got["slots"] == slots
        self.m.day = self.day
        self.m.plans.add(self.day)
        self.m.check_plan(self.day, slots, got["upgrades"])
        self.plans += 1
        self.replays.append((self.day, slots, k, r.json()))
        for u in got["upgrades"]:                    # the teams carry it out
            d = u["deployment_id"]
            if self.r.random() < .7:
                pk = dict(self.m.deps[d]["packages"])
                pk[(u["ecosystem"], u["package"])] = u["version"]
                self.scan(d, pk)

    def compare(self):
        rows = self.m.rows()
        assert self.s.exposures() == rows
        assert ok(self.s.get("/summary"), 200) == self.m.summary()
        eco = self.r.choice(["plain", "wren", "heron", "crane"])
        got = ok(self.s.get("/exposures", ecosystem=eco, limit=500), 200)["exposures"]
        assert got == self.m.rows(eco=eco)
        d = self.r.choice(list(self.m.deps))
        assert ok(self.s.get(f"/deployments/{d}"), 200) == {"deployment": self.m.record(d)}

    def run(self, days):
        for _ in range(14 * len(self.pks) // 4):
            self.release()
        for day in range(days):
            self.day = day
            for _ in range(self.r.randint(0, 6)):
                self.r.choices([self.release, self.yank, self.freeze, self.advise, self.flag,
                                self.scan, self.change], [5, 2, 2, 5, 1, 8, 1])[0]()
            self.plan()
            self.compare()


@pytest.mark.parametrize("seed", range(10))
def test_random_quarter(s, seed):
    World(s, seed).run(45)


@pytest.mark.parametrize("seed", range(10, 16))
def test_random_quarter_crowded(s, seed):
    """Few packages on many deployments: most upgrades share slots."""
    World(s, seed, deps=25, names=1, ecos=(("wren",), ("heron",), ("crane",), ("wren", "plain"),
                                           ("crane", "heron"), ("heron", "plain"))[seed - 10]).run(40)


@pytest.mark.parametrize("seed", range(6))
def test_many_releases_and_holes(s, seed):
    """Far more versions than a planner would weigh: rules 3 and 4 must still hold when the
    only versions that close an exposure are a few among hundreds."""
    r = random.Random(100 + seed)
    eco = ["plain", "wren", "heron", "crane"][seed % 4]
    ver = lambda i: {"plain": f"1.{i}.0", "wren": f"1.{i}.0", "heron": f"1.{i}",
                     "crane": f"1.{i}-1"}[eco]
    ids = [f"d{i}" for i in range(10)]
    reset = fleet2(ids=ids, windows=[list(range(7))])
    s.reset(reset)
    m = Model(reset)
    pk, n = (eco, "p"), 150
    for i in range(n):
        ok(s.rel(eco, "p", ver(i)), 201)
    m.releases[pk] = [{"version": ver(i), "day": 0, "yanked": False} for i in range(n)]
    aid = 0

    def advise(a, b, day):
        nonlocal aid
        aid += 1
        ok(s.adv(f"A{aid}", eco, "p", [(a, b)], day, r.randint(0, 100), r.randint(0, 1000)), 201)
        got = ok(s.get(f"/advisories/A{aid}"), 200)["advisory"]
        m.advisories[f"A{aid}"] = {**got, "package": pk}
        m.day = day
        m.settle(day)

    if seed % 2:
        # everything from 100 up is held by something except a few releases at the bottom
        for i in range(20):
            advise(ver(100 + i * 2), ver(102 + i * 2), 0)
        advise(ver(140), None, 0)
        advise(None, ver(1 + seed), 0)
    else:
        for _ in range(60):
            a = r.randrange(n - 1)
            advise(ver(a), ver(min(n - 1, a + r.randint(1, 30))), 0)
    for d in ids:
        v = ver(0 if seed % 2 else r.randrange(n // 2))
        ok(s.scan2(d, [(eco, "p", v)]), 200)
        m.deps[d]["packages"] = {pk: v}
    m.settle(0)
    for day in range(8):
        for i in r.sample(range(n), 10):
            rel = m.releases[pk][i]
            if not rel["yanked"]:
                ok(s.yank(eco, "p", ver(i), day), 200)
                rel["yanked"] = True
        m.day = day
        slots = r.choice([1, 2, 5, 1000])
        got = ok(s.plan(day, slots), 201)["plan"]["upgrades"]
        m.check_plan(day, slots, got)
