"""`requires` (validation and record), `via`, and reads of the past."""
import random

import pytest

from model3 import FEED, OPS, SCANNER, S3, Model3, fleet2, key, ok, reqs

ALL = [list(range(7))]


@pytest.fixture
def s():
    s = S3()
    s.reset(fleet2(4, 2, windows=ALL))
    return s


def release(s, body, k=None):
    return s.post("/releases", FEED, body, k)


def body(requires, eco="wren", version="1.0.0", package="app"):
    return {"ecosystem": eco, "package": package, "version": version, "day": 0,
            "requires": requires}


GOOD = {"package": "libz", "range": {"introduced": None, "fixed": None}}


@pytest.mark.parametrize("requires", [
    None, {}, "libz", 1, True, [None], ["libz"], [[]], [{}],
    [{"package": "libz"}], [{"range": GOOD["range"]}],
    [{**GOOD, "ecosystem": "wren"}], [{**GOOD, "extra": 1}],
    [{"package": "Libz", "range": GOOD["range"]}], [{"package": "", "range": GOOD["range"]}],
    [{"package": None, "range": GOOD["range"]}], [{"package": "x" * 65, "range": GOOD["range"]}],
    [{"package": "app", "range": GOOD["range"]}],                 # itself
    [GOOD, GOOD],                                                 # twice
    [GOOD, {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
    [{"package": "libz", "range": None}], [{"package": "libz", "range": {}}],
    [{"package": "libz", "range": {"introduced": None}}],
    [{"package": "libz", "range": {"fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],       # not wren
    [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": ""}}],
    [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0+b7"}}],  # same version
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0-rc.1"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0+" + "a" * 60, "fixed": None}}],
    [{"package": f"p{i}", "range": GOOD["range"]} for i in range(11)],
])
def test_bad_requires_is_422_and_publishes_nothing(s, requires):
    ok(release(s, body(requires)), 422)
    ok(release(s, body([])), 201)


def test_the_record_shows_requires_as_published(s):
    ten = [{"package": f"p{i}", "range": {"introduced": "1.0.0", "fixed": "2.0.0+x"}}
           for i in range(10)]
    got = ok(release(s, body(ten)), 201)["release"]
    assert got == {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
                   "requires": ten}
    got = ok(s.rel("plain", "solo", "1.0.0"), 201)["release"]
    assert got["requires"] == []
    got = ok(s.rel("crane", "solo", "1.0", requires=[]), 201)["release"]
    assert got["requires"] == []
    # ranges follow the release's ecosystem
    ok(s.rel("heron", "h", "1.0", requires=[("libz", "1.0", "1.1.post1")]), 201)
    ok(s.rel("crane", "c", "1.0", requires=[("libz", "1.0~rc1", "1:0.1")]), 201)
    ok(s.rel("plain", "q", "1.0.0", requires=[("libz", "1.0.0-rc.1", None)]), 422)


def test_retries_compare_the_body_as_sent(s):
    k = key()
    first = s.rel("wren", "app", "1.0.0", k=k)
    ok(first, 201)
    again = s.rel("wren", "app", "1.0.0", k=k)
    assert (again.status_code, again.json()) == (201, first.json())
    ok(s.rel("wren", "app", "1.0.0", k=k, requires=[]), 409, "idempotency_key_reuse")
    k = key()
    first = s.rel("wren", "app2", "1.0.0", k=k, requires=[("libz", None, None)])
    again = s.rel("wren", "app2", "1.0.0", k=k, requires=[("libz", None, None)])
    assert (again.status_code, again.content) == (first.status_code, first.content)


def test_yank_does_not_take_requires(s):
    ok(s.rel("wren", "app", "1.0.0"), 201)
    ok(s.post("/yanks", FEED, {"ecosystem": "wren", "package": "app", "version": "1.0.0",
                               "day": 0, "requires": []}), 422)


# --- via ------------------------------------------------------------------------------------

def via_of(s, edges, running, eco="wren"):
    """edges {pkg: [required]}; every running package gets an advisory. -> {pkg: via}"""
    names = set(edges) | {q for v in edges.values() for q in v} | set(running)
    for n in sorted(names):
        ok(s.rel(eco, n, "1.0.0", requires=[(q, "9.0.0", None) for q in edges.get(n, [])]), 201)
        ok(s.adv(f"A-{n}", eco, n, [(None, "5.0.0")]), 201)
    ok(s.scan2("d1", [(eco, n, "1.0.0") for n in running]), 200)
    return {e["package"]: e["via"] for e in s.rows()}


@pytest.mark.parametrize("edges,running,want", [
    ({}, ["a"], {"a": ["a"]}),
    ({"a": ["b"]}, ["a", "b"], {"a": ["a"], "b": ["a"]}),
    ({"a": ["b"]}, ["b"], {"b": ["b"]}),
    ({"a": ["b"]}, ["a"], {"a": ["a"]}),
    ({"z": ["m"], "a": ["m"], "m": ["c"]}, ["z", "a", "m", "c"],
     {"z": ["z"], "a": ["a"], "m": ["a", "z"], "c": ["a", "z"]}),
    ({"t": ["a", "b"], "a": ["c"], "b": ["c"]}, ["t", "a", "b", "c"],
     {"t": ["t"], "a": ["t"], "b": ["t"], "c": ["t"]}),                   # no repeats
    ({"a": ["b"], "b": ["a"]}, ["a", "b"], {"a": [], "b": []}),           # a cycle, no top
    ({"a": ["b"], "b": ["c"], "c": ["a"], "c2": ["a"]}, ["a", "b", "c"],
     {"a": [], "b": [], "c": []}),
    ({"top": ["a"], "a": ["b"], "b": ["a"]}, ["top", "a", "b"],
     {"top": ["top"], "a": ["top"], "b": ["top"]}),
    ({"a": ["b"], "b": ["a", "c"]}, ["a", "b", "c", "solo"],
     {"a": [], "b": [], "c": [], "solo": ["solo"]}),
])
def test_via(s, edges, running, want):
    assert via_of(s, edges, running) == want


def test_via_uses_the_release_of_the_same_version_and_ecosystem(s):
    ok(s.rel("heron", "app", "1.0", requires=[("libz", None, None)]), 201)
    ok(s.rel("heron", "app", "2.0"), 201)
    ok(s.rel("heron", "libz", "1.0"), 201)
    ok(s.rel("crane", "app", "1.0"), 201)
    ok(s.rel("crane", "libz", "1.0"), 201)
    ok(s.adv("H", "heron", "libz", [(None, None)]), 201)
    ok(s.adv("C", "crane", "libz", [(None, None)]), 201)
    ok(s.scan2("d1", [("heron", "app", "0!1.0.0"), ("heron", "libz", "1"),
                      ("crane", "app", "1.0"), ("crane", "libz", "1.0")]), 200)
    assert {e["ecosystem"]: e["via"] for e in s.rows()} == {"heron": ["app"], "crane": ["libz"]}
    ok(s.scan2("d1", [("heron", "app", "2.0"), ("heron", "libz", "1.0")]), 200)
    assert [e["via"] for e in s.rows()] == [["libz"]]


# --- as_of ----------------------------------------------------------------------------------

BAD_AS_OF = ["", "-1", "+1", "1.0", "1e0", " 1", "1 ", "abc", "null", "0x1", "6",
             "1000000000000000000000000", "9" * 5000, "١"]


def small(s):
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ok(s.rel("plain", "lib", "2.0.0"), 201)
    ok(s.scan2("d1", [(None, "lib", "1.0.0")], 1), 200)
    ok(s.adv("A1", None, "lib", [(None, "2.0.0")], 2, severity=95), 201)
    ok(s.change("d1", 5, criticality=1), 200)


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_as_of_validation(s, path):
    small(s)
    for text in BAD_AS_OF:
        ok(s.get(path, as_of=text), 422)
    for day in range(6):
        ok(s.get(path, as_of=day), 200)
    ok(s.get(path, token=None, as_of=1), 401)
    ok(s.get(path, token=FEED, as_of="x"), 403)


def test_as_of_check_order_and_teams(s):
    small(s)
    ok(s.get("/exposures", deployment_id="nope", as_of="x"), 404, "not_found")
    ok(s.get("/exposures", "team-2", deployment_id="d1", as_of="x"), 404, "not_found")
    ok(s.get("/deployments/nope", as_of="x"), 404, "not_found")
    ok(s.get("/deployments/d1", "team-2", as_of="x"), 404, "not_found")
    ok(s.get("/exposures", limit=0, as_of=1), 422)
    ok(s.get("/exposures", after="x", as_of=1), 422)
    assert [e["deployment_id"] for e in s.rows("team-1", as_of=3)] == ["d1"]
    assert s.rows("team-2", as_of=3) == []
    assert ok(s.get("/deployments/d1", "team-1", as_of=0), 200)["deployment"]["packages"] == []


def test_a_refused_request_does_not_raise_the_highest_day(s):
    small(s)
    ok(s.scan2("d1", [(None, "nothing", "1.0.0")], 90), 409, "unknown_release")
    ok(s.get("/summary", as_of=5), 200)
    ok(s.get("/summary", as_of=6), 422)
    ok(s.freeze("d1", 90, 95, 9), 201)          # a freeze of later days raises it to `day` only
    ok(s.get("/summary", as_of=9), 200)
    ok(s.get("/summary", as_of=10), 422)


def test_end_of_day_and_reopening(s):
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ok(s.rel("plain", "lib", "2.0.0"), 201)
    ok(s.adv("A1", None, "lib", [(None, "2.0.0")], 0, severity=95), 201)
    scan = lambda v, day: ok(s.scan2("d1", [(None, "lib", v)], day), 200)
    scan("1.0.0", 3); scan("2.0.0", 3)                  # opens and closes on day 3
    assert s.rows(as_of=3) == []
    scan("1.0.0", 4)
    scan("2.0.0", 6); scan("1.0.0", 6)                  # closes and reopens on day 6
    scan("2.0.0", 20)                                   # closes
    scan("1.0.0", 30)
    assert s.rows(as_of=2) == []
    assert [(e["opened_day"], e["fix_by"], e["overdue"]) for e in s.rows(as_of=4)] == [(4, 11, False)]
    assert [(e["opened_day"], e["overdue"]) for e in s.rows(as_of=5)] == [(4, False)]
    assert [(e["opened_day"], e["fix_by"]) for e in s.rows(as_of=6)] == [(6, 13)]
    assert [e["overdue"] for e in s.rows(as_of=13)] == [False]
    assert [e["overdue"] for e in s.rows(as_of=14)] == [True]
    assert [e["opened_day"] for e in s.rows(as_of=19)] == [6]
    assert s.rows(as_of=20) == [] and s.rows(as_of=29) == []
    assert [e["opened_day"] for e in s.rows()] == [30]
    assert ok(s.get("/summary", as_of=14), 200) == {
        "day": 14, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 3 * 95 * 5}
    dep = lambda d: ok(s.get("/deployments/d1", as_of=d), 200)["deployment"]
    assert (dep(0)["last_scan_day"], dep(0)["packages"]) == (None, [])
    assert (dep(5)["last_scan_day"], dep(5)["packages"][0]["version"]) == (4, "1.0.0")
    assert (dep(20)["last_scan_day"], dep(20)["packages"][0]["version"]) == (20, "2.0.0")


class Random:
    """Random requests mirrored in the model; every past read compared at the end and on the way."""

    def __init__(self, s, seed):
        self.s, self.r = s, random.Random(seed)
        reset = fleet2(5, 2, windows=ALL)
        s.reset(reset)
        self.m = Model3(reset)
        self.day, self.aids = 0, 0
        self.pks = [(e, f"p{i}") for e in ("wren", "plain") for i in range(4)]

    def done(self):
        self.m.day = self.day
        self.m.settle(self.day)
        self.m.remember()

    def release(self, pk, v, requires=()):
        ok(self.s.rel(pk[0], pk[1], v, self.day, requires=list(requires)), 201)
        self.m.add_release(pk, v, requires, self.day)
        self.done()

    def step(self):
        r = self.r
        what = r.choices(["adv", "scan", "change", "flag", "release"], [3, 8, 2, 2, 2])[0]
        if what == "release":
            pk = r.choice(self.pks)
            v = f"{len(self.m.releases.get(pk, ())) + 1}.0.0"
            peers = [n for e, n in self.pks if e == pk[0] and n != pk[1]]
            self.release(pk, v, [(p, None, None) for p in r.sample(peers, r.choice([0, 1, 2]))])
        elif what == "adv":
            pk = r.choice(self.pks)
            self.aids += 1
            aid, sev = f"A{self.aids}", r.randint(0, 100)
            fixed = f"{r.randint(2, 6)}.0.0"
            ok(self.s.adv(aid, pk[0], pk[1], [(None, fixed)], self.day, severity=sev), 201)
            self.m.advisories[aid] = {"package": pk, "severity": sev, "exploited_day": None,
                                      "ranges": [{"introduced": None, "fixed": fixed}]}
            self.done()
        elif what == "flag":
            open_ = [a for a, v in self.m.advisories.items() if v["exploited_day"] is None]
            if open_:
                aid = r.choice(open_)
                ok(self.s.flag(aid, self.day), 200)
                self.m.advisories[aid]["exploited_day"] = self.day
                self.done()
        elif what == "scan":
            d = r.choice(list(self.m.deps))
            packages = {pk: r.choice(self.m.releases[pk])["version"]
                        for pk in r.sample(self.pks, r.randint(0, 6)) if pk in self.m.releases}
            ok(self.s.scan2(d, [(e, n, v) for (e, n), v in packages.items()], self.day), 200)
            self.m.deps[d]["packages"] = packages
            self.m.deps[d]["last_scan_day"] = self.day
            self.done()
        else:
            d = r.choice(list(self.m.deps))
            c, w = r.randint(1, 5), sorted(r.sample(range(7), r.randint(1, 7)))
            ok(self.s.change(d, self.day, criticality=c, windows=w), 200)
            self.m.deps[d].update(criticality=c, windows=w)
            self.done()

    def check(self, day, s=None):
        s = s or self.s
        want = self.m.rows_at(day)
        assert s.rows(as_of=day) == want, day
        assert ok(s.get("/summary", as_of=day), 200) == self.m.summary_at(day), day
        for d in self.m.deps:
            assert ok(s.get(f"/deployments/{d}", as_of=day), 200) == {
                "deployment": self.m.record_at(d, day)}, (day, d)
        eco = self.r.choice(["wren", "plain"])
        assert s.rows(as_of=day, ecosystem=eco) == self.m.rows_at(day, eco=eco)
        d = self.r.choice(list(self.m.deps))
        assert s.rows(as_of=day, deployment_id=d) == self.m.rows_at(day, deployment=d)
        if len(want) > 2:
            a = want[1]
            got = ok(s.get("/exposures", as_of=day, limit=1,
                           after=f"{a['deployment_id']}/{a['advisory_id']}"), 200)
            assert got == {"exposures": want[2:3], "has_more": len(want) > 3}

    def play(self, days=40):
        for pk in self.pks:
            self.release(pk, "1.0.0")
            self.release(pk, "2.0.0")
        for _ in range(days):
            self.day += self.r.choice([1, 1, 1, 2, 9])
            for _ in range(self.r.randint(1, 7)):
                self.step()
            self.check(self.r.randint(0, self.day))
        return self


@pytest.mark.parametrize("seed", range(8))
def test_random_history(s, seed):
    q = Random(s, seed).play()
    for day in list(range(0, q.day + 1, 3)) + [q.day]:
        q.check(day)
    assert s.rows() == q.m.rows()
    assert s.rows(as_of=q.day) == s.rows()
    assert ok(s.get("/summary", as_of=q.day), 200) == ok(s.get("/summary"), 200)
