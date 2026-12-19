"""Plan rule 3 (third sentence) and the replaced rule 4, against exhaustive search."""
import random

import pytest

from model3 import S3, Model3, fleet2, ok

ALL = [list(range(7))]


class Small:
    """A small fleet built at once on the service and in the model."""

    def __init__(self, s, deps=("d1", "d2"), windows=ALL, crit=None):
        self.s = s
        reset = fleet2(ids=list(deps), windows=windows)
        s.reset(reset)
        self.m = Model3(reset)

    def rel(self, eco, name, v, *requires, day=0):
        ok(self.s.rel(eco, name, v, day, requires=list(requires)), 201)
        self.m.add_release((eco, name), v, requires, day)

    def adv(self, aid, eco, name, *ranges, severity=50, day=0):
        ok(self.s.adv(aid, eco, name, list(ranges), day, severity=severity), 201)
        self.m.advisories[aid] = {"package": (eco, name), "severity": severity,
                                  "exploited_day": None,
                                  "ranges": [{"introduced": a, "fixed": b} for a, b in ranges]}
        self.m.day = day
        self.m.settle(day)

    def scan(self, d, packages, day=0):
        ok(self.s.scan2(d, [(e, n, v) for (e, n), v in packages.items()], day), 200)
        self.m.deps[d]["packages"] = dict(packages)
        self.m.day = day
        self.m.settle(day)

    def yank(self, eco, name, v, day=0):
        ok(self.s.yank(eco, name, v, day), 200)
        self.m.release_of((eco, name), v)["yanked"] = True
        self.m.day = day

    def freeze(self, d, a, b, day=0):
        ok(self.s.freeze(d, a, b, day), 201)
        self.m.deps[d]["freezes"].append((a, b))
        self.m.day = day

    def plan(self, day, slots, check=True):
        got = ok(self.s.plan(day, slots), 201)["plan"]["upgrades"]
        self.m.day = day
        if check:
            self.m.check_plan(day, slots, got)
        return got


def moved(upgrades, d="d1"):
    return {(u["ecosystem"], u["package"]): u["version"] for u in upgrades
            if u["deployment_id"] == d}


@pytest.fixture
def s():
    return S3()


def spec_example(f, eco):
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        f.rel(eco, "libz", v)
    f.rel(eco, "api", "1.0.0", ("libz", None, "1.1.0"))
    f.rel(eco, "worker", "1.0.0", ("libz", None, "1.1.0"))
    f.rel(eco, "api", "2.0.0", ("libz", "1.1.0", None))
    f.rel(eco, "worker", "2.0.0", ("libz", "1.1.0", "2.0.0"))
    f.adv("A1", eco, "libz", (None, "1.1.0"))
    f.scan("d1", {(eco, p): "1.0.0" for p in ("libz", "api", "worker")})


@pytest.mark.parametrize("eco", ["plain", "wren", "heron", "crane"])
@pytest.mark.parametrize("slots", [0, 1, 2, 3, 1000])
def test_the_spec_example(s, eco, slots):
    f = Small(s)
    spec_example(f, eco)
    got = moved(f.plan(0, slots))
    if slots >= 3:
        assert got == {(eco, "libz"): "1.1.0", (eco, "api"): "2.0.0", (eco, "worker"): "2.0.0"}
    else:
        assert (eco, "libz") not in got


def chain(f, eco, n, closing_slots=None):
    """p0 <- p1 <- ... <- p(n-1): each version 1 requires the next at version 1, each version 2
    the next at version 2. Only upgrading all of them closes the advisory on the last."""
    names = [f"p{i:02}" for i in range(n)]
    for i in reversed(range(n)):
        down = names[i + 1] if i + 1 < n else None
        f.rel(eco, names[i], "1.0.0", *([(down, None, "2.0.0")] if down else []))
        f.rel(eco, names[i], "2.0.0", *([(down, "2.0.0", None)] if down else []))
    f.adv("A1", eco, names[-1], (None, "2.0.0"))
    f.scan("d1", {(eco, p): "1.0.0" for p in names})
    return names


@pytest.mark.parametrize("eco", ["plain", "heron"])
@pytest.mark.parametrize("n", [2, 5, 10, 30])
def test_a_chain_must_move_together(s, eco, n):
    for slots, moves in ((n - 1, 0), (n, n), (1000, n)):
        f = Small(s)
        chain(f, eco, n)
        got = moved(f.plan(0, slots, check=n <= 10))
        assert len(got) == moves, (slots, got)


def test_shared_slots_make_a_set_free(s):
    """With one slot taken per (package, version), a second deployment costs nothing."""
    f = Small(s, deps=("d1", "d2", "d3"))
    f.rel("wren", "lib", "1.0.0")
    f.rel("wren", "lib", "2.0.0")
    f.rel("wren", "app", "1.0.0", ("lib", None, "2.0.0"))
    f.rel("wren", "app", "2.0.0", ("lib", "2.0.0", None))
    f.adv("A1", "wren", "lib", (None, "2.0.0"))
    for d in ("d1", "d2", "d3"):
        f.scan(d, {("wren", "lib"): "1.0.0", ("wren", "app"): "1.0.0"})
    assert len(f.plan(0, 2)) == 6


@pytest.mark.parametrize("eco", ["plain", "wren"])
def test_cycle_must_move_together(s, eco):
    f = Small(s)
    f.rel(eco, "a", "1.0.0", ("b", None, "2.0.0"))
    f.rel(eco, "b", "1.0.0", ("a", None, "2.0.0"))
    f.rel(eco, "a", "2.0.0", ("b", "2.0.0", None))
    f.rel(eco, "b", "2.0.0", ("a", "2.0.0", None))
    f.adv("A1", eco, "a", (None, "2.0.0"))
    f.scan("d1", {(eco, "a"): "1.0.0", (eco, "b"): "1.0.0"})
    assert moved(f.plan(0, 1)) == {}
    assert len(moved(f.plan(1, 2))) == 2


def test_requirement_on_a_package_not_running(s):
    f = Small(s)
    f.rel("wren", "lib", "1.0.0")
    f.rel("wren", "lib", "2.0.0", ("extra", None, None))
    f.rel("wren", "lib", "3.0.0", ("ghost", None, None))
    f.adv("A1", "wren", "lib", (None, "2.0.0"))
    f.rel("wren", "extra", "1.0.0")
    f.scan("d1", {("wren", "lib"): "1.0.0"})
    assert f.plan(0, 5) == []


def test_a_broken_requirement_blocks_only_upgrades_that_touch_it(s):
    """A requirement broken before the plan is no obstacle unless the plan upgrades either end."""
    f = Small(s)
    f.rel("wren", "lib", "1.0.0")
    f.rel("wren", "lib", "1.1.0")
    f.rel("wren", "app", "1.0.0", ("lib", "5.0.0", None))
    f.rel("wren", "other", "1.0.0")
    f.rel("wren", "other", "2.0.0")
    f.adv("A1", "wren", "other", (None, "2.0.0"))
    f.adv("A2", "wren", "lib", (None, "1.1.0"))
    f.scan("d1", {("wren", "lib"): "1.0.0", ("wren", "app"): "1.0.0", ("wren", "other"): "1.0.0"})
    assert moved(f.plan(0, 5)) == {("wren", "other"): "2.0.0"}


def test_yanked_and_frozen(s):
    f = Small(s)
    spec_example(f, "wren")
    f.yank("wren", "api", "2.0.0")
    assert f.plan(0, 5) == []
    f.rel("wren", "api", "2.0.1", ("libz", "1.1.0", None), day=1)
    f.freeze("d1", 1, 2, day=1)
    assert f.plan(1, 5) == []
    assert moved(f.plan(3, 5))[("wren", "api")] == "2.0.1"


def test_same_version_written_differently(s):
    """The requirements of the release apply to another text of its version."""
    f = Small(s)
    f.rel("heron", "lib", "1.0")
    f.rel("heron", "lib", "2.0")
    f.rel("heron", "app", "1.0", ("lib", None, "2.0"))
    f.adv("A1", "heron", "lib", (None, "2.0"))
    f.scan("d1", {("heron", "lib"): "0!1.0.0", ("heron", "app"): "1.0.0.0"})
    assert f.plan(0, 5) == []


def random_world(s, seed, ecos, packages=4, versions=4, deps=3):
    r = random.Random(seed)
    ids = [f"d{i + 1}" for i in range(deps)]
    windows = [sorted(r.sample(range(7), r.randint(3, 7))) for _ in ids]
    f = Small(s, deps=ids, windows=windows)
    names = [(e, f"p{i}") for e in ecos for i in range(packages)]
    text = lambda eco, i: f"{i + 1}.0" if eco == "heron" else f"{i + 1}.0.0"
    if "crane" in ecos:
        text = lambda eco, i: f"{i + 1}.0" if eco == "heron" else (
            f"{i + 1}.0-1" if eco == "crane" else f"{i + 1}.0.0")

    def bound(eco):
        a = r.choice([None, r.randrange(versions)])
        b = r.choice([None, r.randrange(1, versions + 1)])
        if a is not None and b is not None and b <= a:
            b = a + 1
        return (None if a is None else text(eco, a)), (None if b is None else text(eco, b))

    for i in range(versions):
        for eco, name in names:
            peers = [n for e, n in names if e == eco and n != name]
            count = r.choice([0, 0, 1, 1, 2])
            f.rel(eco, name, text(eco, i), *[(p, *bound(eco)) for p in r.sample(peers, count)])
    for a in range(r.randint(2, 6)):
        eco, name = r.choice(names)
        lo = r.choice([None, None, 0])
        f.adv(f"A{a}", eco, name,
              (None if lo is None else text(eco, lo), text(eco, r.randrange(1, versions))),
              severity=r.randint(1, 100))
    day = 0
    for day in range(1, 1 + 7):
        if day in (1, 4):
            for d in ids:
                chosen = r.sample(names, r.randint(2, min(5, len(names))))
                f.scan(d, {(e, n): text(e, r.choice([0, 0, 1, 2])) for e, n in chosen}, day)
        if r.random() < .5:
            eco, name = r.choice(names)
            v = text(eco, r.randrange(1, versions))
            if not f.m.release_of((eco, name), v)["yanked"]:
                f.yank(eco, name, v, day)
        if r.random() < .25:
            f.freeze(r.choice(ids), day, day + 1, day)
        slots = r.choice([1, 2, 2, 3, 3, 4, 5, 8, 100])
        got = f.plan(day, slots)
        by_dep = {}
        for u in got:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for d, m in by_dep.items():
            if r.random() < .5:
                f.scan(d, {**f.m.deps[d]["packages"], **m}, day)


@pytest.mark.parametrize("seed", range(120))
def test_random_small_worlds(s, seed):
    ecos = [("wren",), ("plain",), ("heron", "crane"), ("wren", "plain")][seed % 4]
    random_world(s, seed, ecos)


@pytest.mark.parametrize("seed", range(1000, 1040))
def test_random_dense_worlds(s, seed):
    """One ecosystem, five packages on every deployment: long chains and cycles."""
    random_world(s, seed, ("wren",), packages=5, versions=4, deps=4)
