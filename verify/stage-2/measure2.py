"""Stage 2's measured outcome: a quarter's loss (stage-1 section 11) against the starting
policy (section 14 as stage 2 restates it), on quarters generated here from the spec alone.

The events of a quarter are fixed in advance and do not depend on the plans. The service plans
one copy of the quarter over HTTP; the reference model's own starting policy plans the other.

    python measure2.py SEED...          SHAPE=typical|scarce|ample|bursty|large
"""
import copy
import os
import random
import sys

from model2 import ECOS, S2, Model, cmp, fleet2, ok

URL = os.environ.get("VERIFY_URL", "http://127.0.0.1:18182")
SHAPES = {   # deployments, packages, per deployment, days, slots, advisories/day, releases/day
    "typical": (60, 24, 8, 90, 6, 1.0, 1.5),
    "scarce": (80, 30, 10, 90, 2, 1.5, 2.0),
    "ample": (40, 16, 6, 90, 20, 0.7, 1.0),
    "bursty": (60, 20, 8, 90, 5, 1.0, 1.5),
    "large": (200, 60, 15, 90, 20, 3.0, 5.0),
}


def version(eco, n):
    """The n-th release of a package, rising with n."""
    a, b = n // 6 + 1, n % 6
    return {"plain": f"{a}.{b}.0", "wren": f"{a}.{b}.0", "heron": f"{a}.{b}",
            "crane": f"{a}.{b}-1"}[eco]


def quarter(seed, shape):
    deps, npk, per, days, slots, adv_rate, rel_rate = SHAPES[shape]
    r = random.Random(f"{shape}-{seed}")
    ids = [f"d{i:03}" for i in range(deps)]
    reset = fleet2(deps, 4, ids=ids)
    for d in reset["deployments"]:
        d["criticality"] = r.randint(1, 5)
        d["windows"] = sorted(r.sample(range(7), r.choice([1, 1, 2, 3, 5, 7])))
    pks = [(ECOS[i % 4], f"p{i}") for i in range(npk)]
    popular = [1 / (i + 1) ** .7 for i in range(npk)]
    count = {pk: r.randint(3, 8) for pk in pks}
    before = [("release", pk, version(pk[0], n)) for pk in pks for n in range(count[pk])]
    for d in ids:
        chosen = []
        while len(chosen) < per:
            pk = r.choices(pks, popular)[0]
            if pk not in chosen:
                chosen.append(pk)
        before.append(("scan", d, {pk: version(pk[0], r.randint(max(0, count[pk] - 4),
                                                                 count[pk] - 1))
                                   for pk in chosen}))
    events, aid, flags = [before], 0, {}

    def advisory(day, out):
        nonlocal aid
        pk = r.choices(pks, popular)[0]
        newest = count[pk] - 1
        low = None if r.random() < .5 else r.randint(0, max(0, newest - 1))
        # fixed in a release already out, in one still to come, or never
        fixed = r.choice([r.randint((low or 0) + 1, newest + 1), newest + 1,
                          newest + 1 if r.random() < .8 else None])
        aid += 1
        sev = r.choice([r.randint(0, 39), r.randint(40, 69), r.randint(70, 89),
                        r.randint(90, 100)])
        lik = int(1000 * r.random() ** 3)
        out.append(("advisory", f"A{aid}", pk,
                    [(None if low is None else version(pk[0], low),
                      None if fixed is None else version(pk[0], fixed))], sev, lik))
        if r.random() < lik / 1000:
            flags.setdefault(day + int(r.expovariate(1 / 10)), []).append(f"A{aid}")

    for _ in range(int(adv_rate * 15)):
        advisory(0, before)
    for day in range(days):
        out = [] if day else events[0]
        rate = 1 if shape != "bursty" else (6 if day % 21 == 0 else .7)
        n = rel_rate * rate
        for _ in range(int(n) + (r.random() < n % 1)):
            pk = r.choices(pks, popular)[0]
            out.append(("release", pk, version(pk[0], count[pk])))
            count[pk] += 1
        n = adv_rate * rate
        for _ in range(int(n) + (r.random() < n % 1)):
            advisory(day, out)
        for a in flags.pop(day, []):
            out.append(("flag", a))
        for _ in range(r.randint(0, max(1, deps // 30))):
            out.append(("deploy", r.choice(ids), r.random()))
        if r.random() < .15:
            d, length = r.choice(ids), r.randint(1, 14)
            out.append(("freeze", d, day, day + length))
        if r.random() < .08:
            pk = r.choice(pks)
            out.append(("yank", pk, version(pk[0], count[pk] - 1)))
        if day:
            events.append(out)
    return reset, events, slots


class Run:
    def __init__(self, reset, service=None):
        self.m, self.s = Model(reset), service
        self.loss = 0
        if service:
            service.reset(reset)

    def scan(self, d, packages, day):
        if self.s:
            ok(self.s.scan2(d, [(e, n, v) for (e, n), v in packages.items()], day), 200)
        self.m.deps[d]["packages"] = packages
        self.m.settle(day)

    def event(self, ev, day):
        m, s = self.m, self.s
        kind = ev[0]
        if kind == "release":
            _, pk, v = ev
            if s:
                ok(s.rel(pk[0], pk[1], v, day), 201)
            m.releases.setdefault(pk, []).append({"version": v, "day": day, "yanked": False})
        elif kind == "advisory":
            _, aid, pk, ranges, sev, lik = ev
            if s:
                ok(s.adv(aid, pk[0], pk[1], ranges, day, sev, lik), 201)
            m.advisories[aid] = {"package": pk, "severity": sev, "exploited_day": None,
                                 "ranges": [{"introduced": a, "fixed": b} for a, b in ranges]}
            m.settle(day)
        elif kind == "flag":
            if s:
                ok(s.flag(ev[1], day), 200)
            m.advisories[ev[1]]["exploited_day"] = day
        elif kind == "scan":
            self.scan(ev[1], dict(ev[2]), day)
        elif kind == "deploy":
            _, d, pick = ev
            packages = dict(m.deps[d]["packages"])
            pk = sorted(packages)[int(pick * len(packages))]
            live = [x["version"] for x in m.releases[pk] if not x["yanked"]]
            if live and cmp(pk[0], live[-1], packages[pk]) > 0:
                packages[pk] = live[-1]
                self.scan(d, packages, day)
        elif kind == "freeze":
            _, d, a, b = ev
            if s:
                ok(s.freeze(d, a, b, day), 201)
            m.deps[d]["freezes"].append((a, b))
        elif kind == "yank":
            _, pk, v = ev
            rel = m.release_of(pk, v)
            if rel and not rel["yanked"]:
                if s:
                    ok(s.yank(pk[0], pk[1], v, day), 200)
                rel["yanked"] = True

    def day(self, day, events, slots):
        for ev in events:
            self.event(ev, day)
        self.m.day = day
        if self.s:
            upgrades = ok(self.s.plan(day, slots), 201)["plan"]["upgrades"]
        else:
            upgrades = self.m.starting_plan(day, slots)
        self.used = self.m.check_plan(day, slots, upgrades)
        by_dep = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for d, up in by_dep.items():
            self.scan(d, {**self.m.deps[d]["packages"], **up}, day)
        self.loss += sum(self.m.weight(p, day) for p in self.m.open)


if __name__ == "__main__":
    shape = os.environ.get("SHAPE", "typical")
    total = [0, 0]
    for seed in map(int, sys.argv[1:] or ["1"]):
        reset, events, slots = quarter(seed, shape)
        mine, base = Run(reset, S2(URL, timeout=30)), Run(copy.deepcopy(reset))
        for day, evs in enumerate(events):
            mine.day(day, evs, slots)
            base.day(day, evs, slots)
        total[0] += mine.loss
        total[1] += base.loss
        print(f"{shape} seed {seed}: service {mine.loss} starting {base.loss} "
              f"ratio {mine.loss / base.loss:.3f}  slowest {mine.s.slowest[0]:.3f}s", flush=True)
    print(f"{shape} TOTAL service {total[0]} starting {total[1]} ratio {total[0] / total[1]:.3f}")
