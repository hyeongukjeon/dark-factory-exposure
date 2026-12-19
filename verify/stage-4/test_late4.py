"""Dense late-scan worlds: few deployments and packages, days that hardly advance, several scans
on one day, revisions and acceptances between them. Every (as_of, known) pair is compared, list
and summary, while the history is still growing and again at its end."""
import os
import random

import pytest

from model4 import S4, ok
from test_reads4 import World, text


class Dense(World):
    def __init__(self, seed, s=None):
        r = self.r = random.Random(seed)
        ids = [f"d{i + 1}" for i in range(r.choice([1, 2, 2, 3]))]
        super().__init__(deps=ids, s=s)
        self.pks = [("plain", f"p{i}") for i in range(r.choice([1, 2, 3]))]
        self.versions = r.choice([2, 3, 4])
        self.now, self.aids = 0, 0
        for pk in self.pks:
            for n in range(1, self.versions + 1):
                self.rel(pk[0], pk[1], text(pk[0], n), 0)

    def bounds(self):
        lo = self.r.choice([None, *range(1, self.versions + 1)])
        hi = self.r.choice([None, *range(2, self.versions + 2)])
        if lo is not None and hi is not None and hi <= lo:
            hi = lo + 1
        return (None if lo is None else text("plain", lo), None if hi is None else text("plain", hi))

    def step(self):
        r, m = self.r, self.m
        what = r.choices(["adv", "scan", "late", "amend", "withdraw", "flag", "accept", "change"],
                         [3, 4, 12, 3, 1, 1, 2, 1])[0]
        view = m.view()
        aids = sorted(view.advisories)
        live = [a for a in aids if view.advisories[a]["withdrawn_day"] is None]
        d = r.choice(sorted(m.base))
        if what == "adv":
            self.aids += 1
            self.adv(f"A{self.aids:02}", r.choice(self.pks), [self.bounds()], self.now,
                     severity=r.choice([10, 50, 75, 95]))
        elif what in ("scan", "late"):
            day = self.now
            if what == "late":
                floor = max(0, m.day - 14)
                used = [e["day"] for e in m.log
                        if e["kind"] == "scan" and e["d"] == d and e["day"] >= floor]
                day = r.choice(used) if used and r.random() < .4 else r.randint(floor, m.day)
            packages = {pk: text("plain", r.randint(1, self.versions))
                        for pk in self.pks if r.random() < .8}
            self.scan(d, packages, day)
        elif what == "amend" and live:
            aid = r.choice(live)
            kind = r.randrange(3)
            self.amend(aid, self.now, [self.bounds()] if kind != 1 else None,
                       r.choice([10, 50, 75, 95]) if kind else None)
        elif what == "withdraw" and live and r.random() < .5:
            self.withdraw(r.choice(live), self.now)
        elif what == "flag":
            open_ = [a for a in live if view.exploited.get(a) is None]
            if open_:
                aid = r.choice(open_)
                self.flag(aid, self.now, r.randint(view.advisories[aid]["published_day"], self.now))
        elif what == "accept" and view.open:
            dd, aid = r.choice(sorted(view.open))
            self.accept(dd, aid, self.now + r.choice([0, 1, 3, 8]), self.now)
        elif what == "change":
            self.change(d, self.now, criticality=r.randint(1, 5))

    def pairs(self, count=None):
        high = self.m.day
        every = [(a, k) for a in range(high + 1) for k in [None, *range(a, high + 1)]]
        return every if count is None else self.r.sample(every, min(count, len(every)))

    def compare(self, pairs):
        for a, k in pairs:
            view = self.m.view(a, k)
            q = {"as_of": a} if k is None else {"as_of": a, "known": k}
            assert self.s.summary_of(**q) == view.summary(), (q, self.story())
            got, want = self.s.rows(**q), view.rows()
            assert got == want, (q, self.story())

    def play(self):
        for _ in range(self.r.randint(30, 90)):
            self.step()
            self.now += self.r.choice([0, 0, 0, 0, 1, 1, 2, 4]) if self.now < 34 else 0
            if self.r.random() < .25:                     # reads that later scans must not spoil
                self.compare(self.pairs(6))
        self.compare(self.pairs(None if self.m.day <= 24 else 220))
        assert self.s.rows() == self.m.view().rows()
        assert self.s.summary_of() == self.m.view().summary()
        return self


SEEDS = int(os.environ.get("SEEDS", "60"))
FIRST = int(os.environ.get("FIRST", "0"))


@pytest.mark.parametrize("seed", range(FIRST, FIRST + SEEDS))
def test_dense_late_world(seed):
    w = Dense(seed).play()
    if seed % 5 == 0:                                      # and in a restored copy
        from model4 import URL_B
        doc = w.s.req("GET", "/_test/export").content
        w.s = S4(URL_B)
        ok(w.s.req("POST", "/_test/import", raw=doc), 204)
        w.compare(w.pairs(150))
    if seed % 7 == 0:                                      # and after a kill
        from model4 import CONTAINER, kill_restart
        if w.s.url.endswith(":18401"):
            kill_restart(w.s, CONTAINER)
            w.compare(w.pairs(150))
