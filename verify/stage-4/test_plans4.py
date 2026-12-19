"""Plan rules 3 and 4 with acceptances, withdrawals, amendments, late scans and upgrades that
fail, against exhaustive search (small fleets)."""
import os

import pytest

from model4 import S4, ok
from test_reads4 import LIB, Random, World, small, text


def test_an_exposure_accepted_on_the_plans_day_is_not_counted():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 0)
    w.scan("d2", {LIB: "1.0.0"}, 0)
    w.accept("d1", "A1", 10, 5)
    for day in (5, 10):
        got = w.plan(day, 9)
        assert {u["deployment_id"] for u in got} >= {"d2"}
    got = w.plan(11, 9)                                    # the acceptance has run out
    assert {u["deployment_id"] for u in got} == {"d1", "d2"}


def test_the_slot_goes_to_what_is_not_accepted():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 0)
    w.scan("d2", {LIB: "1.0.0"}, 0)
    w.accept("d1", "A1", 40, 0)
    assert [u["deployment_id"] for u in w.plan(0, 1)] == ["d2"]
    w.accept("d2", "A1", 40, 0)
    got = w.plan(1, 1)                                     # nothing counts: either is allowed
    assert len(got) <= 1


def test_withdrawn_and_amended_advisories():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 0)
    w.withdraw("A1", 1)
    assert w.plan(1, 9) == []                              # nothing to close
    w.adv("A2", LIB, [(None, "2.0.0")], 2)
    w.amend("A2", 3, ranges=[(None, "3.0.0")])
    got = w.plan(3, 1)
    assert [u["version"] for u in got] == ["3.0.0"]        # 2.0.0 no longer closes it
    w.amend("A2", 4, ranges=[(None, None)])
    w.plan(4, 9)                                          # nothing closes: any legal plan
    w.amend("A2", 5, ranges=[("2.0.0", None)])             # no longer exposed at 1.0.0
    assert w.plan(5, 9) == []


def test_a_failed_upgrade_is_planned_again_when_rule_4_asks():
    w = small()
    w.adv("A1", LIB, [(None, "2.0.0")], 0, severity=95)
    w.scan("d1", {LIB: "1.0.0"}, 0)
    for day in range(0, 40):                               # the scanner never reports a change
        assert len(w.plan(day, 1)) == 1, day


class Plans(Random):
    """More plans and acceptances, small versions, few slots."""

    def step(self):
        r = self.r
        if r.random() < .35:
            view = self.m.view()
            pairs = sorted(view.open)
            if pairs:
                d, aid = r.choice(pairs)
                self.accept(d, aid, self.now + r.choice([0, 0, 1, 2, 3, 8]), self.now)
                return
        super().step()

    def run(self, days=24):
        for pk in self.pks:
            for _ in range(3):
                self.add_release(pk)
        for d in sorted(self.m.base):
            self.scan(d, {pk: text(pk[0], r_) for pk in self.pks
                          for r_ in [self.r.choice([1, 1, 2])] if self.r.random() < .7}, 0)
        planned = set()
        for _ in range(days):
            self.now += self.r.choice([1, 1, 2, 5])
            for _ in range(self.r.randint(1, 5)):
                self.step()
            day = self.now + self.r.choice([0, 0, 0, 1, 3, 9])    # plans may look ahead
            if day not in planned and not any(e["kind"] == "plan" and e["day"] == day
                                              for e in self.m.log):
                planned.add(day)
                got = self.plan(day, self.r.choice([0, 1, 1, 2, 2, 3, 4, 100]))
                self.now = day
                by_d = {}
                for u in got:
                    by_d.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
                view = self.m.view()
                for d, moves in by_d.items():
                    if self.r.random() < .6:              # the rest of the teams fail to
                        self.scan(d, {**view.deps[d]["packages"], **moves}, day)
                        view = self.m.view()


SEEDS = int(os.environ.get("SEEDS", "60"))
FIRST = int(os.environ.get("FIRST", "0"))


@pytest.mark.parametrize("seed", range(FIRST, FIRST + SEEDS))
def test_random_plans(seed):
    ecos = [("wren",), ("plain",), ("heron", "crane"), ("wren", "plain")][seed % 4]
    w = Plans(seed, deps=3, ecos=ecos, names=3 if len(ecos) == 1 else 2)
    w.run()
