"""Independent reference model of the stage 3 specification, on top of my stage 2 model
(../stage-2/model2.py): requirements, `via`, reads of the past, plan rules 3 and 4.

Written from the specification text only.
"""
import copy
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "stage-2"), os.path.join(HERE, "..")]
from model2 import (FEED, OPS, SCANNER, S2, Model, cmp, fleet2, inside, key, ok,  # noqa: E402,F401
                    parse)
from common import docker, kill_restart, wait_healthy  # noqa: E402,F401

URL = os.environ.get("VERIFY_URL", "http://127.0.0.1:18301")
URL_B = os.environ.get("VERIFY_URL_B", "http://127.0.0.1:18302")
URL_S2 = os.environ.get("VERIFY_URL_STAGE2", "http://127.0.0.1:18303")
URL_S1 = os.environ.get("VERIFY_URL_STAGE1", "http://127.0.0.1:18304")
CONTAINER = os.environ.get("VERIFY_CONTAINER", "verify3-a")


def reqs(items):
    """[(package, introduced, fixed)] as the request writes it."""
    return [{"package": p, "range": {"introduced": i, "fixed": f}} for p, i, f in items]


class S3(S2):
    def __init__(self, url=URL, timeout=10.0):
        super().__init__(url, timeout)

    def rel(self, eco, name, v, day=0, k=None, token=FEED, requires=None):
        body = {"package": name, "version": v, "day": day}
        if requires is not None:
            body["requires"] = reqs(requires)
        return self.post("/releases", token, self.pkg(eco, **body), k)

    def rows(self, token=OPS, **params):
        out, after = [], None
        while True:
            body = ok(self.get("/exposures", token, limit=500, **params,
                               **({"after": after} if after else {})), 200)
            out += body["exposures"]
            if not body["has_more"]:
                return out
            after = f"{out[-1]['deployment_id']}/{out[-1]['advisory_id']}"


class Model3(Model):
    def __init__(self, reset):
        super().__init__(reset)
        self.snaps = {}                      # day -> (open, deployments) at the end of it
        self.blank = copy.deepcopy((self.open, self.deps))

    # --- requirements ------------------------------------------------------------------------
    def add_release(self, pk, v, requires=(), day=0):
        self.releases.setdefault(pk, []).append(
            {"version": v, "day": day, "yanked": False, "requires": reqs(requires)})

    def needs(self, pk, v):
        r = self.release_of(pk, v)
        return [((pk[0], n["package"]), n["range"]) for n in (r or {}).get("requires", ())]

    def holds(self, pk, v, wanted):
        return v is not None and inside(pk[0], v, [wanted])

    def via(self, running):
        edges = {p: [q for q, _ in self.needs(p, v) if q in running] for p, v in running.items()}
        required = {q for found in edges.values() for q in found}
        out = {p: set() for p in running}
        for top in set(running) - required:
            seen, stack = set(), [top]
            while stack:
                p = stack.pop()
                if p not in seen:
                    seen.add(p)
                    out[p].add(top[1])
                    stack += edges[p]
        return {p: sorted(n) for p, n in out.items()}

    def rows(self, team=None, eco=None, deployment=None):
        out = super().rows(team, eco, deployment)
        cache = {}
        for row in out:
            d = row["deployment_id"]
            if d not in cache:
                cache[d] = self.via(self.deps[d]["packages"])
            row["via"] = cache[d][(row["ecosystem"], row["package"])]
        return out

    # --- the past ----------------------------------------------------------------------------
    def remember(self):
        """Call after every accepted request: the last call of a day is the end of that day."""
        self.snaps[self.day] = copy.deepcopy((self.open, self.deps))

    def _at(self, day):
        then = [d for d in self.snaps if d <= day]
        past = copy.copy(self)
        past.open, past.deps = self.snaps[max(then)] if then else self.blank
        past.day = day
        past.advisories = {
            a: {**v, "exploited_day": v["exploited_day"]
                if v["exploited_day"] is not None and v["exploited_day"] <= day else None}
            for a, v in self.advisories.items()}
        return past

    def rows_at(self, day, **kw):
        return self._at(day).rows(**kw)

    def summary_at(self, day):
        return self._at(day).summary()

    def record_at(self, d, day):
        return self._at(day).record(d)

    # --- plans -------------------------------------------------------------------------------
    def broken(self, d, moves):
        """The first requirement on or of a moved package that does not hold after `moves`."""
        after = {**self.deps[d]["packages"], **moves}
        for p, v in after.items():
            for q, wanted in self.needs(p, v):
                if (p in moves or q in moves) and not self.holds(q, after.get(q), wanted):
                    return p, q, wanted
        return None

    def newer(self, d, pk):
        running = self.deps[d]["packages"][pk]
        return [r["version"] for r in self.releases.get(pk, ())
                if not r["yanked"] and cmp(pk[0], r["version"], running) > 0]

    def active(self, d, day):
        return day % 7 in self.deps[d]["windows"] and not self.frozen(d, day)

    def closes(self, d, pk, v):
        return any(o == d and p == pk and not inside(pk[0], v, self.advisories[a]["ranges"])
                   for (o, a), (p, _, _) in self.open.items())

    def check_plan(self, day, slots, upgrades):
        moves, taken = {}, set()
        for u in upgrades:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"}, u
            d, pk, v = u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]
            assert self.active(d, day), f"day {day}: {d} frozen or outside its windows"
            assert pk in self.deps[d]["packages"], f"{d} does not run {pk}"
            rel = self.release_of(pk, v)
            assert rel and not rel["yanked"], f"{pk} {v} not released or yanked"
            assert cmp(pk[0], v, self.deps[d]["packages"][pk]) > 0, f"{d} {pk} {v} not newer"
            assert pk not in moves.setdefault(d, {}), f"{d} {pk} upgraded twice"
            moves[d][pk] = v
            taken.add(self.slot_of(d, pk, v))
        assert len(taken) <= slots, f"day {day}: {len(taken)} slots used of {slots}"
        for d, m in moves.items():
            assert not self.broken(d, m), (f"rule 3, day {day}: {d} {m} leaves "
                                           f"{self.broken(d, m)} broken; runs "
                                           f"{self.deps[d]['packages']}")
        if len(taken) < slots:
            found = self.addable(day, slots, moves, taken)
            assert not found, (f"rule 4, day {day}: {len(taken)}/{slots} slots used, but "
                               f"{found[0]} could add {found[1]}; runs "
                               f"{self.deps[found[0]]['packages']} plan {moves.get(found[0])}")
        return len(taken)

    def addable(self, day, slots, moves, taken):
        """Exhaustive: (deployment, set of upgrades) that rule 3 lets join the plan and that
        closes an open exposure."""
        for d in sorted({d for d, _ in self.open}):
            if not self.active(d, day):
                continue
            have = moves.get(d, {})
            free = [p for p in self.deps[d]["packages"] if p not in have]
            choices = [[None] + self.newer(d, p) for p in free]
            for combo in itertools.product(*choices):
                extra = {p: v for p, v in zip(free, combo) if v is not None}
                if not any(self.closes(d, p, v) for p, v in extra.items()):
                    continue
                if len(taken | {self.slot_of(d, p, v) for p, v in extra.items()}) > slots:
                    continue
                if not self.broken(d, {**have, **extra}):
                    return d, extra
        return None

    def search_addable(self, day, slots, upgrades, nodes=20000):
        """`addable` for fleets too large to enumerate: a depth-first search that mends one
        broken requirement at a time and drops sets already over the slots. Returns the
        (deployment, set) pairs found and how many pairs ran out of `nodes` undecided."""
        moves, taken = {}, set()
        for u in upgrades:
            d, pk = u["deployment_id"], (u["ecosystem"], u["package"])
            moves.setdefault(d, {})[pk] = u["version"]
            taken.add(self.slot_of(d, pk, u["version"]))
        found, undecided, newer = [], 0, {}
        pairs = sorted({(d, pk) for (d, _), (pk, _, _) in self.open.items()})
        for d, pk in pairs:
            have = moves.get(d, {})
            if len(taken) >= slots or not self.active(d, day) or pk in have:
                continue

            def choices(p):
                if (d, p) not in newer:
                    newer[d, p] = self.newer(d, p)
                return newer[d, p]

            stack = [{pk: v} for v in choices(pk) if self.closes(d, pk, v)]
            seen, left = set(), nodes
            while stack:
                extra = stack.pop()
                mark = frozenset(extra.items())
                if mark in seen:
                    continue
                seen.add(mark)
                if len(taken | {self.slot_of(d, p, v) for p, v in extra.items()}) > slots:
                    continue
                left -= 1
                if left < 0:
                    undecided += 1
                    break
                problem = self.broken(d, {**have, **extra})
                if not problem:
                    found.append((d, extra))
                    break
                holder, needed, wanted = problem
                running = self.deps[d]["packages"]
                if needed not in extra and needed not in have and needed in running:
                    stack += [{**extra, needed: v} for v in choices(needed)
                              if self.holds(needed, v, wanted)]
                if holder not in extra and holder not in have:
                    stack += [{**extra, holder: v} for v in choices(holder)]
        return found, undecided
