"""The limits inside the planner: its search has a node cap and a clock. Both must not cost
rule 4.

    python stress_planner3.py maze DEPTH      one deployment where the only set that closes the
                                              exposure is the last a greedy search would try,
                                              behind about 9^(DEPTH) dead ends
    python stress_planner3.py mid FIRST COUNT random fleets too large to enumerate (30 packages
                                              on a deployment), checked by my pruned search
"""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("STAGE_DIR") or os.path.join(HERE, "..", "..", "stage-3"))
from model3 import Model3, fleet2                                        # noqa: E402
from app import planner, versions                                        # noqa: E402

ver = lambda i: f"{i}.0.0"


def run(m, slots, day=0):
    releases = {pk: {versions.key(pk[0], x["version"]): x for x in rows}
                for pk, rows in m.releases.items()}
    deployments = {d: {"criticality": v["criticality"], "windows": v["windows"],
                       "packages": v["packages"]} for d, v in m.deps.items()}
    start = time.monotonic()
    got = planner.plan(day, slots, deployments, releases, m.advisories,
                       {k: v[2] for k, v in m.open.items()}, {})
    return got, time.monotonic() - start


def advise(m, aid, pk, fixed):
    m.advisories[aid] = {"package": pk, "severity": 50, "exploited_day": None, "likelihood": 100,
                         "published_day": 0, "ranges": [{"introduced": None, "fixed": fixed}]}


def maze(depth):
    """t 2 needs x0 >= 2. x0 3 needs nothing; x0 2 and 4..11 need x1, x1's versions need x2, ... and
    every version of the last needs a package that is not running."""
    m = Model3(fleet2(ids=["d1"], windows=[list(range(7))]))
    names = [("wren", "t")] + [("wren", f"x{i}") for i in range(depth)]
    for pk in names:
        m.add_release(pk, ver(1))
    m.add_release(names[0], ver(2), [("x0", ver(2), None)])
    for level, pk in enumerate(names[1:]):
        for j in range(2, 12):
            if level == 0 and j == 3:
                m.add_release(pk, ver(3))       # the only way out: neither oldest nor newest
                continue
            if level + 1 < depth:
                # each version distinct among the positions that exist
                wanted = [(f"x{level + 1}", ver(2 + (j - 2) % 3), ver(12 - (j - 2) // 3))]
            else:
                wanted = [("ghost", ver(j), None)]
            m.add_release(pk, ver(j), wanted)
    m.deps["d1"]["packages"] = {pk: ver(1) for pk in names}
    advise(m, "A1", names[0], ver(2))
    m.settle(0)
    return m


def mid(seed):
    r = random.Random(f"mid-{seed}")
    ids = [f"d{i:02}" for i in range(r.choice([1, 2, 4, 8]))]
    m = Model3(fleet2(ids=ids, windows=[list(range(7))]))
    names = [("wren", f"p{i:02}") for i in range(30)]
    nv = r.choice([6, 10, 20])
    degree = r.choice([(0, 1, 2), (1, 2, 3), (2, 3, 4)])
    width = r.choice([3, 6, 12])
    for v in range(1, nv + 1):
        for i, pk in enumerate(names):
            peers = [p[1] for p in names[max(0, i - 4):i + 5] if p != pk]
            wanted = []
            for q in r.sample(peers, min(len(peers), r.choice(degree))):
                lo = max(1, v - r.randrange(width))
                wanted.append((q, ver(lo), ver(lo + r.randint(1, width))))
            m.add_release(pk, ver(v), wanted)
    for d in ids:
        m.deps[d]["packages"] = {pk: ver(r.choice([1, 1, 2, 3])) for pk in names}
        m.deps[d]["criticality"] = r.randint(1, 5)
    for a in range(r.randint(3, 40)):
        advise(m, f"A{a}", r.choice(names), ver(r.randint(2, nv)))
    m.settle(0)
    return m, r.choice([2, 5, 8, 20, 100, 1000])


if __name__ == "__main__":
    bad = 0
    if sys.argv[1] == "maze":
        depth = int(sys.argv[2])
        m = maze(depth)
        got, took = run(m, 100)
        upgraded = {u["package"] for u in got}
        print(f"maze depth {depth}: {took:.2f}s upgrades {sorted(upgraded)}"
              f" -> {'ok' if {'t', 'x0'} <= upgraded else 'RULE 4 BROKEN: t+x0 (2 slots) left'}")
        bad = not {"t", "x0"} <= upgraded or took > 1
    else:
        first, count = int(sys.argv[2]), int(sys.argv[3])
        slowest, undecided, broke = 0.0, 0, []
        for seed in range(first, first + count):
            m, slots = mid(seed)
            got, took = run(m, slots)
            slowest = max(slowest, took)
            moves, taken = {}, set()
            for u in got:
                d, pk = u["deployment_id"], (u["ecosystem"], u["package"])
                moves.setdefault(d, {})[pk] = u["version"]
                taken.add(m.slot_of(d, pk, u["version"]))
            assert len(taken) <= slots and not any(m.broken(d, mv) for d, mv in moves.items()), seed
            found, unknown = m.search_addable(0, slots, got, nodes=1_500)
            undecided += unknown
            if found:
                broke.append((seed, slots, len(taken), round(took, 2), found[0]))
                print("  seed %s slots %s used %s took %ss could add %s" % broke[-1], flush=True)
        bad = bool(broke) or slowest > 1
        print(f"mid {first}+{count}: rule 4 broken in {len(broke)}, slowest {slowest:.2f}s, "
              f"undecided pairs {undecided}")
    sys.exit(bool(bad))
