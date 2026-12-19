"""The planner alone on fleets at the full data volume (300 deployments of 30 packages, 100
packages, 3,000 releases, 600 advisories): time taken, rule 3 on every upgrade, and rule 4 by a
pruned search over every open exposure left.

    python full_planner3.py SHAPE SLOTS...     loose | tight | tangled | chains
"""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("STAGE_DIR") or os.path.join(HERE, "..", "..", "stage-3"))
from model3 import Model3, fleet2                                        # noqa: E402
from app import planner, versions                                        # noqa: E402

V = 30
ver = lambda i: f"{i + 1}.0.0"


def make(shape, seed=5):
    r = random.Random(f"{shape}-{seed}")
    ids = [f"dep-{i:03}" for i in range(300)]
    m = Model3(fleet2(ids=ids, windows=[list(range(7))]))
    names = [("wren", f"lib{i:03}") for i in range(100)]
    for v in range(V):
        for i, pk in enumerate(names):
            peers = [p[1] for p in names[max(0, i - 12):i + 13] if p != pk]
            if shape == "loose":
                wanted = [(p, None if r.random() < .5 else ver(0), None)
                          for p in r.sample(peers, 10)]
            elif shape == "tight":
                wanted = [(names[j][1], ver(max(0, v - 1)), ver(v + 2))
                          for j in (i - 1, i + 1) if 0 <= j < 100]
            elif shape == "chains":
                wanted = [(names[i + 1][1], ver(v), ver(v + 1))] if i % 30 < 29 and i < 99 else []
            else:
                wanted = []
                for p in r.sample(peers, r.choice([3, 4, 6])):
                    lo = r.randrange(0, V - 8)
                    wanted.append((p, ver(0), None) if v < 3 else
                                  (p, ver(lo), ver(lo + r.randint(6, 20))))
            m.add_release(pk, ver(v), wanted)
    blocks = [names[i:i + 30] for i in range(0, 71, 10)] + [names[70:], names[40:70]]
    for n, d in enumerate(ids):
        m.deps[d]["packages"] = {p: ver(1 if shape != "tangled" else r.randint(0, 2))
                                 for p in blocks[n % 10]}
        m.deps[d]["criticality"] = r.randint(1, 5)
    for i in range(600):
        m.advisories[f"ADV-{i:04}"] = {
            "package": names[i % 100], "severity": r.randint(0, 100), "exploited_day": None,
            "likelihood": r.randrange(1001), "published_day": 0,
            "ranges": [{"introduced": ver(j), "fixed": ver(j + 1)} for j in range(9)]
                      + [{"introduced": None, "fixed": ver(r.randint(2, V - 1))}]}
    m.settle(0)
    return m


if __name__ == "__main__":
    shape = sys.argv[1]
    m = make(shape)
    releases = {pk: {versions.key(pk[0], x["version"]): x for x in rows}
                for pk, rows in m.releases.items()}
    deployments = {d: {"criticality": v["criticality"], "windows": v["windows"],
                       "packages": v["packages"]} for d, v in m.deps.items()}
    exposures = {k: v[2] for k, v in m.open.items()}
    bad = False
    for slots in map(int, sys.argv[2:]):
        start = time.monotonic()
        got = planner.plan(0, slots, deployments, releases, m.advisories, exposures, {})
        took = time.monotonic() - start
        moves, taken = {}, set()
        for u in got:
            d, pk = u["deployment_id"], (u["ecosystem"], u["package"])
            moves.setdefault(d, {})[pk] = u["version"]
            taken.add(m.slot_of(d, pk, u["version"]))
        rule3 = [d for d, mv in moves.items() if m.broken(d, mv)]
        found, undecided = m.search_addable(0, slots, got, nodes=3000)
        bad = bad or took > 1 or bool(rule3) or bool(found) or len(taken) > slots
        print(f"{shape} slots {slots}: {took:.2f}s upgrades {len(got)} slots used {len(taken)} "
              f"rule3 breaks {len(rule3)} rule4 sets left {len(found)} undecided {undecided}"
              + (f" e.g. {found[0]}" if found else ""), flush=True)
    sys.exit(bad)
