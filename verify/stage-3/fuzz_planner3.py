"""Plan rules 3 and 4 straight against the planner function (no HTTP): many small random
fleets checked by the reference model's exhaustive search.

    python fuzz_planner3.py FIRST COUNT [SHAPE]     SHAPE=mixed|shared|wide|deep|knots|few|twins
"""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("STAGE_DIR") or os.path.join(HERE, "..", "..", "stage-3"))
from model3 import Model3, fleet2                                        # noqa: E402
from app import planner, versions                                        # noqa: E402

SHAPES = {   # deployments, packages per ecosystem, per deployment, versions, ecosystems, reqs
    "mixed": (3, 4, 5, 4, ("wren", "plain"), (0, 0, 1, 1, 2)),
    "shared": (8, 5, 4, 5, ("wren",), (0, 1, 1, 2)),
    "wide": (4, 6, 5, 8, ("wren",), (1, 1, 2, 3)),
    "deep": (3, 7, 7, 4, ("heron", "crane"), (1, 1, 1, 2)),
    "knots": (6, 4, 4, 7, ("wren",), (2, 2, 3)),
    "few": (10, 3, 3, 8, ("wren",), (1, 1, 2)),
    # many deployments running exactly the same, some with no window that day
    "twins": (12, 4, 4, 6, ("wren",), (1, 2, 2)),
}


def make(seed, shape):
    r = random.Random(f"{shape}-{seed}")
    ndeps, npk, per, nv, ecos, counts = SHAPES[shape]
    ids = [f"d{i:02}" for i in range(ndeps)]
    reset = fleet2(ids=ids, windows=[list(range(7))])
    m = Model3(reset)
    pks = [(e, f"p{i}") for e in ecos for i in range(npk)]
    text = lambda e, i: {"heron": f"{i + 1}.0", "crane": f"{i + 1}.0-1"}.get(e, f"{i + 1}.0.0")
    for pk in pks:
        for i in range(nv):
            peers = [p for p in pks if p[0] == pk[0] and p != pk]
            wanted = []
            for q in r.sample(peers, min(len(peers), r.choice(counts))):
                a = r.choice([None, None, r.randrange(nv)])
                b = r.choice([None, r.randrange(1, nv + 1)])
                if a is not None and b is not None and b <= a:
                    b = a + r.randint(1, 3)
                wanted.append((q[1], None if a is None else text(q[0], a),
                               None if b is None else text(q[0], b)))
            m.add_release(pk, text(pk[0], i), wanted)
    for d in ids:
        chosen = r.sample(pks, min(per, len(pks)))
        m.deps[d]["packages"] = {p: text(p[0], r.choice([0, 0, 1, 2])) for p in chosen}
        m.deps[d]["criticality"] = r.randint(1, 5)
    if shape == "twins":
        templates = [dict(m.deps[d]["packages"]) for d in ids[:r.choice([1, 2, 3])]]
        for d in ids:
            m.deps[d]["packages"] = dict(r.choice(templates))
            if r.random() < .2:
                m.deps[d]["windows"] = [1]
    for a in range(r.randint(2, 7)):
        pk = r.choice(pks)
        m.advisories[f"A{a}"] = {
            "package": pk, "severity": r.randint(1, 100), "exploited_day": r.choice([None, 0]),
            "likelihood": r.randrange(1001), "published_day": 0,
            "ranges": [{"introduced": None, "fixed": text(pk[0], r.randrange(1, nv))}]}
    for pk in pks:
        for row in m.releases[pk][1:]:
            row["yanked"] = r.random() < .08
    m.settle(0)
    return m, r.choice([1, 2, 2, 3, 3, 4, 4, 5, 6, 8, 100])


def check(m, slots):
    releases = {pk: {versions.key(pk[0], x["version"]): x for x in rows}
                for pk, rows in m.releases.items()}
    deployments = {d: {"criticality": v["criticality"], "windows": v["windows"],
                       "packages": v["packages"]} for d, v in m.deps.items()}
    exposures = {k: v[2] for k, v in m.open.items()}
    start = time.monotonic()
    got = planner.plan(0, slots, deployments, releases, m.advisories, exposures, {})
    took = time.monotonic() - start
    m.check_plan(0, slots, got)
    return took


if __name__ == "__main__":
    first, count = int(sys.argv[1]), int(sys.argv[2])
    shape = sys.argv[3] if len(sys.argv) > 3 else "mixed"
    bad, slowest = [], 0.0
    for seed in range(first, first + count):
        m, slots = make(seed, shape)
        try:
            slowest = max(slowest, check(m, slots))
        except AssertionError as error:
            bad.append((seed, slots, str(error)))
    print(f"{shape}: {count} fleets, {len(bad)} rule breaks, slowest plan {slowest:.3f}s")
    for seed, slots, error in bad[:5]:
        print(f"  seed {seed} slots {slots}: {error[:600]}")
    sys.exit(bool(bad))
