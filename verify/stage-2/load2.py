"""Stage-2 latency at the full data volume (stage-1 section 2), with four ecosystems.

20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories of 10 ranges, 30
packages per deployment, days up to 180, 50 requests in flight.

    python load2.py SHAPE      spread: packages share releases and advisories evenly
                               heavy:  three packages hold most releases and advisories, and
                                       every deployment runs them
"""
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from model2 import CONTAINER, ECOS, FEED, OPS, SCANNER, S2, Model, cmp, key, ok
from common import docker, kill_restart

SHAPE = sys.argv[1] if len(sys.argv) > 1 else "spread"
r = random.Random(11)
s = S2(timeout=60)
teams = [f"t{i:02}" for i in range(20)]
deps = [f"dep-{i:03}" for i in range(300)]
packs = [(ECOS[i % 4], f"lib{i:03}") for i in range(100)]
counts = [30] * 100 if SHAPE == "spread" else [901, 901, 901] + [3] * 97
counts[99] += 3000 - sum(counts)


def version(eco, i):
    """The i-th version of a long-ish text, rising with i."""
    return {"plain": f"100000000.{i}.100000000",
            "wren": f"1.0.0-alpha.beta.gamma.delta.epsilon.{i}",
            "heron": f"1!1.2.3.4.{i}.post100000000",
            "crane": f"1:1.2.3~rc+dfsg.ubuntu.{i}.abc-1.2.{i}+b"}[eco]


rel = {pk: [version(pk[0], i) for i in range(n)] for pk, n in zip(packs, counts)}
for pk, vs in rel.items():
    assert cmp(pk[0], vs[0], vs[1]) < 0
reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
         "deployments": [{"deployment_id": d, "team_id": teams[i % 20],
                          "criticality": r.randint(1, 5), "windows": list(range(7))}
                         for i, d in enumerate(deps)],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
worst = {}


def timed(label, fn, want, limit=1.0):
    started = time.monotonic()
    resp = fn()
    took = time.monotonic() - started
    if want is not None:
        assert resp.status_code == want, (label, resp.status_code, resp.text[:300])
    if took > worst.get(label, (0, 0))[0]:
        worst[label] = (took, limit)
    return resp


timed("reset", lambda: s.req("POST", "/_test/reset", body=reset), 204, 10)
model = Model(reset)
for pk, vs in rel.items():
    model.releases[pk] = [{"version": v, "day": 0, "yanked": False} for v in vs]
    for v in vs:
        timed("release", lambda: s.rel(pk[0], pk[1], v), 201)
run = []
for i, d in enumerate(deps):
    picked = packs[:3] + r.sample(packs[3:], 27) if SHAPE == "heavy" else r.sample(packs, 30)
    pk = {p: rel[p][r.randint(0, min(5, len(rel[p]) - 1))] for p in picked}
    run.append(pk)
    model.deps[d]["packages"] = pk
    timed("scan", lambda: s.scan2(d, [(e, n, v) for (e, n), v in pk.items()]), 200)
for i in range(560):
    pk = packs[r.randrange(3)] if SHAPE == "heavy" and i % 5 else packs[i % 100]
    vs = rel[pk]
    # nine narrow ranges and a last one that leaves only a high version fixed
    ranges = [(vs[j], vs[j + 1]) for j in range(min(9, len(vs) - 1))]
    top = r.randint(len(vs) // 3, len(vs) - 1)
    ranges.append((None, vs[top]))
    model.advisories[f"ADV-{i:04}"] = {
        "package": pk, "exploited_day": None, "severity": 50,
        "ranges": [{"introduced": a, "fixed": b} for a, b in ranges]}
    timed("advisory", lambda: s.adv(f"ADV-{i:04}", pk[0], pk[1], ranges, 0, r.randint(0, 100),
                                    r.randint(0, 1000)), 201)
model.settle(0)
print("open exposures", len(model.open), flush=True)

checked_days = {1, 30, 90}
first = key()
for day in range(1, 150):
    if day % 3 == 0:
        timed("exploited", lambda: s.flag(f"ADV-{day:04}", day), 200)
    if day % 4 == 0:
        pk = packs[r.randrange(3, 100)]
        timed("yank", lambda: s.yank(pk[0], pk[1], rel[pk][-1], day), None)
        for row in model.releases[pk]:
            row["yanked"] = row["yanked"] or row["version"] == rel[pk][-1]
        d = r.choice(deps)
        timed("freeze", lambda: s.freeze(d, day, day + 3, day), 201)
        model.deps[d]["freezes"].append((day, day + 3))
    slots = 1000 if day % 10 == 0 else r.choice([1, 5, 36, 100])
    made = timed("plan", lambda: s.plan(day, slots, first if day == 1 else None), 201)
    if day in checked_days:
        used = model.check_plan(day, slots, made.json()["plan"]["upgrades"])
        print("day", day, "slots", slots, "used", used,
              "upgrades", len(made.json()["plan"]["upgrades"]), flush=True)
    i = day % 300
    timed("scan", lambda: s.scan2(deps[i], [(e, n, v) for (e, n), v in run[i].items()], day), 200)
    if day % 20 == 0:
        timed("summary", lambda: s.get("/summary"), 200)
        timed("list", lambda: s.get("/exposures", limit=500), 200)
        timed("list-eco", lambda: s.get("/exposures", limit=500, ecosystem="crane"), 200)
        timed("list-deep", lambda: s.get("/exposures", limit=500, after="dep-250/ADV-0000",
                                         ecosystem="wren"), 200)
        timed("change", lambda: s.change(deps[i], day, criticality=3), 200)
print("summary", ok(s.get("/summary"), 200), flush=True)


def mixed(n):
    day = 150 + n // 100
    i = n % 300
    calls = [("c-summary", lambda: s.get("/summary"), 200),
             ("c-list", lambda: s.get("/exposures", limit=500), 200),
             ("c-eco", lambda: s.get("/exposures", f"tok-{teams[n % 20]}", ecosystem="heron"), 200),
             ("c-dashboard", lambda: s.req("GET", "/dashboard"), 200),
             ("c-dep", lambda: s.get(f"/deployments/{deps[i]}"), 200),
             ("c-release", lambda: s.rel("plain", f"new-{n}", "1.0.0", day), None),
             ("c-health", lambda: s.req("GET", "/health"), 200),
             ("c-plan", lambda: s.plan(day, 1000), None)]
    label, fn, want = calls[n % len(calls)]
    timed(label, fn, want)


with ThreadPoolExecutor(50) as pool:
    list(pool.map(mixed, range(600)))
# fifty plans at once, each for its own day
with ThreadPoolExecutor(50) as pool:
    list(pool.map(lambda n: timed("50-plans", lambda: s.plan(170 + n, 1000), None), range(50)))
print("memory/cpu:", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
document = timed("export", lambda: s.req("GET", "/_test/export"), 200).content
print(f"export {len(document) / 1e6:.1f} MB")
timed("import", lambda: s.req("POST", "/_test/import", raw=document), 204, 10)
took = kill_restart(s, CONTAINER)
print(f"healthy {took:.1f}s after kill")
s.http.timeout = 60
timed("after-restart-summary", lambda: s.get("/summary"), 200)
timed("after-restart-replay", lambda: s.plan(1, 1, first), None)
day = ok(s.get("/summary"), 200)["day"]
timed("after-restart-plan", lambda: s.plan(day + 1, 1000), 201)

late = {k: round(v[0], 3) for k, v in worst.items() if v[0] > v[1]}
for k, (t, limit) in sorted(worst.items(), key=lambda kv: -kv[1][0]):
    print(f"  {k:22} worst {t:.3f}s  limit {limit}s")
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
