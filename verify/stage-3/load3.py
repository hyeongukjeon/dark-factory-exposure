"""Stage-3 latency at the full data volume (stage-1 section 2): 20 teams, 300 deployments,
100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180 days, 50 requests
in flight, every release carrying requirements, reads of the past across the whole history.

    python load3.py SHAPE      loose   ten wide requirements on every release
                               tight   every release accepts only its contemporaries, so a fix
                                       needs a long set of packages to move together
                               tangled random narrow requirements: hard sets to search
"""
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from model3 import CONTAINER, FEED, OPS, SCANNER, S3, Model3, docker, kill_restart, key, ok

SHAPE = sys.argv[1] if len(sys.argv) > 1 else "loose"
r = random.Random(11)
s = S3(timeout=60)
teams = [f"t{i:02}" for i in range(20)]
deps = [f"dep-{i:03}" for i in range(300)]
names = [f"lib{i:03}" for i in range(100)]
V = 30
ECO = "wren"
ver = lambda i: f"1.{i}.0"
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


# the 30 packages every deployment runs are one of ten blocks, so that requirements between
# running packages exist
blocks = [names[i:i + 30] for i in range(0, 71, 10)] + [names[70:], names[40:70]]


def needs(n, v):
    block_start = max(0, names.index(n) - 12)
    peers = [p for p in names[block_start:names.index(n) + 13] if p != n]
    if SHAPE == "loose":
        return [(p, None if r.random() < .5 else ver(0), None) for p in r.sample(peers, 10)]
    if SHAPE == "tight":
        i = names.index(n)
        peers = [names[j] for j in (i - 1, i + 1) if 0 <= j < 100]
        return [(p, ver(max(0, v - 1)), ver(v + 2)) for p in peers]
    out = []
    for p in r.sample(peers, r.choice([3, 4, 6])):
        lo = r.randrange(0, V - 8)
        out.append((p, ver(0) if v < 3 else ver(lo), None if v < 3 else ver(lo + r.randint(6, 20))))
    return out


timed("reset", lambda: s.req("POST", "/_test/reset", body=reset), 204, 10)
model = Model3(reset)
rows = [(n, v) for v in range(V) for n in names]
for n, v in rows:
    req = needs(n, v)
    timed("release", lambda: s.rel(ECO, n, ver(v), requires=req), 201)
    model.add_release((ECO, n), ver(v), req)
run = []
for i, d in enumerate(deps):
    packs = blocks[i % len(blocks)]
    pk = {(ECO, n): ver(1 if SHAPE != "tangled" else r.randint(0, 2)) for n in packs}
    run.append(pk)
    model.deps[d]["packages"] = pk
    timed("scan", lambda: s.scan2(d, [(e, n, v) for (e, n), v in pk.items()]), 200)
for i in range(600):
    n = names[i % 100]
    top = r.randint(2, V - 1)
    ranges = [(ver(j), ver(j + 1)) for j in range(9)] + [(None, ver(top))]
    model.advisories[f"ADV-{i:04}"] = {
        "package": (ECO, n), "exploited_day": None, "severity": 50,
        "ranges": [{"introduced": a, "fixed": b} for a, b in ranges]}
    timed("advisory", lambda: s.adv(f"ADV-{i:04}", ECO, n, ranges, 0, r.randint(0, 100),
                                    r.randint(0, 1000)), 201)
model.settle(0)
print("open exposures", len(model.open), flush=True)

first = key()
for day in range(1, 150):
    slots = 1000 if day % 10 == 0 else r.choice([1, 5, 36, 100])
    t0 = time.monotonic()
    made = timed(f"plan", lambda: s.plan(day, slots, first if day == 1 else None), 201)
    if time.monotonic() - t0 > 1:
        print(f"LATE PLAN day {day} slots {slots}: {time.monotonic() - t0:.2f}s", flush=True)
    got = made.json()["plan"]["upgrades"]
    if day in (1, 2, 30, 90):
        t = time.monotonic()
        # rule 3 only: an exhaustive rule 4 search is out of reach at this size
        moves = {}
        for u in got:
            moves.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for d, m in moves.items():
            assert not model.broken(d, m), (day, d, model.broken(d, m))
        print("day", day, "slots", slots, "upgrades", len(got), "plan", flush=True)
    if day % 3 == 0:
        timed("exploited", lambda: s.flag(f"ADV-{day:04}", day), 200)
    i = day % 300
    timed("scan", lambda: s.scan2(deps[i], [(e, n, v) for (e, n), v in run[i].items()], day), 200)
    if day % 2 == 0:
        timed("change", lambda: s.change(deps[i], day, criticality=r.randint(1, 5)), 200)
    if day % 20 == 0:
        timed("summary", lambda: s.get("/summary"), 200)
        timed("list", lambda: s.get("/exposures", limit=500), 200)
        for back in (0, day // 2, day - 1, day):
            timed("summary-as-of", lambda: s.get("/summary", as_of=back), 200)
            timed("list-as-of", lambda: s.get("/exposures", limit=500, as_of=back), 200)
            timed("list-as-of-deep", lambda: s.get("/exposures", limit=500, as_of=back,
                                                   after="dep-250/ADV-0000", ecosystem=ECO), 200)
            timed("dep-as-of", lambda: s.get(f"/deployments/{deps[i]}", as_of=back), 200)
last = ok(s.get("/summary"), 200)["day"]


def mixed(n):
    day = 150 + n // 100
    i = n % 300
    back = (n * 37) % (last + 1)
    calls = [("c-summary", lambda: s.get("/summary"), 200),
             ("c-list", lambda: s.get("/exposures", limit=500), 200),
             ("c-summary-as-of", lambda: s.get("/summary", as_of=back), 200),
             ("c-list-as-of", lambda: s.get("/exposures", limit=500, as_of=back), 200),
             ("c-dep-as-of", lambda: s.get(f"/deployments/{deps[i]}", as_of=back), 200),
             ("c-release", lambda: s.rel("plain", f"new-{n}", "1.0.0", day), None),
             ("c-health", lambda: s.req("GET", "/health"), 200),
             ("c-plan", lambda: s.plan(day, 1000), None)]
    label, fn, want = calls[n % len(calls)]
    timed(label, fn, want)


with ThreadPoolExecutor(50) as pool:
    list(pool.map(mixed, range(600)))
with ThreadPoolExecutor(50) as pool:
    list(pool.map(lambda n: timed("50-plans", lambda: s.plan(170 + n, 1000), None), range(10)))
with ThreadPoolExecutor(50) as pool:
    list(pool.map(lambda n: timed("50-as-of", lambda: s.get("/exposures", limit=500,
                                                            as_of=(n * 7) % 150), 200), range(50)))
print("memory:", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
document = timed("export", lambda: s.req("GET", "/_test/export"), 200).content
print(f"export {len(document) / 1e6:.1f} MB")
timed("import", lambda: s.req("POST", "/_test/import", raw=document), 204, 10)
took = kill_restart(s, CONTAINER)
print(f"healthy {took:.1f}s after kill")
s.http.timeout = 60
timed("after-restart-as-of", lambda: s.get("/summary", as_of=1), 200)
timed("after-restart-replay", lambda: s.plan(1, 1, first), None)
day = ok(s.get("/summary"), 200)["day"]
timed("after-restart-plan", lambda: s.plan(day + 1, 1000), 201)

late = {k: round(v[0], 3) for k, v in worst.items() if v[0] > v[1]}
for k, (t, limit) in sorted(worst.items(), key=lambda kv: -kv[1][0]):
    print(f"  {k:22} worst {t:.3f}s  limit {limit}s")
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
