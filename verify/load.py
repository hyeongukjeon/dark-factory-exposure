"""R2: latency and limits with the state at the full data volume of spec section 2.

20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories of 10 ranges, 30
packages per deployment, 180 days: tens of thousands of open exposures.
"""
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from common import Model, FEED, OPS, SCANNER, URL, Svc, docker, key, kill_restart, ok, CONTAINER

r = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 5)
s = Svc(URL, timeout=60)
teams = [f"t{i:02}" for i in range(20)]
deps = [f"dep-{i:03}" for i in range(300)]
packs = [f"lib{i:03}" for i in range(100)]
versions = [f"1.{i}.0" for i in range(29)]
reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
         "deployments": [{"deployment_id": d, "team_id": teams[i % 20],
                          "criticality": r.randint(1, 5), "windows": list(range(7))}
                         for i, d in enumerate(deps)],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


def timed(label, fn, want, limit=1.0, quiet=False):
    started = time.monotonic()
    resp = fn()
    took = time.monotonic() - started
    assert resp.status_code == want, (label, resp.status_code, resp.text[:300])
    if took > worst.get(label, (0, 0))[0]:
        worst[label] = (took, limit)
    return resp


worst = {}
timed("reset", lambda: s.req("POST", "/_test/reset", body=reset), 204, 10)
build = time.monotonic()
model = Model(reset)          # for rules 3 and 4 on the full-size plans
for p in packs:
    for v in versions:
        timed("release", lambda: s.release(v, 0, p), 201)
        model.releases.setdefault(p, set()).add(v)
kept = []
for i, d in enumerate(deps):
    # old versions: nearly every advisory applies
    pk = {p: versions[r.randint(0, 5)] for p in r.sample(packs, 30)}
    kept.append(pk)
    model.deps[d]["packages"] = pk
    timed("scan", lambda: s.scan(d, 0, pk), 200)
for i in range(530):
    # ten ranges; the last one leaves only a high version fixed
    top = r.randint(10, 28)
    ranges = [{"introduced": versions[j], "fixed": versions[j + 1]} for j in range(10)]
    ranges[9] = {"introduced": None, "fixed": versions[top]}
    model.advisories[f"ADV-{i:04}"] = {"package": packs[i % 100], "ranges": ranges,
                                       "exploited_day": None}
    timed("advisory", lambda: s.advise(f"ADV-{i:04}", 0, packs[i % 100], ranges,
                                       r.randint(0, 100), r.randint(0, 1000)), 201)
print(f"built in {time.monotonic() - build:.1f}s")
first_plan_key = key()
model.settle(0)
print("open exposures", len(model.open))
for day in range(1, 180):
    if day % 3 == 0:
        timed("exploited", lambda: s.flag(f"ADV-{day:04}", day), 200)
    slots = 1000 if day % 10 == 0 else 36
    made = timed("plan", lambda: s.plan(day, slots, k=first_plan_key if day == 1 else None), 201)
    if day % 30 == 0 or day == 1:
        model.check_plan(day, slots, made.json()["plan"]["upgrades"])
    i = day % 300
    timed("scan", lambda: s.scan(deps[i], day, kept[i]), 200)
    if day % 20 == 0:
        timed("summary", lambda: s.get("/summary"), 200)
        timed("list", lambda: s.get("/exposures", limit=500), 200)
        timed("list-deep", lambda: s.get("/exposures", limit=500, after="dep-250/ADV-0000"), 200)
        timed("list-team", lambda: s.get("/exposures", "tok-t19", limit=500), 200)
        timed("change", lambda: s.change(deps[i], day, criticality=3), 200)
summary = ok(s.get("/summary"), 200)
print("summary", summary)


def mixed(n):
    day = 180
    i = n % 300
    calls = [("c-summary", lambda: s.get("/summary"), 200),
             ("c-list", lambda: s.get("/exposures", limit=500), 200),
             ("c-team", lambda: s.get("/exposures", f"tok-{teams[n % 20]}"), 200),
             ("c-scan", lambda: s.scan(deps[i], day, kept[i]), 200),
             ("c-dep", lambda: s.get(f"/deployments/{deps[i]}"), 200),
             ("c-release", lambda: s.release(f"2.{n}.0", day, packs[n % 100]), 201),
             ("c-advisory", lambda: s.advise(f"C-{n}", day, packs[n % 100]), 201),
             ("c-health", lambda: s.req("GET", "/health"), 200),
             ("c-plan", lambda: s.plan(day, 1000), None),
             ]
    label, fn, want = calls[n % len(calls)]
    if label == "c-plan":
        started = time.monotonic()
        resp = fn()
        took = time.monotonic() - started
        assert resp.status_code in (201, 409), resp.text
        worst[label] = (max(took, worst.get(label, (0, 1))[0]), 1.0)
    else:
        timed(label, fn, want)


with ThreadPoolExecutor(50) as pool:
    list(pool.map(mixed, range(600)))
print("memory/cpu:", docker("stats", "--no-stream", "--format", "{{.MemUsage}} {{.CPUPerc}}",
                             CONTAINER).strip())
document = timed("export", lambda: s.req("GET", "/_test/export"), 200, 10).content
print(f"export {len(document) / 1e6:.1f} MB")
timed("import", lambda: s.req("POST", "/_test/import", raw=document), 204, 10)
took = kill_restart(s)
s.http.timeout = 60
print(f"healthy {took:.1f}s after kill")
timed("after-restart-summary", lambda: s.get("/summary"), 200)
timed("after-restart-list", lambda: s.get("/exposures", limit=500), 200)
timed("after-restart-replay", lambda: s.plan(1, 36, k=first_plan_key), 201)
day = ok(s.get("/summary"), 200)["day"]
timed("after-restart-plan", lambda: s.plan(day + 1, 1000), 201)
timed("reset", lambda: s.req("POST", "/_test/reset", body=reset), 204, 10)

late = {k: round(v[0], 3) for k, v in worst.items() if v[0] > v[1]}
for k, (t, limit) in sorted(worst.items(), key=lambda kv: -kv[1][0]):
    print(f"  {k:24} worst {t:.3f}s  limit {limit}s")
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
