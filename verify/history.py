"""R2, R3, R27: the longest history spec section 2 allows. Every one of 300 deployments (30
packages) is scanned on every one of 180 days, then export, import into a second instance and
kill -9 restart are timed, along with the memory used."""
import random
import sys
import time

from common import FEED, OPS, SCANNER, URL, URL2, Svc, docker, key, kill_restart, ok, CONTAINER

r = random.Random(9)
deps = [f"dep-{i:03}" for i in range(300)]
packs = [f"lib{i:03}" for i in range(100)]
reset = {"teams": [{"team_id": f"t{i:02}", "token": f"tok-{i}"} for i in range(20)],
         "deployments": [{"deployment_id": d, "team_id": f"t{i % 20:02}", "criticality": 3,
                          "windows": list(range(7))} for i, d in enumerate(deps)],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
a, b = Svc(URL, timeout=60), Svc(URL2, timeout=60)
a.reset(reset)
for p in packs:
    for i in range(29):
        ok(a.release(f"1.{i}.0", 0, p), 201)
for i in range(600):
    ok(a.advise(f"ADV-{i:04}", 0, packs[i % 100],
                [{"introduced": None, "fixed": f"1.{r.randint(5, 28)}.0"}], 80, 100), 201)
kept = {d: {p: f"1.{r.randint(0, 5)}.0" for p in r.sample(packs, 30)} for d in deps}
started, kept_key = time.monotonic(), key()
for day in range(180):
    for d in deps:
        p = r.choice(list(kept[d]))
        kept[d][p] = f"1.{r.randint(0, 28)}.0"
        ok(a.scan(d, day, kept[d]), 200)
    ok(a.plan(day, 36, k=kept_key if day == 0 else None), 201)
print(f"54000 scans and 180 plans in {time.monotonic() - started:.0f}s, "
      f"slowest answer {a.slowest}")
before = (a.exposures(), ok(a.get("/summary"), 200))
print("memory", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())


def timed(label, fn, limit):
    start = time.monotonic()
    out = fn()
    took = time.monotonic() - start
    print(f"{label}: {took:.2f}s (limit {limit}s){'  LATE' if took > limit else ''}")
    if took > limit:
        late.append(label)
    return out


late = []
resp = timed("export", lambda: a.req("GET", "/_test/export"), 10)
ok(resp, 200)
print(f"export size {len(resp.content) / 1e6:.1f} MB")
ok(timed("import", lambda: b.req("POST", "/_test/import", raw=resp.content), 10), 204)
assert (b.exposures(), ok(b.get("/summary"), 200)) == before, "import differs"
took = kill_restart(a)
a.http.timeout = 60
print(f"healthy {took:.1f}s after kill (limit 60s)")
assert (a.exposures(), ok(a.get("/summary"), 200)) == before, "restart differs"
ok(timed("replay after restart", lambda: a.plan(0, 36, k=kept_key), 1), 201)
ok(timed("plan after restart", lambda: a.plan(180, 1000), 1), 201)
print("memory", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
