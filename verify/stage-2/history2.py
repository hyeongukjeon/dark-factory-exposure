"""The hardest history the data volume allows: every one of 300 deployments changes all 30
versions on every one of 180 days (54,000 scans), four ecosystems. Import is held to 10 s,
export to 1 s, restart to 60 s (stage-1 section 2)."""
import random
import sys
import time

from model2 import CONTAINER, ECOS, FEED, OPS, SCANNER, URL, S2, ok
from common import docker, kill_restart

URL_B = "http://127.0.0.1:18182"
r = random.Random(3)
deps = [f"dep-{i:03}" for i in range(300)]
packs = [(ECOS[i % 4], f"a-rather-long-library-name-{i:03}") for i in range(100)]


def ver(eco, i):
    return {"plain": f"1.{i}.0", "wren": f"1.{i}.0", "heron": f"1.{i}", "crane": f"1.{i}-1"}[eco]


reset = {"teams": [{"team_id": "t", "token": "tok-t"}],
         "deployments": [{"deployment_id": d, "team_id": "t", "criticality": 3,
                          "windows": list(range(7))} for d in deps],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
a, b = S2(URL, timeout=60), S2(URL_B, timeout=60)
a.reset(reset)
for eco, name in packs:
    for i in range(30):
        ok(a.rel(eco, name, ver(eco, i)), 201)
for i in range(600):
    eco, name = packs[i % 100]
    ok(a.adv(f"ADV-{i:04}", eco, name, [(None, ver(eco, r.randint(3, 29)))], 0, 80, 100), 201)
kept = {d: r.sample(packs, 30) for d in deps}
for day in range(180):
    for d in deps:
        low = day % 2 * 20
        ok(a.scan2(d, [(e, n, ver(e, low + i % 6)) for i, (e, n) in enumerate(kept[d])], day), 200)
print("54,000 scans done, slowest", a.slowest, flush=True)
want = (a.exposures(), ok(a.get("/summary"), 200))
late = []


def timed(label, fn, limit):
    start = time.monotonic()
    out = fn()
    took = time.monotonic() - start
    print(f"{label}: {took:.2f}s (limit {limit}s)", flush=True)
    if took > limit:
        late.append(label)
    return out


resp = timed("export", lambda: a.req("GET", "/_test/export"), 1)
print(f"export {len(resp.content) / 1e6:.1f} MB")
ok(timed("import", lambda: b.req("POST", "/_test/import", raw=resp.content), 10), 204)
assert (b.exposures(), ok(b.get("/summary"), 200)) == want
took = kill_restart(a, CONTAINER)
print(f"healthy {took:.1f}s after kill (limit 60s)")
a.http.timeout = 60
assert (a.exposures(), ok(a.get("/summary"), 200)) == want
print("memory", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
