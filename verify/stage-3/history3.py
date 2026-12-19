"""The longest history the data volume allows: every one of 300 deployments changes all 30
versions on every one of 180 days (54,000 scans), then reads of the past all over it. Reads are
held to 1 s, import to 10 s, export to 1 s, restart to 60 s (stage-1 section 2)."""
import random
import sys
import time

from model3 import CONTAINER, FEED, OPS, SCANNER, URL, URL_B, S3, docker, kill_restart, ok

r = random.Random(3)
deps = [f"dep-{i:03}" for i in range(300)]
packs = [("wren", f"a-rather-long-library-name-{i:03}") for i in range(100)]
ver = lambda i: f"1.{i}.0"
reset = {"teams": [{"team_id": "t", "token": "tok-t"}],
         "deployments": [{"deployment_id": d, "team_id": "t", "criticality": 3,
                          "windows": list(range(7))} for d in deps],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
a, b = S3(URL, timeout=60), S3(URL_B, timeout=60)
a.reset(reset)
for i, (eco, name) in enumerate(packs):
    for v in range(30):
        peers = [packs[(i + k) % 100][1] for k in range(1, 11)]
        ok(a.rel(eco, name, ver(v), requires=[(p, None, None) for p in peers]), 201)
for i in range(600):
    eco, name = packs[i % 100]
    ok(a.adv(f"ADV-{i:04}", eco, name, [(None, ver(r.randint(3, 29)))], 0, 80, 100), 201)
kept = {d: packs[(j % 8) * 10:(j % 8) * 10 + 30] for j, d in enumerate(deps)}
for day in range(180):
    for d in deps:
        low = day % 2 * 20
        ok(a.scan2(d, [(e, n, ver(low + i % 6)) for i, (e, n) in enumerate(kept[d])], day), 200)
print("54,000 scans done, slowest write", a.slowest, flush=True)
late = []


def timed(label, fn, limit=1.0):
    start = time.monotonic()
    out = fn()
    took = time.monotonic() - start
    print(f"{label}: {took:.2f}s (limit {limit}s)", flush=True)
    if took > limit:
        late.append(label)
    return out


def past(s, tag):
    got = []
    for day in (0, 1, 45, 90, 91, 178, 179, 7, 133):
        got.append(ok(timed(f"{tag} summary as_of={day}", lambda: s.get("/summary", as_of=day)), 200))
        got.append(ok(timed(f"{tag} list as_of={day}",
                            lambda: s.get("/exposures", limit=500, as_of=day,
                                          after="dep-150/ADV-0000")), 200))
        got.append(ok(timed(f"{tag} deployment as_of={day}",
                            lambda: s.get("/deployments/dep-299", as_of=day)), 200))
    return got


want = (past(a, "a"), ok(a.get("/summary"), 200))
resp = timed("export", lambda: a.req("GET", "/_test/export"))
print(f"export {len(resp.content) / 1e6:.1f} MB")
ok(timed("import", lambda: b.req("POST", "/_test/import", raw=resp.content), 10), 204)
assert (past(b, "imported"), ok(b.get("/summary"), 200)) == want
took = kill_restart(a, CONTAINER)
print(f"healthy {took:.1f}s after kill (limit 60s)")
a.http.timeout = 60
assert (past(a, "restarted"), ok(a.get("/summary"), 200)) == want
print("memory", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
print("LATE" if late else "ALL IN TIME", len(late), late[:6])
sys.exit(bool(late))
