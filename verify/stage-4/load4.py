"""Stage-4 limits at the full data volume (stage-1 section 2): 20 teams, 300 deployments,
100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180 days, many late
scans, amendments, withdrawals and acceptances; reads with any (as_of, known); 50 in flight;
export, import and restart. Run with the two verify4 containers up, under the harness lock.

    python load4.py SHAPE [DAYS]   steady  one package changes per scan
                                   churn   every package changes on every scan: the most history
"""
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from model4 import CONTAINER, FEED, OPS, SCANNER, URL, URL_B, S4, docker, kill_restart, ok, reqs

SHAPE = sys.argv[1] if len(sys.argv) > 1 else "steady"
DAYS = int(sys.argv[2]) if len(sys.argv) > 2 else 180
r = random.Random(17)
teams = [f"t{i:02}" for i in range(20)]
deps = [f"dep-{i:03}" for i in range(300)]
names = [f"lib{i:03}" for i in range(100)]
ver = lambda i: f"1.{i}.0"
reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
         "deployments": [{"deployment_id": d, "team_id": teams[i % 20],
                          "criticality": r.randint(1, 5), "windows": list(range(7))}
                         for i, d in enumerate(deps)],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
a, b = S4(URL, timeout=60), S4(URL_B, timeout=60)
worst, counts = {}, {}


def timed(label, fn, want=None, limit=1.0):
    started = time.monotonic()
    resp = fn()
    took = time.monotonic() - started
    if want is not None:
        assert resp.status_code == want, (label, resp.status_code, resp.text[:300])
    else:
        assert resp.status_code < 500, (label, resp.status_code, resp.text[:300])
        counts.setdefault(label, {}).setdefault(resp.status_code, 0)
        counts[label][resp.status_code] += 1
    if took > worst.get(label, (0, 0))[0]:
        worst[label] = (took, limit)
        if took > limit:
            print(f"LATE {label} {took:.2f}s", flush=True)
    return resp


blocks = [(names * 2)[i:i + 30] for i in range(0, 100, 7)]
kept = {d: blocks[i % len(blocks)] for i, d in enumerate(deps)}
now = {d: {n: r.randrange(0, 12) for n in kept[d]} for d in deps}


def packages(d):
    return [{"ecosystem": "wren", "package": n, "version": ver(v)} for n, v in now[d].items()]


def scan(label, d, day, want=200, late=False):
    if SHAPE == "churn":
        shift = r.choice([0, 15])
        for n in now[d]:
            now[d][n] = shift + r.randrange(0, 12)
    else:
        now[d][r.choice(kept[d])] = r.randrange(0, 30)
    return timed(label, lambda: a.post(f"/deployments/{d}/scans", SCANNER,
                                       {"day": day, "packages": packages(d)}), want)


def ranges():
    top = r.randint(14, 29)
    return [(ver(j), ver(j + 1)) for j in range(9)] + [(None, ver(top))]


timed("reset", lambda: a.req("POST", "/_test/reset", body=reset), 204, 10)
for i, n in enumerate(names):
    for v in range(30):
        needs = [(names[(i + k) % 100], None, None) for k in range(1, 11)]
        timed("release", lambda: a.rel("wren", n, ver(v), requires=needs), 201)
adv = [f"ADV-{i:04}" for i in range(600)]
for i, x in enumerate(adv[:540]):
    timed("advisory", lambda: a.adv(x, "wren", names[i % 100], ranges(), 0, r.randint(0, 100),
                                    r.randint(0, 1000)), 201)
started = time.monotonic()
accepted = 0
for day in range(DAYS):
    for j, d in enumerate(deps):
        scan("scan", d, day)
        if day and j % 6 == 0:                                   # many late ones
            other = deps[(j + day) % 300]
            scan("late-scan", other, day - r.choice([1, 14, r.randint(1, min(14, day))])
                 if day >= 14 else r.randrange(day))
    for _ in range(3):
        x = r.choice(adv[:400])
        timed("amend", lambda: a.amend(x, day, ranges() if r.random() < .5 else None,
                                       r.randint(0, 100)))
    if day % 3 == 0 and 540 + day // 3 < 600:
        x = 540 + day // 3
        timed("advisory", lambda: a.adv(adv[x], "wren", names[x % 100], ranges(), day,
                                        r.randint(0, 100), 100), 201)
    if day % 5 == 0:
        timed("withdraw", lambda: a.withdraw(r.choice(adv[400:450]), day))
    timed("flag", lambda: a.exploit(r.choice(adv[:540]), day, r.randint(0, day)))
    rows = timed("list", lambda: a.get("/exposures", limit=500,
                                       deployment_id=r.choice(deps)), 200).json()["exposures"]
    for row in r.sample(rows, min(20, len(rows))):
        accepted += timed("accept", lambda: a.accept(
            row["deployment_id"], row["advisory_id"], day + r.choice([1, 9, 40, 200]), day)
        ).status_code == 201
    timed("change", lambda: a.change(r.choice(deps), day, criticality=r.randint(1, 5)), 200)
    if day % 10 == 0:
        timed("plan", lambda: a.plan(day, r.choice([5, 36, 100, 1000])), 201)
        timed("summary", lambda: a.get("/summary"), 200)
        for back, known in ((0, day), (day // 2, day // 2), (max(0, day - 14), day),
                            (day, day), (day // 3, day // 2 + day // 4)):
            timed("summary-as-of", lambda: a.get("/summary", as_of=back), 200)
            timed("summary-known", lambda: a.get("/summary", as_of=back, known=known), 200)
            timed("list-known", lambda: a.get("/exposures", limit=500, as_of=back, known=known,
                                              after="dep-150/ADV-0000"), 200)
        total = a.get("/summary").json()
        print(f"day {day} ({time.monotonic() - started:.0f}s) open {total['open_exposures']} "
              f"accepted {accepted} worst " +
              " ".join(f"{k}={v[0]:.2f}" for k, v in sorted(worst.items(), key=lambda kv: -kv[1][0])[:5]),
              flush=True)
high = a.summary_of()["day"]


def mixed(n):
    day = high + n // 120
    d = deps[n % 300]
    back = (n * 37) % (high + 1)
    known = back + (n * 11) % (high - back + 1)
    calls = [("c-summary", lambda: a.get("/summary")),
             ("c-list", lambda: a.get("/exposures", limit=500)),
             ("c-summary-known", lambda: a.get("/summary", as_of=back, known=known)),
             ("c-list-known", lambda: a.get("/exposures", limit=500, as_of=back, known=known)),
             ("c-team-known", lambda: a.get("/exposures", "tok-t03", limit=500, as_of=back, known=known)),
             ("c-summary-as-of", lambda: a.get("/summary", as_of=back)),
             ("c-dep-as-of", lambda: a.get(f"/deployments/{d}", as_of=back)),
             ("c-late-scan", lambda: a.scan2(d, [(p["ecosystem"], p["package"], p["version"])
                                                  for p in packages(d)], max(0, day - 12))),
             ("c-amend", lambda: a.amend(adv[n % 400], day, ranges(), r.randint(0, 100))),
             ("c-accept", lambda: a.accept(d, adv[n % 100], day + 5, day)),
             ("c-health", lambda: a.req("GET", "/health")),
             ("c-plan", lambda: a.plan(day + 1 if n % 120 == 0 else day, 1000))]
    label, fn = calls[n % len(calls)]
    timed(label, fn)


with ThreadPoolExecutor(50) as pool:
    list(pool.map(mixed, range(960)))
high = a.summary_of()["day"]
for label, path, q in (("50-known", "/exposures", {"limit": 500}), ("50-summary-known", "/summary", {})):
    with ThreadPoolExecutor(50) as pool:
        list(pool.map(lambda n: timed(label, lambda: a.get(path, as_of=(n * 7) % high,
                                                           known=(n * 7) % high, **q), 200), range(50)))
with ThreadPoolExecutor(50) as pool:
    list(pool.map(lambda n: timed("50-late-scans", lambda: a.scan2(
        deps[n], [(p["ecosystem"], p["package"], p["version"]) for p in packages(deps[n])],
        high - 14), 200), range(50)))
print("memory:", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())


def past(s, label):
    out = []
    for back, known in ((0, 0), (0, high), (1, 90 % high), (high // 2, high // 2 + 1), (high - 14, high),
                        (high - 1, high), (high, high)):
        out.append(ok(timed(f"{label}-summary-known", lambda: s.get("/summary", as_of=back, known=known)), 200))
        out.append(ok(timed(f"{label}-list-known", lambda: s.get(
            "/exposures", limit=500, as_of=back, known=known, after="dep-100/ADV-0000")), 200))
        out.append(ok(timed(f"{label}-summary-as-of", lambda: s.get("/summary", as_of=back)), 200))
    out.append(ok(timed(f"{label}-summary", lambda: s.get("/summary")), 200))
    return out


want = past(a, "a")
document = timed("export", lambda: a.req("GET", "/_test/export"), 200).content
print(f"export {len(document) / 1e6:.1f} MB", flush=True)
timed("import", lambda: b.req("POST", "/_test/import", raw=document), 204, 10)
assert past(b, "imported") == want, "the imported copy reads differently"
took = kill_restart(a, CONTAINER)
print(f"healthy {took:.1f}s after kill (limit 60s)")
a.http.timeout = 60
assert past(a, "restarted") == want, "the restarted service reads differently"
timed("after-restart-plan", lambda: a.plan(high + 5, 1000), 201)
print("memory:", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER).strip())
print("statuses", counts)
late = {k: round(v[0], 3) for k, v in worst.items() if v[0] > v[1]}
for k, (t, limit) in sorted(worst.items(), key=lambda kv: -kv[1][0]):
    print(f"  {k:28} worst {t:.3f}s  limit {limit}s")
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
