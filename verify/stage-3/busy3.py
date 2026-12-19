"""The 1 s limit for a plan while many clients read (stage-1 section 2: 1 s a request, up to 50
in flight) on a full-volume fleet, 1000 slots: three plans alone, then three beside 30 clients
reading 500-row pages without pause.

    python busy3.py loose|tight|tangled|chains
"""
import sys
import threading
import time

from full_planner3 import make
from model3 import URL, S3, fleet2, ok

shape = sys.argv[1] if len(sys.argv) > 1 else "loose"
s = S3(URL, timeout=60)
m = make(shape)
s.reset(fleet2(ids=list(m.deps), windows=[list(range(7))]))
for pk, rows in m.releases.items():
    for r in rows:
        ok(s.post("/releases", "feed-tok", {"ecosystem": pk[0], "package": pk[1], "day": 0,
                                           "version": r["version"], "requires": r["requires"]}), 201)
for d, dep in m.deps.items():
    ok(s.scan2(d, [(e, n, v) for (e, n), v in dep["packages"].items()]), 200)
for a, x in m.advisories.items():
    ok(s.adv(a, *x["package"], [(r["introduced"], r["fixed"]) for r in x["ranges"]], 0,
             x["severity"], x["likelihood"]), 201)

late, day = [], 0
for label, readers in (("alone", 0), ("beside 30 readers", 30)):
    stop, worst = threading.Event(), [0.0]

    def read():
        c = S3(URL, timeout=60)
        while not stop.is_set():
            start = time.monotonic()
            c.get("/exposures", limit=500)
            worst[0] = max(worst[0], time.monotonic() - start)

    threads = [threading.Thread(target=read) for _ in range(readers)]
    for t in threads:
        t.start()
    time.sleep(0.5)
    for _ in range(3):
        start = time.monotonic()
        ok(s.plan(day, 1000), 201)
        took = time.monotonic() - start
        day += 1
        print(f"{shape} plan {label}: {took:.2f}s", flush=True)
        if took > 1:
            late.append(round(took, 2))
    stop.set()
    for t in threads:
        t.join()
    if readers:
        print(f"slowest read {worst[0]:.2f}s")
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
