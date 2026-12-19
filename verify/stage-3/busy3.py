"""The 1 s limit for a plan while many clients read (stage-1 section 2: 1 s a request, up to 50
in flight) on a full-volume fleet, 1000 slots: three plans alone, then three beside 30 clients
reading 500-row pages without pause.

    python busy3.py loose|tight|tangled|chains [READERS=30]

It also times the reads, alone and beside the plans, so a slow read can be told apart from a
server that is slow without any plan.
"""
import http.client
import multiprocessing
import sys
import time
import urllib.parse

from full_planner3 import make
from model3 import OPS, URL, S3, fleet2, ok

shape = sys.argv[1] if len(sys.argv) > 1 else "loose"
many = int(sys.argv[2]) if len(sys.argv) > 2 else 30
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

def read(stop, started, worst):
    """One client, in its own process so that its work is not counted against the plan."""
    address = urllib.parse.urlsplit(URL)
    c = http.client.HTTPConnection(address.hostname, address.port, timeout=60)
    first = True
    while not stop.is_set():
        start = time.monotonic()
        c.request("GET", "/exposures?limit=500", headers={"Authorization": f"Bearer {OPS}"})
        answer = c.getresponse()
        answer.read()
        assert answer.status == 200, answer.status
        if first:       # the first answer also pays for a new connection among busy ones
            first = False
            started.release()
        else:
            worst.value = max(worst.value, time.monotonic() - start)


late, day, reads = [], 0, []
for label, readers, plans in (("alone", 0, 3), ("readers only", many, 0),
                              (f"beside {many} readers", many, 5)):
    stop, started = multiprocessing.Event(), multiprocessing.Semaphore(0)
    worst = [multiprocessing.Value("d", 0.0) for _ in range(readers)]
    clients = [multiprocessing.Process(target=read, args=(stop, started, w)) for w in worst]
    for c in clients:
        c.start()
    for _ in clients:
        assert started.acquire(timeout=30), "a reader got no answer"
    time.sleep(0.5 if plans else 4)
    for _ in range(plans):
        start = time.monotonic()
        ok(s.plan(day, 1000), 201)
        took = time.monotonic() - start
        day += 1
        print(f"{shape} plan {label}: {took:.2f}s", flush=True)
        if took > 1:
            late.append(("plan", round(took, 2)))
        time.sleep(0.5)
    stop.set()
    for c in clients:
        c.join()
    if readers:
        reads.append(max(w.value for w in worst))
        print(f"slowest read, {label}: {reads[-1]:.2f}s")
if reads[0] <= 1 < reads[1]:
    late.append(("read", round(reads[1], 2)))
print("LATE" if late else "ALL IN TIME", late)
sys.exit(bool(late))
