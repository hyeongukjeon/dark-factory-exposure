"""Times the import and the concurrent reads of the past that load4.py leaves behind: run it after
`load4.py churn`, against the same containers."""
import time, sys
from concurrent.futures import ThreadPoolExecutor
from model4 import URL, URL_B, S4, ok
a, b = S4(URL, timeout=120), S4(URL_B, timeout=120)
def t(label, fn):
    s = time.monotonic(); r = fn(); d = time.monotonic() - s
    print(f"{label}: {d:.2f}s status {r.status_code}", flush=True); return r
high = a.summary_of()["day"]
print("high", high, a.summary_of())
doc = t("export", lambda: a.req("GET", "/_test/export")).content
print(len(doc)/1e6, "MB")
for i in range(3):
    t("import", lambda: b.req("POST", "/_test/import", raw=doc))
# one uncached summary of a past day as known that day
for x in (high-3, high-20, high//2+1):
    t(f"one summary as_of={x} known={x}", lambda: a.get("/summary", as_of=x, known=x))
    t(f"one summary as_of={x} known={x+2}", lambda: a.get("/summary", as_of=x, known=x+2))
for n in (5, 10, 50):
    def one(i):
        x = 3 + i * 3 + n % 3
        s = time.monotonic(); r = a.get("/summary", as_of=x, known=x + 1); assert r.status_code == 200
        return time.monotonic() - s
    with ThreadPoolExecutor(n) as p:
        got = sorted(p.map(one, range(n)))
    print(f"{n} concurrent distinct (as_of, known) summaries: median {got[n//2]:.2f}s worst {got[-1]:.2f}s")

# The plan in flight beside everything else (not other days' plans): the realistic burst.
def burst(label, calls):
    def one(call):
        s = time.monotonic()
        r = call()
        return time.monotonic() - s, r.status_code
    with ThreadPoolExecutor(50) as p:
        got = list(p.map(one, calls))
    codes = {c: sum(1 for _, k in got if k == c) for _, c in got}
    print(f"{label}: worst {max(t for t, _ in got):.2f}s statuses {codes}", flush=True)


deps = [f"dep-{i:03}" for i in range(300)]
for n in range(3):
    day = a.summary_of()["day"] + 1
    k = f"plan-{day}-{time.time()}"
    burst("50 retries of one new plan", [lambda: a.plan(day, 1000, k=k)] * 50)
    burst("50 keys for one new day", [lambda: a.plan(day + 1, 1000)] * 50)
    d2 = day + 2
    burst("one new plan, 49 reads and writes", [lambda: a.plan(d2, 1000)] + [
        (lambda i=i: a.get("/summary")) if i % 3 == 0 else
        (lambda i=i: a.accept(deps[i], "ADV-0001", d2 + 3, d2)) if i % 3 == 1 else
        (lambda i=i: a.scan2(deps[i], [], d2 - 3)) for i in range(49)])
