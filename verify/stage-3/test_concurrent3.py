"""Plans worked out beside reads and other changes: one plan per day, retries, and a plan that
stays right for the state it was made from."""
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from model3 import OPS, S3, URL_B, fleet2, key, ok
from full_planner3 import make, ver

pytest.importorskip("httpx")


@pytest.fixture(scope="module")
def heavy():
    """A fleet large enough that a plan takes a noticeable part of a second."""
    s = S3(timeout=30)
    m = make("loose")
    ids = list(m.deps)
    s.reset(fleet2(ids=ids, windows=[list(range(7))]))
    for pk, rows in m.releases.items():
        for row in rows:
            ok(s.post("/releases", "feed-tok", {"ecosystem": pk[0], "package": pk[1], "day": 0,
                                                "version": row["version"],
                                                "requires": row["requires"]}), 201)
    for d in ids:
        ok(s.scan2(d, [(e, n, v) for (e, n), v in m.deps[d]["packages"].items()]), 200)
    for a, adv in m.advisories.items():
        ok(s.adv(a, *adv["package"], [(r["introduced"], r["fixed"]) for r in adv["ranges"]], 0,
                 adv["severity"], adv["likelihood"]), 201)
    return s, m


def timed(fn):
    start = time.monotonic()
    out = fn()
    return out, time.monotonic() - start


def test_reads_are_not_held_by_a_plan(heavy):
    s, m = heavy
    with ThreadPoolExecutor(8) as pool:
        planning = pool.submit(timed, lambda: s.plan(1, 36))
        time.sleep(0.05)
        reads = [pool.submit(timed, lambda: s.get("/summary")) for _ in range(5)]
        took = max(f.result()[1] for f in reads)
        resp, plan_time = planning.result()
    assert resp.status_code == 201, resp.text
    print(f"plan {plan_time:.2f}s, slowest read beside it {took:.2f}s")
    assert took < 0.5 and plan_time <= 1.0


def test_one_plan_a_day_under_a_burst(heavy):
    s, m = heavy
    k = key()
    with ThreadPoolExecutor(6) as pool:
        same = list(pool.map(lambda _: s.plan(2, 5, k), range(6)))
    assert {r.status_code for r in same} == {201} and len({r.content for r in same}) == 1
    with ThreadPoolExecutor(6) as pool:
        other = list(pool.map(lambda _: s.plan(3, 5), range(6)))
    assert sorted(r.status_code for r in other) == [201] + [409] * 5


def test_changes_beside_a_plan_are_kept_in_one_order(heavy):
    """Scans sent while a plan is worked out land wholly before or after it: a copy restored
    from the export has the same state, and the plan's retry answer is unchanged."""
    s, m = heavy
    ids = list(m.deps)
    k = key()
    with ThreadPoolExecutor(12) as pool:
        planning = pool.submit(s.plan, 4, 100, k)
        time.sleep(0.05)
        scans = [pool.submit(timed, lambda d=d: s.scan2(
            d, [(e, n, ver(3)) for (e, n) in m.deps[d]["packages"]], 4)) for d in ids[:10]]
        results = [f.result() for f in scans]
        plan = planning.result()
    assert plan.status_code == 201, plan.text
    assert all(r.status_code == 200 for r, _ in results), [r.text for r, _ in results][:2]
    print(f"slowest scan beside the plan {max(t for _, t in results):.2f}s")
    assert max(t for _, t in results) <= 1.0
    doc = s.req("GET", "/_test/export").content
    b = S3(URL_B, timeout=30)
    ok(b.req("POST", "/_test/import", raw=doc), 204)
    assert b.rows() == s.rows()
    assert ok(b.get("/summary"), 200) == ok(s.get("/summary"), 200)
    assert b.plan(4, 100, k).content == plan.content
