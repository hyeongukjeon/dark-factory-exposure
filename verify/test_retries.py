"""R26, R28, D1-D4: idempotency keys and concurrency."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from common import FEED, OPS, SCANNER, Model, Svc, fleet, key, ok


@pytest.fixture
def s():
    svc = Svc()
    svc.reset(fleet())
    yield svc
    svc.http.close()


def twice(first, again):
    assert (again.status_code, again.json()) == (first.status_code, first.json()), \
        f"first {first.status_code} {first.text} again {again.status_code} {again.text}"


def test_replay_of_every_post(s):
    ok(s.release("1.0.0"), 201)
    ok(s.release("1.1.0"), 201)
    calls = [lambda k: s.release("2.0.0", k=k), lambda k: s.advise(k=k),
             lambda k: s.flag(k=k), lambda k: s.scan("d1", 0, {"libz": "1.0.0"}, k=k),
             lambda k: s.change("d1", 0, criticality=4, k=k), lambda k: s.plan(0, 3, k=k),
             lambda k: s.rotate("new-feed", role="feed", k=k)]
    keys = [key() for _ in calls]
    firsts = [call(k) for call, k in zip(calls, keys)]
    for r in firsts:
        assert r.status_code in (200, 201), r.text
    before = (s.exposures(), ok(s.get("/summary"), 200))
    for call, k, first in zip(calls[3:], keys[3:], firsts[3:]):
        twice(first, call(k))
    # move time on: every retry is still recognised before stale_time
    ok(s.release("3.0.0", day=40, token="new-feed"), 201)
    for i, (call, k, first) in enumerate(zip(calls, keys, firsts)):
        if i < 3:                           # feed calls: retried with the caller's new token
            path, body = {0: ("/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
                          1: ("/advisories", {
                              "advisory_id": "A1", "package": "libz", "day": 0,
                              "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                              "severity": 50, "likelihood": 100}),
                          2: ("/advisories/A1/exploited", {"day": 0})}[i]
            twice(first, s.post(path, "new-feed", body, k))
            ok(s.post(path, FEED, body, k), 401)
        else:
            twice(first, call(k))
    assert ok(s.get("/summary"), 200)["day"] == 40
    assert len(s.exposures()) == len(before[0])


def test_scan_replay_does_not_reapply(s):
    ok(s.release("1.0.0"), 201)
    k = key()
    first = s.scan("d1", 0, {"libz": "1.0.0"}, k=k)
    ok(s.scan("d1", 0, {}), 200)
    twice(first, s.scan("d1", 0, {"libz": "1.0.0"}, k=k))
    assert ok(s.get("/deployments/d1"), 200)["deployment"]["packages"] == []


def test_state_refusals_are_remembered(s):
    k1, k2, k3, k4 = key(), key(), key(), key()
    a = s.scan("d1", 0, {"libz": "1.0.0"}, k=k1)
    ok(a, 409, "unknown_release")
    ok(s.release("1.0.0"), 201)
    twice(a, s.scan("d1", 0, {"libz": "1.0.0"}, k=k1))
    ok(s.release("9.0.0", day=5), 201)
    b = s.release("8.0.0", day=4, k=k2)
    ok(b, 409, "stale_time")
    twice(b, s.release("8.0.0", day=4, k=k2))
    c = s.rotate("feed-tok", day=5, role="feed", k=k3)
    ok(c, 409, "token_taken")
    twice(c, s.rotate("feed-tok", day=5, role="feed", k=k3))
    d = s.rotate("q", day=5, team_id="t9", k=k4)
    ok(d, 404)
    twice(d, s.rotate("q", day=5, team_id="t9", k=k4))


def test_key_reuse(s):
    k = key()
    ok(s.release("1.0.0", k=k), 201)
    ok(s.release("1.0.1", k=k), 409, "idempotency_key_reuse")
    ok(s.release("1.0.0", day=1, k=k), 409, "idempotency_key_reuse")
    ok(s.advise(k=k), 409, "idempotency_key_reuse")
    ok(s.release("1.0.0", k=k), 201)
    body = {"day": 0, "packages": []}
    k2 = key()
    ok(s.post("/deployments/d1/scans", SCANNER, body, k2), 200)
    ok(s.post("/deployments/d2/scans", SCANNER, body, k2), 409, "idempotency_key_reuse")
    # reuse is seen before stale_time and before state
    ok(s.release("5.0.0", day=20), 201)
    ok(s.release("1.0.0", day=2, k=k), 409, "idempotency_key_reuse")
    # body is checked before the key (spec section 4 order)
    ok(s.post("/releases", FEED, {"package": "libz", "version": "x", "day": 0}, k), 422)
    # permission and path come before the key
    ok(s.post("/releases", OPS, {"package": "libz", "version": "1.0.0", "day": 0}, k), 403)
    ok(s.post("/deployments/zz/scans", SCANNER, body, k2), 404)
    # keys are per caller
    ok(s.post("/plans", OPS, {"day": 20, "slots": 0}, k), 201)
    ok(s.post("/deployments/d3/scans", SCANNER, {"day": 20, "packages": []}, k), 200)


def test_same_json_in_other_order_is_the_same_body(s):
    k = key()
    first = s.post("/releases", FEED, raw=b'{"package":"libz","version":"1.0.0","day":0}', k=k)
    ok(first, 201)
    twice(first, s.post("/releases", FEED,
                        raw=b'{ "day": 0,\n "version": "1.0.0", "package": "libz" }', k=k))


def test_early_refusals_do_not_record_the_key(s):
    k = key()
    ok(s.post("/releases", FEED, {"package": "libz", "version": "x", "day": 0}, k), 422)
    ok(s.release("1.0.0", k=k), 201)
    k2 = key()
    ok(s.flag("late", k=k2), 404)
    ok(s.advise("late"), 201)
    ok(s.flag("late", k=k2), 200)


def together(fn, n=50):
    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(fn, range(n)))


def test_concurrent_same_key(s):
    ok(s.release("1.0.0"), 201)
    ok(s.release("1.1.0"), 201)
    ok(s.advise(), 201)
    ok(s.scan("d1", 0, {"libz": "1.0.0"}), 200)
    for call in (lambda k: s.release("2.0.0", k=k), lambda k: s.plan(0, 2, k=k),
                 lambda k: s.advise("A9", k=k), lambda k: s.rotate("zzz", team_id="t2", k=k),
                 lambda k: s.scan("d2", 0, {"libz": "1.0.0"}, k=k)):
        k = key()
        out = together(lambda _: call(k))
        assert len({(r.status_code, r.text) for r in out}) == 1, {(r.status_code, r.text)
                                                                 for r in out}
        assert out[0].status_code in (200, 201), out[0].text


@pytest.mark.parametrize("call,good,code", [
    (lambda s, i: s.release("7.0.0"), 201, "already_released"),
    (lambda s, i: s.advise("A7"), 201, "already_exists"),
    (lambda s, i: s.plan(0, 1), 201, "already_planned"),
    (lambda s, i: s.flag("F"), 200, "already_exploited"),
    (lambda s, i: s.rotate("same", role="feed" if i % 2 else "scanner"), 200, "token_taken")])
def test_concurrent_distinct_keys(s, call, good, code):
    ok(s.advise("F"), 201)
    out = together(lambda i: call(s, i))
    wins = [r for r in out if r.status_code == good]
    assert len(wins) == 1, [r.status_code for r in out]
    for r in out:
        if r is not wins[0]:
            ok(r, 409, code)


def test_concurrent_days_are_monotonic(s):
    """Racing days: what is accepted must be consistent with some serial order."""
    out = together(lambda i: (i, s.release(f"1.0.{i}", day=i)))
    top = max(i for i, r in out if r.status_code == 201)
    assert ok(s.get("/summary"), 200)["day"] == top == 49
    for i, r in out:
        if r.status_code != 201:
            ok(r, 409, "stale_time")


def test_concurrent_mixed_keeps_exposures_right(s):
    body = fleet(ids=[f"d{i}" for i in range(20)])
    s.reset(body)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        ok(s.release(v), 201)
    model = Model(body)

    def job(i):
        if i < 20:
            return s.scan(f"d{i}", 0, {"libz": "1.0.0" if i % 2 else "1.1.0"})
        if i < 40:
            return s.advise(f"A{i}", ranges=[{"introduced": None,
                                              "fixed": "1.1.0" if i % 3 else "1.2.0"}])
        return s.get("/exposures" if i % 2 else "/summary")

    for r in together(job, 50):
        assert r.status_code in (200, 201), r.text
    model.releases["libz"] = {"1.0.0", "1.1.0", "1.2.0"}
    for i in range(20):
        model.deps[f"d{i}"]["packages"] = {"libz": "1.0.0" if i % 2 else "1.1.0"}
    for i in range(20, 40):
        model.advisories[f"A{i}"] = {"package": "libz", "severity": 50, "exploited_day": None,
                                     "ranges": [{"introduced": None,
                                                 "fixed": "1.1.0" if i % 3 else "1.2.0"}]}
    model.settle(0)
    assert s.exposures() == model.rows()
    assert ok(s.get("/summary"), 200) == model.summary()
