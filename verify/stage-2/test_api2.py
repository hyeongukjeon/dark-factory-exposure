"""Stage 2: ecosystem fields, the ecosystem filter, yanks, freezes, check order, retries."""
import pytest

from model2 import FEED, OPS, SCANNER, S2, fleet2, key, ok


@pytest.fixture
def s():
    svc = S2()
    svc.reset(fleet2())
    return svc


def seed(s):
    for eco in ("plain", "wren", "heron", "crane"):
        for v in ("1.0.0", "2.0.0", "3.0.0"):
            ok(s.rel(eco, "libz", v), 201)


def test_default_ecosystem_is_plain_and_every_record_carries_it(s):
    assert ok(s.rel(None, "libz", "1.0.0"), 201) == {
        "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}
    ok(s.rel("plain", "libz", "1.0.0"), 409, "already_released")
    ok(s.rel("heron", "libz", "1.0"), 201)
    ok(s.rel("crane", "libz", "1.0"), 201)
    ok(s.rel("plain", "libz", "2.0.0"), 201)
    a = ok(s.adv("A1", None, "libz", [(None, "2.0.0")], severity=95), 201)["advisory"]
    want = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95,
            "likelihood": 100, "published_day": 0, "exploited_day": None}
    assert a == want
    assert ok(s.get("/advisories/A1"), 200) == {"advisory": want}
    assert ok(s.flag("A1"), 200) == {"advisory": {**want, "exploited_day": 0}}
    dep = ok(s.scan2("d1", [(None, "libz", "1.0.0"), ("heron", "libz", "1.0"),
                            ("crane", "libz", "1.0")]), 200)["deployment"]
    assert dep["packages"] == [{"ecosystem": "crane", "package": "libz", "version": "1.0"},
                               {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                               {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert ok(s.get("/exposures"), 200)["exposures"] == [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
         "version": "1.0.0", "opened_day": 0, "fix_by": 7, "exploited": True, "overdue": False}]
    assert ok(s.plan(0, 5), 201) == {"plan": {"day": 0, "slots": 5, "upgrades": [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}]}}


def test_listed_twice(s):
    seed(s)
    ok(s.scan2("d1", [(None, "libz", "1.0.0"), ("plain", "libz", "2.0.0")]), 422)
    ok(s.scan2("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0+a")]), 422)
    ok(s.scan2("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")]), 200)


def test_scan_needs_release_in_that_ecosystem(s):
    ok(s.rel("wren", "libz", "1.0.0"), 201)
    ok(s.scan2("d1", [("crane", "libz", "1.0.0")]), 409, "unknown_release")
    ok(s.scan2("d1", [(None, "libz", "1.0.0")]), 409, "unknown_release")
    ok(s.scan2("d1", [("wren", "libz", "1.0.0+zz")]), 200)


def test_advisory_of_one_ecosystem_does_not_expose_another(s):
    seed(s)
    ok(s.adv("A1", "wren", "libz", [(None, None)]), 201)
    ok(s.scan2("d1", [("crane", "libz", "1.0.0"), (None, "libz", "1.0.0")]), 200)
    assert ok(s.get("/exposures"), 200)["exposures"] == []


@pytest.mark.parametrize("bad", ["Plain", "", "npm", None, 5, ["wren"], {}])
def test_bad_ecosystem_in_bodies(s, bad):
    seed(s)
    for path, body in (
            ("/releases", {"package": "libz", "version": "9.0.0", "day": 0}),
            ("/advisories", {"advisory_id": "B1", "package": "libz", "day": 0, "severity": 1,
                             "likelihood": 1, "ranges": [{"introduced": None, "fixed": None}]}),
            ("/yanks", {"package": "libz", "version": "1.0.0", "day": 0})):
        ok(s.post(path, FEED, {**body, "ecosystem": bad}), 422)
    ok(s.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
        {"ecosystem": bad, "package": "libz", "version": "1.0.0"}]}), 422)


def test_ecosystem_filter(s):
    seed(s)
    for n, eco in enumerate(("plain", "wren", "heron")):
        ok(s.adv(f"A{n}", eco, "libz", [(None, "3.0.0")]), 201)
    for d in ("d1", "d2", "d3"):
        ok(s.scan2(d, [(e, "libz", "1.0.0") for e in ("plain", "wren", "heron", "crane")]), 200)
    all_ = ok(s.get("/exposures"), 200)["exposures"]
    assert len(all_) == 9
    for eco in ("plain", "wren", "heron", "crane"):
        got = ok(s.get("/exposures", ecosystem=eco), 200)
        assert got == {"exposures": [e for e in all_ if e["ecosystem"] == eco], "has_more": False}
    got = ok(s.get("/exposures", ecosystem="wren", limit=2), 200)
    assert got["has_more"] and [e["deployment_id"] for e in got["exposures"]] == ["d1", "d2"]
    got = ok(s.get("/exposures", ecosystem="wren", limit=2, after="d2/A1"), 200)
    assert not got["has_more"] and [e["deployment_id"] for e in got["exposures"]] == ["d3"]
    got = ok(s.get("/exposures", ecosystem="wren", limit=1, after="d1/A0"), 200)
    assert got["exposures"][0]["deployment_id"] == "d1" and got["has_more"]
    got = ok(s.get("/exposures", ecosystem="heron", deployment_id="d2"), 200)["exposures"]
    assert [(e["deployment_id"], e["ecosystem"]) for e in got] == [("d2", "heron")]
    got = ok(s.get("/exposures", "team-1", ecosystem="heron"), 200)["exposures"]
    assert {e["deployment_id"] for e in got} == {"d1", "d3"}
    for bad in ("", "Heron", "npm", "plain ", "plain,wren"):
        ok(s.get("/exposures", ecosystem=bad), 422)
    ok(s.req("GET", "/exposures", params={"ecosystem": "x"}), 401)


def test_yank_errors(s):
    ok(s.yank("heron", "nothing", "1.0"), 409, "unknown_release")
    ok(s.rel("heron", "libz", "2.0"), 201)
    ok(s.yank("heron", "libz", "2.1"), 409, "unknown_release")
    ok(s.yank("plain", "libz", "2.0.0"), 409, "unknown_release")
    ok(s.yank(None, "libz", "2.0"), 422)                      # not a plain version
    ok(s.yank("heron", "libz", "2.0.0", day=9), 200)
    ok(s.yank("heron", "libz", "2.0", day=9), 409, "already_yanked")
    ok(s.yank("heron", "libz", "2.0", day=8), 409, "stale_time")
    ok(s.rel("heron", "other", "1", day=9), 201)
    base = {"ecosystem": "heron", "package": "other", "version": "1", "day": 9}
    for bad in ({**base, "extra": 1}, {k: v for k, v in base.items() if k != "package"},
                {k: v for k, v in base.items() if k != "version"},
                {k: v for k, v in base.items() if k != "day"}, {**base, "day": -1},
                {**base, "day": 9.0}, {**base, "day": True}, {**base, "version": 1},
                {**base, "package": "Bad Name"}, [], "x"):
        ok(s.post("/yanks", FEED, bad), 422)
    ok(s.req("POST", "/yanks", FEED, raw="{", k=key()), 422)
    ok(s.req("POST", "/yanks", FEED, base), 422)              # no Idempotency-Key
    ok(s.req("POST", "/yanks", FEED, base, k="x" * 201), 422)
    for token in (SCANNER, OPS, "team-1"):
        ok(s.req("POST", "/yanks", token, {"nonsense": 1}, k=key()), 403)
    ok(s.req("POST", "/yanks", None, {"nonsense": 1}, k=key()), 401)
    ok(s.req("POST", "/yanks", "wrong", base, k=key()), 401)
    ok(s.req("POST", "/yanks", FEED, base, k=key()), 200)


def test_yank_raises_the_day_and_a_scan_may_report_yanked(s):
    ok(s.rel("plain", "libz", "1.0.0"), 201)
    ok(s.yank(None, "libz", "1.0.0", day=20), 200)
    assert ok(s.get("/summary"), 200)["day"] == 20
    ok(s.rel("plain", "libz", "2.0.0", day=19), 409, "stale_time")
    ok(s.scan2("d1", [(None, "libz", "1.0.0")], day=20), 200)


def test_yanked_release_is_never_planned(s):
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        ok(s.rel("wren", "libz", v), 201)
    ok(s.adv("A1", "wren", "libz", [(None, "2.0.0")]), 201)
    ok(s.scan2("d3", [("wren", "libz", "1.0.0")]), 200)
    ok(s.yank("wren", "libz", "2.0.0+build"), 200)
    got = ok(s.plan(0, 3), 201)["plan"]["upgrades"]
    assert [u["version"] for u in got] == ["3.0.0"]
    ok(s.yank("wren", "libz", "3.0.0", day=1), 200)
    assert ok(s.plan(1, 3), 201)["plan"]["upgrades"] == []


def test_freeze_success_and_errors(s):
    want = {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    assert ok(s.freeze("d1", 12, 15, 10, token="team-1"), 201) == want
    assert ok(s.freeze("d1", 12, 15, 10), 201) == want          # the same freeze again
    assert ok(s.get("/summary"), 200)["day"] == 10
    ok(s.freeze("d2", 10, 10, 10, token="team-2"), 201)
    ok(s.freeze("d1", 9, 15, 10), 422)
    ok(s.freeze("d1", 12, 11, 10), 422)
    ok(s.freeze("d1", 12, 15, 9), 409, "stale_time")
    ok(s.freeze("d2", 12, 15, 10, token="team-1"), 404, "not_found")
    ok(s.freeze("nope", 12, 15, 10, token="team-1"), 404, "not_found")
    ok(s.freeze("nope", 12, 15, 10), 404, "not_found")
    ok(s.freeze("nope", 12, 15, 9), 409, "stale_time")          # D7: stale before state
    ok(s.freeze("nope", 9, 8, 10), 422)                         # body before state
    base = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    for bad in ({**base, "from": "12"}, {**base, "until": 15.0}, {**base, "day": True},
                {**base, "from": -1}, {**base, "x": 1}, {**base, "deployment_id": 1},
                {**base, "deployment_id": "a/b"}, {k: v for k, v in base.items() if k != "until"},
                [], None):
        ok(s.req("POST", "/freezes", OPS, bad, k=key(), raw=None if bad is not None else "null"), 422)
    ok(s.req("POST", "/freezes", OPS, base), 422)
    ok(s.req("POST", "/freezes", FEED, {}, k=key()), 403)
    ok(s.req("POST", "/freezes", SCANNER, {}, k=key()), 403)
    ok(s.req("POST", "/freezes", None, base, k=key()), 401)
    ok(s.freeze("d1", 10 ** 30, 10 ** 31, 10), 201)             # no upper limit is stated


def test_freeze_days_inclusive_whatever_the_windows(s):
    ok(s.rel(None, "libz", "1.0.0"), 201)
    ok(s.rel(None, "libz", "2.0.0"), 201)
    ok(s.adv("A1", None, "libz", [(None, "2.0.0")]), 201)
    for d in ("d3", "d4"):
        ok(s.scan2(d, [(None, "libz", "1.0.0")]), 200)
    ok(s.freeze("d3", 2, 3), 201)
    ok(s.freeze("d3", 5, 5), 201)
    got = {day: [u["deployment_id"] for u in ok(s.plan(day, 9), 201)["plan"]["upgrades"]]
           for day in range(1, 7)}
    assert got == {1: ["d3", "d4"], 2: ["d4"], 3: ["d4"],
                   4: ["d3", "d4"], 5: ["d4"], 6: ["d3", "d4"]}, got


def test_retries_of_yanks_and_freezes(s):
    ok(s.rel("heron", "libz", "2.0"), 201)
    k = key()
    body = {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 3}
    first = s.post("/yanks", FEED, body, k)
    assert first.status_code == 200
    k2 = key()
    refused = s.post("/yanks", FEED, body, k2)
    assert refused.status_code == 409
    f = key()
    frozen = s.freeze("d1", 5, 6, 4, k=f)
    assert frozen.status_code == 201
    ok(s.rel(None, "later", "1.0.0", day=30), 201)              # day moves on
    for r, again in ((first, s.post("/yanks", FEED, body, k)),
                     (refused, s.post("/yanks", FEED, body, k2)),
                     (frozen, s.freeze("d1", 5, 6, 4, k=f))):
        assert (again.status_code, again.json()) == (r.status_code, r.json())
    ok(s.post("/yanks", FEED, {**body, "version": "2.0"}, k), 409, "idempotency_key_reuse")
    ok(s.post("/releases", FEED, {"package": "x", "version": "1.0.0", "day": 30}, k), 409,
       "idempotency_key_reuse")
    ok(s.freeze("d1", 5, 7, 4, k=f), 409, "idempotency_key_reuse")
    ok(s.freeze("d1", 5, 6, 4, k=f, token="team-1"), 409, "stale_time")   # keys are per caller
    assert ok(s.get("/summary"), 200)["day"] == 30


def test_omitted_and_plain_are_different_bodies(s):
    k = key()
    ok(s.rel(None, "libz", "1.0.0", k=k), 201)
    ok(s.rel("plain", "libz", "1.0.0", k=k), 409, "idempotency_key_reuse")


def test_same_keys_race(s):
    """50 identical yanks/freezes at once make one change."""
    from concurrent.futures import ThreadPoolExecutor
    ok(s.rel("crane", "libz", "1"), 201)
    for call in (lambda: s.yank("crane", "libz", "1", k="same-y"),
                 lambda: s.freeze("d1", 1, 2, k="same-f")):
        with ThreadPoolExecutor(50) as pool:
            got = list(pool.map(lambda _: call(), range(100)))
        assert len({(r.status_code, r.content) for r in got}) == 1
        assert got[0].status_code in (200, 201)
    with ThreadPoolExecutor(50) as pool:          # four texts of one version
        got = [r.status_code for r in pool.map(lambda v: s.rel("crane", "p", v),
                                               ["1", "01", "1-0", "0:1"] * 25)]
    assert got.count(201) == 1 and got.count(409) == 99, got


@pytest.mark.parametrize("path", ["/dashboard"])
def test_dashboard_needs_no_token(s, path):
    r = s.req("GET", path)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
