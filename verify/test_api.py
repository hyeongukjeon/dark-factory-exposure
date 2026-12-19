"""R4-R21, R24, R25, D4-D6: the API as the specification states it."""
import json

import pytest

from common import FEED, OPS, SCANNER, Svc, fleet, key, ok

A = {"advisory_id": "A1", "package": "libz",
     "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
     "severity": 50, "likelihood": 100, "day": 0}


@pytest.fixture
def s():
    svc = Svc()
    svc.reset(fleet())
    yield svc
    svc.http.close()


def seeded(s):
    for v in ("1.0.0", "1.1.0", "1.9.0", "1.10.0"):
        ok(s.release(v), 201)
    ok(s.advise(), 201)
    ok(s.scan("d1", 0, {"libz": "1.0.0"}), 200)
    return s


def test_health(s):
    ok(s.req("GET", "/health"), 200)


# --- R7, R10: tokens and permissions ------------------------------------------------------

POSTS = {"/releases": "feed", "/advisories": "feed", "/advisories/nope/exploited": "feed",
         "/deployments/d1/scans": "scanner", "/deployments/d1/changes": "ops",
         "/tokens": "ops", "/plans": "ops"}
TOK = {"feed": FEED, "scanner": SCANNER, "ops": OPS, "team": "team-1"}


@pytest.mark.parametrize("path,who", POSTS.items())
def test_auth_and_permission_on_posts(s, path, who):
    ok(s.req("POST", path, raw=b"junk"), 401)
    ok(s.req("POST", path, "nobody", raw=b"junk"), 401)
    ok(s.req("POST", path, headers={"Authorization": FEED}, raw=b"junk"), 401)
    for other, tok in TOK.items():
        if other != who:
            ok(s.req("POST", path, tok, raw=b"junk"), 403)


@pytest.mark.parametrize("path,allowed", [
    ("/deployments/d1", {"team", "ops"}), ("/exposures", {"team", "ops"}),
    ("/summary", {"ops"}), ("/advisories/A1", {"ops"})])
def test_auth_and_permission_on_gets(s, path, allowed):
    seeded(s)
    ok(s.req("GET", path), 401)
    ok(s.req("GET", path, "nobody"), 401)
    for who, tok in TOK.items():
        ok(s.get(path, tok), 200 if who in allowed else 403)


def test_other_team_gets_404(s):
    seeded(s)
    ok(s.get("/deployments/d1", "team-2"), 404)
    ok(s.get("/deployments/zz", "team-1"), 404)
    ok(s.get("/exposures", "team-2", deployment_id="d1"), 404)
    ok(s.get("/exposures", "team-1", deployment_id="zz"), 404)
    ok(s.get("/exposures", OPS, deployment_id="zz"), 404)
    assert ok(s.get("/exposures", "team-2"), 200) == {"exposures": [], "has_more": False}
    assert len(ok(s.get("/exposures", "team-1"), 200)["exposures"]) == 1


# --- R8: check order ----------------------------------------------------------------------

def test_order_path_before_body(s):
    ok(s.req("POST", "/deployments/zz/scans", SCANNER, raw=b"junk"), 404)
    ok(s.req("POST", "/deployments/zz/changes", OPS, raw=b"junk"), 404)
    ok(s.req("POST", "/advisories/zz/exploited", FEED, raw=b"junk"), 404)


def test_order_body_before_stale(s):
    ok(s.release("1.0.0", day=9), 201)
    ok(s.post("/releases", FEED, {"package": "libz", "version": "x", "day": 0}), 422)
    ok(s.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}), 409,
       "stale_time")


def test_order_stale_before_state(s):
    seeded(s)
    ok(s.release("2.0.0", day=9), 201)
    ok(s.release("1.0.0", day=8), 409, "stale_time")
    ok(s.advise(day=8), 409, "stale_time")
    ok(s.flag(day=8), 409, "stale_time")
    ok(s.scan("d1", 8, {"libz": "7.7.7"}), 409, "stale_time")
    ok(s.rotate("team-1", day=8, team_id="t9"), 409, "stale_time")
    ok(s.plan(day=9), 201)
    ok(s.plan(day=8), 409, "stale_time")


# --- R4: days -----------------------------------------------------------------------------

def test_day_rises_only_with_success(s):
    seeded(s)
    ok(s.release("1.0.0", day=50), 409, "already_released")
    ok(s.advise(day=50), 409, "already_exists")
    ok(s.scan("d1", 50, {"libz": "9.9.9"}), 409, "unknown_release")
    ok(s.rotate("feed-tok", day=50, role="feed"), 409, "token_taken")
    ok(s.rotate("x", day=50, team_id="t9"), 404)
    ok(s.plan(day=50, slots=1001), 422)
    assert ok(s.get("/summary"), 200)["day"] == 0
    ok(s.release("3.0.0", day=5), 201)
    assert ok(s.get("/summary"), 200)["day"] == 5
    ok(s.release("3.0.1", day=5), 201)
    ok(s.release("3.0.2", day=4), 409, "stale_time")
    assert ok(s.get("/summary"), 200)["day"] == 5


def test_huge_day_is_exact(s):
    seeded(s)
    day = 10 ** 20 + 1
    assert ok(s.release("4.0.0", day=day), 201)["release"]["day"] == day
    assert ok(s.get("/summary"), 200)["day"] == day
    assert ok(s.get("/exposures"), 200)["exposures"][0]["overdue"] is True


# --- R5, R7: bodies -----------------------------------------------------------------------

BAD_VERSIONS = ["1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.01", "v1.0.0", "1.0.0-rc1", " 1.0.0",
                "1.0.0 ", "1.0.0\n", "-1.0.0", "1.0.1234567890", "", "１.0.0", "١.0.0",
                "1..0", "+1.0.0", "1_0.0.0", 100, None, True, ["1.0.0"]]
BAD_NAMES = ["", "-a", "A", "a_b", "a.b", "a" * 65, "libz\n", " a", "é", 5, None]
BAD_IDS = ["", "a" * 65, "a b", "a/b", "a\n", "é", 7, None]
BAD_DAYS = [-1, 1.5, 1.0, "1", True, None, [1], {}]


def bad(s, path, token, body):
    r = s.post(path, token, body)
    ok(r, 422)


@pytest.mark.parametrize("v", BAD_VERSIONS)
def test_bad_versions(s, v):
    bad(s, "/releases", FEED, {"package": "libz", "version": v, "day": 0})


@pytest.mark.parametrize("v", ["0.0.0", "999999999.999999999.999999999", "10.20.30"])
def test_good_versions(s, v):
    ok(s.release(v), 201)


@pytest.mark.parametrize("n", BAD_NAMES)
def test_bad_names(s, n):
    bad(s, "/releases", FEED, {"package": n, "version": "1.0.0", "day": 0})
    bad(s, "/advisories", FEED, {**A, "package": n})


@pytest.mark.parametrize("n", ["a", "0", "a-", "a" * 64])
def test_good_names(s, n):
    ok(s.release("1.0.0", package=n), 201)


@pytest.mark.parametrize("i", BAD_IDS)
def test_bad_ids(s, i):
    bad(s, "/advisories", FEED, {**A, "advisory_id": i})


@pytest.mark.parametrize("i", ["A", "_.:-", "a" * 64, "GHSA:2026.1_x-y"])
def test_good_ids(s, i):
    ok(s.advise(i), 201)
    assert ok(s.get(f"/advisories/{i}"), 200)["advisory"]["advisory_id"] == i
    ok(s.flag(i), 200)


@pytest.mark.parametrize("d", BAD_DAYS)
def test_bad_days(s, d):
    bad(s, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": d})
    bad(s, "/plans", OPS, {"day": d, "slots": 1})


@pytest.mark.parametrize("raw", [b"", b"junk", b"[]", b"null", b"1", b'"x"', b"{",
                                 b'{"day":NaN,"slots":1}', b'{"day":0,"slots":Infinity}',
                                 b'{"day":0,"slots":1}x', b"\xff\xfe", b"[" * 200000,
                                 b'{"a":' * 50000, b'{"day":1e400,"slots":1}',
                                 b'{"day":0,"slots":' + b"9" * 10000 + b"}"])
def test_malformed_bodies(s, raw):
    ok(s.post("/plans", OPS, raw=raw), 422)
    ok(s.req("GET", "/health"), 200)


RANGE = {"introduced": None, "fixed": None}


@pytest.mark.parametrize("change", [
    {"ranges": []}, {"ranges": [RANGE] * 11}, {"ranges": {}}, {"ranges": [{}]},
    {"ranges": [{"introduced": None}]}, {"ranges": [{"fixed": None}]},
    {"ranges": [{**RANGE, "x": 1}]}, {"ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
    {"ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]}, {"ranges": [None]},
    {"ranges": [{"introduced": "x", "fixed": None}]},
    {"severity": -1}, {"severity": 101}, {"severity": 5.5}, {"severity": True},
    {"severity": "5"}, {"likelihood": -1}, {"likelihood": 1001}, {"likelihood": False},
    {"extra": 1}, {"published_day": 0}])
def test_bad_advisory(s, change):
    bad(s, "/advisories", FEED, {**A, **change})


@pytest.mark.parametrize("field", list(A))
def test_missing_advisory_field(s, field):
    bad(s, "/advisories", FEED, {k: v for k, v in A.items() if k != field})


def test_advisory_limits_accepted(s):
    ok(s.advise("B1", ranges=[{"introduced": "1.9.0", "fixed": "1.10.0"}] * 10,
                severity=0, likelihood=0), 201)
    ok(s.advise("B2", ranges=[RANGE], severity=100, likelihood=1000), 201)


@pytest.mark.parametrize("body", [
    {"day": 0}, {"day": 0, "packages": None}, {"day": 0, "packages": {}},
    {"day": 0, "packages": [1]}, {"day": 0, "packages": [{"package": "libz"}]},
    {"day": 0, "packages": [{"version": "1.0.0"}]},
    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
    {"day": 0, "packages": [], "x": 1},
    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}] * 2},
    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                            {"package": "libz", "version": "1.1.0"}]},
    {"packages": []}])
def test_bad_scans(s, body):
    seeded(s)
    bad(s, "/deployments/d1/scans", SCANNER, body)
    assert ok(s.get("/deployments/d1"), 200)["deployment"]["packages"] == [
        {"package": "libz", "version": "1.0.0"}]


@pytest.mark.parametrize("body", [
    {"day": 0}, {"day": 0, "criticality": None}, {"day": 0, "windows": None},
    {"day": 0, "criticality": 0}, {"day": 0, "criticality": 6}, {"day": 0, "criticality": 2.0},
    {"day": 0, "windows": []}, {"day": 0, "windows": [0, 0]}, {"day": 0, "windows": [7]},
    {"day": 0, "windows": [-1]}, {"day": 0, "windows": [True]}, {"day": 0, "windows": 1},
    {"day": 0, "criticality": 2, "team_id": "t2"}, {"criticality": 2},
    {"day": 0, "criticality": 2, "windows": None}])
def test_bad_changes(s, body):
    bad(s, "/deployments/d1/changes", OPS, body)


@pytest.mark.parametrize("body", [
    {"day": 0, "token": "n"}, {"day": 0, "token": "n", "role": "ops"},
    {"day": 0, "token": "n", "role": "team"}, {"day": 0, "token": "n", "role": None},
    {"day": 0, "token": "n", "role": "feed", "team_id": "t1"},
    {"day": 0, "token": "", "role": "feed"}, {"day": 0, "token": 5, "role": "feed"},
    {"day": 0, "role": "feed"}, {"token": "n", "role": "feed"},
    {"day": 0, "token": "n", "role": "feed", "x": 1}])
def test_bad_token_requests(s, body):
    bad(s, "/tokens", OPS, body)
    ok(s.release("1.0.0"), 201)


@pytest.mark.parametrize("slots", [-1, 1001, 1.0, "1", True, None])
def test_bad_slots(s, slots):
    bad(s, "/plans", OPS, {"day": 0, "slots": slots})


@pytest.mark.parametrize("k", [None, "", "x" * 201])
@pytest.mark.parametrize("path,who", POSTS.items())
def test_idempotency_key_required(s, k, path, who):
    ok(s.advise("nope"), 201)
    body = {"/releases": {"package": "libz", "version": "1.0.0", "day": 0},
            "/advisories": {**A, "advisory_id": "Z"},
            "/advisories/nope/exploited": {"day": 0},
            "/deployments/d1/scans": {"day": 0, "packages": []},
            "/deployments/d1/changes": {"day": 0, "criticality": 1},
            "/tokens": {"day": 0, "role": "feed", "token": "n"},
            "/plans": {"day": 0, "slots": 0}}[path]
    ok(s.req("POST", path, TOK[who], body, k), 422)
    ok(s.req("POST", path, TOK[who], body, "x" * 200), 201 if path in (
        "/releases", "/advisories", "/plans") else 200)


# --- R9: reset ----------------------------------------------------------------------------

def mutations():
    def m(fn):
        body = json.loads(json.dumps(fleet()))
        fn(body)
        return body
    dep, team = "deployments", "teams"
    return [
        m(lambda b: b.pop("ops_token")), m(lambda b: b.pop(dep)), m(lambda b: b.update(x=1)),
        m(lambda b: b[team][0].update(x=1)), m(lambda b: b[dep][0].update(x=1)),
        m(lambda b: b[team][0].update(token="")), m(lambda b: b[team][0].update(team_id="")),
        m(lambda b: b[team][1].update(team_id="t1")),
        m(lambda b: b[team][1].update(token="team-1")),
        m(lambda b: b.update(feed_token="scan-tok")), m(lambda b: b.update(ops_token="team-1")),
        m(lambda b: b[dep][1].update(deployment_id="d1")),
        m(lambda b: b[dep][0].update(team_id="t9")),
        m(lambda b: b[dep][0].update(deployment_id="a b")),
        m(lambda b: b[dep][0].update(criticality=0)),
        m(lambda b: b[dep][0].update(criticality=6)),
        m(lambda b: b[dep][0].update(criticality=True)),
        m(lambda b: b[dep][0].update(criticality=1.0)),
        m(lambda b: b[dep][0].update(windows=[])),
        m(lambda b: b[dep][0].update(windows=[1, 1])),
        m(lambda b: b[dep][0].update(windows=[7])),
        m(lambda b: b[dep][0].pop("windows")),
        m(lambda b: b.update(teams={})), [], None, "x"]


@pytest.mark.parametrize("body", mutations())
def test_bad_reset_changes_nothing(s, body):
    seeded(s)
    before = (s.exposures(), ok(s.get("/summary"), 200))
    ok(s.req("POST", "/_test/reset", raw=json.dumps(body).encode()), 422)
    assert (s.exposures(), ok(s.get("/summary"), 200)) == before


def test_reset_replaces_everything(s):
    seeded(s)
    k = key()
    ok(s.release("5.0.0", day=30, k=k), 201)
    ok(s.plan(day=30), 201)
    ok(s.rotate("feed-2", day=30, role="feed"), 200)
    s.reset(fleet())
    assert ok(s.get("/summary"), 200) == {"day": 0, "open_exposures": 0, "overdue": 0,
                                          "exploited_open": 0, "risk": 0}
    ok(s.get("/advisories/A1"), 404)
    d = ok(s.get("/deployments/d1"), 200)["deployment"]
    assert d["packages"] == [] and d["last_scan_day"] is None
    ok(s.release("5.0.0", k=k), 201)           # the key and the release are gone
    ok(s.plan(day=0), 201)
    ok(s.rotate("feed-2", role="feed"), 200)   # token history is gone


def test_empty_fleet(s):
    s.reset({**fleet(), "teams": [], "deployments": []})
    assert ok(s.get("/exposures"), 200) == {"exposures": [], "has_more": False}


# --- R11: tokens --------------------------------------------------------------------------

def test_rotation(s):
    r = ok(s.rotate("feed-2", day=3, role="feed"), 200)
    assert r == {"token": {"role": "feed", "day": 3}} or r["token"].get("day") == 3
    assert "feed-2" not in json.dumps(r)
    ok(s.release("1.0.0", day=3), 401)
    ok(s.release("1.0.0", day=3, token="feed-2"), 201)
    for used in ("feed-tok", "feed-2", "scan-tok", "ops-tok", "team-1"):
        ok(s.rotate(used, day=3, role="scanner"), 409, "token_taken")
    assert ok(s.rotate("tm", day=3, team_id="t1"), 200)["token"]["team_id"] == "t1"
    ok(s.get("/deployments/d1", "team-1"), 401)
    ok(s.get("/deployments/d1", "tm"), 200)
    ok(s.rotate("zz", day=3, team_id="t9"), 404)
    ok(s.rotate("sc", day=3, role="scanner"), 200)
    ok(s.scan("d1", 3, {}), 401)
    ok(s.scan("d1", 3, {}, token="sc"), 200)


# --- R12-R19 ------------------------------------------------------------------------------

def test_release_and_advisory_shapes(s):
    assert ok(s.release("1.0.0", day=2), 201) == {
        "release": {"package": "libz", "version": "1.0.0", "day": 2}}
    ok(s.release("1.0.0", day=2), 409, "already_released")
    got = ok(s.advise("A1", day=2, package="ghost"), 201)["advisory"]
    want = {"advisory_id": "A1", "package": "ghost", "published_day": 2, "exploited_day": None,
            "ranges": A["ranges"], "severity": 50, "likelihood": 100}
    assert {k: got[k] for k in want} == want
    ok(s.advise("A1", day=2), 409, "already_exists")
    flagged = ok(s.flag("A1", day=4), 200)["advisory"]
    assert flagged["exploited_day"] == 4 and flagged["published_day"] == 2
    ok(s.flag("A1", day=4), 409, "already_exploited")
    assert ok(s.get("/advisories/A1"), 200)["advisory"]["exploited_day"] == 4
    ok(s.get("/advisories/zz"), 404)


def test_scan_record(s):
    for p in ("zlib", "a1", "a-b", "a0"):
        ok(s.release("1.0.0", package=p), 201)
    got = ok(s.scan("d1", 3, {p: "1.0.0" for p in ("zlib", "a1", "a-b", "a0")}), 200)
    dep = got["deployment"]
    assert [p["package"] for p in dep["packages"]] == ["a-b", "a0", "a1", "zlib"]
    assert dep["last_scan_day"] == 3 and dep["windows"] == [0] and dep["team_id"] == "t1"
    assert ok(s.get("/deployments/d1"), 200) == got
    assert ok(s.scan("d1", 4, {}), 200)["deployment"]["packages"] == []
    ok(s.scan("d1", 4, {"ghost": "1.0.0"}), 409, "unknown_release")


@pytest.mark.parametrize("sev,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                                      (39, 180), (0, 180)])
def test_fix_by_and_overdue(s, sev, days):
    ok(s.release("1.0.0"), 201)
    ok(s.advise(severity=sev, day=2), 201)
    ok(s.scan("d1", 3, {"libz": "1.0.0"}), 200)
    row = s.exposures()[0]
    assert (row["opened_day"], row["fix_by"]) == (3, 3 + days)
    ok(s.release("2.0.0", day=3 + days), 201)
    assert s.exposures()[0]["overdue"] is False
    assert ok(s.get("/summary"), 200)["risk"] == 3 * sev
    ok(s.release("2.0.1", day=4 + days), 201)
    assert s.exposures()[0]["overdue"] is True
    assert ok(s.get("/summary"), 200)["risk"] == 3 * sev * 5


def test_open_close_reopen_and_changes(s):
    for v in ("1.0.0", "1.0.5", "1.1.0"):
        ok(s.release(v), 201)
    ok(s.scan("d1", 1, {"libz": "1.0.0"}), 200)
    assert s.exposures() == []
    ok(s.advise(day=5, severity=80), 201)
    assert s.exposures()[0]["opened_day"] == 5
    ok(s.scan("d1", 6, {"libz": "1.0.5"}), 200)        # still inside: the same exposure
    assert (s.exposures()[0]["opened_day"], s.exposures()[0]["version"]) == (5, "1.0.5")
    ok(s.change("d1", 7, criticality=5), 200)
    assert s.exposures()[0]["fix_by"] == 35
    assert ok(s.get("/summary"), 200)["risk"] == 5 * 80
    ok(s.scan("d1", 8, {"libz": "1.1.0"}), 200)
    assert s.exposures() == []
    ok(s.scan("d1", 9, {"libz": "1.0.0"}), 200)        # a new exposure
    assert s.exposures()[0]["opened_day"] == 9


def test_change_only_touches_named_values(s):
    d = ok(s.change("d2", windows=[6, 1]), 200)["deployment"]
    assert d["criticality"] == 5 and sorted(d["windows"]) == [1, 6]
    d = ok(s.change("d2", criticality=1), 200)["deployment"]
    assert d["criticality"] == 1 and sorted(d["windows"]) == [1, 6]


def test_ranges_union_and_nulls(s):
    for v in ("0.1.0", "1.9.0", "1.10.0", "2.0.0", "3.0.0"):
        ok(s.release(v), 201)
    ok(s.advise("A1", ranges=[{"introduced": None, "fixed": "1.10.0"},
                              {"introduced": "2.0.0", "fixed": None}]), 201)
    hit = {}
    for i, v in enumerate(("0.1.0", "1.9.0", "1.10.0", "2.0.0", "3.0.0")):
        ok(s.scan("d1", i, {"libz": v}), 200)
        hit[v] = bool(s.exposures())
    assert hit == {"0.1.0": True, "1.9.0": True, "1.10.0": False, "2.0.0": True, "3.0.0": True}


# --- R20: listing -------------------------------------------------------------------------

IDS = ["d1", "d10", "d2", "D1", "d.1", "d-1", "d_1", "d:1", "d"]


def test_order_and_pagination(s):
    body = fleet(ids=IDS)
    s.reset(body)
    ok(s.release("1.0.0"), 201)
    advisories = ["a1", "a10", "a2", "A1", "a.1", "a-1", "a"]
    for a in advisories:
        ok(s.advise(a), 201)
    for d in IDS:
        ok(s.scan(d, 0, {"libz": "1.0.0"}), 200)
    want = sorted((d, a) for d in IDS for a in advisories)

    def pairs(r):
        return [(x["deployment_id"], x["advisory_id"]) for x in r["exposures"]]

    r = ok(s.get("/exposures"), 200)
    assert pairs(r) == want and r["has_more"] is False
    for limit in (1, 7, len(want) - 1, len(want), 500):
        seen, after = [], None
        while True:
            params = {"limit": limit, **({"after": after} if after else {})}
            r = ok(s.get("/exposures", **params), 200)
            assert len(r["exposures"]) <= limit
            seen += pairs(r)
            assert r["has_more"] is (len(seen) < len(want))
            if not r["has_more"]:
                break
            after = "/".join(seen[-1])
        assert seen == want, limit
    # a cursor that names no open exposure still works
    r = ok(s.get("/exposures", after="d0/zzz"), 200)
    assert pairs(r) == [p for p in want if p > ("d0", "zzz")]
    assert ok(s.get("/exposures", after="zz/a"), 200) == {"exposures": [], "has_more": False}
    r = ok(s.get("/exposures", deployment_id="d:1"), 200)
    assert pairs(r) == [p for p in want if p[0] == "d:1"]
    r = ok(s.get("/exposures", "team-1", limit=500), 200)
    mine = {d["deployment_id"] for d in body["deployments"] if d["team_id"] == "t1"}
    assert pairs(r) == [p for p in want if p[0] in mine]
    r = ok(s.get("/exposures", deployment_id="d1", after="d1/a1", limit=2), 200)
    assert pairs(r) == [p for p in want if p[0] == "d1" and p > ("d1", "a1")][:2]


def test_default_limit(s):
    s.reset(fleet(ids=[f"d{i:03}" for i in range(101)]))
    ok(s.release("1.0.0"), 201)
    ok(s.advise(), 201)
    for i in range(101):
        ok(s.scan(f"d{i:03}", 0, {"libz": "1.0.0"}), 200)
    r = ok(s.get("/exposures"), 200)
    assert len(r["exposures"]) == 100 and r["has_more"] is True


@pytest.mark.parametrize("q", [
    "limit=0", "limit=501", "limit=-1", "limit=abc", "limit=1.5", "limit=", "limit=1e2",
    "limit=%201", "after=d1", "after=", "after=/A1", "after=d1/", "after=d1/A1/x",
    "after=d%201/A1", "after=d1//A1", "after=" + "a" * 65 + "/A1", "after=d1/A1%0A"])
def test_bad_listing_query(s, q):
    seeded(s)
    ok(s.get(f"/exposures?{q}"), 422)


# --- R21, R22: plans ----------------------------------------------------------------------

def test_plan_shape(s):
    seeded(s)
    got = ok(s.plan(0, 5), 201)["plan"]
    assert got["day"] == 0 and got["slots"] == 5
    assert [(u["deployment_id"], u["package"]) for u in got["upgrades"]] == [("d1", "libz")]
    assert got["upgrades"][0]["version"] in ("1.1.0", "1.9.0", "1.10.0")
    ok(s.plan(0, 5), 409, "already_planned")
    assert ok(s.get("/deployments/d1"), 200)["deployment"]["packages"][0]["version"] == "1.0.0"
    assert len(s.exposures()) == 1
    assert ok(s.plan(1, 0), 201)["plan"]["upgrades"] == []
    ok(s.plan(1, 0), 409, "already_planned")


def test_plan_respects_changed_windows(s):
    seeded(s)
    ok(s.change("d1", 0, windows=[2]), 200)
    assert ok(s.plan(0, 5), 201)["plan"]["upgrades"] == []
    assert ok(s.plan(9, 5), 201)["plan"]["upgrades"]       # 9 mod 7 = 2


def test_unknown_routes_keep_serving(s):
    for method, path in (("GET", "/nope"), ("DELETE", "/plans"), ("GET", "/releases"),
                         ("GET", "/deployments/"), ("PUT", "/deployments/d1")):
        assert s.req(method, path, OPS).status_code in (404, 405, 422)
    ok(s.req("GET", "/health"), 200)
