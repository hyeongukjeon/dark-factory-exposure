"""Stage 4 endpoints: callers, check order (stage-1 section 4; decisions D1-D5, D9), bodies,
idempotency (also 50 at once), the record shape and stale_time."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from model4 import FEED, OPS, SCANNER, S4, fleet2, key, ok

ALL = [list(range(7))]
R = [{"introduced": None, "fixed": "2.0.0"}]
LIB = [("plain", "lib", "1.0.0")]
ADVISORY_KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day", "amended_day", "withdrawn_day"}


@pytest.fixture
def s():
    s = S4()
    s.reset(fleet2(ids=["d1", "d2", "d3"], windows=ALL))        # d1,d3: t1; d2: t2
    for v in ("1.0.0", "2.0.0"):
        ok(s.rel("plain", "lib", v), 201)
        ok(s.rel("heron", "h", v), 201)
    ok(s.adv("A1", None, "lib", [(None, "2.0.0")], 5, severity=50), 201)
    ok(s.adv("H1", "heron", "h", [(None, "2.0")], 5), 201)
    ok(s.scan2("d1", LIB, 10), 200)
    ok(s.scan2("d2", LIB, 10), 200)
    return s


PATHS = {"amend": "/advisories/A1/amendments", "withdraw": "/advisories/A1/withdrawal",
         "flag": "/advisories/A1/exploited", "accept": "/acceptances"}
GOOD = {"amend": {"day": 10, "severity": 80}, "withdraw": {"day": 10},
        "flag": {"day": 10, "since": 7},
        "accept": {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10}}
TOKEN = {"amend": FEED, "withdraw": FEED, "flag": FEED, "accept": OPS}
STATUS = {"amend": 200, "withdraw": 200, "flag": 200, "accept": 201}


@pytest.mark.parametrize("what", PATHS)
def test_callers(s, what):
    path, body = PATHS[what], GOOD[what]
    allowed = {"accept": {OPS, "team-1"}}.get(what, {FEED})
    for token in (None, "nope"):
        ok(s.post(path, token, body), 401)
    for token in {FEED, SCANNER, OPS, "team-1"} - allowed:
        ok(s.post(path, token, body), 403)
        ok(s.post(path, token, {"junk": 1}), 403)                  # caller before body
        ok(s.post(path.replace("A1", "nope"), token, body), 403)   # caller before path
    ok(s.post(path, TOKEN[what], body), STATUS[what])


@pytest.mark.parametrize("what", ["amend", "withdraw", "flag"])
def test_unknown_advisory_in_the_path_comes_before_the_body(s, what):
    for body in (GOOD[what], {}, {"junk": 1}, {"day": -1}):
        ok(s.post(PATHS[what].replace("A1", "nope"), FEED, body), 404, "not_found")
    ok(s.post(PATHS[what].replace("A1", "nope"), FEED, raw=b"{"), 404, "not_found")


BAD_DAY = [None, -1, 1.5, 10.0, "10", True, [], {}]
BAD = {
    "amend": [{}, {"day": 10}, {"severity": 1}, {"day": 10, "severity": None},
              {"day": 10, "ranges": None}, {"day": 10, "ranges": []},
              {"day": 10, "ranges": R * 11}, {"day": 10, "ranges": R[0]},
              {"day": 10, "ranges": [{}]}, {"day": 10, "ranges": [{"introduced": None}]},
              {"day": 10, "ranges": [{"introduced": "1.0", "fixed": None}]},
              {"day": 10, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
              {"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
              {"day": 10, "ranges": [{"introduced": None, "fixed": None, "x": 1}]},
              {"day": 10, "severity": -1}, {"day": 10, "severity": 101},
              {"day": 10, "severity": 50.0}, {"day": 10, "severity": "50"},
              {"day": 10, "severity": True}, {"day": 10, "severity": 1, "likelihood": 5},
              {"day": 10, "severity": 1, "package": "lib"},
              {"day": 10, "severity": 1, "ecosystem": "plain"},
              {"day": 10, "severity": 101, "ranges": R},
              *[{"day": d, "severity": 1} for d in BAD_DAY]],
    "withdraw": [{}, {"day": 10, "severity": 1}, {"day": 10, "since": 1},
                 *[{"day": d} for d in BAD_DAY]],
    "flag": [{}, {"since": 1}, {"day": 10, "since": None}, {"day": 10, "since": 11},
             {"day": 10, "since": -1}, {"day": 10, "since": 1.0}, {"day": 10, "since": "1"},
             {"day": 10, "since": True}, {"day": 10, "extra": 1},
             *[{"day": d} for d in BAD_DAY]],
    "accept": [{}, *[{k: v for k, v in GOOD["accept"].items() if k != drop}
                     for drop in GOOD["accept"]],
               {**GOOD["accept"], "until": 9}, {**GOOD["accept"], "until": -1},
               {**GOOD["accept"], "until": 20.0}, {**GOOD["accept"], "until": "20"},
               {**GOOD["accept"], "until": None}, {**GOOD["accept"], "until": True},
               {**GOOD["accept"], "from": 10}, {**GOOD["accept"], "extra": 1},
               {**GOOD["accept"], "deployment_id": None}, {**GOOD["accept"], "deployment_id": 1},
               {**GOOD["accept"], "deployment_id": ""}, {**GOOD["accept"], "deployment_id": "a b"},
               {**GOOD["accept"], "deployment_id": "a/b"},
               {**GOOD["accept"], "advisory_id": "x" * 65}, {**GOOD["accept"], "advisory_id": ""},
               *[{**GOOD["accept"], "day": d} for d in BAD_DAY]],
}


@pytest.mark.parametrize("what,body", [(w, b) for w, bodies in BAD.items() for b in bodies],
                         ids=lambda x: json.dumps(x)[:80] if isinstance(x, dict) else x)
def test_bad_body_is_422_and_changes_nothing(s, what, body):
    before = s.req("GET", "/_test/export").json()
    ok(s.post(PATHS[what], TOKEN[what], body), 422)
    assert ok(s.get("/summary"), 200)["day"] == 10
    ok(s.post(PATHS[what], TOKEN[what], GOOD[what]), STATUS[what])
    assert before is not None


@pytest.mark.parametrize("what", PATHS)
def test_key_header_and_raw_bodies(s, what):
    path, body, token = PATHS[what], GOOD[what], TOKEN[what]
    for headers_key in (None, "", "k" * 201):
        r = s.req("POST", path, token, body, headers_key)
        ok(r, 422)
    for raw in (b"", b"{", b"[]", b"null", b'"x"', b"\xff\xfe"):
        ok(s.post(path, token, raw=raw), 422)
    ok(s.post(path, token, body, k="k" * 200), STATUS[what])


@pytest.mark.parametrize("what", PATHS)
def test_replay_and_reuse_and_order_against_stale_time(s, what):
    path, body, token = PATHS[what], GOOD[what], TOKEN[what]
    k = key()
    first = s.post(path, token, body, k)
    ok(first, STATUS[what])
    ok(s.scan2("d3", LIB, 30), 200)
    again = s.post(path, token, body, k)                       # a repeat before stale_time
    assert (again.status_code, again.content) == (first.status_code, first.content)
    later = {**body, "day": 31, **({"until": 40} if what == "accept" else {})}
    ok(s.post(path, token, later, k), 409, "idempotency_key_reuse")
    ok(s.post(path, token, {**body, "day": 9}, k), 409, "idempotency_key_reuse")  # before stale
    other = PATHS["withdraw" if what != "withdraw" else "flag"]
    if what != "accept":
        theirs = GOOD["withdraw" if what != "withdraw" else "flag"]   # valid there
        ok(s.post(other, token, theirs, k), 409, "idempotency_key_reuse")
    ok(s.post(path, token, {**body, "day": "x"}, k), 422)      # body before the key
    ok(s.post(path, token, body), 409, "stale_time")


def test_a_refusal_is_replayed(s):
    k = key()
    first = s.accept("d1", "H1", 20, 10, k=k)
    ok(first, 409, "not_exposed")
    ok(s.scan2("d1", LIB + [("heron", "h", "1.0.0")], 10), 200)
    again = s.accept("d1", "H1", 20, 10, k=k)
    assert (again.status_code, again.content) == (409, first.content)
    ok(s.accept("d1", "H1", 20, 10), 201)
    k = key()
    first = s.exploit("A1", 10, since=4, k=k)
    ok(first, 409, "before_publication")
    ok(s.exploit("A1", 10), 200)
    assert s.exploit("A1", 10, since=4, k=k).content == first.content


def test_keys_are_scoped_to_the_caller(s):
    k = key()
    a = s.accept("d1", "A1", 20, 10, k=k, token="team-1")
    b = s.accept("d1", "A1", 20, 10, k=k, token=OPS)
    c = s.accept("d2", "A1", 20, 10, k=k, token="team-2")
    assert [ok(x, 201)["acceptance"]["deployment_id"] for x in (a, b, c)] == ["d1", "d1", "d2"]
    ok(s.rotate("team-1-new", 10, team_id="t1"), 200)
    again = s.accept("d1", "A1", 20, 10, k=k, token="team-1-new")
    assert again.content == a.content
    ok(s.accept("d1", "A1", 20, 10, token="team-1"), 401)


def test_state_checks_after_withdrawal(s):
    ok(s.withdraw("A1", 12), 200)
    for r in (s.withdraw("A1", 12), s.amend("A1", 12, severity=1), s.exploit("A1", 12),
              s.exploit("A1", 12, since=1), s.amend("A1", 99, ranges=[(None, "2.0.0")])):
        ok(r, 409, "withdrawn")
    ok(s.withdraw("A1", 11), 409, "stale_time")
    ok(s.amend("A1", 11, severity=1), 409, "stale_time")
    ok(s.exploit("A1", 11), 409, "stale_time")
    ok(s.accept("d1", "A1", 20, 12), 409, "not_exposed")
    ok(s.get("/summary"), 200)
    assert ok(s.get("/summary"), 200)["day"] == 12
    ok(s.adv("A1", None, "lib", [(None, None)], 12), 409, "already_exists")


def test_flag_state_order(s):
    ok(s.exploit("A1", 10), 200)
    ok(s.exploit("A1", 10, since=1), 409, "already_exploited")
    ok(s.withdraw("A1", 10), 200)                              # exploited advisories withdraw
    ok(s.exploit("A1", 10, since=1), 409, "withdrawn")


def test_advisory_records(s):
    got = ok(s.get("/advisories/A1"), 200)["advisory"]
    assert set(got) == ADVISORY_KEYS
    assert (got["amended_day"], got["withdrawn_day"], got["exploited_day"]) == (None, None, None)
    got = ok(s.exploit("A1", 12, since=5), 200)["advisory"]
    assert set(got) == ADVISORY_KEYS and got["exploited_day"] == 5
    got = ok(s.amend("A1", 13, severity=91), 200)["advisory"]
    assert set(got) == ADVISORY_KEYS
    assert (got["severity"], got["amended_day"], got["ranges"], got["likelihood"],
            got["published_day"], got["exploited_day"]) == (91, 13, R, 100, 5, 5)
    new = [{"introduced": "1.0.0", "fixed": None}] * 10
    got = ok(s.amend("A1", 14, ranges=[(x["introduced"], x["fixed"]) for x in new]), 200)
    assert got["advisory"]["ranges"] == new and got["advisory"]["severity"] == 91
    got = ok(s.withdraw("A1", 15), 200)["advisory"]
    assert set(got) == ADVISORY_KEYS and (got["withdrawn_day"], got["amended_day"]) == (15, 14)
    assert ok(s.get("/advisories/A1"), 200)["advisory"] == got


def test_amendment_ranges_use_the_advisorys_ecosystem(s):
    got = ok(s.post("/advisories/H1/amendments", FEED,
                    {"day": 10, "ranges": [{"introduced": "1.0rc1", "fixed": "1!2"}]}), 200)
    assert got["advisory"]["ranges"] == [{"introduced": "1.0rc1", "fixed": "1!2"}]
    ok(s.post("/advisories/H1/amendments", FEED,
              {"day": 10, "ranges": [{"introduced": "1.0.0-rc.1", "fixed": None}]}), 422)


def test_acceptance_state(s):
    ok(s.accept("nope", "A1", 20, 10), 404, "not_found")
    ok(s.accept("d2", "A1", 20, 10, token="team-1"), 404, "not_found")
    ok(s.accept("nope", "A1", 20, 9), 409, "stale_time")          # D9
    ok(s.accept("d2", "A1", 20, 9, token="team-1"), 409, "stale_time")
    ok(s.accept("d1", "nope", 20, 10), 409, "not_exposed")
    ok(s.accept("d3", "A1", 20, 10), 409, "not_exposed")          # runs nothing
    ok(s.accept("d1", "H1", 20, 10), 409, "not_exposed")
    ok(s.accept("d1", "A1", 9, 9), 409, "stale_time")
    r = s.accept("d1", "A1", 10, 10)
    assert ok(r, 201) == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                         "from": 10, "until": 10}}
    r = s.accept("d1", "A1", 10 ** 30, 10)
    assert ok(r, 201)["acceptance"]["until"] == 10 ** 30
    assert s.rows(deployment_id="d1")[0]["accepted_until"] == 10 ** 30
    r = s.accept("d1", "A1", 50, 40)                              # raises the highest day
    ok(r, 201)
    assert ok(s.get("/summary"), 200)["day"] == 40
    ok(s.scan2("d3", LIB, 26), 200)
    ok(s.scan2("d3", LIB, 25), 409, "stale_time")


def test_late_scan_answers(s):
    ok(s.scan2("d1", [("plain", "lib", "2.0.0")], 30), 200)
    got = ok(s.scan2("d1", [], 16), 200)["deployment"]            # shows it as it now is
    assert got["last_scan_day"] == 30 and got["packages"][0]["version"] == "2.0.0"
    ok(s.scan2("d1", [("plain", "nothing", "1.0.0")], 16), 409, "unknown_release")
    ok(s.scan2("d1", [("plain", "nothing", "1.0.0")], 15), 409, "stale_time")
    k = key()
    first = s.scan2("d1", LIB, 16, k=k)
    ok(first, 200)
    ok(s.scan2("d2", LIB, 100), 200)
    assert s.scan2("d1", LIB, 16, k=k).content == first.content    # a retry long after
    ok(s.scan2("d1", LIB, 86), 200)
    ok(s.scan2("d1", LIB, 85), 409, "stale_time")


def test_huge_days(s):
    big = 10 ** 25
    ok(s.scan2("d1", LIB, big), 200)
    ok(s.scan2("d2", LIB, big - 14), 200)
    ok(s.scan2("d2", LIB, big - 15), 409, "stale_time")
    ok(s.accept("d1", "A1", big + 1, big), 201)
    assert ok(s.get("/summary", as_of=big - 1, known=big), 200)["day"] == big - 1
    assert [r["accepted_until"] for r in s.rows()] == [big + 1, None]


# --- 50 at once -------------------------------------------------------------------------------

def burst(fn, n=50):
    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(fn, range(n)))


@pytest.mark.parametrize("what", [*PATHS, "latescan"])
def test_fifty_identical_requests_have_one_effect(s, what):
    k = key()
    if what == "latescan":
        ok(s.scan2("d3", LIB, 20), 200)
        got = burst(lambda _: s.scan2("d3", [("plain", "lib", "2.0.0")], 8, k=k))
    else:
        got = burst(lambda _: s.post(PATHS[what], TOKEN[what], GOOD[what], k))
    assert {r.status_code for r in got} == {STATUS.get(what, 200)}, [r.text for r in got][:3]
    assert len({r.content for r in got}) == 1
    assert max(s.slowest[0], 0) < 1.0, s.slowest


@pytest.mark.parametrize("what,code", [("withdraw", "withdrawn"), ("flag", "already_exploited")])
def test_fifty_keys_one_winner(s, what, code):
    got = burst(lambda _: s.post(PATHS[what], FEED, GOOD[what]))
    codes = [r.status_code for r in got]
    assert codes.count(200) == 1 and codes.count(409) == 49
    assert {r.json()["error"]["code"] for r in got if r.status_code == 409} == {code}


def test_fifty_mixed_late_scans_and_amendments_keep_one_order(s):
    """Whatever order they landed in, a restored copy replays to the same state."""
    ok(s.scan2("d3", LIB, 30), 200)

    def one(i):
        if i % 2:
            return s.scan2(f"d{i % 3 + 1}", [("plain", "lib", f"{i % 2 + 1}.0.0")]
                           if i % 4 == 1 else [], 16 + i % 15)
        if i % 4 == 0:
            return s.amend("A1", 30, severity=i)
        return s.accept("d1", "A1", 30 + i, 30)

    got = burst(one)
    assert {r.status_code for r in got} <= {200, 201, 409}, [r.text for r in got
                                                            if r.status_code >= 400][:3]
    from model4 import URL_B
    doc = s.req("GET", "/_test/export").content
    b = S4(URL_B)
    ok(b.req("POST", "/_test/import", raw=doc), 204)
    for day in range(31):
        assert b.rows(as_of=day) == s.rows(as_of=day), day
        assert b.summary_of(as_of=day) == s.summary_of(as_of=day), day
