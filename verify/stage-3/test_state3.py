"""Import of stage-2 and stage-1 exports, the `as_of` floor, export/import and restart."""
import json

import pytest

from model3 import (CONTAINER, FEED, OPS, SCANNER, URL, URL_B, URL_S1, URL_S2, S2, S3, fleet2,
                    key, kill_restart, ok)
from test_reads3 import Random

ALL = [list(range(7))]


def old_quarter(old, eco):
    """A quarter on an earlier stage's service -> (document, request log, highest day)."""
    old.reset(fleet2(3, 2, windows=ALL))
    log = []

    def post(path, token, body, k=None):
        k = k or key()
        r = old.req("POST", path, token, body, k)
        log.append((path, token, body, k, r.status_code, r.content))
        return r

    pk = lambda n, **more: ({"ecosystem": eco, "package": n, **more} if eco
                            else {"package": n, **more})
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        ok(post("/releases", FEED, pk("lib", version=v, day=0)), 201)
    ok(post("/releases", FEED, pk("app", version="1.0.0", day=0)), 201)
    post("/releases", FEED, pk("app", version="1.0.0", day=0))                  # 409
    ok(post("/advisories", FEED, pk("lib", advisory_id="A1", day=2, severity=95, likelihood=100,
                                    ranges=[{"introduced": None, "fixed": "2.0.0"}])), 201)
    for d in ("d1", "d2", "d3"):
        ok(post(f"/deployments/{d}/scans", SCANNER,
                {"day": 3, "packages": [pk("lib", version="1.0.0"), pk("app", version="1.0.0")]}), 200)
    ok(post("/advisories/A1/exploited", FEED, {"day": 10}), 200)
    ok(post("/plans", OPS, {"day": 12, "slots": 2}), 201)
    ok(post(f"/deployments/d3/scans", SCANNER, {"day": 12, "packages": []}), 200)
    post("/releases", FEED, pk("ghost", version="x", day=99))                    # 422
    post("/deployments/d1/scans", SCANNER,
         {"day": 80, "packages": [pk("nothing", version="1.0.0")]})              # 409, not a day
    doc = old.req("GET", "/_test/export")
    assert doc.status_code == 200
    return doc.content, log, 12


def repeats(s, log):
    for path, token, body, k, status, content in log:
        again = s.req("POST", path, token, body, k)
        if status == 422:
            assert again.status_code == 422
            continue
        assert (again.status_code, json.loads(again.content)) == (status, json.loads(content)), \
            (path, body, again.text, content)


def check_floor(s, floor, top):
    for path in ("/exposures", "/summary", "/deployments/d1"):
        for day in (0, floor - 1):
            ok(s.get(path, as_of=day), 422)
        for day in (floor, top):
            ok(s.get(path, as_of=day), 200)
        ok(s.get(path, as_of=top + 1), 422)


@pytest.mark.parametrize("url,eco", [(URL_S2, "wren"), (URL_S2, None), (URL_S1, None)])
def test_import_of_an_earlier_export(url, eco):
    old, s = S2(url), S3()
    doc, log, high = old_quarter(old, eco)
    s.reset(fleet2(2, 1))
    ok(s.req("POST", "/_test/import", raw=doc), 204)
    repeats(s, log)
    was = old.exposures()
    name = eco or "plain"
    want = [{**e, "ecosystem": name, "via": [e["package"]]} for e in was]
    assert s.rows() == want and want
    assert s.rows(as_of=high) == want
    assert ok(s.get("/summary", as_of=high), 200) == ok(old.get("/summary"), 200)
    d1 = ok(s.get("/deployments/d1", as_of=high), 200)["deployment"]
    assert d1 == ok(s.get("/deployments/d1"), 200)["deployment"]
    assert d1["last_scan_day"] == 3 and {p["ecosystem"] for p in d1["packages"]} == {name}
    check_floor(s, high, high)
    # a retried old release body still matches, and new releases may require the old ones
    ok(s.rel(name, "tool", "1.0.0", 15, requires=[("lib", None, "2.0.0")]), 201)
    ok(s.scan2("d2", [(eco, "lib", "1.0.0"), (eco, "app", "1.0.0"), (eco, "tool", "1.0.0")], 20), 200)
    assert [e["via"] for e in s.rows(deployment_id="d2")] == [["app", "tool"][1:]]
    assert [e["via"] for e in s.rows(deployment_id="d2", as_of=19)] == [["lib"]]
    check_floor(s, high, 20)
    # the floor survives a stage-3 export and import, and a kill
    past = {d: (s.rows(as_of=d), ok(s.get("/summary", as_of=d), 200)) for d in (high, 15, 19, 20)}
    doc3 = s.req("GET", "/_test/export").content
    b = S3(URL_B)
    b.reset(fleet2(2, 1))
    ok(b.req("POST", "/_test/import", raw=doc3), 204)
    check_floor(b, high, 20)
    repeats(b, log)
    for d, value in past.items():
        assert (b.rows(as_of=d), ok(b.get("/summary", as_of=d), 200)) == value
    kill_restart(s, CONTAINER)
    check_floor(s, high, 20)
    for d, value in past.items():
        assert (s.rows(as_of=d), ok(s.get("/summary", as_of=d), 200)) == value
    # reset clears the floor
    s.reset(fleet2(2, 1))
    ok(s.get("/summary", as_of=0), 200)


def test_history_survives_export_import_and_kill():
    a, b = S3(), S3(URL_B)
    q = Random(a, 77).play(30)
    doc = a.req("GET", "/_test/export").content
    b.reset(fleet2(2, 1))
    ok(b.req("POST", "/_test/import", raw=doc), 204)
    for day in range(0, q.day + 1, 2):
        q.check(day, b)
    kill_restart(a, CONTAINER)
    for day in range(0, q.day + 1, 2):
        q.check(day)


@pytest.mark.parametrize("raw", [b"", b"{}", b"[]", b"null", b'{"format": "x"}'])
def test_a_document_it_did_not_produce_changes_nothing(raw):
    s = S3()
    s.reset(fleet2(2, 1, windows=ALL))
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ok(s.scan2("d1", [(None, "lib", "1.0.0")], 4), 200)
    ok(s.req("POST", "/_test/import", raw=raw), 422)
    assert ok(s.get("/deployments/d1", as_of=3), 200)["deployment"]["packages"] == []
