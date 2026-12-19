"""State: stage-1 export into stage 2, stage-2 export and import, kill -9."""
import json
import os
import random

import pytest

from model2 import CONTAINER, FEED, OPS, SCANNER, URL, URL1, S2, Model, fleet2, key, ok
from common import kill_restart          # found through the path model2 adds
from test_plans import World


def recorded(s, log, method, path, token, body, k):
    r = s.req(method, path, token, body, k)
    log.append((method, path, token, body, k, r.status_code, r.content))
    return r


def stage1_quarter(s1, seed):
    """A quarter on the stage-1 service; returns (export bytes, request log, model facts)."""
    r = random.Random(seed)
    s1.reset(fleet2(6, 2, windows=[list(range(7))]))
    log, day = [], 0
    post = lambda path, token, body: recorded(s1, log, "POST", path, token, body, key())
    for name in ("libz", "core"):
        for v in ("1.0.0", "1.1.0", "2.0.0", "3.0.0"):
            post("/releases", FEED, {"package": name, "version": v, "day": 0})
    post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})     # 409
    post("/releases", FEED, {"package": "libz", "version": "1.0", "day": 0})       # 422
    for i in range(8):
        post("/advisories", FEED, {"advisory_id": f"A{i}", "package": r.choice(["libz", "core"]),
                                   "ranges": [{"introduced": None,
                                               "fixed": r.choice(["1.1.0", "2.0.0", "3.0.0"])}],
                                   "severity": r.randint(0, 100), "likelihood": 100, "day": i})
    for i in range(1, 7):
        post(f"/deployments/d{i}/scans", SCANNER, {"day": 8, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "core", "version": "1.1.0"}]})
    post("/advisories/A1/exploited", FEED, {"day": 20})
    post("/deployments/d2/changes", OPS, {"day": 21, "criticality": 1})
    post("/plans", OPS, {"day": 40, "slots": 3})
    post("/plans", OPS, {"day": 40, "slots": 3})                                   # 409
    post("/deployments/d1/scans", SCANNER, {"day": 2, "packages": []})             # stale
    post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 41})
    recorded(s1, log, "POST", "/releases", "feed-2",
             {"package": "libz", "version": "4.0.0", "day": 41}, key())
    post("/plans", OPS, {"day": 41, "slots": 1})
    doc = s1.req("GET", "/_test/export")
    assert doc.status_code == 200
    return doc.content, log


@pytest.mark.parametrize("seed", [1, 2])
def test_import_of_a_stage1_export(seed):
    s1, s2 = S2(URL1), S2(URL)
    doc, log = stage1_quarter(s1, seed)
    s2.reset(fleet2(2, 1))
    ok(s2.req("POST", "/_test/import", raw=doc), 204)

    def repeats():
        for method, path, token, body, k, status, content in log:
            # the feed's token was replaced during the quarter; a caller keeps its keys
            again = s2.req(method, path, "feed-2" if token == FEED else token, body, k)
            if status == 422:       # refused before the key was looked at: not a kept response,
                assert again.status_code == 422, (path, body, again.text)     # message is free
                continue
            assert (again.status_code, json.loads(again.content)) == (status, json.loads(content)), \
                (path, body, again.text, content)
    repeats()
    # the state is the same, now with ecosystems
    before = s1.exposures()
    after = s2.exposures()
    assert after == [{**e, "ecosystem": "plain"} for e in before] and before
    assert ok(s2.get("/summary"), 200) == ok(s1.get("/summary"), 200)
    for i in range(1, 7):
        a = ok(s1.get(f"/deployments/d{i}"), 200)["deployment"]
        a["packages"] = [{**p, "ecosystem": "plain"} for p in a["packages"]]
        assert ok(s2.get(f"/deployments/d{i}"), 200)["deployment"] == a
    assert ok(s2.get("/advisories/A1"), 200)["advisory"] == {
        **ok(s1.get("/advisories/A1"), 200)["advisory"], "ecosystem": "plain"}
    # the quarter continues
    ok(s2.plan(41, 3), 409, "already_planned")
    ok(s2.plan(40, 3), 409, "stale_time")
    ok(s2.rel(None, "libz", "1.0.0", 41, token="feed-2"), 409, "already_released")
    ok(s2.rel(None, "libz", "5.0.0", 41, token=FEED), 401)
    ok(s2.rotate(FEED, 41, role="feed"), 409, "token_taken")
    k = log[0][4]
    ok(s2.req("POST", "/releases", "feed-2", {**log[0][3], "ecosystem": "plain"}, k), 409,
       "idempotency_key_reuse")
    ok(s2.rel("crane", "libz", "1.0.0", 41, token="feed-2"), 201)
    ok(s2.yank(None, "libz", "3.0.0", 41, token="feed-2"), 200)
    plan = ok(s2.plan(42, 1000), 201)["plan"]["upgrades"]
    assert plan and all(u["ecosystem"] == "plain" and (u["package"], u["version"]) != ("libz", "3.0.0")
                        for u in plan)
    repeats()
    # and survives its own export, import and a kill
    doc2 = s2.req("GET", "/_test/export").content
    s2.reset(fleet2(1, 1))
    ok(s2.req("POST", "/_test/import", raw=doc2), 204)
    repeats()
    kill_restart(s2, CONTAINER)
    repeats()
    assert ok(s2.plan(43, 2), 201)


def snapshot(s, w):
    return (s.exposures(), ok(s.get("/summary"), 200),
            [ok(s.get(f"/deployments/{d}"), 200) for d in w.m.deps])


def check_replays(s, w):
    for day, slots, k, body in w.replays:
        assert ok(s.plan(day, slots, k), 201) == body


@pytest.mark.parametrize("seed", [21, 22])
def test_export_import_and_kill_keep_ecosystems_yanks_and_freezes(seed):
    s = S2(URL)
    w = World(s, seed)
    w.run(25)
    want = snapshot(s, w)
    k = key()
    f = s.freeze("d1", 100, 120, 24, k=k)
    ok(f, 201)
    w.m.deps["d1"]["freezes"].append((100, 120))
    doc = s.req("GET", "/_test/export")
    assert doc.status_code == 200
    doc.json()
    kill_restart(s, CONTAINER)
    assert snapshot(s, w) == want
    check_replays(s, w)
    s.reset(fleet2(1, 1))
    ok(s.req("POST", "/_test/import", raw=doc.content), 204)
    assert snapshot(s, w) == want
    check_replays(s, w)
    again = s.freeze("d1", 100, 120, 24, k=k)
    assert (again.status_code, again.json()) == (201, f.json())
    # the quarter goes on: yanked releases stay yanked, frozen deployments stay frozen
    for day in range(25, 50):
        w.day = day
        for _ in range(4):
            w.r.choice([w.release, w.yank, w.advise, w.scan])()
        w.plan()
        w.compare()
    kill_restart(s, CONTAINER)
    w.compare()


def test_bad_imports_change_nothing():
    s = S2(URL)
    s.reset(fleet2())
    ok(s.rel("wren", "libz", "1.0.0"), 201)
    doc = s.req("GET", "/_test/export").json()
    for bad in ({}, [], {"x": 1}, {**doc, "extra": 1}):
        ok(s.req("POST", "/_test/import", body=bad), 422)
    ok(s.req("POST", "/_test/import", raw="{"), 422)
    ok(s.rel("wren", "libz", "1.0.0"), 409, "already_released")
