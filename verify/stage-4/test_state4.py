"""Imports of stage-3, stage-2 and stage-1 exports (floors: decision D8, D11), the stage-4
export/import round trip and kill -9."""
import json
import random
from concurrent.futures import ThreadPoolExecutor

import pytest

from model4 import (CONTAINER, FEED, OPS, SCANNER, URL, URL_B, URL_S1, URL_S2, URL_S3, S2, S4,
                    Model4, fleet2, key, kill_restart, ok, reqs)
from test_reads4 import Random, text

ALL = [list(range(7))]


def old_quarter(url, stage, seed, days=16):
    """A quarter on an earlier stage's service -> (world without a stage-4 service yet, export,
    request log). Every accepted request is entered in the model."""
    r, old = random.Random(seed), S2(url)
    reset = fleet2(ids=["d1", "d2", "d3"], windows=ALL)
    old.reset(reset)
    m, log = Model4(reset), []
    ecos = ("plain",) if stage == 1 else ("wren", "plain")
    pks = [(e, f"p{i}") for e in ecos for i in range(3)]
    releases, advisories, flagged, planned, yanked = {}, {}, set(), set(), set()
    day = 0

    def post(path, token, body, k=None, expect=None):
        k = k or key()
        resp = old.req("POST", path, token, body, k)
        log.append((path, token, body, k, resp.status_code, resp.content))
        if expect:
            assert resp.status_code == expect, (path, body, resp.text)
        return resp

    def named(pk, **body):
        eco = {} if stage == 1 or (pk[0] == "plain" and r.random() < .5) else {"ecosystem": pk[0]}
        return {**eco, **body}

    def release(pk):
        n = len(releases.setdefault(pk, [])) + 1
        v = text(pk[0], n)
        body = named(pk, package=pk[1], version=v, day=day)
        req = []
        if stage == 3 and r.random() < .5:
            req = [(r.choice([p for p in pks if p[0] == pk[0] and p != pk] or pks)[1], None, None)]
            if req[0][0] == pk[1]:
                req = []
            body["requires"] = reqs(req)
        post("/releases", FEED, body, expect=201)
        releases[pk].append(v)
        m.add("release", day, pk=pk, version=v, requires=reqs(req))

    def scan(d):
        packages = {pk: r.choice(releases[pk]) for pk in r.sample(pks, r.randint(0, len(pks)))}
        post(f"/deployments/{d}/scans", SCANNER, {"day": day, "packages": [
            named(pk, package=pk[1], version=v) for pk, v in packages.items()]}, expect=200)
        m.add("scan", day, d=d, packages=packages)

    for pk in pks:
        release(pk)
        release(pk)
    for _ in range(days):
        day += r.choice([1, 1, 2, 5])
        for _ in range(r.randint(2, 6)):
            what = r.choices(["adv", "scan", "change", "flag", "release", "plan", "yank", "freeze"],
                             [4, 8, 2, 2, 1, 1, 1, 1])[0]
            d = r.choice(sorted(m.base))
            if what == "adv":
                pk, aid = r.choice(pks), f"O{len(advisories)}"
                sev = r.randint(0, 100)
                hi = text(pk[0], r.randint(2, 4))
                post("/advisories", FEED, named(
                    pk, advisory_id=aid, package=pk[1], severity=sev, likelihood=10, day=day,
                    ranges=[{"introduced": None, "fixed": hi}]), expect=201)
                advisories[aid] = pk
                m.add("advisory", day, aid=aid, pk=pk, severity=sev, likelihood=10,
                      ranges=[{"introduced": None, "fixed": hi}])
            elif what == "scan":
                scan(d)
            elif what == "change":
                c = r.randint(1, 5)
                post(f"/deployments/{d}/changes", OPS, {"day": day, "criticality": c}, expect=200)
                m.add("change", day, d=d, criticality=c)
            elif what == "flag" and set(advisories) - flagged:
                aid = r.choice(sorted(set(advisories) - flagged))
                flagged.add(aid)
                post(f"/advisories/{aid}/exploited", FEED, {"day": day}, expect=200)
                m.add("flag", day, aid=aid, since=day)
            elif what == "release":
                release(r.choice(pks))
            elif what == "plan" and day not in planned:
                planned.add(day)
                post("/plans", OPS, {"day": day, "slots": 2}, expect=201)
                m.add("plan", day)
            elif what == "yank" and stage > 1:
                pk = r.choice(pks)
                v = r.choice(releases[pk])
                if (pk, v) not in yanked:
                    yanked.add((pk, v))
                    post("/yanks", FEED, named(pk, package=pk[1], version=v, day=day), expect=200)
                    m.add("yank", day, pk=pk, version=v)
            elif what == "freeze" and stage > 1:
                post("/freezes", OPS, {"deployment_id": d, "from": day, "until": day + 3,
                                       "day": day}, expect=201)
                m.add("freeze", day, d=d, **{"from": day, "until": day + 3})
    scan("d1")                                                    # the highest day is `day`
    post("/releases", FEED, {"package": "zz", "version": "x", "day": 999})          # 422
    post("/deployments/d1/scans", SCANNER,
         {"day": 999, "packages": [{"package": "nothing", "version": "1.0.0"}]}, expect=409)
    post("/releases", FEED, named(pks[0], package=pks[0][1], version=releases[pks[0]][0],
                                  day=day), expect=409)
    doc = old.req("GET", "/_test/export")
    assert doc.status_code == 200
    assert m.day == day

    w = Random.__new__(Random)
    w.r, w.reset, w.m, w.pks, w.now, w.aids, w.did = random.Random(seed + 1), reset, m, pks, day, 0, {}
    w.scan_floor = w.known_floor = day
    w.as_of_floor = 0 if stage == 3 else day
    return w, doc.content, log, old


def repeats(s, log):
    for path, token, body, k, status, content in log:
        again = s.req("POST", path, token, body, k)
        assert again.status_code == status, (path, body, again.text, content)
        if status != 422:
            assert again.content == content, ("byte for byte", path, body, again.content, content)


def check_floors(s, w, stage):
    floor, top = w.known_floor, w.m.day
    for path in ("/exposures", "/summary"):
        for day in (0, floor - 1):
            ok(s.get(path, as_of=day, known=day), 422)
            if stage == 3:
                ok(s.get(path, as_of=day, known=floor), 200)
                ok(s.get(path, as_of=day), 200)
            else:
                ok(s.get(path, as_of=day), 422)
                ok(s.get(path, as_of=day, known=floor), 422)
        ok(s.get(path, as_of=floor, known=floor), 200)
        ok(s.get(path, as_of=top, known=top), 200)
    ok(s.get("/deployments/d1", as_of=floor - 1), 200 if stage == 3 else 422)
    pkg = [{"package": "p0", "version": "1.0.0"}]
    if floor - 1 >= top - 14:
        ok(s.post("/deployments/d1/scans", SCANNER, {"day": floor - 1, "packages": pkg}),
           409, "stale_time")


@pytest.mark.parametrize("url,stage,seed", [
    (URL_S3, 3, 1), (URL_S3, 3, 2), (URL_S3, 3, 3), (URL_S2, 2, 4), (URL_S2, 2, 5),
    (URL_S1, 1, 6), (URL_S1, 1, 7)])
def test_import_of_an_earlier_export_and_the_quarter_goes_on(url, stage, seed):
    w, doc, log, old = old_quarter(url, stage, seed)
    s = w.s = S4()
    s.reset(fleet2(2, 1))
    ok(s.req("POST", "/_test/import", raw=doc), 204)
    high = w.m.day
    w.check()
    for day in range(w.as_of_floor, high + 1):
        w.check(day, deployments=True)
        w.check(day, high, deployments=False)
    for aid in w.m.view().advisories:
        assert ok(s.get(f"/advisories/{aid}"), 200) == {"advisory": w.m.view().advisory(aid)}
    repeats(s, log)
    check_floors(s, w, stage)
    w.play(days=2, per_day=4, setup=False)                        # just past the import day
    check_floors(s, w, stage)
    w.play(days=14, setup=False)
    ok(s.get("/summary", as_of=high - 1, known=high - 1), 422)
    # the floors survive a stage-4 export and import, and a kill
    doc4 = s.req("GET", "/_test/export").content
    w.s = b = S4(URL_B)
    b.reset(fleet2(2, 1))
    ok(b.req("POST", "/_test/import", raw=doc4), 204)
    repeats(b, log)
    for day in range(w.as_of_floor, w.m.day + 1, 3):
        w.check(day, max(day, high))
        w.check(day)
    check_floors(b, w, stage)
    w.play(days=4, setup=False)
    took = kill_restart(b, "verify4-b")
    assert took < 60
    check_floors(b, w, stage)
    repeats(b, log)
    w.play(days=4, setup=False)
    b.reset(fleet2(2, 1))                                          # reset clears the floors
    ok(b.get("/summary", as_of=0, known=0), 200)


@pytest.mark.parametrize("seed", [101, 102])
def test_round_trip_and_kill_keep_everything(seed):
    w = Random(seed).play(days=24)
    sent = []
    k = key()
    day = w.now = max(w.now, w.m.day) + 1
    d = sorted(w.m.base)[0]
    first = w.s.scan2(d, [], day, k=k)
    ok(first, 200)
    w.m.add("scan", day, d=d, packages={})
    sent.append((f"/deployments/{d}/scans", SCANNER, {"day": day, "packages": []}, k, 200,
                 first.content))
    a = w.s
    doc = a.req("GET", "/_test/export").content
    b = S4(URL_B)
    b.reset(fleet2(2, 1))
    ok(b.req("POST", "/_test/import", raw=doc), 204)
    high = w.m.day
    for s in (b,):
        for x in range(0, high + 1, 2):
            w.check(x, s=s)
            w.check(x, (x + high) // 2, s=s, deployments=False)
        repeats(s, sent)
    kill_restart(a, CONTAINER)
    for x in range(0, high + 1, 2):
        w.check(x, s=a)
        w.check(x, (x + high) // 2, s=a, deployments=False)
    repeats(a, sent)
    w.play(days=5, setup=False)                                    # the original goes on


def test_kill_during_writes_keeps_every_answer():
    s = S4()
    s.reset(fleet2(ids=[f"d{i}" for i in range(12)], windows=ALL))
    for v in ("1.0.0", "2.0.0"):
        ok(s.rel("plain", "lib", v), 201)
    ok(s.adv("A1", None, "lib", [(None, "2.0.0")], 0), 201)
    for i in range(12):
        ok(s.scan2(f"d{i}", [(None, "lib", "1.0.0")], 20), 200)
    answered = []

    def one(i):
        k = key()
        if i % 4 == 0:
            path, token, body = "/acceptances", OPS, {
                "deployment_id": f"d{i % 12}", "advisory_id": "A1", "until": 20 + i, "day": 20}
        elif i % 4 == 1:
            path, token, body = "/advisories/A1/amendments", FEED, {"day": 20, "severity": i % 100}
        else:
            path, token, body = f"/deployments/d{i % 12}/scans", SCANNER, {
                "day": 6 + i % 15, "packages": []}
        try:
            resp = S4(timeout=5).req("POST", path, token, body, k)
        except Exception:
            return
        answered.append((path, token, body, k, resp.status_code, resp.content))

    with ThreadPoolExecutor(10) as pool:
        jobs = [pool.submit(one, i) for i in range(400)]
        while len(answered) < 80:
            pass
        kill_restart(s, CONTAINER)
        for j in jobs:
            j.result()
    repeats(s, answered)
    # every accepted acceptance still shows where the deployment is still exposed
    rows = {r["deployment_id"]: r for r in s.rows()}
    for path, _, body, _, status, _ in answered:
        if path == "/acceptances" and status == 201 and body["deployment_id"] in rows:
            assert rows[body["deployment_id"]]["accepted_until"] >= body["until"]


@pytest.mark.parametrize("raw", [b"", b"{}", b"[]", b"null", b'{"format": "x"}', b"\x00\x01"])
def test_a_document_it_did_not_produce_changes_nothing(raw):
    s = S4()
    s.reset(fleet2(2, 1, windows=ALL))
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ok(s.scan2("d1", [(None, "lib", "1.0.0")], 4), 200)
    ok(s.req("POST", "/_test/import", raw=raw), 422)
    assert ok(s.get("/deployments/d1", as_of=3), 200)["deployment"]["packages"] == []
    assert ok(s.get("/summary"), 200)["day"] == 4


def test_damaged_documents_are_refused_whole():
    s = S4()
    s.reset(fleet2(2, 1, windows=ALL))
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ok(s.adv("A1", None, "lib", [(None, None)], 1), 201)
    ok(s.scan2("d1", [(None, "lib", "1.0.0")], 4), 200)
    ok(s.accept("d1", "A1", 9, 4), 201)
    ok(s.amend("A1", 5, severity=9), 200)
    want = (s.rows(), s.summary_of())
    doc = json.loads(s.req("GET", "/_test/export").content)
    bad = [s.req("GET", "/_test/export").content[:-7]]
    if isinstance(doc, dict):
        for name in doc:
            less = {k: v for k, v in doc.items() if k != name}
            bad.append(json.dumps(less).encode())
            for junk in (None, 7, "x", [1], {"a": 1}):
                if doc[name] != junk:
                    bad.append(json.dumps({**doc, name: junk}).encode())
    codes = {}
    for raw in bad:
        r = s.req("POST", "/_test/import", raw=raw)
        codes[r.status_code] = codes.get(r.status_code, 0) + 1
        assert r.status_code in (204, 422), (r.status_code, raw[:300])
        if r.status_code == 204:
            ok(s.req("POST", "/_test/import", raw=json.dumps(doc).encode()), 204)
        assert (s.rows(), s.summary_of()) == want, raw[:300]
    print(codes)
