"""R3, R26, R27: SIGKILL and restart, export and import. Needs the two containers."""
import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from common import URL2, FEED, Svc, docker, fleet, key, kill_restart, ok, wait_healthy, CONTAINER
from test_model import Walk


def observe(walk):
    s, m = walk.s, walk.m
    ops = m.token_of("ops")
    return (s.exposures(), ok(s.get("/summary", ops), 200),
            [ok(s.get(f"/deployments/{d}", ops), 200) for d in m.deps],
            [ok(s.get(f"/advisories/{a}", ops), 200) for a in m.advisories])


def replay(walk, svc, sample):
    out = []
    for caller, path, body, k in sample:
        r = svc.post(path, walk.m.token_of(caller), body, k)
        out.append((r.status_code, r.json()))
    return out


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_kill_keeps_everything(seed):
    s = Svc()
    walk = Walk(seed, s)
    for _ in range(150):
        walk.step()
    before = observe(walk)
    took = kill_restart(s)
    assert took < 60
    assert observe(walk) == before
    for caller, path, body, k in walk.history:
        status, got = walk.m.keys[(caller, k)][2:]
        r = s.post(path, walk.m.token_of(caller), body, k)
        assert (r.status_code, r.json()) == (status, got), (path, body)
    assert observe(walk) == before
    for _ in range(80):
        walk.step()
    walk.reads()


def test_kill_in_the_middle_of_writes():
    """Every answered write is true after a kill; an unanswered one happened whole or not."""
    s = Svc()
    for round_ in range(5):
        s.reset(fleet())
        answered, sent = {}, {}

        def writer(n):
            c = httpx.Client(base_url=s.url, timeout=5)
            for i in range(300):
                k, body = f"w{n}-{i}", {"package": "libz", "version": f"{n}.{i}.0", "day": 0}
                sent[k] = body
                try:
                    r = c.post("/releases", json=body, headers={
                        "Authorization": f"Bearer {FEED}", "Idempotency-Key": k})
                except httpx.HTTPError:
                    return
                answered[k] = (r.status_code, r.json())

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        time.sleep(random.uniform(0.1, 1.0))
        docker("kill", "-s", "KILL", CONTAINER)
        for t in threads:
            t.join()
        docker("start", CONTAINER)
        wait_healthy(s.url)
        s.reconnect()
        for k, body in sent.items():
            r = s.post("/releases", FEED, body, k)
            if k in answered:
                assert (r.status_code, r.json()) == answered[k], (round_, k)
            else:
                assert r.status_code == 201, (round_, k, r.status_code, r.text)
            ok(s.release(body["version"]), 409, "already_released")


def test_export_import_behaves_the_same():
    a, b = Svc(), Svc(URL2)
    for seed in (11, 12, 13):
        walk = Walk(seed, a)
        for _ in range(150):
            walk.step()
        r = a.req("GET", "/_test/export")
        document = ok(r, 200)
        b.reset(fleet(ids=["other"]))
        # re-serialised: the same JSON document with other spacing and key order
        ok(b.req("POST", "/_test/import", raw=json.dumps(document, sort_keys=True,
                                                         indent=1).encode()), 204)
        walk.s = b
        same = observe(walk)
        walk.s = a
        assert observe(walk) == same
        assert replay(walk, a, walk.history) == replay(walk, b, walk.history)
        # the same requests from here on get the same answers, plans included
        for _ in range(120):
            caller, path, body = walk.request()
            if path.endswith("exploited") and path.split("/")[2] not in walk.m.advisories:
                continue
            k = key()
            walk.carry = {}
            walk.send(caller, path, body, k)
            rb = b.post(path, walk.m.token_of(caller), body, k)
            want = walk.m.keys[(caller, k)][2:]
            assert (rb.status_code, rb.json()) == want, (path, body, rb.text, want)
        assert a.exposures(walk.m.token_of("ops")) == b.exposures(walk.m.token_of("ops"))
    # an import survives a kill too
    before = b.exposures(walk.m.token_of("ops"))
    kill_restart(b, "verify-b")
    assert b.exposures(walk.m.token_of("ops")) == before


def tampered(document):
    """Altered copies of a genuine export."""
    text = json.dumps(document)
    yield "empty object", {}
    yield "array", []
    yield "string", "x"
    yield "wrapped", {"x": document}
    if isinstance(document, dict):
        yield "extra field", {**document, "zz": 1}
        for name in document:
            yield f"without {name}", {k: v for k, v in document.items() if k != name}
    for old, new in (("feed-tok", "feed-tox"), ("1.0.0", "1.0.7"), ('"d1"', '"d9"'),
                     ("libz", "liby")):
        if old in text:
            yield f"{old}->{new}", json.loads(text.replace(old, new, 1))
    # one altered leaf at a time, whatever the format
    leaves = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, path + [k])
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + [i])
        else:
            leaves.append(path)

    walk(document, [])
    for path in leaves[:200]:
        copy_ = json.loads(text)
        node = copy_
        for part in path[:-1]:
            node = node[part]
        old = node[path[-1]]
        if isinstance(old, bool):
            node[path[-1]] = not old
        elif isinstance(old, (int, float)):
            node[path[-1]] = old + 1
        elif isinstance(old, str):
            node[path[-1]] = old[:-1] + ("0" if old[-1:] != "0" else "1")
        else:
            node[path[-1]] = 1
        yield f"leaf {path}", copy_


def test_import_refuses_what_it_did_not_produce():
    a = Svc()
    a.reset(fleet())
    for v in ("1.0.0", "1.1.0"):
        ok(a.release(v), 201)
    ok(a.advise(), 201)
    ok(a.scan("d1", 0, {"libz": "1.0.0"}), 200)
    ok(a.plan(0, 2), 201)
    document = ok(a.req("GET", "/_test/export"), 200)
    before = (a.exposures(), ok(a.get("/summary"), 200))
    accepted = []
    for name, body in tampered(document):
        r = a.req("POST", "/_test/import", raw=json.dumps(body).encode())
        if r.status_code != 422 or r.json()["error"]["code"] != "validation_failed":
            accepted.append((name, r.status_code))
    for raw in (b"", b"junk", b"[" * 100000):
        ok(a.req("POST", "/_test/import", raw=raw), 422)
    assert not accepted, accepted
    assert (a.exposures(), ok(a.get("/summary"), 200)) == before
    ok(a.req("POST", "/_test/import", body=document), 204)
    assert (a.exposures(), ok(a.get("/summary"), 200)) == before


def test_old_export_restores_the_past():
    a = Svc()
    a.reset(fleet())
    k = key()
    ok(a.release("1.0.0", k=k), 201)
    document = ok(a.req("GET", "/_test/export"), 200)
    k2 = key()
    ok(a.release("2.0.0", day=9, k=k2), 201)
    ok(a.plan(9, 0), 201)
    ok(a.req("POST", "/_test/import", body=document), 204)
    assert ok(a.get("/summary"), 200)["day"] == 0
    ok(a.release("2.0.0", day=0, k=k2), 201)
    ok(a.release("1.0.0", k=k), 201)
    ok(a.release("1.0.0"), 409, "already_released")
    ok(a.plan(9, 0), 201)
