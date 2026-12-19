"""Spec "Versions": each ecosystem's text grammar, order and sameness, over HTTP.

The order oracle: an advisory with range [a, b) is accepted exactly when a is older than b.
"""
import itertools
import random
import uuid

import pytest

from model2 import ECOS, S2, cmp, fleet2, ok, parse

# Strictly increasing; texts inside one tuple are the same version.
CHAINS = {
    "plain": [("0.0.0",), ("0.0.1",), ("1.9.0",), ("1.10.0",), ("999999999.0.0",)],
    "heron": [("0.9",), ("1.0.dev0",), ("1.0.dev1",), ("1.0a0",), ("1.0a1",), ("1.0b0",),
              ("1.0rc1",), ("1.0rc10",), ("1", "1.0", "1.0.0.0.0", "0!1.0"), ("1.0.post0",),
              ("1.0.post1",), ("1.0.0.0.1.dev0",), ("1.0.0.0.1",), ("1.1",), ("1.9",), ("1.10",),
              ("1!0.1",), ("2!0",)],
    "crane": [("0~",), ("0", "00", "0:0", "0-0", "0:00-00"), ("1.0~~",), ("1.0~~a",),
              ("1.0~",), ("1.0~rc1",), ("1.0", "1.00", "1.000-0", "0:1.0"), ("1.0-1",),
              ("1.0-1a",), ("1.0-2",), ("1.0A",), ("1.0Z",), ("1.0a",), ("1.0a.",), ("1.0z",),
              ("1.0.",), ("1.0.1",), ("1.0+",), ("1.0+dfsg",), ("1.2",), ("1.2.3",), ("1.9",),
              ("1.10",), ("2~",), ("2",), ("1:0",), ("2:0.1",)],
}
# wren: the text's rules as written ("a numeric identifier is newer than an alphanumeric one")
CHAINS["wren"] = [("0.9.9",), ("1.0.0--",), ("1.0.0-Z",), ("1.0.0-a",),
                  ("1.0.0-a.a",), ("1.0.0-a.1",), ("1.0.0-alpha",), ("1.0.0-alpha.1",),
                  ("1.0.0-beta",), ("1.0.0-beta.2",), ("1.0.0-beta.11",), ("1.0.0-rc.1", "1.0.0-rc.1+x"),
                  ("1.0.0-0",), ("1.0.0-0.0",), ("1.0.0-2",), ("1.0.0-10",),
                  ("1.0.0", "1.0.0+exp.7", "1.0.0+001", "1.0.0+-", "1.0.0+12345678901"),
                  ("1.0.1-alpha",), ("1.0.1",), ("1.10.0",), ("10.0.0",)]

INVALID = {
    "plain": ["1.0", "01.0.0", "1.0.0-a", "1.0.0+b", "1.0.0 ", " 1.0.0", "1.0.0\n",
              "1234567890.0.0", "1.0.0.0", "v1.0.0", "", "\u0661.0.0", "1..0"],
    "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-00", "1.0.0-a..b", "1.0.0-a.",
             "1.0.0+a..b", "01.0.0", "1.0.0-a_b", "1.0.0-1234567890", "1.0.0+a+b",
             "1.0.0\n", "1.0.0-\u00e9", "1.0.0-a ", "1234567890.0.0", "1.0.0-\u0661",
             "1.0.0+" + "a" * 59],
    "heron": ["1.0.0.0.0.0", "01.0", "1.00", "1.0rc", "1.0.rc1", "1.0post1", "1.0.post",
              "1.0a1.post1", "1.0-rc1", "!1.0", "1!", "01!1.0", "1.0.dev1a", "v1.0", "1.0RC1",
              "1234567890", "1.0.a1", "1.0rc01", "1.0\n", "1.0c1", "1.0.post1.dev1", "",
              "999999999!999999999.999999999.999999999.999999999.999999999.post999999999"],
    "crane": ["a1", "~1", ".1", "+1", "1-", "-1", ":1", "01:1", "1:", "1:a", "1-1-1", "1_0",
              "1 0", "1.0-a_", "1234567890:1", "1.1234567890", "1.0-1234567890", "1:2:3",
              "1.0000000000", "", "1\n", "1.\u0661", "1." + "a" * 63, "1:-1"],
}
VALID_EDGE = {
    "plain": ["999999999.999999999.999999999", "0.0.0"],
    "wren": ["1.0.0-0a", "1.0.0--", "1.0.0-a-b", "1.0.0-01a", "1.0.0+" + "a" * 58,
             "1.0.0-123456789", "1.0.0-x+0.00"],
    "heron": ["1", "1.2.3.4.5", "0!1", "1a0", "1.post0", "1.dev0", "999999999!999999999",
              "999999999.999999999.999999999.999999999.999999999.dev999999999"[:64]],
    "crane": ["1", "1a", "1.00", "0009", "000000001", "1-a", "1-~", "1.~+.a", "0:0-0",
              "999999999:1-1", "1." + "a" * 62, "1-000000001", "1A~+.-+~.Z"],
}


@pytest.fixture(scope="module")
def s():
    svc = S2(timeout=30)
    svc.reset(fleet2())
    return svc


def aid():
    return "V" + uuid.uuid4().hex[:20]


def check_ranges(s, eco, a, b, want_older):
    r = s.adv(aid(), eco, "ord", [(a, b)])
    if want_older:
        got = ok(r, 201)["advisory"]
        assert got["ranges"] == [{"introduced": a, "fixed": b}], "ranges kept as published"
    else:
        assert r.status_code == 422, f"{eco}: {a!r} must not be older than {b!r}: {r.status_code} {r.text}"


@pytest.mark.parametrize("eco", ECOS)
def test_chain_order_and_sameness(s, eco):
    chain = CHAINS[eco]
    for group in chain:
        for a, b in itertools.permutations(group, 2):
            check_ranges(s, eco, a, b, False)
    for lo, hi in zip(chain, chain[1:]):
        for a in lo:
            for b in hi:
                check_ranges(s, eco, a, b, True)
        check_ranges(s, eco, hi[0], lo[0], False)


@pytest.mark.parametrize("eco", ECOS)
def test_released_versions_are_the_same_version(s, eco):
    """"every rule about a released version means the same version, not the same text"."""
    name = f"same-{eco}"
    for i, group in enumerate(CHAINS[eco]):
        got = ok(s.rel(eco, name, group[0]), 201)["release"]
        assert got == {"ecosystem": eco, "package": name, "version": group[0], "day": 0}
        for other in group:
            ok(s.rel(eco, name, other), 409, "already_released")
    for n, group in enumerate(CHAINS[eco]):
        ok(s.scan2("d1", [(eco, name, group[-1])]), 200)
        got = ok(s.get("/deployments/d1"), 200)["deployment"]["packages"]
        assert got == [{"ecosystem": eco, "package": name, "version": group[-1]}], "as scanned"
        got = ok(s.yank(eco, name, group[-1]), 200)["yank"]
        assert got == {"ecosystem": eco, "package": name, "version": group[0], "day": 0}, \
            "a yank names the release as it was released"
        ok(s.yank(eco, name, group[0]), 409, "already_yanked")
        ok(s.rel(eco, name, group[-1]), 409, "already_released")
    ok(s.scan2("d1", []), 200)


@pytest.mark.parametrize("eco", ECOS)
def test_invalid_text(s, eco):
    ok(s.rel(eco, "bad", CHAINS[eco][1][0]), 201)
    for text in INVALID[eco]:
        assert parse(eco, text) is None, (eco, text)
        for label, r in (("release", s.rel(eco, "bad", text)),
                         ("introduced", s.adv(aid(), eco, "bad", [(text, None)])),
                         ("fixed", s.adv(aid(), eco, "bad", [(None, text)])),
                         ("scan", s.scan2("d2", [(eco, "bad", text)])),
                         ("yank", s.yank(eco, "bad", text))):
            assert r.status_code == 422, f"{eco} {label} {text!r}: {r.status_code} {r.text}"


@pytest.mark.parametrize("eco", ECOS)
def test_valid_edges(s, eco):
    for text in VALID_EDGE[eco]:
        assert parse(eco, text) is not None, (eco, text)
        r = s.rel(eco, "edge", text)
        assert r.status_code == 201 or r.json()["error"]["code"] == "already_released", \
            f"{eco} {text!r}: {r.status_code} {r.text}"
        ok(s.adv(aid(), eco, "edge", [(None, text), (text, None)]), 201)


ALPHABET = {"crane": "01129aAbZz.+~~", "wren": "0112aAbz-"}


def random_version(r, eco):
    n = lambda: r.choice(["0", "1", "2", "10", "9"])
    if eco == "plain":
        return ".".join(n() for _ in range(3))
    if eco == "wren":
        t = ".".join(r.choice("01") for _ in range(3))
        if r.random() < .8:
            t += "-" + ".".join(r.choice(["0", "1", "2", "11", "a", "b", "A", "a1", "1a", "-", "rc"])
                                for _ in range(r.randint(1, 3)))
        if r.random() < .2:
            t += "+" + r.choice(["1", "a", "0.1"])
        return t
    if eco == "heron":
        t = r.choice(["", "", "", "0!", "1!"]) + ".".join(r.choice("0012") for _ in range(r.randint(1, 4)))
        kind = r.choice(["", "a", "b", "rc", ".post", ".dev"])
        return t + (kind + r.choice("012") if kind else "")
    t = r.choice(["", "", "0:", "1:"]) + r.choice("012")
    t += "".join(r.choice(ALPHABET["crane"]) for _ in range(r.randint(0, 5)))
    if r.random() < .5:
        t += "-" + "".join(r.choice(ALPHABET["crane"]) for _ in range(r.randint(1, 4)))
    return t


@pytest.mark.parametrize("eco", ECOS)
def test_random_order_against_model(s, eco):
    r = random.Random(f"order-{eco}")
    done = 0
    while done < 900:
        a, b = random_version(r, eco), random_version(r, eco)
        if parse(eco, a) is None or parse(eco, b) is None:
            continue
        check_ranges(s, eco, a, b, cmp(eco, a, b) < 0)
        done += 1
