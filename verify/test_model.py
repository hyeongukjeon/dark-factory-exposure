"""R4-R28, R30: random worlds, every response compared with an independent model, every plan
held to rules 3 and 4 of spec section 1, including random retries and refusals."""
import os
import random

import pytest

from common import Model, Svc, fleet, inside, key, ok, vt

SEEDS = range(int(os.environ.get("VERIFY_SEED", "7000")),
              int(os.environ.get("VERIFY_SEED", "7000")) + int(os.environ.get("VERIFY_SEEDS", "40")))


class Walk:
    def __init__(self, seed, svc):
        self.r = random.Random(seed)
        ids = self.r.sample(["d1", "d2", "d10", "D1", "d.1", "d-1", "x:y", "_z", "a", "zz"],
                            self.r.randint(2, 7))
        body = fleet(ids=ids, teams=self.r.randint(1, 3))
        for d in body["deployments"]:
            d["criticality"] = self.r.randint(1, 5)
            d["windows"] = self.r.sample(range(7), self.r.choice((1, 2, 4, 7)))
        self.s, self.m = svc, Model(body)
        self.s.reset(body)
        self.packages = ["p", "p-1", "q0"][:self.r.randint(1, 3)]
        self.history = []            # (caller, path, body, key, status, json)
        self.fresh = 0

    def version(self):
        return self.r.choice(["0.9.0", "1.0.0", "1.0.1", "1.2.0", "1.9.0", "1.10.0", "2.0.0",
                              "10.0.0"])

    def day(self):
        roll = self.r.random()
        if roll < 0.08:
            return max(0, self.m.day - self.r.randint(1, 5))
        if roll < 0.6:
            return self.m.day
        return self.m.day + self.r.choice((1, 1, 2, 3, 7, 8, 30, 91))

    def request(self):
        """(caller, path, body) of a random well-formed request."""
        r, day = self.r, self.day()
        kind = r.choices(["release", "advise", "flag", "scan", "change", "plan", "token"],
                         weights=(18, 16, 5, 28, 8, 20, 4))[0]
        aid = f"A{r.randint(1, 12)}"
        d = r.choice(list(self.m.deps))
        pk = r.choice(self.packages)
        if kind == "release":
            return "feed", "/releases", {"package": pk, "version": self.version(), "day": day}
        if kind == "advise":
            ranges = []
            for _ in range(r.randint(1, 3)):
                a, b = self.version(), self.version()
                if a == b:
                    lo, hi = r.choice(((a, None), (None, a), (None, None)))
                else:
                    lo, hi = sorted((a, b), key=vt)
                    lo, hi = r.choice(((lo, hi), (lo, hi), (lo, None), (None, hi)))
                ranges.append({"introduced": lo, "fixed": hi})
            return "feed", "/advisories", {
                "advisory_id": aid, "package": pk, "ranges": ranges,
                "severity": r.choice((0, 5, 39, 40, 69, 70, 89, 90, 100)),
                "likelihood": r.randint(0, 1000), "day": day}
        if kind == "flag":
            return "feed", f"/advisories/{aid}/exploited", {"day": day}
        if kind == "scan":
            chosen = r.sample(self.packages, r.randint(0, len(self.packages)))
            released = {p: sorted(self.m.releases.get(p, ())) for p in chosen}
            return "scanner", f"/deployments/{d}/scans", {"day": day, "packages": [
                {"package": p, "version": r.choice(released[p]) if released[p] and r.random() < 0.93
                 else self.version()} for p in chosen]}
        if kind == "change":
            body = {"day": day}
            which = r.choice(("c", "w", "cw"))
            if "c" in which:
                body["criticality"] = r.randint(1, 5)
            if "w" in which:
                body["windows"] = r.sample(range(7), r.randint(1, 7))
            return "ops", f"/deployments/{d}/changes", body
        if kind == "plan":
            return "ops", "/plans", {"day": day, "slots": r.choice((0, 1, 2, 3, 5, 20, 1000))}
        self.fresh += 1
        who = r.choice(["feed", "scanner", *sorted(self.m.teams), "t9"])
        token = r.choice([f"n{self.fresh}"] * 4 + ([] if who == "t9" else [sorted(self.m.held)[0]]) * 1)
        field = {"role": who} if who in ("feed", "scanner") else {"team_id": who}
        return "ops", "/tokens", {**field, "token": token, "day": day}

    def expect(self, path, body):
        """(status, code) of the state checks, after the key and stale_time."""
        m, parts = self.m, path.strip("/").split("/")
        if body["day"] < m.day:
            return 409, "stale_time"
        if path == "/releases":
            return ((409, "already_released") if body["version"] in m.releases.get(
                body["package"], ()) else (201, None))
        if path == "/advisories":
            return (409, "already_exists") if body["advisory_id"] in m.advisories else (201, None)
        if parts[-1] == "exploited":
            return ((409, "already_exploited") if m.advisories[parts[1]]["exploited_day"]
                    is not None else (200, None))
        if parts[-1] == "scans":
            missing = any(p["version"] not in m.releases.get(p["package"], ())
                          for p in body["packages"])
            return (409, "unknown_release") if missing else (200, None)
        if parts[-1] == "changes":
            return 200, None
        if path == "/plans":
            return (409, "already_planned") if body["day"] in m.plans else (201, None)
        if "team_id" in body and body["team_id"] not in m.teams:
            return 404, "not_found"
        return (409, "token_taken") if body["token"] in m.held else (200, None)

    def apply(self, path, body, got):
        m, parts, day = self.m, path.strip("/").split("/"), body["day"]
        m.day = day
        if path == "/releases":
            m.releases.setdefault(body["package"], set()).add(body["version"])
            assert {k: got["release"][k] for k in body} == body
        elif path == "/advisories":
            a = {**{k: v for k, v in body.items() if k not in ("day", "advisory_id")},
                 "published_day": day, "exploited_day": None}
            m.advisories[body["advisory_id"]] = a
            want = {"advisory_id": body["advisory_id"], **a}
            assert {k: got["advisory"][k] for k in want} == want
        elif parts[-1] == "exploited":
            m.advisories[parts[1]]["exploited_day"] = day
            assert got["advisory"]["exploited_day"] == day
        elif parts[-1] == "scans":
            dep = m.deps[parts[1]]
            dep["packages"] = {p["package"]: p["version"] for p in body["packages"]}
            dep["last_scan_day"] = day
        elif parts[-1] == "changes":
            m.deps[parts[1]].update({k: v for k, v in body.items() if k != "day"})
        elif path == "/plans":
            plan = got["plan"]
            assert plan["day"] == day and plan["slots"] == body["slots"]
            m.check_plan(day, body["slots"], plan["upgrades"])
            m.plans.add(day)
            # sometimes the teams carry the plan out
            if self.r.random() < 0.7:
                todo = {}
                for u in plan["upgrades"]:
                    todo.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                self.carry = todo
        else:
            who = body.get("role") or f"team:{body['team_id']}"
            del m.tokens[m.token_of(who)]
            m.tokens[body["token"]] = who
            m.held.add(body["token"])
        m.settle(day)
        if parts[-1] in ("scans", "changes"):
            want = m.record(parts[1])
            seen = got["deployment"]
            assert {k: seen[k] for k in want} | {"windows": sorted(seen["windows"])} == \
                want | {"windows": sorted(want["windows"])}

    def send(self, caller, path, body, k):
        parts = path.strip("/").split("/")
        token = self.m.token_of(caller)
        if parts[-1] == "exploited" and parts[1] not in self.m.advisories:
            ok(self.s.post(path, token, body, k), 404)
            return
        seen = self.m.keys.get((caller, k))
        response = self.s.post(path, token, body, k)
        got = response.json()
        if seen:
            if seen[:2] == (path, body):
                assert (response.status_code, got) == seen[2:], (path, body, got, seen)
            else:
                ok(response, 409, "idempotency_key_reuse")
            return
        status, code = self.expect(path, body)
        assert response.status_code == status, f"{path} {body}: want {status} {code} got " \
                                               f"{response.status_code} {response.text}"
        if code:
            assert got["error"]["code"] == code, f"{path} {body}: want {code} got {got}"
        else:
            self.apply(path, body, got)
        self.m.keys[(caller, k)] = (path, body, status, got)
        self.history.append((caller, path, body, k))

    def reads(self):
        ops = self.m.token_of("ops")
        assert self.s.exposures() == self.m.rows(), "exposures differ"
        assert ok(self.s.get("/summary", ops), 200) == self.m.summary()
        for d in self.m.deps:
            seen = ok(self.s.get(f"/deployments/{d}", ops), 200)["deployment"]
            want = self.m.record(d)
            seen["windows"] = sorted(seen["windows"])
            want["windows"] = sorted(want["windows"])
            assert {k: seen[k] for k in want} == want
        team = self.r.choice(sorted(self.m.teams))
        assert self.s.exposures(self.m.token_of(f"team:{team}")) == self.m.rows(team)

    def step(self):
        self.carry = {}
        roll = self.r.random()
        if self.history and roll < 0.06:                       # an exact retry
            self.send(*self.r.choice(self.history))
        elif self.history and roll < 0.09:                     # a key reused
            caller, _, _, k = self.r.choice(self.history)
            for _ in range(50):
                other, path, body = self.request()
                if other == caller:
                    self.send(caller, path, body, k)
                    break
        else:
            caller, path, body = self.request()
            self.send(caller, path, body, key())
        for d, changes in self.carry.items():
            packages = {**self.m.deps[d]["packages"], **changes}
            self.send("scanner", f"/deployments/{d}/scans",
                      {"day": self.m.day, "packages": [
                          {"package": p, "version": v} for p, v in packages.items()]}, key())


@pytest.mark.parametrize("seed", SEEDS)
def test_world(seed):
    svc = Svc()
    walk = Walk(seed, svc)
    for step in range(220):
        walk.step()
        if step % 9 == 8:
            walk.reads()
    walk.reads()
    assert svc.slowest[0] < 1.0, svc.slowest
    svc.http.close()
