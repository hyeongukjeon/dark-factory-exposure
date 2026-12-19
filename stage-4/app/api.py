"""The HTTP contract, independent of the HTTP server.

Every request is checked in the order of spec §4: the token, what the caller may do, the ids
in the path, the body, a repeated key, `stale_time`, then the state the request needs.
"""
import gc
import hashlib
import json
import re
import threading
import time
from urllib.parse import parse_qs, unquote

from . import validate, versions, web
from .planner import plan
from .history import LATE
from .state import State
from .store import (FIRST_FORMAT, FORMAT, BadDocument, Store, encode, open_document,
                    replay)

DASHBOARD = web.page()
# the longest a read waits for a plan being worked out, should one ever overrun
READ_HOLD = 0.8
# past days whose totals are taken in the background after a restart or an import
WARMED_DAYS = 400
# seconds without a request before that goes on
QUIET = 0.05


class Refusal(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def not_found(message="no such thing"):
    return Refusal(404, "not_found", message)


def invalid(message):
    return Refusal(422, "validation_failed", message)


def dumps(value) -> str:
    return json.dumps(value, separators=(",", ":"))


def error_body(refusal: Refusal) -> str:
    return dumps({"error": {"code": refusal.code, "message": refusal.message}})


def header_text(headers, name: str):
    value = headers.get(name)
    if value is None:
        return None
    value = str(value).strip(" \t")
    try:                              # headers arrive as latin-1; clients may send UTF-8
        return value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return value


class Api:
    def __init__(self, directory: str):
        self.store = Store(directory)
        # `writing` is held through a change, one at a time; `lock` only while the state is
        # read or a change is put into it. Taken in that order.
        self.writing = threading.Lock()
        self.lock = threading.Lock()
        # Plans line up here first, so that another change waits for the one plan being worked
        # out and not for every plan in the queue.
        self.planning = threading.Lock()
        # Unset while a plan is worked out. Threads share one interpreter lock, so readers that
        # keep arriving would take most of the planner's time and make both late.
        self.no_plan = threading.Event()
        self.no_plan.set()
        self.serving = set()        # the threads answering a request
        self.asked = 0.0            # when the last request came in or was answered
        self.state, self.journal = self.store.load()
        self.warm(self.state)
        # (path pattern, {method: (who may call, handler)}); None needs no token
        self.routes = [(re.compile(pattern), methods) for pattern, methods in (
            (r"/health", {"GET": (None, self.health)}),
            (r"/dashboard", {"GET": (None, self.dashboard)}),
            (r"/_test/reset", {"POST": (None, self.reset)}),
            (r"/_test/export", {"GET": (None, self.export)}),
            (r"/_test/import", {"POST": (None, self.import_)}),
            (r"/tokens", {"POST": (("ops",), self.new_token)}),
            (r"/releases", {"POST": (("feed",), self.release)}),
            (r"/advisories", {"POST": (("feed",), self.advisory)}),
            (r"/advisories/([^/]+)", {"GET": (("ops",), self.get_advisory)}),
            (r"/advisories/([^/]+)/exploited", {"POST": (("feed",), self.exploited)}),
            (r"/deployments/([^/]+)", {"GET": (("team", "ops"), self.get_deployment)}),
            (r"/deployments/([^/]+)/scans", {"POST": (("scanner",), self.scan)}),
            (r"/deployments/([^/]+)/changes", {"POST": (("ops",), self.change)}),
            (r"/exposures", {"GET": (("team", "ops"), self.exposures)}),
            (r"/summary", {"GET": (("ops",), self.summary)}),
            (r"/plans", {"POST": (("ops",), self.plan)}),
            (r"/yanks", {"POST": (("feed",), self.yank)}),
            (r"/freezes", {"POST": (("team", "ops"), self.freeze)}),
            (r"/advisories/([^/]+)/amendments", {"POST": (("feed",), self.amend)}),
            (r"/advisories/([^/]+)/withdrawal", {"POST": (("feed",), self.withdraw)}),
            (r"/acceptances", {"POST": (("team", "ops"), self.accept)}),
        )]

    def handle(self, method: str, target: str, headers, body: bytes):
        """The status and body (bytes or None) that answer one request."""
        thread = threading.get_ident()
        self.serving.add(thread)
        try:
            return self.route(method, target, headers, body)
        finally:
            self.asked = time.monotonic()
            self.serving.discard(thread)

    def route(self, method: str, target: str, headers, body: bytes):
        path, _, query = target.partition("?")
        if method == "GET":
            # until this one plan is done, not those queued behind it
            self.no_plan.wait(READ_HOLD)
        try:
            for pattern, methods in self.routes:
                match = pattern.fullmatch(path)
                if match and method in methods:
                    roles, handler = methods[method]
                    ids = [unquote(part) for part in match.groups()]
                    return handler(Request(path, ids, query, headers, body, roles))
            raise not_found("no such endpoint")
        except Refusal as refusal:
            return refusal.status, error_body(refusal).encode("ascii")

    # --- checks -----------------------------------------------------------------------

    def caller(self, request) -> str:
        """Who is calling, if they may make this call. Called with the lock held."""
        value = header_text(request.headers, "Authorization") or ""
        scheme, _, token = value.partition(" ")
        caller = self.state.tokens.get(token.strip(" ")) if scheme.lower() == "bearer" else None
        if caller is None:
            raise Refusal(401, "unauthenticated", "a known bearer token is required")
        if caller.partition(":")[0] not in request.roles:
            raise Refusal(403, "forbidden", "this token may not make this call")
        return caller

    def visible(self, caller: str, deployment_id: str) -> dict:
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None or (caller != "ops" and caller != "team:" + deployment["team_id"]):
            raise not_found("no such deployment")
        return deployment

    def known_advisory(self, advisory_id: str) -> dict:
        advisory = self.state.advisories.get(advisory_id)
        if advisory is None:
            raise not_found("no such advisory")
        return advisory

    # --- writes -----------------------------------------------------------------------

    def write(self, request, validator, action, path_check=None, body_check=None, late=0):
        """The common course of the POSTs that carry an idempotency key.

        `action(body, *ids)` returns (record, status, response) or raises a `Refusal` for
        what the state does not allow; a fourth item is what to remember in place of the
        response, when the state can make it again. `body_check` is what of the body's validity depends on
        the ids in the path; `late` is how far below the highest day this request may be."""
        body, problem, digest = None, None, None
        key = header_text(request.headers, "Idempotency-Key")
        try:
            parsed = validate.parse(request.body)
            body = validator(parsed)
            if key is None or not 1 <= len(key) <= 200:
                raise validate.Invalid("Idempotency-Key of 1 to 200 characters is required")
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        except validate.Invalid as exc:
            problem = invalid(str(exc))
        with self.writing:
            with self.lock:
                caller = request.caller = self.caller(request)
                if path_check:
                    path_check(*request.ids)
                if problem:
                    raise problem
                if body_check:
                    try:
                        body_check(body, *request.ids)
                    except validate.Invalid as exc:
                        raise invalid(str(exc)) from exc
                journal = self.journal
                seen = self.state.responses.get((caller, key))
                earliest = self.state.day
                if late:
                    earliest = max(earliest - late, self.state.late_floor)
                stale = seen is None and body["day"] < earliest
            if seen:
                path, earlier, status, response = seen
                if (path, earlier) != (request.path_id, digest):
                    raise Refusal(409, "idempotency_key_reuse",
                                  "this key was used for a different request")
                if isinstance(response, tuple):
                    with self.lock:
                        response = dumps({"deployment": self.deployment_record(
                            response[0], **self.state.scan_answer(response))})
                upto = journal.size
            else:
                # Without `lock`, so reads are answered while a plan is worked out: only the
                # holder of `writing` changes anything an action looks at.
                try:
                    if stale:
                        raise Refusal(409, "stale_time",
                                      f"day {body['day']} is before day {earliest}")
                    record, status, answer, *short = action(body, *request.ids)
                    response = dumps(answer)
                except Refusal as refusal:
                    record, status, short = {"k": "none"}, refusal.status, []
                    response = error_body(refusal)
                record["idem"] = [caller, key, request.path_id, digest, status,
                                  short[0] if short else response]
                with self.lock:
                    if record["k"] != "none" and record["day"] > self.state.day:
                        record["ended"] = self.state.ended()
                    line = encode(record)
                    upto = journal.append(line)
                    self.state.apply(record)
        journal.sync(upto)
        journal.pack()
        return status, response.encode("ascii")

    def release(self, request):
        def action(body):
            of, name = validate.package_of(body)
            if versions.key(of, body["version"]) in self.state.releases.get((of, name), ()):
                raise Refusal(409, "already_released", "this version is already released")
            release = {"ecosystem": of, "package": name, "version": body["version"],
                       "day": body["day"], "requires": body.get("requires", [])}
            return {"k": "release", **release}, 201, {"release": release}
        return self.write(request, validate.release_body, action)

    def yank(self, request):
        def action(body):
            of, name = validate.package_of(body)
            release = self.state.releases.get((of, name), {}).get(
                versions.key(of, body["version"]))
            if release is None:
                raise Refusal(409, "unknown_release", "this version has not been released")
            if release["yanked"]:
                raise Refusal(409, "already_yanked", "this release is already yanked")
            # the answer names the release as it was released
            yank = {"ecosystem": of, "package": name, "version": release["version"],
                    "day": body["day"]}
            return {"k": "yank", **yank}, 200, {"yank": yank}
        return self.write(request, validate.yank_body, action)

    def freeze(self, request):
        def action(body):
            # the deployment is named in the body, so it is looked up with the state
            self.visible(request.caller, body["deployment_id"])
            freeze = {name: body[name] for name in ("deployment_id", "from", "until", "day")}
            return {"k": "freeze", **freeze}, 201, {"freeze": freeze}
        return self.write(request, validate.freeze_body, action)

    def advisory(self, request):
        def action(body):
            if body["advisory_id"] in self.state.advisories:
                raise Refusal(409, "already_exists", "this advisory is already known")
            of, name = validate.package_of(body)
            answer = {"advisory_id": body["advisory_id"], "ecosystem": of, "package": name,
                      **{field: body[field] for field in ("ranges", "severity", "likelihood")},
                      "published_day": body["day"], "exploited_day": None,
                      "amended_day": None, "withdrawn_day": None}
            return {"k": "advisory", **body}, 201, {"advisory": answer}
        return self.write(request, validate.advisory_body, action)

    def advisory_record(self, advisory_id: str) -> dict:
        advisory = self.state.advisories[advisory_id]
        of, name = advisory["package"]
        return {"advisory_id": advisory_id, "ecosystem": of, "package": name,
                **{field: advisory[field] for field in
                   ("ranges", "severity", "likelihood", "published_day", "exploited_day",
                    "amended_day", "withdrawn_day")}}

    def standing_advisory(self, advisory_id: str) -> dict:
        advisory = self.state.advisories[advisory_id]
        if advisory["withdrawn_day"] is not None:
            raise Refusal(409, "withdrawn", "this advisory has been withdrawn")
        return advisory

    def exploited(self, request):
        def action(body, advisory_id):
            advisory = self.standing_advisory(advisory_id)
            if advisory["exploited_day"] is not None:
                raise Refusal(409, "already_exploited", "already flagged as exploited")
            since = body.get("since", body["day"])
            if since < advisory["published_day"]:
                raise Refusal(409, "before_publication", "since is before the publication")
            answer = {**self.advisory_record(advisory_id), "exploited_day": since}
            return ({"k": "exploit", "advisory_id": advisory_id, **body}, 200,
                    {"advisory": answer})
        return self.write(request, validate.exploited_body, action, self.known_advisory)

    def amend(self, request):
        def action(body, advisory_id):
            self.standing_advisory(advisory_id)
            values = {name: body[name] for name in ("ranges", "severity") if name in body}
            answer = {**self.advisory_record(advisory_id), **values, "amended_day": body["day"]}
            record = {"k": "amend", "advisory_id": advisory_id, **body}
            return record, 200, {"advisory": answer}

        def ranges_of_its_ecosystem(body, advisory_id):
            of = self.state.advisories[advisory_id]["package"][0]
            for row in body.get("ranges", ()):
                validate.version_range(row, of)
        return self.write(request, validate.amendment_body, action, self.known_advisory,
                          ranges_of_its_ecosystem)

    def withdraw(self, request):
        def action(body, advisory_id):
            self.standing_advisory(advisory_id)
            answer = {**self.advisory_record(advisory_id), "withdrawn_day": body["day"]}
            record = {"k": "withdraw", "advisory_id": advisory_id, **body}
            return record, 200, {"advisory": answer}
        return self.write(request, validate.withdrawal_body, action, self.known_advisory)

    def accept(self, request):
        def action(body):
            # the deployment is named in the body, so it is looked up with the state
            deployment_id, advisory_id = body["deployment_id"], body["advisory_id"]
            self.visible(request.caller, deployment_id)
            if advisory_id not in self.state.held[deployment_id]:
                raise Refusal(409, "not_exposed", "there is no open exposure to accept")
            record = {"k": "accept", **body}
            answer = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                      "from": body["day"], "until": body["until"]}
            return record, 201, {"acceptance": answer}
        return self.write(request, validate.acceptance_body, action)

    def deployment_record(self, deployment_id: str, **changes) -> dict:
        deployment = {**self.state.deployments[deployment_id], **changes}
        return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
                "criticality": deployment["criticality"], "windows": deployment["windows"],
                "packages": [{"ecosystem": of, "package": name, "version": version}
                             for (of, name), version in deployment["packages"].items()],
                "last_scan_day": deployment["last_scan_day"]}

    def deployment_exists(self, deployment_id: str):
        self.visible("ops", deployment_id)

    def scan(self, request):
        def action(body, deployment_id):
            packages = sorted([*validate.package_of(row), row["version"]]
                              for row in body["packages"])
            for of, name, version in packages:
                if versions.key(of, version) not in self.state.releases.get((of, name), ()):
                    raise Refusal(409, "unknown_release",
                                  f"{of} {name} {version} has not been released")
            record = {"k": "scan", "deployment_id": deployment_id, "day": body["day"],
                      "packages": packages}
            # the deployment as it then is: a late scan may be older than what it runs
            last = self.state.deployments[deployment_id]["last_scan_day"]
            if last is not None and body["day"] < last:
                return record, 200, {"deployment": self.deployment_record(deployment_id)}
            answer = self.deployment_record(
                deployment_id, last_scan_day=body["day"],
                packages={(of, name): version for of, name, version in packages})
            return (record, 200, {"deployment": answer},
                    [answer["criticality"], answer["windows"]])
        return self.write(request, validate.scan_body, action, self.deployment_exists,
                          late=LATE)

    def change(self, request):
        def action(body, deployment_id):
            values = {name: body[name] for name in ("criticality", "windows") if name in body}
            answer = self.deployment_record(deployment_id, **values)
            record = {"k": "change", "deployment_id": deployment_id, **body}
            return record, 200, {"deployment": answer}
        return self.write(request, validate.change_body, action, self.deployment_exists)

    def new_token(self, request):
        def action(body):
            if "team_id" in body:
                if body["team_id"] not in self.state.teams:
                    raise not_found("no such team")
                who, caller = {"team_id": body["team_id"]}, "team:" + body["team_id"]
            else:
                who, caller = {"role": body["role"]}, body["role"]
            if body["token"] in self.state.used_tokens:
                raise Refusal(409, "token_taken", "that token is or was in use")
            record = {"k": "token", "caller": caller, "token": body["token"], "day": body["day"]}
            return record, 200, {"token": {**who, "day": body["day"]}}
        return self.write(request, validate.token_body, action)

    def plan(self, request):
        def action(body):
            state, day, slots = self.state, body["day"], body["slots"]
            if day in state.plans:
                raise Refusal(409, "already_planned", "this day already has a plan")
            self.no_plan.clear()
            gc.disable()            # a collection would add to the time, and there is no rush
            standing = {advisory_id: advisory
                        for advisory_id, advisory in state.advisories.items()
                        if advisory["withdrawn_day"] is None}
            recent = {then: upgrades for then, upgrades in state.plans.items()
                      if day - LATE <= then < day}
            upgrades = plan(day, slots, state.deployments, state.releases, standing,
                            state.open, state.freezes, state.accepted_on(day), recent)
            record = {"k": "plan", "day": day, "slots": slots, "upgrades": upgrades}
            return record, 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}
        with self.planning:
            collecting = gc.isenabled()
            try:
                return self.write(request, validate.plan_body, action)
            finally:                # after the plan is in the journal and the state
                if collecting:
                    gc.enable()
                self.no_plan.set()

    # --- reads ------------------------------------------------------------------------

    def health(self, request):
        return 200, b'{"status":"ok"}'

    def dashboard(self, request):
        return 200, DASHBOARD, "text/html; charset=utf-8"

    def get_advisory(self, request):
        with self.lock:
            self.caller(request)
            self.known_advisory(request.ids[0])
            answer = dumps({"advisory": self.advisory_record(request.ids[0])})
        return 200, answer.encode("ascii")

    def as_of(self, query: dict):
        """The day `as_of` names, or None without one. Called with the lock held."""
        value = query.get("as_of", [None])[0]
        if value is None:
            return None
        if len(value) <= validate.MAX_DIGITS and re.fullmatch(r"[0-9]+", value):
            day = int(value)
            if self.state.floor <= day <= self.state.day:
                return day
        raise invalid(f"as_of is a day from {self.state.floor} to {self.state.day}")

    def known(self, query: dict, day):
        """The day `known` names, or None without one; `day` is what `as_of` named. Called
        with the lock held."""
        value = query.get("known", [None])[0]
        if value is None:
            return None
        if day is None:
            raise invalid("known comes with as_of")
        low = max(day, self.state.late_floor)
        if len(value) <= validate.MAX_DIGITS and re.fullmatch(r"[0-9]+", value):
            if low <= int(value) <= self.state.day:
                return int(value)
        raise invalid(f"known is a day from {low} to {self.state.day}")

    def get_deployment(self, request):
        query = parse_qs(request.query, keep_blank_values=True)
        deployment_id = request.ids[0]
        with self.lock:
            self.visible(self.caller(request), deployment_id)
            day = self.as_of(query)
            then = (self.state.deployment_at(deployment_id, day)
                    if self.state.past(day) else {})
            answer = dumps({"deployment": self.deployment_record(deployment_id, **then)})
        return 200, answer.encode("ascii")

    def exposures(self, request):
        query = parse_qs(request.query, keep_blank_values=True)
        with self.lock:
            caller = self.caller(request)
            wanted = query.get("deployment_id", [None])[0]
            if wanted is not None:
                self.visible(caller, wanted)
                deployment_ids = [wanted]
            elif caller == "ops":
                deployment_ids = self.state.order
            else:
                deployment_ids = self.state.team_order[caller.partition(":")[2]]
            limit = query.get("limit", ["100"])[0]
            if not re.fullmatch(r"[0-9]{1,9}", limit) or not 1 <= int(limit) <= 500:
                raise invalid("limit is from 1 to 500")
            after = query.get("after", [None])[0]
            if after is not None:
                after = after.split("/")
                if len(after) != 2 or not all(validate.IDENT.fullmatch(part) for part in after):
                    raise invalid("after is <deployment_id>/<advisory_id>")
            ecosystem = query.get("ecosystem", [None])[0]
            if ecosystem is not None and ecosystem not in versions.ECOSYSTEMS:
                raise invalid("ecosystem is one of " + ", ".join(versions.ECOSYSTEMS))
            day = self.as_of(query)
            rows, more = self.state.exposures(deployment_ids, after, int(limit), ecosystem,
                                              day, self.known(query, day))
        return 200, dumps({"exposures": rows, "has_more": more}).encode("ascii")

    def summary(self, request):
        query = parse_qs(request.query, keep_blank_values=True)
        with self.lock:
            self.caller(request)
            day = self.as_of(query)
            known = self.known(query, day)
            answer = (self.state.summary_at(day, known) if self.state.past(day)
                      else self.state.summary())
        return 200, dumps(answer).encode("ascii")

    # --- test endpoints ---------------------------------------------------------------

    def reset(self, request):
        try:
            body = validate.reset_body(validate.parse(request.body))
        except validate.Invalid as exc:
            raise invalid(str(exc)) from exc
        line = encode({"k": "reset", "body": body})
        state = replay(line)
        with self.writing, self.lock:
            self.journal = self.store.replace(line)
            self.state = state
        return 204, None

    def export(self, request):
        with self.lock:
            journal, size = self.journal, self.journal.size
        return 200, journal.document(size)

    def import_(self, request):
        try:
            data, form, packed = open_document(validate.parse(request.body))
            state: State = replay(data)
        except (validate.Invalid, BadDocument) as exc:
            raise invalid(str(exc)) from exc
        # No late scan and no `known` reaches before the last day of an earlier stage's
        # document, and `as_of` of a stage-1 or stage-2 one goes back no further either
        # (spec, "Upgrades"). Journalled, to survive restarts and exports.
        floors = [] if form == FORMAT else ["late_floor"]
        if form == FIRST_FORMAT:
            floors.append("floor")
        for kind in floors:
            floor = {"k": kind, "day": state.day}
            state.apply(floor)
            data += encode(floor)
        with self.writing, self.lock:
            self.journal = self.store.replace(data, packed)
            self.state = state
        self.warm(state)
        return 204, None

    def warm(self, state: State):
        """After a restart or an import, take the totals of the past days while no request
        is being answered, so that many first reads of them at once do not queue behind one another."""
        def run():
            day = 0
            while day < min(state.day, WARMED_DAYS) and self.state is state:
                if self.serving or time.monotonic() - self.asked < QUIET:
                    time.sleep(QUIET)
                    continue
                with self.lock:
                    state.warm(day)
                day += 1
                time.sleep(0.001)
        threading.Thread(target=run, daemon=True).start()


class Request:
    def __init__(self, path, ids, query, headers, body, roles):
        self.ids, self.query, self.headers, self.body, self.roles = ids, query, headers, body, roles
        # the path with its ids decoded, so that two spellings of one path are one path
        self.path_id = unquote(path)
