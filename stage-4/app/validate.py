"""Formats of spec §3, stage-2 ecosystems and the shapes of the request bodies.

Every function either returns the accepted value or raises `Invalid`.
"""
import json
import re
import sys

from . import versions

# A day has no upper bound in the spec, but a body is held to the interpreter's usual number of
# digits. Arithmetic on an accepted day (its fix-by) can be a digit longer and must still print.
MAX_DIGITS = 4300
sys.set_int_max_str_digits(MAX_DIGITS + 100)

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class Invalid(Exception):
    """The request is `422 validation_failed`."""


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _whole_number(literal):
    if len(literal) > MAX_DIGITS:
        raise ValueError("number too long")
    return int(literal)


def parse(raw: bytes):
    """The JSON value of a request body."""
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_no_constant,
                          parse_int=_whole_number)
    except (ValueError, RecursionError) as exc:
        raise Invalid("the body is not JSON") from exc


def obj(value, required, optional=()):
    """An object with every `required` field and no field outside those named."""
    if not isinstance(value, dict):
        raise Invalid("an object is expected")
    for name in required:
        if name not in value:
            raise Invalid(f"{name} is missing")
    for name in value:
        if name not in required and name not in optional:
            raise Invalid(f"unknown field {name!r:.80}")
    return value


def integer(value, low, high=None, name="value"):
    """An integer (not a boolean, not a float) within bounds."""
    if type(value) is not int or value < low or (high is not None and value > high):
        raise Invalid(f"{name} is not an integer in range")
    return value


def text(value, name="value"):
    """A non-empty string."""
    if not isinstance(value, str) or not value:
        raise Invalid(f"{name} is not a non-empty string")
    return value


def matching(value, pattern, name):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Invalid(f"{name} is not valid")
    return value


def ident(value, name="id"):
    return matching(value, IDENT, name)


def package(value):
    return matching(value, PACKAGE, "package")


def ecosystem(value):
    if value not in versions.ECOSYSTEMS:
        raise Invalid("ecosystem is not one of " + ", ".join(versions.ECOSYSTEMS))
    return value


def package_of(row: dict) -> tuple:
    """The package an accepted body or journal record names: `(ecosystem, name)`.

    Bodies are never completed with the default, so that a retry is compared as sent."""
    return row.get("ecosystem", versions.DEFAULT), row["package"]


def named_package(row: dict) -> tuple:
    """The package `row` names, checked."""
    if "ecosystem" in row:
        ecosystem(row["ecosystem"])
    package(row["package"])
    return package_of(row)


def version(value, of):
    """What the version `value` of ecosystem `of` sorts by."""
    try:
        return versions.key(of, value)
    except ValueError as exc:
        raise Invalid(str(exc)) from exc


def array(value, name, low=0, high=None):
    if not isinstance(value, list) or len(value) < low or (high is not None and len(value) > high):
        raise Invalid(f"{name} is not a list of the right size")
    return value


def windows(value):
    array(value, "windows", low=1)
    for day in value:
        integer(day, 0, 6, "windows")
    if len(set(value)) != len(value):
        raise Invalid("windows are not distinct")
    return value


def criticality(value):
    return integer(value, 1, 5, "criticality")


# --- bodies ---------------------------------------------------------------------------

def reset_body(body):
    obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = [text(body[name], name) for name in ("feed_token", "scanner_token", "ops_token")]
    teams, deployments = set(), set()
    for team in array(body["teams"], "teams"):
        obj(team, ("team_id", "token"))
        if ident(team["team_id"], "team_id") in teams:
            raise Invalid("team_id is not unique")
        teams.add(team["team_id"])
        tokens.append(text(team["token"], "token"))
    for row in array(body["deployments"], "deployments"):
        obj(row, ("deployment_id", "team_id", "criticality", "windows"))
        if ident(row["deployment_id"], "deployment_id") in deployments:
            raise Invalid("deployment_id is not unique")
        deployments.add(row["deployment_id"])
        if ident(row["team_id"], "team_id") not in teams:
            raise Invalid("team_id is not a listed team")
        criticality(row["criticality"])
        windows(row["windows"])
    if len(set(tokens)) != len(tokens):
        raise Invalid("tokens are not unique")
    return body


def release_body(body):
    """A release: a version of a package on a day, and what that version requires."""
    obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
    of, name = named_package(body)
    version(body["version"], of)
    integer(body["day"], 0, name="day")
    if "requires" in body:
        requires(body["requires"], (of, name))
    return body


def requires(value, of_package):
    """Up to 10 requirements, each on another package of the same ecosystem, at most once."""
    of, own = of_package
    seen = set()
    for row in array(value, "requires", high=10):
        obj(row, ("package", "range"))
        name = package(row["package"])
        if name == own or name in seen:
            raise Invalid("a requirement names another package, once")
        seen.add(name)
        version_range(row["range"], of)


def version_range(value, of):
    """A range of spec §3 in the order of ecosystem `of`."""
    obj(value, ("introduced", "fixed"))
    low, high = (None if value[end] is None else version(value[end], of)
                 for end in ("introduced", "fixed"))
    if low is not None and high is not None and low >= high:
        raise Invalid("introduced is not older than fixed")


def yank_body(body):
    """A yank names a released version on a day."""
    obj(body, ("package", "version", "day"), ("ecosystem",))
    version(body["version"], named_package(body)[0])
    integer(body["day"], 0, name="day")
    return body


def advisory_body(body):
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        ("ecosystem",))
    ident(body["advisory_id"], "advisory_id")
    of = named_package(body)[0]
    for row in array(body["ranges"], "ranges", low=1, high=10):
        version_range(row, of)
    integer(body["severity"], 0, 100, "severity")
    integer(body["likelihood"], 0, 1000, "likelihood")
    integer(body["day"], 0, name="day")
    return body


def exploited_body(body):
    obj(body, ("day",), ("since",))
    day = integer(body["day"], 0, name="day")
    if "since" in body:
        integer(body["since"], 0, day, name="since")
    return body


def amendment_body(body):
    """New ranges, a new severity, or both. The versions in the ranges are checked separately,
    in the advisory's ecosystem."""
    obj(body, ("day",), ("ranges", "severity"))
    integer(body["day"], 0, name="day")
    if "ranges" not in body and "severity" not in body:
        raise Invalid("an amendment needs ranges or severity")
    if "ranges" in body:
        array(body["ranges"], "ranges", low=1, high=10)
    if "severity" in body:
        integer(body["severity"], 0, 100, "severity")
    return body


def withdrawal_body(body):
    obj(body, ("day",))
    integer(body["day"], 0, name="day")
    return body


def acceptance_body(body):
    obj(body, ("deployment_id", "advisory_id", "until", "day"))
    ident(body["deployment_id"], "deployment_id")
    ident(body["advisory_id"], "advisory_id")
    day = integer(body["day"], 0, name="day")
    integer(body["until"], day, name="until")
    return body


def scan_body(body):
    obj(body, ("day", "packages"))
    integer(body["day"], 0, name="day")
    seen = set()
    for row in array(body["packages"], "packages"):
        obj(row, ("package", "version"), ("ecosystem",))
        named = named_package(row)
        if named in seen:
            raise Invalid("a package is listed twice")
        seen.add(named)
        version(row["version"], named[0])
    return body


def freeze_body(body):
    obj(body, ("deployment_id", "from", "until", "day"))
    ident(body["deployment_id"], "deployment_id")
    day = integer(body["day"], 0, name="day")
    first = integer(body["from"], day, name="from")
    integer(body["until"], first, name="until")
    return body


def change_body(body):
    obj(body, ("day",), ("criticality", "windows"))
    integer(body["day"], 0, name="day")
    if "criticality" not in body and "windows" not in body:
        raise Invalid("a change needs criticality or windows")
    if "criticality" in body:
        criticality(body["criticality"])
    if "windows" in body:
        windows(body["windows"])
    return body


def token_body(body):
    obj(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise Invalid("name exactly one of role and team_id")
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise Invalid("role is feed or scanner")
    else:
        ident(body["team_id"], "team_id")
    text(body["token"], "token")
    integer(body["day"], 0, name="day")
    return body


def plan_body(body):
    obj(body, ("day", "slots"))
    integer(body["day"], 0, name="day")
    integer(body["slots"], 0, 1000, "slots")
    return body
