"""Formats of spec §3 and the shapes of the request bodies.

Every function either returns the accepted value or raises `Invalid`.
"""
import json
import re
import sys

# A day has no upper bound in the spec, but a body is held to the interpreter's usual number of
# digits. Arithmetic on an accepted day (its fix-by) can be a digit longer and must still print.
MAX_DIGITS = 4300
sys.set_int_max_str_digits(MAX_DIGITS + 100)

_NUMBER = r"(0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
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


def version(value):
    return matching(value, VERSION, "version")


def version_key(value: str) -> tuple:
    """A valid version as a tuple that compares as spec §3 says."""
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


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
    obj(body, ("package", "version", "day"))
    package(body["package"])
    version(body["version"])
    integer(body["day"], 0, name="day")
    return body


def advisory_body(body):
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    ident(body["advisory_id"], "advisory_id")
    package(body["package"])
    for row in array(body["ranges"], "ranges", low=1, high=10):
        obj(row, ("introduced", "fixed"))
        for end in ("introduced", "fixed"):
            if row[end] is not None:
                version(row[end])
        if (row["introduced"] is not None and row["fixed"] is not None
                and version_key(row["introduced"]) >= version_key(row["fixed"])):
            raise Invalid("introduced is not older than fixed")
    integer(body["severity"], 0, 100, "severity")
    integer(body["likelihood"], 0, 1000, "likelihood")
    integer(body["day"], 0, name="day")
    return body


def exploited_body(body):
    obj(body, ("day",))
    integer(body["day"], 0, name="day")
    return body


def scan_body(body):
    obj(body, ("day", "packages"))
    integer(body["day"], 0, name="day")
    seen = set()
    for row in array(body["packages"], "packages"):
        obj(row, ("package", "version"))
        if package(row["package"]) in seen:
            raise Invalid("a package is listed twice")
        seen.add(row["package"])
        version(row["version"])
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
