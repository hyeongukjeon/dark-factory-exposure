"""Ecosystems, and how each writes and orders its versions (stage-2 spec, "Versions").

`key(ecosystem, text)` is what a version sorts by. Two versions are *the same version* exactly
when their keys are equal, however they are written, so keys (not texts) identify releases.
Records keep the text they were given.

A package is the pair `(ecosystem, name)`; pairs sort by ecosystem name, then package name.
"""
import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT = "plain"                  # a release, advisory or scan entry that names none
LONGEST = 64                       # characters of a version

_N = r"(?:0|[1-9][0-9]{0,8})"      # a number: at most 9 digits, no leading zero
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_IDS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_IDS}))?(?:\+{_IDS})?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(r"(?:((?:0|[1-9][0-9]{0,8})):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_HERON_PARTS = 5
_RUN = re.compile(r"([^0-9]*)([0-9]*)")
_CRANE_ORDER = {"~": -1, ".": 300, "+": 301}    # the end of a run is 0, letters are their code
_CRANE_END = ((0,), 0)                          # what a part that has run out compares as


def _plain(text):
    found = _PLAIN.fullmatch(text)
    return found and tuple(int(part) for part in found.groups())


def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core + (1, ())                   # newer than any of its pre-releases
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if len(identifier) > 9 or (identifier != "0" and identifier[0] == "0"):
                return None
            identifiers.append((1, int(identifier)))    # newer than an alphanumeric one
        else:
            identifiers.append((0, identifier))
    return core + (0, tuple(identifiers))


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    parts = [int(part) for part in release.split(".")]
    parts += [0] * (_HERON_PARTS - len(parts))
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return (int(epoch or 0), *parts, _HERON_RANK[kind], int(number or 0))


def _crane_part(text):
    """The alternating non-digit and digit runs of an upstream part or a revision."""
    runs = []
    for letters, digits in _RUN.findall(text):
        if len(digits) > 9:
            return None
        if letters or digits:
            order = tuple(_CRANE_ORDER.get(char) or ord(char) for char in letters)
            runs.append((order + (0,), int(digits or 0)))
    return (*runs, _CRANE_END)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found:
        return None
    epoch, upstream, revision = found.groups()
    upstream, revision = _crane_part(upstream), _crane_part(revision or "0")
    if upstream is None or revision is None:
        return None
    return int(epoch or 0), upstream, revision


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=1 << 16)
def _key(ecosystem, text):
    return _PARSERS[ecosystem](text)


def key(ecosystem: str, text) -> tuple:
    """What `text` sorts by among versions of `ecosystem`.

    Raises ValueError when `text` is not a version of that ecosystem."""
    if isinstance(text, str) and len(text) <= LONGEST:
        found = _key(ecosystem, text)
        if found is not None:
            return found
    raise ValueError(f"not a {ecosystem} version")
