"""Exposures over time (stage-4 spec, "Exposures over time", "Late scans", "Reading what was
known").

Requests are ordered by `day`, and those of one day by the order they were accepted: a *moment*
is `(day, seq)`. A deployment runs at a moment what its last scan up to it reported, an advisory
covers at a moment what its last revision (publication, amendment, withdrawal) up to it says, and
an exposure holds from the moment both say so until the moment one stops.

Only scans can arrive late, at most `LATE` days behind the highest accepted day. So exposures are
kept as the intervals of days that are true *now*, and a late scan rewinds its deployment to the
end of the day before and runs it forward again (`rebuild`).

What was *known* at the end of day k differs from now only by the late scans accepted after day
k (and by exploit flags made after it, which touch no interval). Those scans are all dated after
k - LATE, so `view` takes the true exposures at the end of day k - LATE and runs the deployment
forward from there, leaving the later knowledge out.
"""
from bisect import bisect_left, bisect_right
from operator import itemgetter

from . import versions

# how many days below the highest accepted one a scan may be dated
LATE = 14
# the spellings of one package's versions whose covering advisories are kept
CACHED_VERSIONS = 256
# coverage as it was before a later revision, kept for this many (package, revision, version)
CACHED_PAST = 1 << 15
NONE: frozenset = frozenset()
END = float("inf")          # `(day, END)` sorts after every moment of `day`


class History:
    """The part of `State` that knows about time."""

    def __init__(self):
        # package -> {version key: version, day, yanked, requires (as published), needs}
        self.releases: dict = {}
        self.advisories: dict = {}     # id -> its current values and days
        self.bounds: dict = {}         # advisory id -> [(introduced key, fixed key)], now
        self.by_package: dict = {}     # package -> [advisory id]
        # advisory id -> ([moment], [bounds from then on], [severity from then on])
        self.revisions: dict = {}
        # package -> ([moment], [advisory id]) of the revisions of its advisories
        self.events: dict = {}
        self.covering: dict = {}       # package -> {version: {advisory id that holds it}}
        self.covering_then: dict = {}  # (package, revisions until then, version) -> the same
        # deployment id -> ([moment], [(known on day, packages, versions)]), one per scan
        self.scans: dict = {}
        # deployment id -> ([known on day], [dated]) of the late scans, in the order accepted
        self.late: dict = {}
        # the exposures open now: deployment id -> {advisory id: opened day}
        self.held: dict = {}
        # deployment id -> {advisory id: [opened, closed, ...]} of the exposures that closed
        self.closed: dict = {}

    # --- coverage ---------------------------------------------------------------------

    def covered(self, advisory_id: str, version: str) -> bool:
        """Whether `version` lies inside one of the advisory's ranges as they are now."""
        key = versions.key(self.advisories[advisory_id]["package"][0], version)
        return _inside(key, self.bounds[advisory_id])

    def covers(self, package: tuple, version: str) -> frozenset:
        """The advisories of `package` that hold `version` now."""
        cache = self.covering.get(package)
        if cache is None:
            cache = self.covering[package] = {}
        found = cache.get(version)
        if found is None:
            if len(cache) >= CACHED_VERSIONS:
                cache.clear()
            found = cache[version] = frozenset(
                advisory_id for advisory_id in self.by_package.get(package, ())
                if self.covered(advisory_id, version))
        return found

    def covered_at(self, advisory_id: str, version: str, moment: tuple) -> bool:
        moments, bounds, _ = self.revisions[advisory_id]
        position = bisect_right(moments, moment)
        if not position:
            return False                    # not yet published
        key = versions.key(self.advisories[advisory_id]["package"][0], version)
        return _inside(key, bounds[position - 1])

    def covers_at(self, package: tuple, version: str, moment: tuple) -> frozenset:
        """The advisories of `package` that held `version` at `moment`."""
        events = self.events.get(package)
        if events is None:
            return NONE
        position = bisect_right(events[0], moment)
        if position == len(events[0]):
            return self.covers(package, version)
        key = package, position, version    # the past does not change: never out of date
        found = self.covering_then.get(key)
        if found is None:
            if len(self.covering_then) >= CACHED_PAST:
                self.covering_then.clear()
            found = self.covering_then[key] = frozenset(
                advisory_id for advisory_id in self.by_package[package]
                if self.covered_at(advisory_id, version, moment))
        return found

    def severity_at(self, advisory_id: str, day: int) -> int:
        """The severity at the end of `day`, of an advisory published by then."""
        moments, _, severities = self.revisions[advisory_id]
        return severities[bisect_right(moments, (day, END)) - 1]

    # --- running a deployment through time --------------------------------------------

    def run(self, deployment_id: str, held: dict, packages: dict, first: int, last, known,
            closed):
        """Take `held` and `packages`, true at the end of day `first - 1`, to the end of day
        `last` (None: to now), with the scans known on day `known` (None: all of them).
        `held` is changed in place; exposures that close are noted in `closed` if given.
        Returns what the deployment then runs."""
        moments, rows = self.scans.get(deployment_id, ((), ()))
        start = bisect_left(moments, (first,))
        stop = len(moments) if last is None else bisect_right(moments, (last, END))
        steps = []                          # (moment, scan row or None, advisory id)
        names = set(packages)
        for index in range(start, stop):
            row = rows[index]
            if known is None or row[0] <= known:
                steps.append((moments[index], row, None))
                names.update(row[1])
        for package in names:
            events = self.events.get(package)
            if events is None:
                continue
            days, ids = events
            upto = len(days) if last is None else bisect_right(days, (last, END))
            for index in range(bisect_left(days, (first,)), upto):
                steps.append((days[index], None, ids[index]))
        steps.sort(key=itemgetter(0))       # moments are unique
        for moment, row, advisory_id in steps:
            day = moment[0]
            if row is None:                 # a revision of an advisory
                version = packages.get(self.advisories[advisory_id]["package"])
                holds = version is not None and self.covered_at(advisory_id, version, moment)
                if holds and advisory_id not in held:
                    held[advisory_id] = day
                elif not holds and advisory_id in held:
                    close(held, closed, advisory_id, day)
                continue
            new = dict(zip(row[1], row[2]))
            for package, version in new.items():
                before = packages.get(package)
                if before == version:
                    continue
                gone = NONE if before is None else self.covers_at(package, before, moment)
                come = self.covers_at(package, version, moment)
                if gone != come:            # one that stays open keeps its opening day
                    for found in gone - come:
                        close(held, closed, found, day)
                    for found in come - gone:
                        held[found] = day
            for package, version in packages.items():
                if package not in new:
                    for found in self.covers_at(package, version, moment):
                        close(held, closed, found, day)
            packages = new
        return packages

    def rebuild(self, deployment_id: str, first: int):
        """Work out the deployment's exposures again from day `first` on."""
        before = first - 1
        held = self.held[deployment_id]
        marks = self.closed.setdefault(deployment_id, {})
        reopened = {}
        for advisory_id, found in list(marks.items()):
            position = bisect_right(found, before)
            if position < len(found):
                del found[position:]
                if position & 1:            # it was open at the end of `before`
                    reopened[advisory_id] = found.pop()
                if not found:
                    del marks[advisory_id]
        for advisory_id in [a for a, opened in held.items() if opened > before]:
            del held[advisory_id]
        held.update(reopened)
        self.run(deployment_id, held, self.ran_at(deployment_id, before)[0], first, None, None,
                 marks)

    # --- the past ---------------------------------------------------------------------

    def held_at(self, deployment_id: str, day: int) -> dict:
        """advisory id -> opened day, of the exposures open at the end of `day`, as now known."""
        held = {advisory_id: opened for advisory_id, opened in self.held[deployment_id].items()
                if opened <= day}
        for advisory_id, marks in self.closed.get(deployment_id, {}).items():
            position = bisect_right(marks, day)
            if position & 1:                    # opened by then and not yet closed
                held[advisory_id] = marks[position - 1]
        return held

    def ran_at(self, deployment_id: str, day: int, known=None):
        """What the last scan up to the end of `day` reported, and that scan's day, counting
        only the scans known on day `known`."""
        moments, rows = self.scans.get(deployment_id, ((), ()))
        for index in range(bisect_right(moments, (day, END)) - 1, -1, -1):
            known_on, names, ran = rows[index]
            if known is None or known_on <= known:
                return dict(zip(names, ran)), moments[index][0]
        return {}, None

    def learnt_after(self, deployment_id: str, day: int, known: int) -> bool:
        """Whether a scan dated up to `day` was accepted only after day `known`."""
        found = self.late.get(deployment_id)
        if found is None:
            return False
        known_on, dated = found
        for index in range(bisect_right(known_on, known), len(known_on)):
            if dated[index] <= day:
                return True
            if known_on[index] > day + LATE:    # this one and all after are dated later
                break
        return False

    def view(self, deployment_id: str, day: int, known: int):
        """The exposures and packages at the end of `day` as known at the end of day `known`."""
        if not self.learnt_after(deployment_id, day, known):
            return self.held_at(deployment_id, day), self.ran_at(deployment_id, day, known)[0]
        base = known - LATE                     # everything dated up to here was known
        held = self.held_at(deployment_id, base)
        packages = self.run(deployment_id, held, self.ran_at(deployment_id, base)[0],
                            base + 1, day, known, None)
        return held, packages


def close(held: dict, closed, advisory_id: str, day: int):
    """End an exposure on `day`, noting in `closed` (if given) when it was open."""
    opened = held.pop(advisory_id)
    if closed is not None and opened < day:     # opened that day: open at the end of no day
        found = closed.get(advisory_id)
        if found is None:
            closed[advisory_id] = [opened, day]
        else:
            found.append(opened)
            found.append(day)


def _inside(key, bounds) -> bool:
    return any((low is None or key >= low) and (high is None or key < high)
               for low, high in bounds)
