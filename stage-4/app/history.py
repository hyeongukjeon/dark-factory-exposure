"""Exposures over time (stage-4 spec, "Exposures over time", "Late scans", "Reading what was
known").

Requests are ordered by `day`, and those of one day by the order they were accepted: a *moment*
is `(day, seq)`. A deployment runs at a moment what its last scan up to it reported, an advisory
covers at a moment what its last revision (publication, amendment, withdrawal) up to it says, and
an exposure holds from the moment both say so until the moment one stops.

Only scans can arrive late, at most `LATE` days behind the highest accepted day. So exposures are
kept as the intervals of days that are true *now*. A late scan changes only what runs from its
moment to the deployment's next scan, so the intervals are mended there (`late_scan`). Where an
advisory was itself revised in that stretch, its exposure is instead rewound to the end of the
day before and run forward again (`_rebuild`).

What was *known* at the end of day k differs from now only by the late scans accepted after day
k (and by exploit flags made after it, which touch no interval). So `late_scan` notes what each
late scan changed on the days up to then, and `view` takes those changes back.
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
        # What late scans changed, in the order they were accepted: per deployment,
        # ([known on day], [(first day, end day, advisory id, opened then or None)])
        self.undo: dict = {}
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
        if events[0][-1] <= moment:                 # nothing has been revised since
            return self.covers(package, version)
        position = bisect_right(events[0], moment)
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

    def late_scan(self, deployment_id: str, position: int, previous: dict, now: int) -> list:
        """Take into the exposures the scan at `position` of the timeline, dated before `now`,
        the highest accepted day; `previous` is what the scan before it reported. Returns and
        notes what that changed on the days before `now`: a list of
        (first day, end day, advisory id, opened before or None, opened since or None)."""
        moments, rows = self.scans[deployment_id]
        moment, day = moments[position], moments[position][0]
        new = dict(zip(*rows[position][1:]))
        until, following, then = END, {}, None
        crowded = False             # more than one later scan on the day of the next one
        if position + 1 < len(moments):
            then = moments[position + 1]
            until, following = then[0], dict(zip(*rows[position + 1][1:]))
            crowded = position + 2 < len(moments) and moments[position + 2][0] == until
        changes: list = []
        again: set = set()          # the advisories to run through all of it again
        for package in {package for package, _ in previous.items() ^ new.items()}:
            before, after = previous.get(package), new.get(package)
            gone = NONE if before is None else self.covers_at(package, before, moment)
            come = NONE if after is None else self.covers_at(package, after, moment)
            events = self.events.get(package)
            if events is None:
                continue
            differ = gone ^ come
            if events[0][-1] > moment:
                again.update(self._parted(package, before, after, differ, moment,
                                          (until, END)))
            if crowded:
                again.update(differ)
                continue
            later = following.get(package)
            stays = NONE if later is None else self.covers_at(package, later, then)
            for advisory_id in differ:
                if advisory_id not in again:
                    self._mend(deployment_id, advisory_id, advisory_id in come,
                               advisory_id in stays, day, until, now, changes)
        if again:
            changes += self._rebuild(deployment_id, day, again, now)
        if changes:
            known_on, noted = self.undo.setdefault(deployment_id, ([], []))
            for row in changes:
                known_on.append(now)
                noted.append(row[:4])
        return changes

    def _parted(self, package: tuple, before, after, differ, first: tuple, last: tuple):
        """The advisories revised between the moments `first` and `last` whose exposure can
        differ between running `before` and `after` (versions of `package`, None: none): one
        of those in `differ`, or one that holds only one of the two after some revision."""
        days, ids = self.events[package]
        for index in range(bisect_left(days, first), bisect_right(days, last)):
            advisory_id, moment = ids[index], days[index]
            if advisory_id in differ or (
                    (before is not None and self.covered_at(advisory_id, before, moment))
                    != (after is not None and self.covered_at(advisory_id, after, moment))):
                yield advisory_id

    def _mend(self, deployment_id: str, advisory_id: str, holds: bool, stays: bool, first: int,
              until, now: int, changes: list):
        """From a moment of day `first` to the next scan, on day `until`, the deployment now
        does (`holds`) or does not hold the advisory, which before was the other way round;
        `stays`: it holds it from that next scan on. The advisory is not revised in between."""
        held = self.held[deployment_id]
        marks = self.closed.setdefault(deployment_id, {})
        ends = marks.get(advisory_id, [])
        sought = until if holds else first
        # the last interval opened by day `sought`: the open one, or ends[at:at + 2]
        opened, at = held.get(advisory_id), None
        if opened is not None and opened <= sought:
            closed = END
        else:
            position = bisect_right(ends, sought)
            at = position - 1 if position & 1 else position - 2
            opened, closed = (ends[at], ends[at + 1]) if at >= 0 else (None, None)

        if holds:
            if first < min(until, now):
                changes.append((first, min(until, now), advisory_id, None, first))
            if stays and opened == until:       # the next exposure now starts earlier
                if until < min(closed, now) and until != first:
                    changes.append((until, min(closed, now), advisory_id, until, first))
                if at is None:
                    held[advisory_id] = first
                else:
                    ends[at] = first
            elif until is END:
                held[advisory_id] = first
            elif first < until:
                where = bisect_right(ends, first)
                ends[where:where] = first, until
        elif opened is not None and closed >= until:
            if first < min(until, now):
                changes.append((first, min(until, now), advisory_id, opened, None))
            rest = []                           # what is left of the interval
            if opened < first:
                rest += opened, first
            if stays:
                if until < min(closed, now) and opened != until:
                    changes.append((until, min(closed, now), advisory_id, opened, until))
                if closed is END:
                    held[advisory_id] = until
                elif until < closed:
                    rest += until, closed
            if at is None:
                if not (stays and closed is END):
                    del held[advisory_id]
                where = bisect_right(ends, opened)
                ends[where:where] = rest
            else:
                ends[at:at + 2] = rest
        if ends:
            marks[advisory_id] = ends
        else:
            marks.pop(advisory_id, None)

    def _rebuild(self, deployment_id: str, first: int, advisories: set, now: int) -> list:
        """Work out again, from day `first` on, the deployment's exposures to `advisories`, and
        return what that changed on the days before `now`, as `late_scan` does."""
        before = first - 1
        held = self.held[deployment_id]
        marks = self.closed.setdefault(deployment_id, {})
        earlier = _since(held, marks, advisories, before)
        for advisory_id in advisories:          # rewind to the end of `before`
            if held.get(advisory_id, first) > before:
                held.pop(advisory_id, None)
            found = marks.get(advisory_id)
            if found is None:
                continue
            position = bisect_right(found, before)
            if position < len(found):
                del found[position:]
                if position & 1:                # it was open then
                    held[advisory_id] = found.pop()
                if not found:
                    del marks[advisory_id]
        self._run(deployment_id, first, advisories, held, marks)
        return _changes(earlier, _since(held, marks, advisories, before), first, now)

    def _run(self, deployment_id: str, first: int, only: set, held: dict, closed: dict):
        """Run the exposures to the advisories `only` from the end of day `first - 1` to now."""
        names = {self.advisories[advisory_id]["package"] for advisory_id in only}
        ran = self.ran_at(deployment_id, first - 1)[0]
        packages = {package: ran[package] for package in names if package in ran}
        moments, rows = self.scans[deployment_id]
        # (moment, the scan's packages and versions or None, the advisory revised or None)
        steps = [(moments[index], rows[index], None)
                 for index in range(bisect_left(moments, (first,)), len(moments))]
        for package in names:
            events = self.events.get(package)
            if events is None:
                continue
            days, ids = events
            for index in range(bisect_left(days, (first,)), len(days)):
                if ids[index] in only:
                    steps.append((days[index], None, ids[index]))
        steps.sort(key=itemgetter(0))           # moments are unique
        for moment, row, advisory_id in steps:
            day = moment[0]
            if row is None:
                version = packages.get(self.advisories[advisory_id]["package"])
                holds = version is not None and self.covered_at(advisory_id, version, moment)
                if holds and advisory_id not in held:
                    held[advisory_id] = day
                elif not holds and advisory_id in held:
                    close(held, closed, advisory_id, day)
                continue
            new = {package: version for package, version in zip(row[1], row[2])
                   if package in names}
            for package in names:
                before, version = packages.get(package), new.get(package)
                if before == version:
                    continue
                gone = NONE if before is None else self.covers_at(package, before, moment)
                come = NONE if version is None else self.covers_at(package, version, moment)
                if gone != come:                # one that stays open keeps its opening day
                    for found in (gone - come) & only:
                        close(held, closed, found, day)
                    for found in (come - gone) & only:
                        held[found] = day
            packages = new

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

    def view(self, deployment_id: str, day: int, known: int) -> dict:
        """advisory id -> opened day, of the exposures open at the end of `day` as known at the
        end of day `known`."""
        held = self.held_at(deployment_id, day)
        found = self.undo.get(deployment_id)
        if found is not None:
            known_on, rows = found
            # later than `day + LATE` nothing dated up to `day` can have been accepted
            start = bisect_right(known_on, known)
            for index in range(bisect_right(known_on, day + LATE) - 1, start - 1, -1):
                first, end, advisory_id, opened = rows[index]
                if first <= day < end:
                    if opened is None:
                        held.pop(advisory_id, None)
                    else:
                        held[advisory_id] = opened
        return held


def _since(held: dict, marks: dict, advisories: list, day: int) -> dict:
    """advisory id -> [(opened, closed)] of the exposures to `advisories` that hold at the end
    of any day after `day`."""
    found = {}
    for advisory_id in advisories:
        spans = []
        ends = marks.get(advisory_id)
        if ends and ends[-1] > day + 1:
            position = bisect_right(ends, day + 1) & ~1
            spans = [(ends[n], ends[n + 1]) for n in range(position, len(ends), 2)]
        opened = held.get(advisory_id)
        if opened is not None:
            spans.append((opened, END))
        if spans:
            found[advisory_id] = spans
    return found


def _changes(earlier: dict, later: dict, first: int, end: int) -> list:
    """Where, on the days from `first` to before `end`, the two sets of intervals differ."""
    changes = []
    for advisory_id in earlier.keys() | later.keys():
        old, new = earlier.get(advisory_id, ()), later.get(advisory_id, ())
        if old == new:
            continue
        days = sorted({first, end}.union(day for span in (*old, *new) for day in span
                                         if first < day < end))
        for low, high in zip(days, days[1:]):
            before, since = (next((opened for opened, closed in spans if opened <= low < closed),
                                  None) for spans in (old, new))
            if before != since:
                changes.append((low, high, advisory_id, before, since))
    return changes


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
