"""The service's state, changed only by applying journal records.

`State.apply` is the single way anything changes, both while serving and while replaying a
journal after a restart or an import, so the two cannot drift apart. It must not fail for a
record the service wrote: every check happens before the record is written.

A replay may apply millions of openings and closings (spec §2 bounds how long an import may
take), so applying a record only keeps the exposures (see `history`) up to date. What is derived
from them, the sorted lists, the top-level packages and the summary's totals, is brought up to
date when it is read.

Reading the past (`as_of`, `known`) shows the fleet as it stood at the end of a day. Changes,
advisories' revisions and acceptances never carry a day below the highest accepted one, so each
is found by its own day; scans and exploit flags can also say something about earlier days, and
keep the day on which that became known.

A summary of the past must be quick for any pair of days, so the totals of each past day are kept
as they were when it ended, per advisory and without the exploit flags (`Totals`). What late scans
accepted later changed of them is added up (`_overlay`) as far as `known` reaches. Both are worked
out when a day ends and travel in the journal (`ended`), so that a restart or an import starts with
them.
"""
import heapq
from bisect import bisect_left, bisect_right
from sys import intern

from . import versions
from .history import History, LATE, NONE, close
from .validate import package_of

NEVER = float("inf")        # the fix-by day of an accepted exposure, as the totals see it


def fix_after(severity: int) -> int:
    """Days from opening to fix-by (spec §9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


class Totals:
    """The open exposures at the end of one day, counted as if none were exploited."""

    __slots__ = ("count", "overdue", "risk", "open_of", "risk_of")

    def __init__(self):
        self.count = self.overdue = self.risk = 0
        self.open_of: dict = {}     # advisory id -> open exposures to it
        self.risk_of: dict = {}     # advisory id -> their weight


class State(History):
    def __init__(self):
        super().__init__()
        self.teams: set = set()
        self.deployments: dict = {}    # id -> team_id, criticality, windows, packages, last_scan_day
        self.order: list = []          # deployment ids, sorted
        self.team_order: dict = {}     # team_id -> its deployment ids, sorted
        self.tokens: dict = {}         # current token -> caller
        self.current: dict = {}        # caller -> current token
        self.used_tokens: set = set()  # every token any caller holds or has held
        self.day = 0                   # highest accepted day
        self.seq = 0                   # records applied: the order within a day
        self.floor = 0                 # the oldest day `as_of` may name (see the import)
        self.late_floor = 0            # the oldest day of a scan or of `known` (likewise)
        # a package is (ecosystem, name); a version is identified by `versions.key`
        self.freezes: dict = {}        # deployment id -> [(from, until)], only the frozen ones
        # deployment id -> {advisory id: ([from], [highest until of those so far])}
        self.accepts: dict = {}
        self.running: dict = {}        # package -> {deployment id}, as of the latest scans
        self.package_lists: dict = {}  # one copy of each list of packages scans name
        self.settings: dict = {}       # ([days], [(criticality, windows) at the end of it])
        self.plans: dict = {}          # day -> the plan's upgrades
        self.responses: dict = {}      # (caller, key) -> (path, body hash, status, response)
        # derived
        self.tops: dict = {}           # deployment id -> {package: its top-level packages}
        self.totals: dict = {}         # a day before the highest -> its Totals, as it ended
        # what late scans changed: the day on which they were known -> [(first day, end day,
        # deployment id, advisory id, opened before or None, opened since or None)]
        self.corrections: dict = {}
        self.overlays: dict = {}       # that day -> {day: what they added to its Totals}
        self.flagged: list = []        # the advisories that are flagged as exploited
        self.sorted: dict = {}         # deployment id -> {ecosystem or None: [advisory id]}
        self.stale: set = set()        # deployment ids the totals below are behind on
        self.counted: dict = {}        # deployment id -> its part of the totals
        self.buckets: dict = {}        # fix_by -> [open exposures, sum of weight before overdue]
        self.expiring: list = []       # heap of (until, deployment id) of counted acceptances
        self.exploited_open = 0

    # --- queries ----------------------------------------------------------------------

    @property
    def open(self) -> dict:
        """(deployment id, advisory id) -> opened day, as the planner takes it."""
        return {(deployment_id, advisory_id): day
                for deployment_id, held in self.held.items()
                for advisory_id, day in held.items()}

    def accepted_on(self, day: int) -> dict:
        """(deployment id, advisory id) -> until, of the open exposures accepted on `day`, a
        day no lower than the highest accepted one."""
        found = {}
        for deployment_id, accepts in self.accepts.items():
            held = self.held[deployment_id]
            for advisory_id in accepts:
                if advisory_id in held:
                    until = self.accepted_until(deployment_id, advisory_id, day)
                    if until is not None:
                        found[deployment_id, advisory_id] = until
        return found

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int):
        """The highest `until` of the acceptances covering `day`, or None."""
        accepts = self.accepts.get(deployment_id)
        found = accepts and accepts.get(advisory_id)
        if not found:
            return None
        firsts, tops = found
        position = bisect_right(firsts, day)
        if position and tops[position - 1] >= day:
            return tops[position - 1]
        return None

    # A `day` below the highest accepted one reads the past; the highest itself (or none) is
    # the present.

    def past(self, day) -> bool:
        return day is not None and day < self.day

    def exposures(self, deployment_ids: list, after, limit: int, ecosystem=None, day=None,
                  known=None):
        """Up to `limit` exposures of `deployment_ids` (sorted) that sort after `after`, of one
        ecosystem's packages if `ecosystem` is given, open now or at the end of `day` as known
        at the end of day `known`, as spec §9 writes them, and whether more follow."""
        rows: list = []
        past = self.past(day)
        today = day if past else self.day
        if known is None:
            known = self.day
        start = 0 if after is None else bisect_left(deployment_ids, after[0])
        for index in range(start, len(deployment_ids)):
            deployment_id = deployment_ids[index]
            if past:
                held = self.view(deployment_id, day, known)
                advisories = self._of_ecosystem(sorted(held), ecosystem)
            else:
                held = self.held[deployment_id]
                advisories = self.listed(deployment_id, ecosystem)
            first = (bisect_right(advisories, after[1])
                     if after is not None and deployment_id == after[0] else 0)
            if first == len(advisories):
                continue
            if len(rows) == limit:
                return rows, True
            if past:
                packages = self.ran_at(deployment_id, day, known)[0]
                via = self.via(packages)
            else:
                packages = self.deployments[deployment_id]["packages"]
                via = self.via_now(deployment_id)
            for position in range(first, len(advisories)):
                if len(rows) == limit:
                    return rows, True
                advisory_id = advisories[position]
                advisory = self.advisories[advisory_id]
                package = advisory["package"]
                opened = held[advisory_id]
                severity = (self.severity_at(advisory_id, day) if past
                            else advisory["severity"])
                fix_by = opened + fix_after(severity)
                exploited = advisory["exploited_day"]
                accepted = self.accepted_until(deployment_id, advisory_id, today)
                rows.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": package[0], "package": package[1],
                    "version": packages[package], "via": via[package],
                    "opened_day": opened, "fix_by": fix_by,
                    "exploited": (exploited is not None and exploited <= today
                                  and (not past or advisory["flagged_day"] <= known)),
                    "overdue": accepted is None and today > fix_by,
                    "accepted_until": accepted})
        return rows, False

    def listed(self, deployment_id: str, ecosystem=None) -> list:
        """The advisories a deployment is exposed to, sorted."""
        lists = self.sorted.get(deployment_id)
        if lists is None:
            lists = self.sorted[deployment_id] = {None: sorted(self.held[deployment_id])}
        found = lists.get(ecosystem)
        if found is None:
            found = lists[ecosystem] = self._of_ecosystem(lists[None], ecosystem)
        return found

    def _of_ecosystem(self, advisory_ids: list, ecosystem) -> list:
        if ecosystem is None:
            return advisory_ids
        return [a for a in advisory_ids if self.advisories[a]["package"][0] == ecosystem]

    # --- requirements -----------------------------------------------------------------

    def via_now(self, deployment_id: str) -> dict:
        found = self.tops.get(deployment_id)
        if found is None:
            found = self.tops[deployment_id] = self.via(
                self.deployments[deployment_id]["packages"])
        return found

    def via(self, packages: dict) -> dict:
        """For each package of `packages` ({package: version}), the names of the top-level
        packages that reach it through requirements between those packages."""
        edges = {}
        required: set = set()
        for package, version in packages.items():
            needs = self.releases[package][versions.key(package[0], version)]["needs"]
            edges[package] = found = [other for other in needs if other in packages]
            required.update(found)
        via: dict = {package: [] for package in packages}
        # tops in package order, so every list of names comes out in that order
        for top in sorted(package for package in packages if package not in required):
            seen, stack = {top}, [top]
            while stack:
                package = stack.pop()
                via[package].append(top[1])
                for other in edges[package]:
                    if other not in seen:
                        seen.add(other)
                        stack.append(other)
        return via

    # --- the past ---------------------------------------------------------------------

    def settings_at(self, deployment_id: str, day: int) -> tuple:
        days, values = self.settings[deployment_id]
        return values[bisect_right(days, day) - 1]

    def deployment_at(self, deployment_id: str, day: int) -> dict:
        """The fields of a deployment's record that differ by day, at the end of `day`."""
        criticality, windows = self.settings_at(deployment_id, day)
        packages, last_scan_day = self.ran_at(deployment_id, day)
        return {"criticality": criticality, "windows": windows, "packages": packages,
                "last_scan_day": last_scan_day}

    # A past summary is the day's totals, less what late scans accepted after `known` changed,
    # with the exploit flags known by then added.

    def _contribution(self, deployment_id: str, advisory_id: str, opened: int, day: int):
        """(1 if overdue, weight if not exploited) of one exposure at the end of `day`."""
        if (deployment_id in self.accepts
                and self.accepted_until(deployment_id, advisory_id, day) is not None):
            return 0, 0
        severity = self.severity_at(advisory_id, day)
        weight = self.settings_at(deployment_id, day)[0] * severity
        return (1, 5 * weight) if day > opened + fix_after(severity) else (0, weight)

    def _totals(self, day: int, exposures) -> Totals:
        """The totals of `day`, whose exposures are `exposures(deployment id)`."""
        facts: dict = {}            # advisory id -> (days to fix-by, severity)
        totals = Totals()
        open_of, risk_of = totals.open_of, totals.risk_of
        count = overdue = risk = 0
        for deployment_id in self.order:
            found = exposures(deployment_id)
            if not found:
                continue
            criticality = self.settings_at(deployment_id, day)[0]
            accepts = self.accepts.get(deployment_id)
            for advisory_id, opened in found.items():
                fact = facts.get(advisory_id)
                if fact is None:
                    severity = self.severity_at(advisory_id, day)
                    fact = facts[advisory_id] = fix_after(severity), severity
                    open_of[advisory_id] = risk_of[advisory_id] = 0
                count += 1
                open_of[advisory_id] += 1
                if accepts and advisory_id in accepts and self.accepted_until(
                        deployment_id, advisory_id, day) is not None:
                    continue
                span, severity = fact
                weight = criticality * severity
                if day > opened + span:
                    overdue += 1
                    weight *= 5
                risk += weight
                risk_of[advisory_id] += weight
        totals.count, totals.overdue, totals.risk = count, overdue, risk
        return totals

    def _overlay(self, day: int, known_on: int) -> tuple:
        """What the late scans known on day `known_on` added to the totals of `day`:
        (count, overdue, weight, {advisory id: [count, weight]})."""
        cache = self.overlays.setdefault(known_on, {})
        found = cache.get(day)
        if found is None:
            count = overdue = risk = 0
            of: dict = {}
            for first, end, deployment_id, advisory_id, old, new in self.corrections.get(
                    known_on, ()):
                if not first <= day < end:
                    continue
                more = late = weight = 0
                if old is not None:
                    was_late, part = self._contribution(deployment_id, advisory_id, old, day)
                    more, late, weight = -1, -was_late, -part
                if new is not None:
                    is_late, part = self._contribution(deployment_id, advisory_id, new, day)
                    more, late, weight = more + 1, late + is_late, weight + part
                count += more
                overdue += late
                risk += weight
                entry = of.get(advisory_id)
                if entry is None:
                    entry = of[advisory_id] = [0, 0]
                entry[0] += more
                entry[1] += weight
            found = cache[day] = count, overdue, risk, of
        return found

    def _later(self, day: int, known: int) -> list:
        """The overlays of `day` from the late scans accepted after it, up to day `known`."""
        return [self._overlay(day, known_on)
                for known_on in range(day + 1, min(known, day + LATE) + 1)
                if known_on in self.corrections]

    def _ended(self, day: int) -> Totals:
        """The totals of `day` as it ended: those of the exposures as they were known then."""
        return self._totals(day, lambda deployment_id: self.view(deployment_id, day, day))

    def ended(self) -> dict:
        """What the journal keeps of the highest day as it ends, to be put in the record that
        ends it: its totals, and what its late scans added to the totals of earlier days."""
        day = self.day
        totals = self._totals(day, self.held.__getitem__)
        found = {"totals": [totals.count, totals.overdue, totals.risk,
                            {advisory_id: [number, totals.risk_of[advisory_id]]
                             for advisory_id, number in totals.open_of.items()}]}
        if day in self.corrections:
            found["overlays"] = [[earlier, *self._overlay(earlier, day)]
                                 for earlier in range(max(0, day - LATE), day)]
        return found

    def _take_ended(self, found: dict):
        totals = self.totals[self.day] = Totals()
        totals.count, totals.overdue, totals.risk, of = found["totals"]
        for advisory_id, (number, weight) in of.items():
            totals.open_of[advisory_id] = number
            totals.risk_of[advisory_id] = weight
        if "overlays" in found:
            self.overlays[self.day] = {earlier: tuple(rest)
                                       for earlier, *rest in found["overlays"]}

    def warm(self, day: int):
        """Take the totals of a past day ahead of the first read of it."""
        if day < self.day and day not in self.totals:
            self.totals[day] = self._ended(day)

    def summary_at(self, day: int, known=None) -> dict:
        """The summary of a day before the highest accepted one, as known at the end of day
        `known` (now, without one)."""
        if known is None:
            known = self.day
        totals = self.totals.get(day)
        if totals is None:
            totals = self.totals[day] = self._ended(day)
        count, overdue, risk = totals.count, totals.overdue, totals.risk
        later = self._later(day, known)
        for more, late, weight, _ in later:
            count += more
            overdue += late
            risk += weight
        exploited_open = 0
        for advisory_id in self.flagged:
            advisory = self.advisories[advisory_id]
            if advisory["exploited_day"] > day or advisory["flagged_day"] > known:
                continue
            number = totals.open_of.get(advisory_id, 0)
            weight = totals.risk_of.get(advisory_id, 0)
            for *_, of in later:
                entry = of.get(advisory_id)
                if entry:
                    number += entry[0]
                    weight += entry[1]
            exploited_open += number
            risk += 9 * weight              # ten times the weight (spec §11)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def summary(self) -> dict:
        """The fleet as of the highest accepted day (spec §11)."""
        self._count()
        count = overdue = risk = 0
        for fix_by, (number, weight) in self.buckets.items():
            count += number
            if self.day > fix_by:
                overdue += number
                risk += 5 * weight
            else:
                risk += weight
        return {"day": self.day, "open_exposures": count, "overdue": overdue,
                "exploited_open": self.exploited_open, "risk": risk}

    # --- exposure bookkeeping ---------------------------------------------------------

    def _touch(self, deployment_id: str):
        """A deployment's exposures or their weights have changed."""
        self.sorted.pop(deployment_id, None)
        self.stale.add(deployment_id)

    def _count(self):
        """Bring the totals up to date."""
        while self.expiring and self.expiring[0][0] < self.day:
            self.stale.add(heapq.heappop(self.expiring)[1])
        for deployment_id in self.stale:
            before, exploited = self.counted.get(deployment_id, ({}, 0))
            for fix_by, (number, weight) in before.items():
                bucket = self.buckets[fix_by]
                bucket[0] -= number
                bucket[1] -= weight
                if not bucket[0]:
                    del self.buckets[fix_by]
            self.exploited_open -= exploited
            criticality = self.deployments[deployment_id]["criticality"]
            accepts = self.accepts.get(deployment_id, NONE)
            now: dict = {}
            exploited = 0
            for advisory_id, opened in self.held[deployment_id].items():
                advisory = self.advisories[advisory_id]
                severity = advisory["severity"]
                weight = criticality * severity
                if advisory["exploited_day"] is not None:
                    weight *= 10
                    exploited += 1
                fix_by = opened + fix_after(severity)
                if advisory_id in accepts and self.accepted_until(deployment_id, advisory_id,
                                                                  self.day) is not None:
                    fix_by, weight = NEVER, 0
                part = now.setdefault(fix_by, [0, 0])
                part[0] += 1
                part[1] += weight
            for fix_by, (number, weight) in now.items():
                bucket = self.buckets.setdefault(fix_by, [0, 0])
                bucket[0] += number
                bucket[1] += weight
            self.exploited_open += exploited
            self.counted[deployment_id] = now, exploited
        self.stale.clear()

    def scan_answer(self, kept: tuple) -> dict:
        """What differs from the deployment as it now is in what a scan answered, from
        (deployment id, the scan's moment, criticality and windows then). The rest of the
        answer is in the timeline, so the response itself need not be kept."""
        deployment_id, moment, criticality, windows = kept
        moments, rows = self.scans[deployment_id]
        _, names, ran = rows[bisect_left(moments, moment)]
        return {"criticality": criticality, "windows": windows,
                "packages": dict(zip(names, ran)), "last_scan_day": moment[0]}

    # --- records ----------------------------------------------------------------------

    def apply(self, record: dict):
        """Carry out one journal record."""
        self.seq += 1
        if "ended" in record:                   # the day before this record, as it ended
            self._take_ended(record["ended"])
        getattr(self, "_apply_" + record["k"])(record)
        if record["k"] not in ("reset", "none"):
            self.day = max(self.day, record["day"])
        if "idem" in record:
            caller, key, path, digest, status, response = record["idem"]
            if isinstance(response, list):      # a scan's, kept short (see `scan_answer`)
                response = (record["deployment_id"], (record["day"], self.seq), *response)
            self.responses[caller, key] = (path, digest, status, response)

    def _apply_none(self, record):
        """A refusal that only has to be remembered for its key."""

    def _apply_reset(self, record):
        body = record["body"]
        self.__init__()
        for role in ("feed", "scanner", "ops"):
            self._give(role, body[f"{role}_token"])
        for team in body["teams"]:
            self.teams.add(team["team_id"])
            self.team_order[team["team_id"]] = []
            self._give("team:" + team["team_id"], team["token"])
        for row in sorted(body["deployments"], key=lambda r: r["deployment_id"]):
            deployment_id = row["deployment_id"]
            self.deployments[deployment_id] = {
                "team_id": row["team_id"], "criticality": row["criticality"],
                "windows": row["windows"], "packages": {}, "last_scan_day": None}
            self.order.append(deployment_id)
            self.team_order[row["team_id"]].append(deployment_id)
            self.held[deployment_id] = {}
            # as it was before any day
            self.settings[deployment_id] = [-1], [(row["criticality"], row["windows"])]

    def _apply_floor(self, record):
        self.floor = record["day"]

    def _apply_late_floor(self, record):
        self.late_floor = record["day"]

    def _give(self, caller: str, token: str):
        old = self.current.get(caller)
        if old is not None:
            del self.tokens[old]
        self.current[caller] = token
        self.tokens[token] = caller
        self.used_tokens.add(token)

    def _apply_token(self, record):
        self._give(record["caller"], record["token"])

    # A record without "ecosystem" (all that stage 1 wrote) names a `plain` package.

    def _apply_release(self, record):
        package = package_of(record)
        requires = record.get("requires", [])     # none before stage 3
        self.releases.setdefault(package, {})[versions.key(package[0], record["version"])] = {
            "version": record["version"], "day": record["day"], "yanked": False,
            "requires": requires,
            "needs": tuple((package[0], row["package"]) for row in requires)}

    def _apply_yank(self, record):
        package = package_of(record)
        self.releases[package][versions.key(package[0], record["version"])]["yanked"] = True

    def _apply_freeze(self, record):
        self.freezes.setdefault(record["deployment_id"], []).append(
            (record["from"], record["until"]))

    def _apply_accept(self, record):
        deployment_id, advisory_id = record["deployment_id"], record["advisory_id"]
        firsts, tops = self.accepts.setdefault(deployment_id, {}).setdefault(advisory_id,
                                                                             ([], []))
        firsts.append(record["day"])            # never lower than the one before
        tops.append(max(record["until"], tops[-1]) if tops else record["until"])
        heapq.heappush(self.expiring, (record["until"], deployment_id))
        self.stale.add(deployment_id)

    def _apply_advisory(self, record):
        advisory_id, package = record["advisory_id"], package_of(record)
        self.advisories[advisory_id] = {
            "package": package, "ranges": record["ranges"], "severity": record["severity"],
            "likelihood": record["likelihood"], "published_day": record["day"],
            "exploited_day": None, "flagged_day": None, "amended_day": None,
            "withdrawn_day": None}
        self.by_package.setdefault(package, []).append(advisory_id)
        self.revisions[advisory_id] = [], [], []
        self._revise(advisory_id, record["day"], _bounds(package, record["ranges"]))

    def _apply_amend(self, record):
        advisory_id = record["advisory_id"]
        advisory = self.advisories[advisory_id]
        for name in ("ranges", "severity"):
            if name in record:
                advisory[name] = record[name]
        advisory["amended_day"] = record["day"]
        self._revise(advisory_id, record["day"], _bounds(advisory["package"],
                                                         advisory["ranges"]))

    def _apply_withdraw(self, record):
        advisory_id = record["advisory_id"]
        self.advisories[advisory_id]["withdrawn_day"] = record["day"]
        self._revise(advisory_id, record["day"], [])

    def _revise(self, advisory_id: str, day: int, bounds: list):
        """The advisory covers `bounds`, with its current severity, from now on."""
        advisory = self.advisories[advisory_id]
        package, moment = advisory["package"], (day, self.seq)
        self.bounds[advisory_id] = bounds
        moments, then_bounds, severities = self.revisions[advisory_id]
        moments.append(moment)
        then_bounds.append(bounds)
        severities.append(advisory["severity"])
        events = self.events.setdefault(package, ([], []))
        events[0].append(moment)
        events[1].append(advisory_id)
        self.covering.pop(package, None)
        for deployment_id in self.running.get(package, ()):
            held = self.held[deployment_id]
            holds = self.covered(advisory_id,
                                 self.deployments[deployment_id]["packages"][package])
            if holds and advisory_id not in held:
                held[advisory_id] = day
            elif not holds and advisory_id in held:
                close(held, self.closed.setdefault(deployment_id, {}), advisory_id, day)
            elif not holds:
                continue
            self._touch(deployment_id)

    def _apply_exploit(self, record):
        advisory_id = record["advisory_id"]
        advisory = self.advisories[advisory_id]
        advisory["exploited_day"] = record.get("since", record["day"])
        advisory["flagged_day"] = record["day"]
        self.flagged.append(advisory_id)
        for deployment_id in self.running.get(advisory["package"], ()):
            if advisory_id in self.held[deployment_id]:
                self._touch(deployment_id)

    def _apply_change(self, record):
        deployment_id, day = record["deployment_id"], record["day"]
        deployment = self.deployments[deployment_id]
        if "criticality" in record:
            deployment["criticality"] = record["criticality"]
            self._touch(deployment_id)
        if "windows" in record:
            deployment["windows"] = record["windows"]
        days, values = self.settings[deployment_id]
        if days[-1] != day:
            days.append(day)
            values.append(None)
        values[-1] = deployment["criticality"], deployment["windows"]

    def _apply_scan(self, record):
        deployment_id, day = record["deployment_id"], record["day"]
        # rows are [ecosystem, name, version], sorted; stage 1 wrote [name, version]
        rows = record["packages"]
        if rows and len(rows[0]) == 2:
            rows = [[versions.DEFAULT, *row] for row in rows]
        new = {(of, name): version for of, name, version in rows}
        late = day < self.day
        known_on = self.day if late else day
        history = self.scans.get(deployment_id)
        if history is None:
            history = self.scans[deployment_id] = [], []
        moment = day, self.seq
        position = bisect_right(history[0], moment)
        latest = position == len(history[0])
        # a quarter has tens of thousands of scans: keep each compact
        names = tuple(new)
        history[0].insert(position, moment)
        history[1].insert(position, (known_on, self.package_lists.setdefault(names, names),
                                     tuple(map(intern, new.values()))))
        deployment = self.deployments[deployment_id]
        old = deployment["packages"]
        if latest:
            for package in new.keys() - old.keys():
                self.running.setdefault(package, set()).add(deployment_id)
            for package in old.keys() - new.keys():
                self.running[package].discard(deployment_id)
            deployment["packages"] = new
            deployment["last_scan_day"] = day
            self.tops.pop(deployment_id, None)
        if late:
            previous = ({} if not position
                        else dict(zip(*history[1][position - 1][1:])))
            self._late_scan(deployment_id, position, previous)
        else:
            self._scanned(deployment_id, new, day)

    def _late_scan(self, deployment_id: str, position: int, previous: dict):
        """A scan older than the highest day: note what it changed of the past."""
        changes = self.late_scan(deployment_id, position, previous, self.day)
        if changes:
            rows = self.corrections.setdefault(self.day, [])
            rows.extend((first, end, deployment_id, *rest) for first, end, *rest in changes)
            self.overlays.pop(self.day, None)
        self._touch(deployment_id)

    def _scanned(self, deployment_id: str, new: dict, day: int):
        """A scan newer than everything else: the deployment is now exposed to what holds the
        versions it reports. (A replay does this tens of thousands of times, so the sets are
        put together by the interpreter, not one by one.)"""
        held = self.held[deployment_id]
        covering = self.covering
        try:
            parts = [covering[package][version] for package, version in new.items()]
        except KeyError:
            parts = [self.covers(package, version) for package, version in new.items()]
        now = NONE.union(*parts)
        closing = held.keys() - now     # one that stays open keeps its opening day
        opening = now - held.keys()
        if closing:
            marks = self.closed.get(deployment_id)
            if marks is None:
                marks = self.closed[deployment_id] = {}
            for advisory_id in closing:             # as `close`, without the calls
                opened = held.pop(advisory_id)
                if opened < day:
                    found = marks.get(advisory_id)
                    if found is None:
                        marks[advisory_id] = [opened, day]
                    else:
                        found += opened, day
        for advisory_id in opening:
            held[advisory_id] = day
        if closing or opening:
            self._touch(deployment_id)

    def _apply_plan(self, record):
        self.plans[record["day"]] = [
            {"deployment_id": row["deployment_id"], "ecosystem": package_of(row)[0],
             "package": row["package"], "version": row["version"]}
            for row in record["upgrades"]]


def _bounds(package: tuple, ranges: list) -> list:
    return [tuple(None if row[end] is None else versions.key(package[0], row[end])
                  for end in ("introduced", "fixed")) for row in ranges]
