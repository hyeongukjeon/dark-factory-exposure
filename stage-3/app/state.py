"""The service's state, changed only by applying journal records.

`State.apply` is the single way anything changes, both while serving and while replaying a
journal after a restart or an import, so the two cannot drift apart. It must not fail for a
record the service wrote: every check happens before the record is written.

A replay may apply millions of openings and closings (spec §2 bounds how long an import may
take), so applying a record only keeps `held`, the open exposures, and the little history that reads
of the past need. What is derived from them, the sorted lists, the top-level packages and the
summary's totals, is brought up to date when it is read.

Reading the past (`as_of`) shows the fleet as it stood at the end of a day. Records arrive in
day order, so for each thing that changes it is enough to keep, per day on which it changed,
its value at the end of that day: what each deployment ran, its criticality and windows, and
when exposures that have since closed were open. Releases and advisories only ever gain facts
that carry their own day.
"""
from bisect import bisect_left, bisect_right
from sys import intern

from . import versions
from .validate import package_of

# the spellings of one package's versions whose covering advisories are kept
CACHED_VERSIONS = 256
NONE: frozenset = frozenset()
# past days whose summary is kept: what happened on them can no longer change
CACHED_SUMMARIES = 1024


def fix_after(severity: int) -> int:
    """Days from opening to fix-by (spec §9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _keep(history: tuple, day: int, value):
    """Note the value something has at the end of `day`, as of now."""
    days, values = history
    if days[-1:] == [day]:
        values[-1] = value
    else:
        days.append(day)
        values.append(value)


class State:
    def __init__(self):
        self.teams: set = set()
        self.deployments: dict = {}    # id -> team_id, criticality, windows, packages, last_scan_day
        self.order: list = []          # deployment ids, sorted
        self.team_order: dict = {}     # team_id -> its deployment ids, sorted
        self.tokens: dict = {}         # current token -> caller
        self.current: dict = {}        # caller -> current token
        self.used_tokens: set = set()  # every token any caller holds or has held
        self.day = 0                   # highest accepted day
        self.floor = 0                 # the oldest day that can be read back (see the import)
        # a package is (ecosystem, name); a version is identified by `versions.key`
        # package -> {version key: version, day, yanked, requires (as published), needs}
        self.releases: dict = {}
        self.freezes: dict = {}        # deployment id -> [(from, until)], only the frozen ones
        self.advisories: dict = {}     # id -> package, ranges, severity, likelihood, days
        self.bounds: dict = {}         # advisory id -> [(introduced key, fixed key)]
        self.by_package: dict = {}     # package -> [advisory id]
        self.running: dict = {}        # package -> {deployment id}
        self.covering: dict = {}       # package -> {version: {advisory id that holds it}}
        # the open exposures: deployment id -> {advisory id: opened day}. A deployment holds
        # an advisory exactly when it runs a version of the package that the advisory covers.
        self.held: dict = {}
        # the history that reads of the past need, per deployment:
        # advisory id -> [opened, closed, opened, closed, ...] of the exposures that closed
        self.closed: dict = {}
        # ([days], [what it ran at the end of that day, as (packages, versions)])
        self.scans: dict = {}
        self.package_lists: dict = {}  # one copy of each list of packages those name
        self.settings: dict = {}       # ([days], [(criticality, windows) at the end of it])
        # derived
        self.tops: dict = {}           # deployment id -> {package: its top-level packages}
        self.past_summaries: dict = {} # day -> summary
        self.sorted: dict = {}         # deployment id -> {ecosystem or None: [advisory id]}
        self.stale: set = set()        # deployment ids the totals below are behind on
        self.counted: dict = {}        # deployment id -> its part of the totals
        self.buckets: dict = {}        # fix_by -> [open exposures, sum of weight before overdue]
        self.exploited_open = 0
        self.planned: set = set()      # days that have a plan
        self.responses: dict = {}      # (caller, key) -> (path, body hash, status, response)

    # --- queries ----------------------------------------------------------------------

    @property
    def open(self) -> dict:
        """(deployment id, advisory id) -> opened day, as the planner takes it."""
        return {(deployment_id, advisory_id): day
                for deployment_id, held in self.held.items()
                for advisory_id, day in held.items()}

    def covered(self, advisory_id: str, version: str) -> bool:
        """Whether `version` lies inside one of the advisory's ranges."""
        key = versions.key(self.advisories[advisory_id]["package"][0], version)
        return any((low is None or key >= low) and (high is None or key < high)
                   for low, high in self.bounds[advisory_id])

    def covers(self, package: tuple, version: str) -> frozenset:
        """The advisories of `package` that hold `version`."""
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

    # A `day` below the highest accepted one reads the past; the highest itself (or none) is
    # the present.

    def past(self, day) -> bool:
        return day is not None and day < self.day

    def exposures(self, deployment_ids: list, after, limit: int, ecosystem=None, day=None):
        """Up to `limit` exposures of `deployment_ids` (sorted) that sort after `after`, of one
        ecosystem's packages if `ecosystem` is given, open now or at the end of `day`, as spec
        §9 writes them, and whether more follow."""
        rows: list = []
        past = self.past(day)
        today = day if past else self.day
        start = 0 if after is None else bisect_left(deployment_ids, after[0])
        for index in range(start, len(deployment_ids)):
            deployment_id = deployment_ids[index]
            if past:
                held = self.held_at(deployment_id, day)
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
                packages = self.ran_at(deployment_id, day)[0]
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
                fix_by = opened + fix_after(advisory["severity"])
                exploited = advisory["exploited_day"]
                rows.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": package[0], "package": package[1],
                    "version": packages[package], "via": via[package],
                    "opened_day": opened, "fix_by": fix_by,
                    "exploited": exploited is not None and exploited <= today,
                    "overdue": today > fix_by})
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

    def held_at(self, deployment_id: str, day: int) -> dict:
        """advisory id -> opened day, of the exposures open at the end of `day`."""
        held = {advisory_id: opened for advisory_id, opened in self.held[deployment_id].items()
                if opened <= day}
        for advisory_id, marks in self.closed.get(deployment_id, {}).items():
            position = bisect_right(marks, day)
            if position & 1:                    # opened by then and not yet closed
                held[advisory_id] = marks[position - 1]
        return held

    def ran_at(self, deployment_id: str, day: int):
        """What the latest scan up to the end of `day` reported, and that scan's day."""
        days, ran = self.scans.get(deployment_id, ((), ()))
        position = bisect_right(days, day)
        if not position:
            return {}, None
        return dict(zip(*ran[position - 1])), days[position - 1]

    def settings_at(self, deployment_id: str, day: int) -> tuple:
        days, values = self.settings[deployment_id]
        return values[bisect_right(days, day) - 1]

    def deployment_at(self, deployment_id: str, day: int) -> dict:
        """The fields of a deployment's record that differ by day, at the end of `day`."""
        criticality, windows = self.settings_at(deployment_id, day)
        packages, last_scan_day = self.ran_at(deployment_id, day)
        return {"criticality": criticality, "windows": windows, "packages": packages,
                "last_scan_day": last_scan_day}

    def summary_at(self, day: int) -> dict:
        """The summary as it stood at the end of a day before the highest accepted one."""
        found = self.past_summaries.get(day)
        if found is None:
            if len(self.past_summaries) >= CACHED_SUMMARIES:
                self.past_summaries.clear()
            found = self.past_summaries[day] = self._summary_of(day)
        return found

    def _summary_of(self, day: int) -> dict:
        facts = {}                  # advisory id -> (days to fix-by, weight, exploited by then)
        for advisory_id, advisory in self.advisories.items():
            exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
            facts[advisory_id] = (fix_after(advisory["severity"]),
                                  advisory["severity"] * (10 if exploited else 1), exploited)
        count = overdue = exploited_open = risk = 0
        for deployment_id in self.order:
            criticality = self.settings_at(deployment_id, day)[0]
            weight = late = 0
            for advisory_id, opened in self.held_at(deployment_id, day).items():
                span, part, exploited = facts[advisory_id]
                count += 1
                exploited_open += exploited
                if day > opened + span:
                    overdue += 1
                    late += part
                else:
                    weight += part
            risk += criticality * (weight + 5 * late)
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
            now: dict = {}
            exploited = 0
            for advisory_id, opened in self.held[deployment_id].items():
                advisory = self.advisories[advisory_id]
                severity = advisory["severity"]
                weight = criticality * severity
                if advisory["exploited_day"] is not None:
                    weight *= 10
                    exploited += 1
                part = now.setdefault(opened + fix_after(severity), [0, 0])
                part[0] += 1
                part[1] += weight
            for fix_by, (number, weight) in now.items():
                bucket = self.buckets.setdefault(fix_by, [0, 0])
                bucket[0] += number
                bucket[1] += weight
            self.exploited_open += exploited
            self.counted[deployment_id] = now, exploited
        self.stale.clear()

    # --- records ----------------------------------------------------------------------

    def apply(self, record: dict):
        """Carry out one journal record."""
        getattr(self, "_apply_" + record["k"])(record)
        if record["k"] not in ("reset", "none"):
            self.day = max(self.day, record["day"])
        if "idem" in record:
            caller, key, path, digest, status, response = record["idem"]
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

    def _apply_advisory(self, record):
        advisory_id, package = record["advisory_id"], package_of(record)
        self.advisories[advisory_id] = {
            "package": package, "ranges": record["ranges"], "severity": record["severity"],
            "likelihood": record["likelihood"], "published_day": record["day"],
            "exploited_day": None}
        self.bounds[advisory_id] = [
            tuple(None if row[end] is None else versions.key(package[0], row[end])
                  for end in ("introduced", "fixed")) for row in record["ranges"]]
        self.by_package.setdefault(package, []).append(advisory_id)
        self.covering.pop(package, None)
        for deployment_id in self.running.get(package, ()):
            if self.covered(advisory_id, self.deployments[deployment_id]["packages"][package]):
                self.held[deployment_id][advisory_id] = record["day"]
                self._touch(deployment_id)

    def _apply_exploit(self, record):
        advisory_id = record["advisory_id"]
        advisory = self.advisories[advisory_id]
        advisory["exploited_day"] = record["day"]
        for deployment_id in self.running.get(advisory["package"], ()):
            if advisory_id in self.held[deployment_id]:
                self._touch(deployment_id)

    def _apply_change(self, record):
        deployment_id = record["deployment_id"]
        deployment = self.deployments[deployment_id]
        if "criticality" in record:
            deployment["criticality"] = record["criticality"]
            self._touch(deployment_id)
        if "windows" in record:
            deployment["windows"] = record["windows"]
        _keep(self.settings[deployment_id], record["day"],
              (deployment["criticality"], deployment["windows"]))

    def _apply_scan(self, record):
        deployment_id, day = record["deployment_id"], record["day"]
        deployment = self.deployments[deployment_id]
        old = deployment["packages"]
        # rows are [ecosystem, name, version]; stage 1 wrote [name, version]
        rows = (row if len(row) == 3 else [versions.DEFAULT, *row] for row in record["packages"])
        new = {(of, name): version for of, name, version in sorted(rows)}
        held = self.held[deployment_id]
        closing: list = []
        changed = False
        for package, version in new.items():
            before = old.get(package)
            if before == version:
                continue
            if before is None:
                self.running.setdefault(package, set()).add(deployment_id)
                gone = NONE
            else:
                gone = self.covers(package, before)
            come = self.covers(package, version)
            if gone != come:          # an exposure that stays open keeps its opening day
                changed = True
                closing.extend(gone - come)
                for advisory_id in come - gone:
                    held[advisory_id] = day
        for package, version in old.items():
            if package not in new:
                self.running[package].discard(deployment_id)
                gone = self.covers(package, version)
                if gone:
                    changed = True
                    closing.extend(gone)
        if closing:
            self._close(deployment_id, closing, day)
        deployment["packages"] = new
        deployment["last_scan_day"] = day
        history = self.scans.get(deployment_id)
        if history is None:
            history = self.scans[deployment_id] = [], []
        # a quarter has tens of thousands of scans: keep each compact
        names = tuple(new)
        _keep(history, day, (self.package_lists.setdefault(names, names),
                             tuple(map(intern, new.values()))))
        self.tops.pop(deployment_id, None)
        if changed:
            self._touch(deployment_id)

    def _close(self, deployment_id: str, advisory_ids: list, day: int):
        """End exposures, keeping when they were open. (A replay may do this millions of
        times.)"""
        held = self.held[deployment_id]
        marks = self.closed.get(deployment_id)
        if marks is None:
            marks = self.closed[deployment_id] = {}
        for advisory_id in advisory_ids:
            opened = held.pop(advisory_id)
            if opened < day:        # one that opened today was open at the end of no day
                found = marks.get(advisory_id)
                if found is None:
                    marks[advisory_id] = [opened, day]
                else:
                    found.append(opened)
                    found.append(day)

    def _apply_plan(self, record):
        self.planned.add(record["day"])
