"""The service's state, changed only by applying journal records.

`State.apply` is the single way anything changes, both while serving and while replaying a
journal after a restart or an import, so the two cannot drift apart. It must not fail for a
record the service wrote: every check happens before the record is written.

A replay may apply millions of openings and closings (spec §2 bounds how long an import may
take), so applying a record only keeps `held`, the open exposures. What is derived from it,
the sorted lists and the summary's totals, is brought up to date when it is read.
"""
from bisect import bisect_left, bisect_right

from . import versions
from .validate import package_of

# the spellings of one package's versions whose covering advisories are kept
CACHED_VERSIONS = 256
NONE: frozenset = frozenset()


def fix_after(severity: int) -> int:
    """Days from opening to fix-by (spec §9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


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
        # a package is (ecosystem, name); a version is identified by `versions.key`
        self.releases: dict = {}       # package -> {version key: version, day, yanked}
        self.freezes: dict = {}        # deployment id -> [(from, until)], only the frozen ones
        self.advisories: dict = {}     # id -> package, ranges, severity, likelihood, days
        self.bounds: dict = {}         # advisory id -> [(introduced key, fixed key)]
        self.by_package: dict = {}     # package -> [advisory id]
        self.running: dict = {}        # package -> {deployment id}
        self.covering: dict = {}       # package -> {version: {advisory id that holds it}}
        # the open exposures: deployment id -> {advisory id: opened day}. A deployment holds
        # an advisory exactly when it runs a version of the package that the advisory covers.
        self.held: dict = {}
        # derived from `held`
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

    def fix_by(self, deployment_id: str, advisory_id: str) -> int:
        return (self.held[deployment_id][advisory_id]
                + fix_after(self.advisories[advisory_id]["severity"]))

    def exposure(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as spec §9 writes it."""
        advisory = self.advisories[advisory_id]
        package = advisory["package"]
        fix_by = self.fix_by(deployment_id, advisory_id)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": package[0], "package": package[1],
                "version": self.deployments[deployment_id]["packages"][package],
                "opened_day": self.held[deployment_id][advisory_id], "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None, "overdue": self.day > fix_by}

    def exposures(self, deployment_ids: list, after, limit: int, ecosystem=None):
        """Up to `limit` open exposures of `deployment_ids` (sorted) that sort after `after`,
        of one ecosystem's packages if `ecosystem` is given, and whether more follow."""
        rows: list = []
        start = 0 if after is None else bisect_left(deployment_ids, after[0])
        for index in range(start, len(deployment_ids)):
            deployment_id = deployment_ids[index]
            advisories = self.listed(deployment_id, ecosystem)
            first = (bisect_right(advisories, after[1])
                     if after is not None and deployment_id == after[0] else 0)
            for position in range(first, len(advisories)):
                if len(rows) == limit:
                    return rows, True
                rows.append(self.exposure(deployment_id, advisories[position]))
        return rows, False

    def listed(self, deployment_id: str, ecosystem=None) -> list:
        """The advisories a deployment is exposed to, sorted."""
        lists = self.sorted.get(deployment_id)
        if lists is None:
            lists = self.sorted[deployment_id] = {None: sorted(self.held[deployment_id])}
        found = lists.get(ecosystem)
        if found is None:
            found = lists[ecosystem] = [a for a in lists[None]
                                        if self.advisories[a]["package"][0] == ecosystem]
        return found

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
        self.releases.setdefault(package, {})[versions.key(package[0], record["version"])] = {
            "version": record["version"], "day": record["day"], "yanked": False}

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

    def _apply_scan(self, record):
        deployment_id, day = record["deployment_id"], record["day"]
        deployment = self.deployments[deployment_id]
        old = deployment["packages"]
        # rows are [ecosystem, name, version]; stage 1 wrote [name, version]
        rows = (row if len(row) == 3 else [versions.DEFAULT, *row] for row in record["packages"])
        new = {(of, name): version for of, name, version in sorted(rows)}
        held = self.held[deployment_id]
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
                for advisory_id in gone - come:
                    del held[advisory_id]
                for advisory_id in come - gone:
                    held[advisory_id] = day
        for package, version in old.items():
            if package not in new:
                self.running[package].discard(deployment_id)
                for advisory_id in self.covers(package, version):
                    changed = True
                    del held[advisory_id]
        deployment["packages"] = new
        deployment["last_scan_day"] = day
        if changed:
            self._touch(deployment_id)

    def _apply_plan(self, record):
        self.planned.add(record["day"])
