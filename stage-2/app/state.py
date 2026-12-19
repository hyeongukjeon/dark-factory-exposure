"""The service's state, changed only by applying journal records.

`State.apply` is the single way anything changes, both while serving and while replaying a
journal after a restart or an import, so the two cannot drift apart. It must not fail for a
record the service wrote: every check happens before the record is written.
"""
from bisect import bisect_left, bisect_right, insort

from . import versions
from .validate import package_of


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
        self.open: dict = {}           # (deployment id, advisory id) -> opened day
        # ecosystem (None for every one) -> deployment id -> [advisory id], sorted
        self.open_of: dict = {of: {} for of in (None, *versions.ECOSYSTEMS)}
        self.exposed_to: dict = {}     # advisory id -> {deployment id}
        self.buckets: dict = {}        # fix_by -> [open exposures, sum of weight before overdue]
        self.exploited_open = 0
        self.planned: set = set()      # days that have a plan
        self.responses: dict = {}      # (caller, key) -> (path, body hash, status, response)

    # --- queries ----------------------------------------------------------------------

    def covered(self, advisory_id: str, version: str) -> bool:
        """Whether `version` lies inside one of the advisory's ranges."""
        key = versions.key(self.advisories[advisory_id]["package"][0], version)
        return any((low is None or key >= low) and (high is None or key < high)
                   for low, high in self.bounds[advisory_id])

    def fix_by(self, deployment_id: str, advisory_id: str) -> int:
        return (self.open[deployment_id, advisory_id]
                + fix_after(self.advisories[advisory_id]["severity"]))

    def exposure(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as spec §9 writes it."""
        advisory = self.advisories[advisory_id]
        package = advisory["package"]
        fix_by = self.fix_by(deployment_id, advisory_id)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": package[0], "package": package[1],
                "version": self.deployments[deployment_id]["packages"][package],
                "opened_day": self.open[deployment_id, advisory_id], "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None, "overdue": self.day > fix_by}

    def exposures(self, deployment_ids: list, after, limit: int, ecosystem=None):
        """Up to `limit` open exposures of `deployment_ids` (sorted) that sort after `after`,
        of one ecosystem's packages if `ecosystem` is given, and whether more follow."""
        rows: list = []
        listed = self.open_of[ecosystem]
        start = 0 if after is None else bisect_left(deployment_ids, after[0])
        for index in range(start, len(deployment_ids)):
            deployment_id = deployment_ids[index]
            advisories = listed[deployment_id]
            first = (bisect_right(advisories, after[1])
                     if after is not None and deployment_id == after[0] else 0)
            for position in range(first, len(advisories)):
                if len(rows) == limit:
                    return rows, True
                rows.append(self.exposure(deployment_id, advisories[position]))
        return rows, False

    def summary(self) -> dict:
        """The fleet as of the highest accepted day (spec §11)."""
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

    def _weight(self, deployment_id: str, advisory_id: str) -> int:
        advisory = self.advisories[advisory_id]
        factor = 10 if advisory["exploited_day"] is not None else 1
        return self.deployments[deployment_id]["criticality"] * advisory["severity"] * factor

    def _count(self, deployment_id: str, advisory_id: str, number: int, weight: int):
        fix_by = self.fix_by(deployment_id, advisory_id)
        bucket = self.buckets.setdefault(fix_by, [0, 0])
        bucket[0] += number
        bucket[1] += weight
        if not bucket[0]:
            del self.buckets[fix_by]

    def _lists(self, deployment_id: str, advisory_id: str):
        """The sorted lists an open exposure is kept in."""
        of = self.advisories[advisory_id]["package"][0]
        return self.open_of[None][deployment_id], self.open_of[of][deployment_id]

    def _open(self, deployment_id: str, advisory_id: str, day: int):
        self.open[deployment_id, advisory_id] = day
        for listed in self._lists(deployment_id, advisory_id):
            insort(listed, advisory_id)
        self.exposed_to[advisory_id].add(deployment_id)
        self._count(deployment_id, advisory_id, 1, self._weight(deployment_id, advisory_id))
        if self.advisories[advisory_id]["exploited_day"] is not None:
            self.exploited_open += 1

    def _close(self, deployment_id: str, advisory_id: str):
        self._count(deployment_id, advisory_id, -1, -self._weight(deployment_id, advisory_id))
        if self.advisories[advisory_id]["exploited_day"] is not None:
            self.exploited_open -= 1
        del self.open[deployment_id, advisory_id]
        for listed in self._lists(deployment_id, advisory_id):
            del listed[bisect_left(listed, advisory_id)]
        self.exposed_to[advisory_id].discard(deployment_id)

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
            for listed in self.open_of.values():
                listed[deployment_id] = []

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
        self.exposed_to[advisory_id] = set()
        for deployment_id in sorted(self.running.get(package, ())):
            if self.covered(advisory_id, self.deployments[deployment_id]["packages"][package]):
                self._open(deployment_id, advisory_id, record["day"])

    def _apply_exploit(self, record):
        advisory_id = record["advisory_id"]
        exposed = sorted(self.exposed_to[advisory_id])
        before = [self._weight(d, advisory_id) for d in exposed]
        self.advisories[advisory_id]["exploited_day"] = record["day"]
        for deployment_id, weight in zip(exposed, before):
            self._count(deployment_id, advisory_id, 0,
                        self._weight(deployment_id, advisory_id) - weight)
        self.exploited_open += len(exposed)

    def _apply_change(self, record):
        deployment_id = record["deployment_id"]
        deployment = self.deployments[deployment_id]
        if "criticality" in record:
            advisories = self.open_of[None][deployment_id]
            before = [self._weight(deployment_id, a) for a in advisories]
            deployment["criticality"] = record["criticality"]
            for advisory_id, weight in zip(advisories, before):
                self._count(deployment_id, advisory_id, 0,
                            self._weight(deployment_id, advisory_id) - weight)
        if "windows" in record:
            deployment["windows"] = record["windows"]

    def _apply_scan(self, record):
        deployment_id, day = record["deployment_id"], record["day"]
        deployment = self.deployments[deployment_id]
        old = deployment["packages"]
        # rows are [ecosystem, name, version]; stage 1 wrote [name, version]
        rows = (row if len(row) == 3 else [versions.DEFAULT, *row] for row in record["packages"])
        new = {(of, name): version for of, name, version in sorted(rows)}
        changed = sorted(p for p in old.keys() | new.keys() if old.get(p) != new.get(p))
        closing, opening = [], []
        for package in changed:
            for advisory_id in self.by_package.get(package, ()):
                holds = package in new and self.covered(advisory_id, new[package])
                is_open = (deployment_id, advisory_id) in self.open
                if holds and not is_open:
                    opening.append(advisory_id)
                elif is_open and not holds:
                    closing.append(advisory_id)
        for advisory_id in closing:
            self._close(deployment_id, advisory_id)
        for package in changed:
            if package in new:
                self.running.setdefault(package, set()).add(deployment_id)
            else:
                self.running[package].discard(deployment_id)
        deployment["packages"] = new
        deployment["last_scan_day"] = day
        for advisory_id in opening:
            self._open(deployment_id, advisory_id, day)

    def _apply_plan(self, record):
        self.planned.add(record["day"])
