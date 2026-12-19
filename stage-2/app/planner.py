"""Which upgrades to put on a day's plan (stage-1 spec §1, §10, §11; stage-2 spec "Plans").

A *pair* is one package on one deployment that may be upgraded today. Each version a pair could
move to has a *gain*: the risk the upgrade is expected to remove over the days until the
deployment can realistically be upgraded again, counting both the open exposures it closes and
the advisories a newer version is less likely to be caught by later.

A *slot* buys either one `plain` upgrade, or every upgrade of one other package to one version.
Slots are filled greedily with whatever adds the most gain; every pair then moves to the best
version the chosen slots offer it, so shared slots carry as many deployments as they help.

Rule 4 holds by construction: a pair with a version that would close an open exposure is only
offered such versions, and slots are filled until every such pair is served or none is left.

`plan` is a pure, deterministic function of its arguments; their iteration order never matters.

    deployments  {deployment_id: {"criticality": int, "windows": [int],
                  "packages": {(ecosystem, name): version text as scanned}, ...}}
    releases     {(ecosystem, name): {versions.key(...): {"version": text as released,
                  "day": int, "yanked": bool}}}
    advisories   {advisory_id: {"package": (ecosystem, name), "ranges": [as published],
                  "severity": int, "likelihood": int, "published_day": int,
                  "exploited_day": int or None}}
    exposures    {(deployment_id, advisory_id): opened_day}
    freezes      {deployment_id: [(from, until), ...]}
    returns      [{"deployment_id", "ecosystem", "package", "version": text as released}]
"""
import functools
import heapq
import math

from . import versions

PARAMS = {
    "horizon": 6,         # days of risk counted beyond the next chance to upgrade
    "gap": 0.4,           # weight of the days until that chance
    "decay": 0.93,        # discount per day ahead
    "future": 4.0,        # days of risk a future advisory is worth
    "exploit": 0.7,       # scale on the chance of a later exploit
    "criticality": 0.7,   # exponent on criticality
    "wait": 3,            # days a fix not out yet is still expected
    "pending": 0.3,       # gain factor while such a fix is awaited: upgrading now costs a
}                         # second upgrade when it ships

_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
_EXPLOITED = 10
_OVERDUE = 5
_MEAN_EXPLOIT_DELAY = 10.0
_LOOK_AHEAD = 35          # days searched for a deployment's next chance to upgrade


def _fix_by(opened_day, severity):
    return opened_day + next(days for floor, days in _BANDS if severity >= floor)


def _bounds(ecosystem, ranges):
    return [tuple(None if row[end] is None else versions.key(ecosystem, row[end])
                  for end in ("introduced", "fixed")) for row in ranges]


def _inside(key, bounds):
    return any((low is None or key >= low) and (high is None or key < high)
               for low, high in bounds)


def _exploit_chance(advisory, day):
    """The chance an advisory not flagged yet still will be, given its age."""
    chance = advisory["likelihood"] / 1000
    age = min(max(0, day - advisory["published_day"]), 10_000)     # a day may be any integer
    left = chance * math.exp(-age / _MEAN_EXPLOIT_DELAY)
    total = left + 1 - chance
    return left / total if total > 0 else 1.0


def _expected(advisory, day, fix_by, days):
    """Discounted weight per unit criticality of one exposure over `days` days from `day`."""
    decay = PARAMS["decay"]
    flagged = advisory["exploited_day"] is not None
    chance = 0.0 if flagged else _exploit_chance(advisory, day)
    total, factor, unflagged = 0.0, 1.0, 1.0
    step = math.exp(-1 / _MEAN_EXPLOIT_DELAY)
    for ahead in range(days):
        multiplier = (_EXPLOITED if flagged else
                      1 + PARAMS["exploit"] * (_EXPLOITED - 1) * chance * (1 - unflagged))
        if day + ahead > fix_by:
            multiplier *= _OVERDUE
        total += factor * multiplier
        factor *= decay
        unflagged *= step
    return advisory["severity"] * total


@functools.lru_cache(maxsize=65536)
def _covered_chance(index, count):
    """The chance a future advisory's range holds the release `index` (0 is the oldest) of a
    package with `count` releases: ranges usually start early and end at some later release,
    sometimes one not out yet."""
    starts = max(1, count - 2)
    released, pending = 0.0, 0.0
    for start in range(min(index, starts - 1) + 1):
        released += (count - 1 - index) / max(1, count - 1 - start)
        pending += 1
    return (0.7 * released + 0.3 * pending) / starts


def _frozen(freezes, day):
    return any(start <= day <= until for start, until in freezes)


def _gap(windows, freezes, day):
    """Days from `day` until the deployment's next window on which it is not frozen."""
    for ahead in range(1, _LOOK_AHEAD):
        if (day + ahead) % 7 in windows and not _frozen(freezes, day + ahead):
            return ahead
    return _LOOK_AHEAD


class _Package:
    """One package's releases and advisories, in its ecosystem's order."""

    def __init__(self, releases, rows, future, day):
        ordered = sorted(releases)
        self.texts = [releases[k]["version"] for k in ordered]
        self.position = {k: i for i, k in enumerate(ordered)}
        self.rows = rows                  # [(advisory id, advisory, bounds)]
        count = len(ordered)
        self.later = [future * _covered_chance(i, count) for i in range(count)]
        # Advisories whose fix is still awaited: recent, and holding even the newest release.
        self.awaited = frozenset(
            n for n, (_, advisory, bounds) in enumerate(rows)
            if ordered and day - advisory["published_day"] <= PARAMS["wait"]
            and _inside(ordered[-1], bounds))
        # The versions worth moving to, newest first, as (index, advisories that hold it).
        # One is left out when a newer one is held by no advisory that does not hold it too
        # and is no likelier to be caught later: the newer one always wins.
        self.targets = []
        for index in range(count - 1, -1, -1):
            if releases[ordered[index]]["yanked"]:
                continue
            inside = frozenset(n for n, (_, _, bounds) in enumerate(rows)
                               if _inside(ordered[index], bounds))
            if not any(other <= inside and self.later[newer] <= self.later[index]
                       for newer, other in self.targets):
                self.targets.append((index, inside))


def _options(package, current, exposed, values, criticality):
    """{target index: gain} for a pair running release `current`, and whether it can close an
    open exposure (then only the versions that do are offered)."""
    before = package.later[current]
    for n in exposed:
        before += values[n]
    closing, other = {}, {}
    for index, inside in package.targets:           # newest first
        if index <= current:
            break
        after = package.later[index]
        for n in inside:
            after += values[n]
        gain = criticality * (before - after)
        if not inside.isdisjoint(package.awaited):
            gain *= PARAMS["pending"]
        if any(n not in inside for n in exposed):
            closing[index] = gain
        elif gain > 0:
            other[index] = gain
    return (closing, True) if closing else (other, False)


def _pairs(day, deployments, releases, advisories, exposures, freezes):
    """Every pair with something worth doing today, as (deployment id, package, options,
    closes), in a fixed order, and the `_Package` of each package."""
    known = {}         # package -> [(advisory id, advisory, bounds)]
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        package = advisory["package"]
        known.setdefault(package, []).append(
            (advisory_id, advisory, _bounds(package[0], advisory["ranges"])))

    runs, total_runs = {}, 0
    for deployment in deployments.values():
        for package in deployment["packages"]:
            runs[package] = runs.get(package, 0) + 1
            total_runs += 1
    latest_published = max((a["published_day"] for a in advisories.values()), default=0)
    advisories_per_day = len(advisories) / (latest_published + 1)
    release_count = sum(len(rows) for rows in releases.values())

    packages = {}
    for package in runs:
        share = (runs[package] + 1) / (total_runs + release_count)
        future = PARAMS["future"] * 65 * advisories_per_day * share
        packages[package] = _Package(releases.get(package, {}), known.get(package, []),
                                     future, day)

    weights = {}       # (advisory id, fix-by, days) -> expected weight
    pairs = []
    for deployment_id in sorted(deployments):
        deployment = deployments[deployment_id]
        frozen = freezes.get(deployment_id, ())
        if day % 7 not in deployment["windows"] or _frozen(frozen, day):
            continue
        criticality = deployment["criticality"] ** PARAMS["criticality"]
        gap = _gap(deployment["windows"], frozen, day)
        days = max(1, int(round(PARAMS["gap"] * gap)) + PARAMS["horizon"])
        for name, running in sorted(deployment["packages"].items()):
            package = packages[name]
            current = package.position.get(versions.key(name[0], running))
            if current is None:
                continue
            values, exposed = [], []
            for n, (advisory_id, advisory, _) in enumerate(package.rows):
                opened = exposures.get((deployment_id, advisory_id))
                if opened is not None:
                    exposed.append(n)
                fix_by = _fix_by(day if opened is None else opened, advisory["severity"])
                value = weights.get((advisory_id, fix_by, days))
                if value is None:
                    value = weights[advisory_id, fix_by, days] = _expected(advisory, day, fix_by,
                                                                           days)
                values.append(value)
            options, closes = _options(package, current, exposed, values, criticality)
            if options:
                pairs.append((deployment_id, name, options, closes))
    return pairs, packages


class _Slots:
    """Fills the day's slots. A *group* is what one slot buys."""

    def __init__(self, pairs):
        self.pairs = pairs
        self.groups = {}                    # group -> [(pair number, gain)]
        for number, (deployment_id, package, options, _) in enumerate(pairs):
            if package[0] == "plain":       # one upgrade to the best version
                index = max(options, key=lambda i: (options[i], i))
                self.groups[(package, index, deployment_id)] = [(number, options[index])]
            else:
                for index, gain in options.items():
                    self.groups.setdefault((package, index, ""), []).append((number, gain))

    def worth(self, group, gained):
        """What taking `group` adds to `gained` ({pair number: gain served}): pairs newly
        able to close an exposure first count towards rule 4, then the gain."""
        closers, gain = 0, 0.0
        for number, value in self.groups[group]:
            have = gained.get(number)
            if have is None:
                closers += self.pairs[number][3]
                gain += max(value, 0.0)
            elif value > have:
                gain += value - have
        return gain, closers

    def serve(self, group, gained):
        for number, value in self.groups[group]:
            if number not in gained or value > gained[number]:
                gained[number] = value

    def fill(self, chosen, slots):
        """Add groups to `chosen` until `slots` are taken or nothing adds anything."""
        gained = {}
        for group in chosen:
            self.serve(group, gained)
        heap = []
        for group in self.groups:
            if group not in chosen:
                gain, closers = self.worth(group, gained)
                if gain > 0 or closers:
                    heap.append((-gain, -closers, group))
        heapq.heapify(heap)
        while heap and len(chosen) < slots:
            _, _, group = heapq.heappop(heap)
            gain, closers = self.worth(group, gained)      # it only shrinks as groups are taken
            if not gain > 0 and not closers:
                continue
            if heap and (-gain, -closers, group) > heap[0]:
                heapq.heappush(heap, (-gain, -closers, group))
                continue
            chosen.add(group)
            self.serve(group, gained)

    def assign(self, chosen):
        """{pair number: group}: the best version the chosen groups offer each pair."""
        best = {}
        for group in sorted(chosen):
            for number, value in self.groups[group]:
                if number not in best or (value, group[1]) > best[number][:2]:
                    best[number] = (value, group[1], group)
        return {number: entry[2] for number, entry in best.items()}


def plan(day, slots, deployments, releases, advisories, exposures, freezes):
    """The upgrades of `day`'s plan."""
    if slots <= 0:
        return []
    pairs, packages = _pairs(day, deployments, releases, advisories, exposures, freezes)
    filler = _Slots(pairs)
    chosen = set()
    while True:
        filler.fill(chosen, slots)
        assigned = filler.assign(chosen)
        used = set(assigned.values())
        if used == chosen:
            break
        chosen = used          # a later group took over all of an earlier one's pairs

    upgrades = []
    for number in sorted(assigned):
        deployment_id, name, _, _ = pairs[number]
        upgrades.append({"deployment_id": deployment_id, "ecosystem": name[0],
                         "package": name[1],
                         "version": packages[name].texts[assigned[number][1]]})
    return upgrades
