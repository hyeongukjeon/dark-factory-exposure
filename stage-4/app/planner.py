"""Which upgrades to put on a day's plan (stage-1 spec §1, §10, §11; stage-2 spec "Plans";
stage-3 spec "Plans").

Each version a deployment's package could move to has a *gain*: the risk the upgrade is
expected to remove over the days until the deployment can realistically be upgraded again,
counting both the open exposures it closes and the advisories a newer version is less likely
to be caught by later.

A *slot* buys a *group*: either one `plain` upgrade, or every upgrade of one other package to
one version. Requirements between packages mean that one upgrade may need others with it, so
what is chosen is a *move*: a set of upgrades of one deployment that keeps every requirement
holding (`closure`). Sets of groups are bought greedily by the gain they add per slot, over
all the deployments that can then carry out a move.

Rule 4 is made sure of at the end by an exact search: while a slot is free and some set of
upgrades would still close an open exposure, it is added.

`plan` is a pure, deterministic function of its arguments; their iteration order never matters.

    deployments  {deployment_id: {"criticality": int, "windows": [int],
                  "packages": {(ecosystem, name): version text as scanned}, ...}}
    releases     {(ecosystem, name): {versions.key(...): {"version": text as released,
                  "day": int, "yanked": bool, "requires": [as published]}}}
    advisories   {advisory_id: {"package": (ecosystem, name), "ranges": [as published],
                  "severity": int, "likelihood": int, "published_day": int,
                  "exploited_day": int or None}}
    exposures    {(deployment_id, advisory_id): opened_day}
    freezes      {deployment_id: [(from, until), ...]}
    accepted     {(deployment_id, advisory_id): until}, the acceptances covering `day`
    plans        {day: upgrades} of the plans made on the 14 days before `day`
    returns      [{"deployment_id", "ecosystem", "package", "version": text as released}]

`advisories` holds each advisory's current values and no withdrawn one, so no exposure in
`exposures` names one that is missing.
"""
import functools
import heapq
import math
import time
from bisect import bisect_left
from itertools import combinations

from . import versions
from .closure import Site, solutions

PARAMS = {
    "horizon": 12,        # days of risk counted beyond the next chance to upgrade
    "gap": 1.0,           # weight of the days until that chance
    "decay": 0.93,        # discount per day ahead
    "future": 4.0,        # days of risk a future advisory is worth
    "exploit": 0.7,       # scale on the chance of a later exploit
    "criticality": 1.0,   # exponent on criticality
    "wait": 3,            # days a fix not out yet is still expected
    "pending": 0.5,       # gain factor while such a fix is awaited: upgrading now costs a
                          # second upgrade when it ships
    "share": 0.8,         # exponent on the slots a set of groups takes, when ranking it
    "blocked": 0.15,      # gain factor for a team that seems unable to carry out upgrades
    "evidence": 3,        # days back a plan still says whether a team is carrying them out
    "probe": 1,           # upgrades of a team, none reported done, before it is doubted
    "retry": 0.3,         # gain factor for an upgrade planned before and not reported done:
                          # it failed, or the report of it is late
    "memory": 10,         # days such an upgrade is remembered
    "accept": 0.1,        # daily chance a team accepts a low-severity exposure open a week
    "delay": 10.0,        # mean days from publication to the exploit flag
    "amend": 0.2,         # chance a recent advisory's first fixed version is amended to later
}

_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
_EXPLOITED = 10
_OVERDUE = 5
_ACCEPTABLE = 40          # the severity below which teams accept risk rather than upgrade
_ACCEPT_AFTER = 7         # days an exposure is open before they do
_AMENDED_WITHIN = 20      # days after publication that amendments arrive
_LOOK_AHEAD = 35          # days searched for a deployment's next chance to upgrade
_MOST_TARGETS = 32        # versions of one package weighed per pair; keeps planning inside 1 s
_ROOTS = 4                # versions of one pair that moves are built around
_WAYS = 3                 # moves built around one such version
_NODES = 40               # partial sets looked at to build them
_EXACT_NODES = 20000      # partial sets the exact search of rule 4 looks at for one version
_ANSWERS = 4              # affordable sets it compares for one version
_WHOLE_SUBSETS = 4        # sets of groups up to this size count the moves inside them
_QUICK_NODES = 80         # partial sets rule 4 looks at before it searches a pair in full
# The request limit is 1 s. Each stage of planning stops looking at this many seconds in, so a
# fleet too tangled to search in full still gets a plan in time.
_START_SECONDS = 0.2      # building the first moves
_SECONDS = 0.35           # building further moves and buying
_LAST_SECONDS = 0.42      # the search for rule 4: a late plan is worse than a short one
# A fleet with more open exposures than this also costs more to read in and to write out, so
# buying and searching give up this many seconds sooner.
_CROWDED = 12000
_CROWDED_SECONDS = 0.08


def _fix_by(opened_day, severity):
    for floor, days in _BANDS:
        if severity >= floor:
            return opened_day + days


def _bits(mask):
    """The positions of the bits set in `mask`."""
    found = []
    while mask:
        low = mask & -mask
        found.append(low.bit_length() - 1)
        mask ^= low
    return found


def _span(ordered, ecosystem, row):
    """The releases inside one range, as [first, end) positions in `ordered`."""
    low, high = (None if row[end] is None else versions.key(ecosystem, row[end])
                 for end in ("introduced", "fixed"))
    return (0 if low is None else bisect_left(ordered, low),
            len(ordered) if high is None else bisect_left(ordered, high))


def _spans(ordered, ecosystem, ranges):
    """The releases inside `ranges`, as merged [first, end) positions in `ordered`."""
    spans = sorted([first, end] for first, end in
                   (_span(ordered, ecosystem, row) for row in ranges) if first < end)
    merged = []
    for first, end in spans:
        if merged and first <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([first, end])
    return merged


def _exploit_chance(advisory, day):
    """The chance an advisory not flagged yet still will be, given its age."""
    chance = advisory["likelihood"] / 1000
    age = min(max(0, day - advisory["published_day"]), 10_000)     # a day may be any integer
    left = chance * math.exp(-age / PARAMS["delay"])
    total = left + 1 - chance
    return left / total if total > 0 else 1.0


def _expected(advisory, day, fix_by, days, accepted=0, age=0):
    """Discounted weight per unit criticality of one exposure over `days` days from `day`, of
    which the first `accepted` weigh nothing. `age` is how many days it has been open."""
    decay = PARAMS["decay"]
    flagged = advisory["exploited_day"] is not None
    chance = 0.0 if flagged else _exploit_chance(advisory, day)
    total, factor, unflagged = 0.0, 1.0, 1.0
    step = math.exp(-1 / PARAMS["delay"])
    kept = 1.0 - PARAMS["accept"] if advisory["severity"] < _ACCEPTABLE else 1.0
    owed = 1.0            # the chance its team has not accepted it yet
    for ahead in range(days):
        multiplier = (_EXPLOITED if flagged else
                      1 + PARAMS["exploit"] * (_EXPLOITED - 1) * chance * (1 - unflagged))
        if day + ahead > fix_by:
            multiplier *= _OVERDUE
        if age + ahead >= _ACCEPT_AFTER:
            owed *= kept
        if ahead >= accepted:
            total += owed * factor * multiplier
        factor *= decay
        unflagged *= step
    return advisory["severity"] * total


@functools.lru_cache(maxsize=4096)
def _covered_chances(count):
    """For each of a package's `count` releases (0 is the oldest), the chance a future
    advisory's range holds it: ranges usually start early and end at some later release,
    sometimes one not out yet."""
    starts = max(1, count - 2)
    reach = [0.0]
    for start in range(starts):
        reach.append(reach[-1] + 1 / max(1, count - 1 - start))
    chances = []
    for index in range(count):
        begun = min(index, starts - 1) + 1
        chances.append((0.7 * (count - 1 - index) * reach[begun] + 0.3 * begun) / starts)
    return chances


def _frozen(freezes, day):
    return any(start <= day <= until for start, until in freezes)


def _gap(windows, freezes, day):
    """Days from `day` until the deployment's next window on which it is not frozen."""
    for ahead in range(1, _LOOK_AHEAD):
        if (day + ahead) % 7 in windows and not _frozen(freezes, day + ahead):
            return ahead
    return _LOOK_AHEAD


class _Package:
    """One package's releases and advisories, in its ecosystem's order. A set of the
    package's advisories is a bit mask over `rows`."""

    def __init__(self, ecosystem, releases, rows, future, day):
        ordered = self.ordered = sorted(releases)
        count = len(ordered)
        self.texts = [releases[k]["version"] for k in ordered]
        self.position = {k: i for i, k in enumerate(ordered)}
        self.rows = rows                  # [(advisory id, advisory)]
        self.later = [future * chance for chance in _covered_chances(count)]
        self.pending = PARAMS["pending"]
        self.amend = PARAMS["amend"]
        self.live = [i for i in range(count - 1, -1, -1) if not releases[ordered[i]]["yanked"]]
        self.requires = [()] * count      # filled in once every package is built
        self.all_requirements = []        # every requirement any release of it has
        self._holding = {}

        changes = [0] * (count + 1)       # which advisories start or stop holding at a release
        # position -> the recent advisories it is the first fixed version of, with newer
        # releases an amendment could move the fix to
        self.edges = {}
        for n, (_, advisory) in enumerate(rows):
            recent = day - advisory["published_day"] <= _AMENDED_WITHIN
            for first, end in _spans(ordered, ecosystem, advisory["ranges"]):
                changes[first] ^= 1 << n
                changes[end] ^= 1 << n
                if recent and end < count - 1:
                    self.edges.setdefault(end, []).append(n)
        holding, masks = 0, []
        for index in range(count):
            holding ^= changes[index]
            masks.append(holding)
        self.masks = masks

        # Advisories whose fix is still awaited: recent, and holding even the newest release.
        self.awaited = 0
        for n, (_, advisory) in enumerate(rows):
            if count and day - advisory["published_day"] <= PARAMS["wait"] \
                    and masks[-1] >> n & 1:
                self.awaited |= 1 << n

    def holding(self, mask):
        found = self._holding.get(mask)
        if found is None:
            found = self._holding[mask] = _bits(mask)
        return found

    def inside(self, position):
        return self.holding(self.masks[position])

    @functools.cached_property
    def worthwhile(self):
        """The positions worth moving to when no requirement is involved, newest first: one is
        left out when a newer one is held by no advisory that does not hold it too and is no
        likelier to be caught later. Only the newest few are compared with."""
        best = []
        for index in self.live:
            outside, later = ~self.masks[index], self.later[index]
            if not any(self.masks[newer] & outside == 0 and self.later[newer] <= later
                       for newer in best[:_MOST_TARGETS]):
                best.append(index)
        if len(best) > _MOST_TARGETS:
            harm = [advisory["severity"] * (1000 + 9 * advisory["likelihood"]) / 1000
                    for _, advisory in self.rows]
            best = sorted(heapq.nsmallest(
                _MOST_TARGETS, best,
                key=lambda i: (self.later[i] + sum(harm[n] for n in self.inside(i)), -i)),
                reverse=True)
        return best


def _evidence(day, deployments, plans):
    """What earlier plans and the scans since say about today: the teams that seem unable to
    carry out upgrades, and the (deployment, package) upgrades still not reported done."""
    latest = {}        # team -> (upgrades of it in its latest plan, how many are done)
    missing = set()
    for past in sorted(plans, reverse=True):
        if not 0 < day - past <= max(PARAMS["evidence"], PARAMS["memory"]):
            continue
        counts = {}
        for upgrade in plans[past]:
            deployment_id = upgrade["deployment_id"]
            deployment = deployments[deployment_id]
            ecosystem = upgrade.get("ecosystem", versions.DEFAULT)
            package = ecosystem, upgrade["package"]
            running = deployment["packages"].get(package)
            if running is None:
                continue
            done = versions.key(ecosystem, running) >= versions.key(ecosystem, upgrade["version"])
            count = counts.setdefault(deployment.get("team_id"), [0, 0])
            count[0] += 1
            count[1] += done
            if not done and day - past <= PARAMS["memory"]:
                missing.add((deployment_id, package))
        if day - past <= PARAMS["evidence"]:
            for team, count in counts.items():
                latest.setdefault(team, count)
    blocked = {team for team, (made, done) in latest.items()
               if made >= PARAMS["probe"] and not done}
    return blocked, missing


def _sites(day, deployments, releases, advisories, exposures, freezes, accepted, plans):
    """A `Site` for every deployment that may be upgraded today, each package's `_Package`,
    and the packages that some requirement names or comes from."""
    known = {}         # package -> [(advisory id, advisory)]
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        known.setdefault(advisory["package"], []).append((advisory_id, advisory))

    runs, total_runs = {}, 0
    for deployment in deployments.values():
        for package in deployment["packages"]:
            runs[package] = runs.get(package, 0) + 1
            total_runs += 1
    latest_published = max((a["published_day"] for a in advisories.values()), default=0)
    advisories_per_day = len(advisories) / (latest_published + 1)
    release_count = sum(len(rows) for rows in releases.values())

    packages = {}
    for package in sorted(runs):
        share = (runs[package] + 1) / (total_runs + release_count)
        future = PARAMS["future"] * 65 * advisories_per_day * share
        packages[package] = _Package(package[0], releases.get(package, {}),
                                     known.get(package, []), future, day)

    linked = set()
    spans = {}         # most releases of a package require the same ranges
    for package, info in packages.items():
        rows = releases.get(package, {})
        for position, key in enumerate(info.ordered):
            wanted = rows[key].get("requires")
            if not wanted:
                continue
            found = []
            for row in wanted:
                needed = (package[0], row["package"])
                other = packages.get(needed)
                if other is None:         # nobody runs it: the requirement cannot hold
                    found.append((needed, 0, 0))
                else:
                    bounds = row["range"]
                    of = needed, bounds["introduced"], bounds["fixed"]
                    span = spans.get(of)
                    if span is None:
                        span = spans[of] = _span(other.ordered, package[0], bounds)
                    found.append((needed, *span))
                    linked.add(needed)
            info.requires[position] = tuple(found)
            linked.add(package)
        info.all_requirements = list(dict.fromkeys(row for found in info.requires for row in found))

    blocked, missing = _evidence(day, deployments, plans)
    weights = {}       # (advisory id, fix-by, days, accepted days, age) -> expected weight
    sites = []
    for deployment_id in sorted(deployments):
        deployment = deployments[deployment_id]
        frozen = freezes.get(deployment_id, ())
        if day % 7 not in deployment["windows"] or _frozen(frozen, day):
            continue
        current = {}
        for name, running in sorted(deployment["packages"].items()):
            position = packages[name].position.get(versions.key(name[0], running))
            if position is not None:
                current[name] = position
        worth = deployment["criticality"] ** PARAMS["criticality"]
        if deployment.get("team_id") in blocked:
            worth *= PARAMS["blocked"]
        site = Site(deployment_id, packages, current, worth)
        gap = _gap(deployment["windows"], frozen, day)
        days = max(1, int(round(PARAMS["gap"] * gap)) + PARAMS["horizon"])
        for name in current:
            if (deployment_id, name) in missing:
                site.doubt[name] = PARAMS["retry"]
            values, exposed, owed = [], 0, 0
            for n, (advisory_id, advisory) in enumerate(packages[name].rows):
                opened = exposures.get((deployment_id, advisory_id))
                until = accepted.get((deployment_id, advisory_id))
                spared = 0 if until is None or until < day else min(until - day + 1, days)
                if opened is not None:
                    exposed |= 1 << n
                    if not spared:
                        owed |= 1 << n
                since = day if opened is None else opened
                fix_by = _fix_by(since, advisory["severity"])
                age = min(day - since, _ACCEPT_AFTER)
                value = weights.get((advisory_id, fix_by, days, spared, age))
                if value is None:
                    value = weights[advisory_id, fix_by, days, spared, age] = _expected(
                        advisory, day, fix_by, days, spared, age)
                values.append(value)
            site.values[name] = values
            if exposed:
                site.exposed[name] = exposed
            if owed:
                site.owed[name] = owed
        sites.append(site)
    return sites, packages, linked


class _Planner:
    """Buys groups and hands out moves. A group is `(package, position, deployment id or "")`;
    the last is set only for `plain`, whose upgrades each take a slot of their own."""

    def __init__(self, sites, linked, slots):
        self.sites, self.linked, self.slots = sites, linked, slots
        self.started = time.monotonic()
        self.bought = set()
        self.moves = [[] for _ in sites]        # per site: [(move, groups)]
        self.known = [set() for _ in sites]     # per site: the groups of the moves it has
        self.with_group = {}                    # group -> [(site number, move number)]
        self.sets = {}                          # groups still to buy -> {site: [move number]}
        self.heap = []
        self.stale = set()                      # sets whose place in the heap is out of date
        self.common = {}                        # (package, position) -> gain over the fleet
        self.runners = {}                       # package -> [site number]
        for number, site in enumerate(sites):
            for package in site.current:
                self.runners.setdefault(package, []).append(number)

    def late(self, seconds=_SECONDS):
        return time.monotonic() - self.started > seconds

    def group(self, site, package, position):
        return (package, position, site.id if package[0] == "plain" else "")

    def groups(self, site, move):
        return frozenset(self.group(site, p, v) for p, v in move.items())

    def used(self):
        return {self.group(site, p, v) for site in self.sites for p, v in site.upgrades.items()}

    # ---- building moves ---------------------------------------------------------------

    def fleet_gain(self, package, position):
        """What moving `package` to `position` is worth over every site that could. Companions
        are chosen by it, so that sites agree on them and share their slots."""
        found = self.common.get((package, position))
        if found is None:
            found = self.common[package, position] = sum(
                max(0.0, self.sites[n].gain(package, position))
                for n in self.runners.get(package, ())
                if self.sites[n].current[package] < position)
        return found

    def options(self, site):
        cache = {}

        def ordered(package):
            found = cache.get(package)
            if found is None:
                found = cache[package] = sorted(
                    site.newer(package),
                    key=lambda v: (self.group(site, package, v) not in self.bought,
                                   -self.fleet_gain(package, v), -site.gain(package, v), -v))
            return found
        return ordered

    def add_moves(self, number, package, positions, options):
        site = self.sites[number]
        for position in positions:
            if package in self.linked:
                found = solutions(site, {package: position}, {}, options, _WAYS, _NODES,
                                  until=self.started + _SECONDS)
            else:
                found = [{package: position}]
            for move in found:
                groups = self.groups(site, move)
                if groups in self.known[number]:
                    continue
                self.known[number].add(groups)
                self.moves[number].append((move, groups))
                index = len(self.moves[number]) - 1
                for group in groups:
                    self.with_group.setdefault(group, []).append((number, index))
                self.file(number, index)

    def file(self, number, index):
        """List a move under the groups it still needs."""
        rest = self.moves[number][index][1] - self.bought
        if rest and len(rest) <= self.slots - len(self.bought):
            self.sets.setdefault(rest, {}).setdefault(number, []).append(index)
            self.stale.add(rest)

    def urgency(self, number, package):
        """The expected weight of a site's open exposures of `package`."""
        site = self.sites[number]
        values = site.values[package]
        return site.criticality * sum(
            values[n] for n in site.packages[package].holding(site.exposed[package]))

    def start(self):
        """The first moves, for the most exposed sites first in case time runs out."""
        worst = [max((self.urgency(n, p) for p in site.owed), default=0.0)
                 for n, site in enumerate(self.sites)]
        for number in sorted(range(len(self.sites)), key=lambda n: (-worst[n], n)):
            site = self.sites[number]
            options = self.options(site)
            for package in sorted(site.current, key=lambda p: (p not in site.owed, p)):
                if self.late(_START_SECONDS):
                    return
                exposed = site.owed.get(package, 0)
                targets = (site.newer(package) if package in self.linked else
                           [v for v in site.packages[package].worthwhile
                            if v > site.current[package]])
                closing = [v for v in targets if site.closes(package, v)] if exposed else []
                if exposed and not closing:
                    closing = [v for v in site.newer(package) if site.closes(package, v)]
                pool = closing or [v for v in targets if site.gain(package, v) > 0]
                if not pool:
                    continue
                if package[0] == "plain" and package not in self.linked:
                    roots = [max(pool, key=lambda v: (site.gain(package, v), v))]
                else:
                    roots = sorted(pool, key=lambda v: (-site.gain(package, v), -v))[:_ROOTS]
                    widest = max(pool, key=lambda v: (self.fleet_gain(package, v), v))
                    if widest not in roots:
                        roots.append(widest)
                self.add_moves(number, package, roots, options)

    # ---- buying -----------------------------------------------------------------------

    def delta(self, site, move):
        """What making `move` part of the site's upgrades adds, or None if it may not be."""
        upgrades = site.upgrades
        gain = 0.0
        for package, position in move.items():
            have = upgrades.get(package)
            gain += site.gain(package, position)
            if have is not None:
                gain -= site.gain(package, have)
                if site.closes(package, have) and not site.closes(package, position):
                    return None
        if upgrades and site.broken({**upgrades, **move}) is not None:
            return None
        return gain

    def worth(self, groups):
        """What buying `groups` adds over all sites."""
        if len(groups) <= _WHOLE_SUBSETS:
            inside = [frozenset(part) for size in range(1, len(groups) + 1)
                      for part in combinations(groups, size)]
        else:
            inside = [groups, *(frozenset((group,)) for group in groups)]
        best = {}
        for part in inside:
            for number, indices in self.sets.get(part, {}).items():
                site = self.sites[number]
                for index in indices:
                    gain = self.delta(site, self.moves[number][index][0])
                    if gain is not None and gain > best.get(number, 0.0):
                        best[number] = gain
        return sum(best[number] for number in sorted(best))

    def rank(self, groups):
        return self.worth(groups) / len(groups) ** PARAMS["share"]

    def push(self):
        for groups in sorted(self.stale, key=sorted):
            if groups in self.sets:
                score = self.rank(groups)
                if score > 0:
                    heapq.heappush(self.heap, (-score, sorted(groups), groups))
        self.stale.clear()

    def improve(self, number):
        """Give a site every move whose groups are all bought, best first."""
        site = self.sites[number]
        while True:
            best, chosen = 1e-9, None
            for move, groups in self.moves[number]:
                if groups <= self.bought:
                    gain = self.delta(site, move)
                    if gain is not None and gain > best:
                        best, chosen = gain, move
            if chosen is None:
                return
            site.upgrades.update(chosen)

    def buy(self, groups):
        self.bought |= groups
        touched = {}
        for group in sorted(groups):
            for number, index in self.with_group.get(group, ()):
                touched.setdefault(number, set()).add(index)
        for group in groups:
            self.sets.pop(frozenset((group,)), None)
        self.sets.pop(groups, None)
        for number in sorted(touched):
            for index in sorted(touched[number]):
                self.file(number, index)
        # a newly bought version is now offered to every site that could use it
        for package, position, only in sorted(groups):
            if only:
                continue
            for number in self.runners.get(package, ()):
                site = self.sites[number]
                if site.current[package] < position and not self.late():
                    self.add_moves(number, package, [position], self.options(site))
                    touched.setdefault(number, set())
        for number in sorted(touched):
            self.improve(number)
        self.push()

    def fill(self):
        self.push()
        while self.heap and len(self.bought) < self.slots and not self.late():
            _, order, groups = heapq.heappop(self.heap)
            if groups not in self.sets or len(groups) > self.slots - len(self.bought) \
                    or groups & self.bought:
                continue
            score = self.rank(groups)
            if not score > 0:
                continue
            if self.heap and (-score, order) > self.heap[0][:2]:
                heapq.heappush(self.heap, (-score, order, groups))
                continue
            self.buy(groups)

    def refill(self):
        """Give back the slots of groups no upgrade uses any more, and buy again."""
        for _ in range(3):
            used = self.used()
            if used == self.bought:
                return
            self.bought = used
            self.sets, self.heap, self.stale = {}, [], set()
            for number, moves in enumerate(self.moves):
                for index in range(len(moves)):
                    self.file(number, index)
            for number in range(len(self.sites)):
                self.improve(number)
            if self.late():
                break
            self.fill()
        self.bought = self.used()

    # ---- rule 4 -----------------------------------------------------------------------

    def closing(self, site, package, used, quick):
        """A set of further upgrades of `site` that closes an exposure of `package` and fits
        in the slots left, or None. A `quick` search takes the smallest steps first and stops
        early. The full one tries versions that no requirement, advisory of this site or
        bought group tells apart once, and looks for the set worth most."""
        def signature(name, position):
            return (site.packages[name].requires[position],
                    tuple(first <= position < end for first, end in site.bounds_on(name)),
                    self.group(site, name, position) in used)

        cache = {}

        def ordered(name, positions):
            if quick:
                return sorted(positions, key=lambda v: (self.group(site, name, v) not in used, v))
            kinds = {}
            for position in sorted(positions, key=lambda v: (-site.gain(name, v), -v)):
                kinds.setdefault(signature(name, position), position)
            return sorted(kinds.values(), key=lambda v: (self.group(site, name, v) not in used,
                                                         -site.gain(name, v), -v))

        def options(name):
            found = cache.get(name)
            if found is None:
                found = cache[name] = ordered(name, site.newer(name))
            return found

        free = self.slots - len(used)

        def fits(upgrades):
            return sum(self.group(site, p, v) not in used for p, v in upgrades.items()) <= free

        roots = ordered(package, [v for v in site.newer(package) if site.closes(package, v)])
        best = None
        for position in roots[:_ROOTS] if quick else roots:
            for found in solutions(site, {package: position}, site.upgrades, options,
                                   1 if quick else _ANSWERS,
                                   _QUICK_NODES if quick else _EXACT_NODES, fits,
                                   until=self.started + _LAST_SECONDS):
                extra = len(self.groups(site, found) - used)
                rank = (-extra, sum(site.gain(p, v) for p, v in found.items()))
                if best is None or rank > best[0]:
                    best = (rank, found)
            if best is not None and (quick or best[0][0] == 0 or self.late()):
                break
        return best and best[1]

    def complete(self):
        """Add what rule 4 still asks for: first by quick searches, which fill the slots of
        a large fleet, then by searching every pair left in full. Whatever time does not
        allow for, a last sweep still adds every upgrade that closes an exposure by itself."""
        used = self.used()
        if len(used) >= self.slots:
            return
        # the most pressing pairs take the free slots first
        pairs = sorted((-self.urgency(number, package), number, package)
                       for number, site in enumerate(self.sites)
                       for package in site.owed if package not in site.upgrades)
        answers = {}               # (what a site runs and plans, package) -> the set found
        alike = {}                 # what a site runs -> the sites that run exactly that
        for number, site in enumerate(self.sites):
            alike.setdefault(site.running, []).append(number)
        for quick in (True, False):
            added = True
            hopeless = set()       # the same keys, where there is nothing to add
            while added and not self.late(_LAST_SECONDS):
                added = False
                for _, number, package in pairs:
                    if len(used) >= self.slots:
                        return
                    if self.late(_LAST_SECONDS):
                        break
                    site = self.sites[number]
                    if package in site.upgrades:
                        continue
                    state = self.state_of(site, package)
                    if state in hopeless:
                        continue
                    found = answers.get(state)     # sites alike are searched for once
                    if found is None or len(used | self.groups(site, found)) > self.slots:
                        found = self.closing(site, package, used, quick)
                    if found is None:
                        hopeless.add(state)
                        continue
                    answers[state] = found
                    added = True
                    before = dict(site.upgrades)
                    if self.add(site, found, used):
                        hopeless.clear()
                    # sites that run and plan the same take the same set while it fits
                    for other in (self.sites[n] for n in alike[site.running]):
                        if other.upgrades == before and package in other.owed \
                                and len(used | self.groups(other, found)) <= self.slots:
                            self.add(other, found, used)
        self.sweep(pairs, used)

    def state_of(self, site, package):
        return (site.running, frozenset(site.upgrades.items()), site.owed[package], package)

    def add(self, site, found, used) -> bool:
        """Put `found` into the plan. Whether it bought a version that other sites could now
        take at no cost."""
        site.upgrades.update(found)
        new = self.groups(site, found) - used
        used |= new
        return any(not only for _, _, only in new)

    def sweep(self, pairs, used):
        """Rule 4 for single upgrades, however late it is. One more upgrade has only its own
        requirements and those on it to meet, so this costs a few comparisons a version."""
        ranges = {}                # site number -> the ranges its packages are held to
        bought = {}                # package -> positions whose slot is already paid for
        for package, position, only in used:
            if not only:
                bought.setdefault(package, set()).add(position)
        hopeless = set()           # (what a site runs and plans, package): nothing to add
        todo = pairs
        while todo:
            changed = set()        # only a site's own upgrades can open up more on it
            for _, number, package in todo:
                site = self.sites[number]
                if package in site.upgrades:
                    continue
                state = self.state_of(site, package)     # sites alike are tried once
                if state in hopeless:
                    continue
                held = ranges.get(number)
                if held is None:
                    held = ranges[number] = site.held()
                first, end = 0, math.inf
                for low, high in held.get(package, {}).values():
                    first, end = max(first, low), min(end, high)
                if len(used) >= self.slots:      # only what shares a slot can still be added
                    current = site.current[package]
                    positions = sorted((v for v in bought.get(package, ()) if v > current),
                                       reverse=True)
                else:
                    positions = site.newer(package)
                for position in positions:
                    if position < first:
                        break
                    if position < end and site.closes(package, position) \
                            and site.meets(package, position):
                        if self.add(site, {package: position}, used):
                            hopeless.clear()
                            bought.setdefault(package, set()).add(position)
                        site.rehold(held, package, site.current[package], position)
                        changed.add(number)
                        break
                else:
                    hopeless.add(state)
            todo = [pair for pair in todo if pair[1] in changed]


def plan(day, slots, deployments, releases, advisories, exposures, freezes,
         accepted=None, plans=None):
    """The upgrades of `day`'s plan."""
    if slots <= 0:
        return []
    started = time.monotonic()
    sites, packages, linked = _sites(day, deployments, releases, advisories, exposures, freezes,
                                     accepted or {}, plans or {})
    planner = _Planner(sites, linked, slots)
    planner.started = started
    planner.start()
    if len(exposures) > _CROWDED:      # after the first moves, which every plan needs
        planner.started -= _CROWDED_SECONDS
    planner.fill()
    planner.refill()
    planner.complete()

    upgrades = []
    for site in sites:
        for name, position in sorted(site.upgrades.items()):
            upgrades.append({"deployment_id": site.id, "ecosystem": name[0], "package": name[1],
                             "version": packages[name].texts[position]})
    return upgrades
