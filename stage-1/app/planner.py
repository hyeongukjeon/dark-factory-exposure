"""Which upgrades to put on a day's plan (spec sections 1, 10 and 11).

Every (deployment, package) pair that may be upgraded today gets one candidate upgrade, scored
by the risk it is expected to remove: the open exposures it closes, over the days until the
deployment can realistically be upgraded again, plus the advisories a newer version is less
likely to be caught by later. The plan is the `slots` highest scores.

Rule 4 holds by construction: every pair that has a version closing an open exposure is a
candidate with such a version, so a plan shorter than `slots` contains all of them.

`plan` is a pure, deterministic function of its arguments; their iteration order never matters.
"""
import functools
import math
import re

PARAMS = {
    "horizon": 6,         # days of risk counted beyond the next window
    "gap": 0.4,           # weight of the days until the deployment's next window
    "decay": 0.93,        # discount per day ahead
    "future": 4.0,        # days of risk a future advisory is worth
    "exploit": 0.7,       # scale on the chance of a later exploit
    "criticality": 0.7,   # exponent on criticality
    "wait": 3,            # days a fix not out yet is still expected
    "pending": 0.3,       # score factor while such a fix is awaited: upgrading now costs a
}                         # second upgrade when it ships

_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
_EXPLOITED = 10
_OVERDUE = 5
_MEAN_EXPLOIT_DELAY = 10.0


def _key(text):
    return tuple(int(part) for part in _VERSION.fullmatch(text).groups())


def _fix_by(opened_day, severity):
    return opened_day + next(days for floor, days in _BANDS if severity >= floor)


def _ranges(advisory):
    low = (-1, -1, -1)
    high = (10 ** 10, 0, 0)
    return [(low if r["introduced"] is None else _key(r["introduced"]),
             high if r["fixed"] is None else _key(r["fixed"])) for r in advisory["ranges"]]


def _inside(key, ranges):
    return any(low <= key < high for low, high in ranges)


def _exploit_chance(advisory, day):
    """The chance an advisory not flagged yet still will be, given its age."""
    chance = advisory["likelihood"] / 1000
    left = chance * math.exp(-max(0, day - advisory["published_day"]) / _MEAN_EXPLOIT_DELAY)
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


def _gap(windows, day):
    """Days from `day` until the deployment's next window."""
    return min((window - day - 1) % 7 + 1 for window in windows)


def plan(day, slots, deployments, releases, advisories, exposures):
    """The upgrades of `day`'s plan, as {"deployment_id", "package", "version"} rows."""
    if slots <= 0:
        return []

    packages = {}      # package -> (sorted version keys, their texts)
    for package, versions in releases.items():
        rows = sorted((_key(text), text) for text in versions)
        packages[package] = ([k for k, _ in rows], [t for _, t in rows])

    known = {}         # package -> [(advisory id, advisory, ranges)]
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        known.setdefault(advisory["package"], []).append(
            (advisory_id, advisory, _ranges(advisory)))

    runs, total_runs = {}, 0
    for deployment in deployments.values():
        for package in deployment["packages"]:
            runs[package] = runs.get(package, 0) + 1
            total_runs += 1
    latest_published = max((a["published_day"] for a in advisories.values()), default=0)
    advisories_per_day = len(advisories) / (latest_published + 1)

    holding = {}       # (package, version key) -> indexes into known[package] that contain it
    candidates = []
    for deployment_id in sorted(deployments):
        deployment = deployments[deployment_id]
        if day % 7 not in deployment["windows"]:
            continue
        criticality = deployment["criticality"]
        gap = _gap(deployment["windows"], day)
        days = max(1, int(round(PARAMS["gap"] * gap)) + PARAMS["horizon"])
        cache = {}     # (advisory id, fix-by) -> expected weight

        def expected(advisory_id, advisory, cache=cache, days=days, deployment_id=deployment_id):
            opened = exposures.get((deployment_id, advisory_id), day)
            fix_by = _fix_by(opened, advisory["severity"])
            found = cache.get((advisory_id, fix_by))
            if found is None:
                found = cache[(advisory_id, fix_by)] = _expected(advisory, day, fix_by, days)
            return found

        for package in sorted(deployment["packages"]):
            current = _key(deployment["packages"][package])
            keys, texts = packages.get(package, ((), ()))
            count = len(keys)
            newer = [i for i in range(count) if keys[i] > current]
            if not newer:
                continue
            rows = known.get(package, ())
            exposed = [n for n, (advisory_id, _, _) in enumerate(rows)
                       if (deployment_id, advisory_id) in exposures]
            share = (runs.get(package, 0) + 1) / (total_runs + len(packages))
            future = PARAMS["future"] * 65 * advisories_per_day * share

            def risk(index, key, rows=rows, package=package, count=count, future=future):
                inside = holding.get((package, key))
                if inside is None:
                    inside = holding[(package, key)] = [
                        n for n, (_, _, ranges) in enumerate(rows) if _inside(key, ranges)]
                later = future * _covered_chance(index, count)
                return sum(expected(rows[n][0], rows[n][1]) for n in inside) + later, inside

            index = max(0, sum(1 for k in keys if k <= current) - 1)
            before = (sum(expected(rows[n][0], rows[n][1]) for n in exposed)
                      + future * _covered_chance(index, count))
            best = None
            for i in reversed(newer):
                after, inside = risk(i, keys[i])
                closes = any(n not in inside for n in exposed)
                # A version that closes something always beats one that closes nothing.
                rank = (closes, -after)
                if best is None or rank > best[0]:
                    best = (rank, i, after)
            (closes, _), target, after = best
            score = criticality ** PARAMS["criticality"] * (before - after)
            _, left = risk(target, keys[target])
            if any(day - rows[n][1]["published_day"] <= PARAMS["wait"]
                   and _inside(keys[-1], rows[n][2]) for n in left):
                score *= PARAMS["pending"]
            if closes or score > 0:
                candidates.append((-score, deployment_id, package, texts[target]))

    candidates.sort()
    return [{"deployment_id": deployment_id, "package": package, "version": version}
            for _, deployment_id, package, version in candidates[:slots]]
