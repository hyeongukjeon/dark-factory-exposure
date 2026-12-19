"""Which sets of upgrades of one deployment keep requirements holding (stage-3 spec, "Plans").

A *site* is one deployment that may be upgraded today. Versions are positions in their
package's releases, oldest first. A requirement is `(package, first, end)`: it holds when the
site runs `package` at a position from `first` up to, but not including, `end`.

After a set of upgrades `{package: position}` of a site is carried out together, every
requirement of an upgraded package must hold, and so must every requirement on one.
"""
import time


class Site:
    """One deployment's packages, and what moving them is worth."""

    def __init__(self, deployment_id, packages, current, criticality):
        self.id = deployment_id
        self.packages = packages          # package -> planner._Package
        self.current = current            # package -> position it runs
        self.running = tuple(current.items())
        self.criticality = criticality
        self.exposed = {}                 # package -> mask of advisories it is exposed to
        self.owed = {}                    # the same without accepted risk: what rule 4 counts
        self.doubt = {}                   # package -> scale on the gain of upgrading it
        self.values = {}                  # package -> expected weight of each advisory
        self.upgrades = {}                # package -> position: what the plan does here
        self._gains = {}
        self._on = None                   # package -> [(holder, first, end)] as running now
        self._bounds = None               # package -> the ranges any release here puts on it

    def gain(self, package, position) -> float:
        """The risk that moving `package` to `position` is expected to remove."""
        found = self._gains.get((package, position))
        if found is None:
            info = self.packages[package]
            values = self.values[package]
            current = self.current[package]
            removed = info.later[current] - info.later[position]
            removed += sum(values[n] for n in info.holding(self.exposed.get(package, 0)))
            removed -= sum(values[n] for n in info.inside(position))
            if info.amend:
                removed -= info.amend * sum(values[n] for n in info.edges.get(position, ()))
            found = self.criticality * self.doubt.get(package, 1.0) * removed
            if found > 0 and info.masks[position] & info.awaited:
                found *= info.pending
            self._gains[package, position] = found
        return found

    def closes(self, package, position) -> int:
        """The exposures of `package` that rule 4 counts and moving to `position` closes, as
        a mask."""
        return self.owed.get(package, 0) & ~self.packages[package].masks[position]

    def newer(self, package) -> list:
        """The positions `package` may move to here, newest first."""
        current = self.current[package]
        live = self.packages[package].live
        for count, position in enumerate(live):
            if position <= current:
                return live[:count]
        return live

    def required_of(self, package) -> list:
        """The requirements that running packages place on `package` as they are now."""
        if self._on is None:
            on = {}
            for holder, position in self.current.items():
                for needed, first, end in self.packages[holder].requires[position]:
                    on.setdefault(needed, []).append((holder, first, end))
            self._on = on
        return self._on.get(package, ())

    def bounds_on(self, package) -> list:
        """Every range that some release of a package running here puts on `package`."""
        if self._bounds is None:
            found = {}
            for holder in self.current:
                for needed, first, end in self.packages[holder].all_requirements:
                    found.setdefault(needed, set()).add((first, end))
            self._bounds = {needed: sorted(ranges) for needed, ranges in found.items()}
        return self._bounds.get(package, ())

    def held(self) -> dict:
        """needed package -> {holder: (first, end)}: the ranges put on each package once the
        planned upgrades are carried out. `rehold` keeps it up to date."""
        found = {}
        for holder, position in {**self.current, **self.upgrades}.items():
            for needed, first, end in self.packages[holder].requires[position]:
                found.setdefault(needed, {})[holder] = (first, end)
        return found

    def rehold(self, held: dict, holder, before: int, after: int):
        """Move `holder`'s ranges in `held` from position `before` to `after`."""
        requires = self.packages[holder].requires
        for needed, _, _ in requires[before]:
            held[needed].pop(holder, None)
        for needed, first, end in requires[after]:
            held.setdefault(needed, {})[holder] = (first, end)

    def meets(self, package, position) -> bool:
        """Whether what `package` requires at `position` holds beside the planned upgrades."""
        for needed, first, end in self.packages[package].requires[position]:
            there = self.upgrades.get(needed)
            if there is None:
                there = self.current.get(needed)
            if there is None or not first <= there < end:
                return False
        return True

    def broken(self, upgrades: dict):
        """A requirement on or of an upgraded package that would not hold, as
        `(holder, needed package, first, end)`, or None."""
        current = self.current
        for package, position in upgrades.items():
            for needed, first, end in self.packages[package].requires[position]:
                there = upgrades.get(needed)
                if there is None:
                    there = current.get(needed)
                if there is None or not first <= there < end:
                    return package, needed, first, end
            for holder, first, end in self.required_of(package):
                if holder not in upgrades and not first <= position < end:
                    return holder, package, first, end
        return None


def solutions(site: Site, chosen: dict, base: dict, options, limit: int, nodes: int, fits=None,
              until=None):
    """Up to `limit` sets that extend `chosen` so that `base` and the set may be carried out
    together. A broken requirement is mended by moving the required package into its range or
    the requiring one to a newer release, so every minimal solution is found; `options(package)`
    lists the positions to try, best first. At most `nodes` partial sets are looked at.

    Past the clock time `until` it stops with what it has.

    `fits(set)` says whether a set is affordable. It must stay false for every extension of a
    set it refuses, so that refused sets are dropped at once and never count to `limit`."""
    found, seen, stack = [], set(), [dict(chosen)]
    while stack and nodes > 0 and len(found) < limit:
        if until is not None and not nodes % 32 and time.monotonic() > until:
            break
        partial = stack.pop()
        key = frozenset(partial.items())
        if key in seen:
            continue
        seen.add(key)
        if fits is not None and not fits(partial):
            continue
        nodes -= 1
        problem = site.broken({**base, **partial} if base else partial)
        if problem is None:
            found.append(partial)
            continue
        holder, needed, first, end = problem
        following = []
        if needed not in partial and needed not in base and needed in site.current:
            following += [{**partial, needed: position} for position in options(needed)
                          if first <= position < end]
        if holder not in partial and holder not in base:
            following += [{**partial, holder: position} for position in options(holder)]
        stack += reversed(following)          # the first option is looked at first
    return found
