"""R29, R30: play whole quarters and compare the loss with the section 14 starting policy.

The simulator (world_1) checks every plan and record against the running service; the baseline
is the section 14 policy written here and scored by the same loss arithmetic. Seeds are the
verifier's own. Usage: measure.py SEED [SEED...] (VERIFY_LARGE=1 for the largest quarter)
"""
import os
import sys
import time

sys.path.insert(0, os.environ["EXPOSURE_TESTS"])   # the kickoff kit's challenges/exposure/test
import world_1 as sim  # noqa: E402

from common import URL  # noqa: E402


class Baseline(sim.World):
    """The same world with the service replaced by the section 14 policy."""

    def send(self, path, token, body, *expected):
        self.accepted = max(self.accepted, body["day"])
        return {}

    def compare(self):
        pass

    def plan(self, slots):
        ranked = []
        for d, a, e in self.pairs():
            if not self.windowed(d) or not self.closers(a, e):
                continue
            advisory = self.advisories[a]
            w = sim.weight(self.criticality(d, self.day), advisory["severity"],
                           advisory["exploited_day"], self.day,
                           sim.fix_by(e["opened_day"], advisory["severity"]))
            ranked.append((-w, d, a, e))
        done = {}
        for _, d, a, e in sorted(ranked, key=lambda x: x[:3]):
            if len(done) >= slots:
                break
            if (d, e["package"]) not in done:
                done[(d, e["package"])] = min(self.closers(a, e), key=sim.version)
        for (d, p), v in done.items():
            self.truth[d][p] = v


class Offline:
    def reset(self, body):
        pass


sizes = sim.largest() if os.environ.get("VERIFY_LARGE") else {}
total = [0, 0]
for seed in map(int, sys.argv[1:]):
    quarter = sim.make_quarter(seed, **sizes)
    base = Baseline(quarter, Offline()).play().loss
    service = sim.Http(URL)
    world = sim.World(quarter, service)
    started = time.monotonic()
    loss = world.play().loss
    sim.audit(world)
    total[0] += base
    total[1] += loss
    print(f"seed {seed}: baseline {base} service {loss} ratio {loss / base:.3f} "
          f"slowest {service.slowest:.3f}s ({time.monotonic() - started:.0f}s)", flush=True)
    service.close()
print(f"total: baseline {total[0]} service {total[1]} ratio {total[1] / total[0]:.3f}")
