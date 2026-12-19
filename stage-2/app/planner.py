"""Which upgrades to put on a day's plan.

The interface between the service and the planner (the implementation follows):

plan(day, slots, deployments, releases, advisories, exposures, freezes)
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


def plan(day, slots, deployments, releases, advisories, exposures, freezes):
    """The upgrades of `day`'s plan."""
    raise NotImplementedError
