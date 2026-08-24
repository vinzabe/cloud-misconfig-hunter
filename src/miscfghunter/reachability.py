"""Effective-exposure analysis.

The core idea: a resource's *raw* exposure (how it's configured) is refined by the
policies that gate it. A public bucket behind a deny-all policy is effectively
private; an "account-only" database reachable through a public peer is effectively
worse than its config suggests.

`effective_exposure` returns the exposure that actually holds after policy
evaluation, and `is_internet_reachable` is the single question most findings care
about. Deny always beats allow — the same rule every real cloud IAM uses.
"""
from __future__ import annotations

from .model import Exposure, Policy, Resource, Snapshot


def _public_allow(policies: tuple[Policy, ...]) -> bool:
    """True if some policy allows the public principal and none denies it."""
    denied = any(p.effect == "deny" and "*" in p.principals for p in policies)
    if denied:
        return False
    return any(p.effect == "allow" and "*" in p.principals for p in policies)


def effective_exposure(resource: Resource, snapshot: Snapshot) -> Exposure:
    """Refine raw exposure by the policies gating this resource."""
    policies = snapshot.policies_for(resource.id)
    # A deny-all policy caps exposure at ACCOUNT regardless of config.
    if any(p.effect == "deny" and "*" in p.principals for p in policies):
        # Deny to the public principal removes internet reachability.
        if resource.exposure is Exposure.PUBLIC:
            return Exposure.ACCOUNT
        return resource.exposure
    # An explicit public allow raises exposure to PUBLIC even for account resources.
    if _public_allow(policies) and resource.exposure.rank < Exposure.PUBLIC.rank:
        return Exposure.PUBLIC
    return resource.exposure


def is_internet_reachable(resource: Resource, snapshot: Snapshot) -> bool:
    return effective_exposure(resource, snapshot) is Exposure.PUBLIC
