"""The reachability logic is the differentiator, so it gets the most tests."""
from miscfghunter.model import Exposure, Policy, Resource, Snapshot
from miscfghunter.reachability import effective_exposure, is_internet_reachable


def _bucket(rid, exposure):
    return Resource(rid, "storage.bucket", "aws", exposure)


def test_deny_all_downgrades_public_to_account():
    r = _bucket("b", Exposure.PUBLIC)
    snap = Snapshot((r,), (Policy("deny", "deny", ("*",), ("b",)),))
    assert effective_exposure(r, snap) is Exposure.ACCOUNT
    assert not is_internet_reachable(r, snap)


def test_public_allow_upgrades_account_to_public():
    r = _bucket("b", Exposure.ACCOUNT)
    snap = Snapshot((r,), (Policy("allow", "allow", ("*",), ("b",)),))
    assert effective_exposure(r, snap) is Exposure.PUBLIC


def test_deny_beats_allow():
    r = _bucket("b", Exposure.PUBLIC)
    snap = Snapshot((r,), (
        Policy("a", "allow", ("*",), ("b",)),
        Policy("d", "deny", ("*",), ("b",)),
    ))
    assert not is_internet_reachable(r, snap)


def test_no_policy_uses_raw_exposure():
    r = _bucket("b", Exposure.PUBLIC)
    assert is_internet_reachable(r, Snapshot((r,)))


def test_policy_targeting_other_resource_is_ignored():
    r = _bucket("b", Exposure.PUBLIC)
    snap = Snapshot((r,), (Policy("d", "deny", ("*",), ("other",)),))
    assert is_internet_reachable(r, snap)   # deny didn't target b
