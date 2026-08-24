"""Scoring must reflect reachability: the SAME misconfig ranks differently."""
from miscfghunter.engine import Baseline, evaluate
from miscfghunter.model import Exposure, Policy, Resource, Severity, Snapshot


def test_reachability_changes_severity():
    # Two identical unencrypted public DBs; one behind deny-all.
    reachable = Resource("db1", "db.instance", "aws", Exposure.PUBLIC,
                         attributes=(("encryption", "false"),))
    gated = Resource("db2", "db.instance", "aws", Exposure.PUBLIC,
                     attributes=(("encryption", "false"),))
    snap = Snapshot((reachable, gated),
                    (Policy("d", "deny", ("*",), ("db2",)),))
    all_f = evaluate(snap)
    pub = next(f for f in all_f
               if f.resource_id == "db1" and f.rule_id == "db-public")
    assert pub.severity is Severity.CRITICAL   # reachable public DB
    # db2's public-db finding is suppressed (not reachable) -> only its
    # encryption finding remains, at a lower effective exposure
    db2 = [f for f in evaluate(snap) if f.resource_id == "db2"]
    assert all(f.effective_exposure is Exposure.ACCOUNT for f in db2)
    assert all(f.score < pub.score for f in db2)


def test_findings_sorted_by_score(snapshot):
    findings = evaluate(snapshot)
    scores = [f.score for f in findings]
    assert scores == sorted(scores, reverse=True)


def test_deny_all_bucket_not_flagged_public(snapshot):
    findings = evaluate(snapshot)
    backup_public = [f for f in findings
                     if f.resource_id == "bucket-private-backups"
                     and f.rule_id == "storage-public-acl"]
    assert backup_public == []   # deny-all removed its public reachability


def test_expected_rules_fire(snapshot):
    ids = {(f.resource_id, f.rule_id) for f in evaluate(snapshot)}
    assert ("db-prod", "db-public") in ids
    assert ("web-01", "compute-public-ssh") in ids
    assert ("admin-role", "iam-wildcard-admin") in ids
    assert ("alice", "iam-no-mfa") in ids


def test_baseline_roundtrip(tmp_path, snapshot):
    findings = evaluate(snapshot)
    bl = Baseline()
    for f in findings:
        bl.accept(f, "known")
    p = tmp_path / "bl.json"
    bl.save(p)
    assert Baseline.load(p).new_only(findings) == []


def test_baseline_surfaces_new_finding(tmp_path, snapshot):
    findings = evaluate(snapshot)
    bl = Baseline()
    for f in findings[1:]:
        bl.accept(f, "known")
    new = bl.new_only(findings)
    assert new == [findings[0]]
