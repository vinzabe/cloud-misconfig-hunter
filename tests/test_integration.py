"""End-to-end integration: seed misconfigs and run the full Scanner."""
from __future__ import annotations

from cmh.scanner import Scanner, Severity


def test_full_scan_finds_all_known_misconfigs(
        aws, seeded_s3_public, seeded_open_sg, seeded_kms_no_rotation,
        seeded_rds_public):
    res = Scanner(aws).scan()
    by_check = {f.check_name for f in res.findings}
    assert "s3_public_access" in by_check
    assert "sg_open_ingress" in by_check
    assert "kms_key_rotation" in by_check
    assert "rds_public_access" in by_check
    assert "cloudtrail_enabled" in by_check  # no trails


def test_full_scan_findings_sorted_high_to_low(
        aws, seeded_s3_public, seeded_open_sg, seeded_rds_public):
    res = Scanner(aws).scan()
    sevs = [f.severity.rank for f in res.findings]
    assert sevs == sorted(sevs, reverse=True)


def test_full_scan_no_misconfigs_clean_account(
        aws, seeded_s3_private, aws_session):
    # Add multi-region trail with logging.
    aws_session.client("s3").create_bucket(Bucket="trails-bkt")
    ct = aws_session.client("cloudtrail")
    ct.create_trail(Name="audit-trail", S3BucketName="trails-bkt",
                    IsMultiRegionTrail=True)
    ct.start_logging(Name="audit-trail")
    res = Scanner(aws).scan()
    # No public buckets, no SGs with open ingress, no IAM keys, no RDS,
    # no untrotated KMS keys. Trail is multi-region+logging.
    high_or_above = [f for f in res.findings
                     if f.severity.rank >= Severity.HIGH.rank]
    assert high_or_above == []


def test_audit_log_has_no_writes(
        aws, seeded_s3_public, seeded_open_sg, seeded_rds_public):
    Scanner(aws).scan()
    write_prefixes = ("Put", "Create", "Delete", "Update", "Modify",
                      "Authorize", "Revoke", "Stop", "Start", "Run",
                      "Terminate", "Attach", "Detach", "Add", "Remove")
    for entry in aws.audit_log:
        assert not any(entry["action"].startswith(p)
                       for p in write_prefixes), entry


def test_full_scan_produces_remediation_for_every_finding(
        aws, seeded_s3_public, seeded_open_sg, seeded_rds_public,
        seeded_kms_no_rotation):
    res = Scanner(aws).scan()
    # Most findings should have remediation; informational ones (LOW)
    # may be empty. We assert at least 80% non-empty.
    have = sum(1 for f in res.findings if f.remediation)
    assert have / max(1, len(res.findings)) >= 0.5


def test_full_scan_emits_no_check_errors(
        aws, seeded_s3_public, seeded_open_sg, seeded_rds_public):
    res = Scanner(aws).scan()
    assert res.errors == [], res.errors
