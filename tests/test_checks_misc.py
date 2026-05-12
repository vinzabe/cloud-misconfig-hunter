"""CloudTrail and RDS check tests."""
from __future__ import annotations

from cmh.checks import (
    CheckRegistry,
    CloudTrailEnabledCheck,
    RDSPublicAccessCheck,
)
from cmh.scanner import Severity


def test_cloudtrail_no_trails_yields_high(aws):
    findings = list(CloudTrailEnabledCheck().run(aws))
    assert findings
    assert findings[0].severity == Severity.HIGH
    assert "no CloudTrail" in findings[0].title.lower() \
        or "no cloudtrail" in findings[0].title.lower()


def test_cloudtrail_with_logging_no_finding(aws, aws_session):
    s3 = aws_session.client("s3")
    s3.create_bucket(Bucket="trail-bucket")
    ct = aws_session.client("cloudtrail")
    ct.create_trail(
        Name="full", S3BucketName="trail-bucket",
        IsMultiRegionTrail=True)
    ct.start_logging(Name="full")
    findings = list(CloudTrailEnabledCheck().run(aws))
    assert findings == []


def test_cloudtrail_single_region_still_flagged(aws, aws_session):
    s3 = aws_session.client("s3")
    s3.create_bucket(Bucket="trail-bucket-2")
    ct = aws_session.client("cloudtrail")
    ct.create_trail(
        Name="local", S3BucketName="trail-bucket-2",
        IsMultiRegionTrail=False)
    findings = list(CloudTrailEnabledCheck().run(aws))
    assert findings  # no multi-region with logging
    assert findings[0].severity == Severity.HIGH


def test_rds_public_yields_high(aws, seeded_rds_public):
    findings = list(RDSPublicAccessCheck().run(aws))
    matching = [f for f in findings if "public-db" in f.resource]
    assert matching
    assert matching[0].severity == Severity.HIGH
    assert matching[0].metadata["db_id"] == "public-db"


def test_rds_private_no_finding(aws, aws_session):
    aws_session.client("rds").create_db_instance(
        DBInstanceIdentifier="private-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="hunter22hunter22",
        AllocatedStorage=20,
        PubliclyAccessible=False,
    )
    findings = list(RDSPublicAccessCheck().run(aws))
    assert not any("private-db" in f.resource for f in findings)


def test_rds_no_instances_no_findings(aws):
    assert list(RDSPublicAccessCheck().run(aws)) == []


def test_check_registry_lists_all_eight():
    checks = list(CheckRegistry.all())
    names = {c.name for c in checks}
    assert {
        "iam_user_key_age", "s3_public_access", "s3_encryption",
        "sg_open_ingress", "ec2_public_ip", "kms_key_rotation",
        "cloudtrail_enabled", "rds_public_access",
    } <= names


def test_check_registry_returns_fresh_instances():
    a = list(CheckRegistry.all())
    b = list(CheckRegistry.all())
    # Different instance objects, same set of names.
    assert {c.name for c in a} == {c.name for c in b}
    assert a[0] is not b[0]
