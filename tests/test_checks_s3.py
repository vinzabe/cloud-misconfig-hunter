"""S3 check tests."""
from __future__ import annotations

from cmh.checks import S3EncryptionCheck, S3PublicAccessCheck
from cmh.scanner import Severity


def test_public_acl_yields_high_finding(aws, seeded_s3_public):
    findings = list(S3PublicAccessCheck().run(aws))
    assert any(f.severity == Severity.HIGH
               and "public-bucket" in f.resource
               for f in findings)


def test_public_acl_finding_carries_remediation(aws, seeded_s3_public):
    findings = list(S3PublicAccessCheck().run(aws))
    f = next(f for f in findings if "public-bucket" in f.resource)
    assert f.remediation
    assert "BucketPublicAccessBlock" in f.remediation
    assert f.metadata["bucket"] == "public-bucket"


def test_private_bucket_with_pab_no_finding(aws, seeded_s3_private):
    findings = list(S3PublicAccessCheck().run(aws))
    assert not any("private-bucket" in f.resource for f in findings)


def test_bucket_missing_pab_yields_medium(aws, aws_session):
    aws_session.client("s3").create_bucket(Bucket="no-pab")
    findings = list(S3PublicAccessCheck().run(aws))
    rel = [f for f in findings if "no-pab" in f.resource]
    assert rel
    assert rel[0].severity in {Severity.MEDIUM, Severity.HIGH}


def test_no_buckets_no_findings(aws):
    assert list(S3PublicAccessCheck().run(aws)) == []


def test_encryption_missing_yields_finding(aws, seeded_s3_public):
    findings = list(S3EncryptionCheck().run(aws))
    assert any("public-bucket" in f.resource for f in findings)
    f = next(f for f in findings if "public-bucket" in f.resource)
    assert f.severity == Severity.MEDIUM


def test_encryption_present_no_finding(aws, seeded_s3_private):
    findings = list(S3EncryptionCheck().run(aws))
    assert not any("private-bucket" in f.resource for f in findings)


def test_finding_check_name_correct(aws, seeded_s3_public):
    findings = list(S3PublicAccessCheck().run(aws))
    f = next(f for f in findings if "public-bucket" in f.resource)
    assert f.check_name == "s3_public_access"
    enc_findings = list(S3EncryptionCheck().run(aws))
    f2 = next(f for f in enc_findings if "public-bucket" in f.resource)
    assert f2.check_name == "s3_encryption"
