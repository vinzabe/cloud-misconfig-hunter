"""IAM and KMS check tests."""
from __future__ import annotations

import datetime as dt
from unittest import mock

from cmh.checks import IAMUserKeyAgeCheck, KMSKeyRotationCheck
from cmh.scanner import Severity


def test_iam_old_key_yields_medium(aws, seeded_iam_user_old_key):
    # Force the access-key creation date to be very old.
    real = aws.list_access_keys

    def patched(user_name):
        keys = real(user_name)
        for k in keys:
            k["CreateDate"] = (dt.datetime.now(dt.timezone.utc)
                               - dt.timedelta(days=400))
        return keys

    with mock.patch.object(aws, "list_access_keys", side_effect=patched):
        findings = list(IAMUserKeyAgeCheck().run(aws))
    assert findings
    f = next(f for f in findings if "legacy-user" in f.resource)
    assert f.severity == Severity.MEDIUM
    assert f.metadata["age_days"] >= 90
    assert "rotate" in f.remediation


def test_iam_recent_key_no_finding(aws, seeded_iam_user_old_key):
    findings = list(IAMUserKeyAgeCheck().run(aws))
    # Just-created key is < threshold; expect no finding for it.
    assert not any("legacy-user" in f.resource for f in findings)


def test_iam_check_handles_list_users_failure(aws):
    with mock.patch.object(aws, "list_users",
                           side_effect=RuntimeError("denied")):
        findings = list(IAMUserKeyAgeCheck().run(aws))
    assert findings
    assert findings[0].severity == Severity.LOW
    assert "could not list" in findings[0].title


def test_iam_check_no_users_no_findings(aws):
    assert list(IAMUserKeyAgeCheck().run(aws)) == []


def test_iam_check_skips_inactive_keys(aws, seeded_iam_user_old_key):
    real = aws.list_access_keys

    def patched(user_name):
        keys = real(user_name)
        for k in keys:
            k["CreateDate"] = (dt.datetime.now(dt.timezone.utc)
                               - dt.timedelta(days=400))
            k["Status"] = "Inactive"
        return keys

    with mock.patch.object(aws, "list_access_keys", side_effect=patched):
        findings = list(IAMUserKeyAgeCheck().run(aws))
    assert not any("legacy-user" in f.resource for f in findings)


def test_kms_no_rotation_yields_finding(aws, seeded_kms_no_rotation):
    findings = list(KMSKeyRotationCheck().run(aws))
    matching = [f for f in findings
                if seeded_kms_no_rotation in f.resource]
    assert matching
    assert matching[0].severity == Severity.MEDIUM
    assert "enable" in matching[0].remediation


def test_kms_check_no_keys_no_findings(aws):
    assert list(KMSKeyRotationCheck().run(aws)) == []


def test_kms_check_skips_aws_managed_keys(aws, aws_session):
    # Make a key whose KeyManager is AWS — describe_key returns
    # KeyManager AWS for AWS-owned keys; we simulate via patching.
    aws_session.client("kms").create_key(Description="x")
    real = aws.describe_key

    def patched(kid):
        meta = real(kid)
        meta["KeyManager"] = "AWS"
        return meta

    with mock.patch.object(aws, "describe_key", side_effect=patched):
        findings = list(KMSKeyRotationCheck().run(aws))
    assert findings == []


def test_iam_finding_metadata_has_key_id(aws, seeded_iam_user_old_key):
    real = aws.list_access_keys

    def patched(user_name):
        keys = real(user_name)
        for k in keys:
            k["CreateDate"] = (dt.datetime.now(dt.timezone.utc)
                               - dt.timedelta(days=400))
        return keys

    with mock.patch.object(aws, "list_access_keys", side_effect=patched):
        findings = list(IAMUserKeyAgeCheck().run(aws))
    f = next(f for f in findings if "legacy-user" in f.resource)
    assert f.metadata["access_key_id"]
