"""Verify the AWSClient cannot call write APIs."""
from __future__ import annotations

import pytest

from cmh.aws import AWSClient, _check_readonly


def test_check_readonly_accepts_list():
    _check_readonly("ListBuckets")
    _check_readonly("GetBucketAcl")
    _check_readonly("DescribeInstances")


@pytest.mark.parametrize("action", [
    "DeleteBucket", "PutObject", "CreateUser", "DeleteUser",
    "AttachRolePolicy", "AuthorizeSecurityGroupIngress",
    "RunInstances", "TerminateInstances", "ScheduleKeyDeletion",
    "StopLogging", "CreateDBInstance",
])
def test_check_readonly_rejects_writes(action):
    with pytest.raises(PermissionError):
        _check_readonly(action)


def test_aws_client_call_blocks_writes(aws_session):
    a = AWSClient(region_name="us-east-1", session=aws_session)
    with pytest.raises(PermissionError):
        a._call("s3", "DeleteBucket", Bucket="anything")


def test_aws_client_call_records_audit_log(aws):
    aws.list_buckets()
    aws.list_buckets()
    assert len(aws.audit_log) == 2
    assert all(e["service"] == "s3" for e in aws.audit_log)
    assert all(e["action"] == "ListBuckets" for e in aws.audit_log)


def test_aws_client_snake_conversion():
    assert AWSClient._snake("ListBuckets") == "list_buckets"
    assert AWSClient._snake(
        "DescribeDBInstances") == "describe_db_instances"
    assert AWSClient._snake("GetBucketAcl") == "get_bucket_acl"
    assert AWSClient._snake("ListKeys") == "list_keys"
    assert AWSClient._snake("DescribeKey") == "describe_key"


def test_aws_client_lists_empty_account(aws):
    assert aws.list_buckets() == []
    assert aws.list_users() == []
    assert aws.describe_security_groups()  # default sg
    assert aws.describe_db_instances() == []


def test_aws_client_can_inject_session(aws_session):
    a = AWSClient(region_name="us-east-1", session=aws_session)
    assert a._session() is aws_session
