"""Shared moto fixtures."""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

import boto3
import pytest

# Make the project root importable when running ``pytest`` from a
# checkout.
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Set fake creds to make boto3 happy under moto.
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SECURITY_TOKEN", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")


from moto import mock_aws  # noqa: E402

from cmh.aws import AWSClient  # noqa: E402


@pytest.fixture
def aws_session():
    """Yield an active moto session with all services patched."""
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


@pytest.fixture
def aws(aws_session):
    return AWSClient(region_name="us-east-1", session=aws_session)


# ----------- helpers to seed misconfigured resources ----------------
@pytest.fixture
def seeded_s3_public(aws_session):
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_acl(Bucket="public-bucket", ACL="public-read")
    return "public-bucket"


@pytest.fixture
def seeded_s3_private(aws_session):
    s3 = aws_session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="private-bucket")
    s3.put_public_access_block(
        Bucket="private-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket="private-bucket",
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}
        }]},
    )
    return "private-bucket"


@pytest.fixture
def seeded_open_sg(aws_session):
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="open", Description="open ssh", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    return sg


@pytest.fixture
def seeded_locked_sg(aws_session):
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="locked", Description="locked", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
        }],
    )
    return sg


@pytest.fixture
def seeded_iam_user_old_key(aws_session, monkeypatch):
    iam = aws_session.client("iam", region_name="us-east-1")
    iam.create_user(UserName="legacy-user")
    iam.create_access_key(UserName="legacy-user")
    return "legacy-user"


@pytest.fixture
def seeded_kms_no_rotation(aws_session):
    kms = aws_session.client("kms", region_name="us-east-1")
    k = kms.create_key(Description="customer key")["KeyMetadata"]
    return k["KeyId"]


@pytest.fixture
def seeded_rds_public(aws_session):
    rds = aws_session.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="public-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="hunter22hunter22",
        AllocatedStorage=20,
        PubliclyAccessible=True,
    )
    return "public-db"


@pytest.fixture
def seeded_ec2_public_ip(aws_session):
    ec2 = aws_session.client("ec2", region_name="us-east-1")
    images = ec2.describe_images()["Images"]
    ami = images[0]["ImageId"] if images else "ami-12345678"
    r = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1,
                          InstanceType="t3.micro")
    return r["Instances"][0]["InstanceId"]
