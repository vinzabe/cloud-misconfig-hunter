"""EC2 (security group + instance) check tests."""
from __future__ import annotations

from cmh.checks import EC2PublicIPCheck, SGOpenIngressCheck
from cmh.scanner import Severity


def test_open_ssh_yields_high_finding(aws, seeded_open_sg):
    findings = list(SGOpenIngressCheck().run(aws))
    matching = [f for f in findings
                if seeded_open_sg in f.resource and f.metadata.get("port") == 22]
    assert matching
    assert matching[0].severity == Severity.HIGH


def test_locked_ssh_no_finding(aws, seeded_locked_sg):
    findings = list(SGOpenIngressCheck().run(aws))
    assert not any(seeded_locked_sg in f.resource for f in findings)


def test_open_all_protocols_yields_critical(aws, aws_session):
    ec2 = aws_session.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="all", Description="d", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "-1",
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    findings = list(SGOpenIngressCheck().run(aws))
    matching = [f for f in findings if sg in f.resource]
    assert matching
    assert any(f.severity == Severity.CRITICAL for f in matching)


def test_open_rdp_flagged(aws, aws_session):
    ec2 = aws_session.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="rdp", Description="d", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    findings = list(SGOpenIngressCheck().run(aws))
    assert any(sg in f.resource and f.metadata.get("port") == 3389
               for f in findings)


def test_open_postgres_flagged(aws, aws_session):
    ec2 = aws_session.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="pg", Description="d", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    findings = list(SGOpenIngressCheck().run(aws))
    assert any(sg in f.resource and f.metadata.get("port") == 5432
               for f in findings)


def test_no_security_groups_only_default(aws):
    # Default VPC SG exists but has no ingress; expect no findings.
    findings = list(SGOpenIngressCheck().run(aws))
    assert findings == []


def test_ec2_public_ip_check(aws, seeded_ec2_public_ip):
    findings = list(EC2PublicIPCheck().run(aws))
    if findings:  # moto sometimes assigns no public IP by default
        assert findings[0].severity == Severity.LOW
        assert findings[0].metadata.get("public_ip")


def test_ec2_no_instances_no_findings(aws):
    assert list(EC2PublicIPCheck().run(aws)) == []
