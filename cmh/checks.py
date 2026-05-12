"""Individual checks.

Each check produces a list of :class:`Finding` objects. Checks must
catch their own per-resource errors so a failed bucket doesn't stop a
scan.
"""
from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from typing import Iterable

from .aws import AWSClient
from .scanner import Finding, Severity


_REGISTRY: list[type] = []


def _register(cls):
    _REGISTRY.append(cls)
    return cls


class CheckRegistry:
    @staticmethod
    def all() -> Iterable:
        return [cls() for cls in _REGISTRY]


class Check(ABC):
    name: str = "abstract"

    @abstractmethod
    def run(self, aws: AWSClient) -> Iterable[Finding]: ...


# ----------------------------------------------------------------------
@_register
class IAMUserKeyAgeCheck(Check):
    """Flag IAM access keys older than 90 days."""
    name = "iam_user_key_age"
    threshold_days: int = 90

    def run(self, aws):
        out = []
        try:
            users = aws.list_users()
        except Exception as exc:
            return [Finding.make(
                self.name, "iam:*", "could not list IAM users",
                Severity.LOW, detail=str(exc))]
        for u in users:
            uname = u.get("UserName")
            try:
                keys = aws.list_access_keys(uname)
            except Exception:
                continue
            for k in keys:
                created = k.get("CreateDate")
                if isinstance(created, dt.datetime):
                    age = (dt.datetime.now(dt.timezone.utc) - created).days
                else:
                    age = 0
                if age > self.threshold_days and k.get("Status") == "Active":
                    out.append(Finding.make(
                        self.name, f"iam:user/{uname}",
                        f"IAM access key for {uname} is {age} days old",
                        Severity.MEDIUM,
                        detail=(f"key {k.get('AccessKeyId')} created "
                                f"{created} status={k.get('Status')}"),
                        remediation=(f"rotate the access key with "
                                     f"`aws iam update-access-key "
                                     f"--user-name {uname} --access-key-id "
                                     f"{k.get('AccessKeyId')} --status "
                                     f"Inactive`."),
                        access_key_id=k.get("AccessKeyId"),
                        age_days=age))
        return out


@_register
class S3PublicAccessCheck(Check):
    """Flag S3 buckets that are publicly accessible (ACL or policy)."""
    name = "s3_public_access"

    def run(self, aws):
        out = []
        for b in aws.list_buckets():
            name = b.get("Name")
            public = False
            reasons = []
            try:
                acl = aws.get_bucket_acl(name)
            except Exception:
                acl = {}
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    public = True
                    reasons.append(
                        f"ACL grant to {uri} ({grant.get('Permission')})")
            pab = aws.get_public_access_block(name) or {}
            cfg = pab.get("PublicAccessBlockConfiguration", {})
            if not cfg or not all([
                    cfg.get("BlockPublicAcls"),
                    cfg.get("IgnorePublicAcls"),
                    cfg.get("BlockPublicPolicy"),
                    cfg.get("RestrictPublicBuckets")]):
                reasons.append("public access block disabled or missing")
                if public:
                    reasons[-1] += " (no compensating control)"
            if public:
                out.append(Finding.make(
                    self.name, f"s3://{name}",
                    f"S3 bucket {name} has public ACL",
                    Severity.HIGH,
                    detail="; ".join(reasons),
                    remediation=("apply BucketPublicAccessBlock and "
                                 "remove the public ACL grants."),
                    bucket=name, public=True))
            elif "public access block disabled" in " ".join(reasons):
                out.append(Finding.make(
                    self.name, f"s3://{name}",
                    f"S3 bucket {name} missing PublicAccessBlock",
                    Severity.MEDIUM,
                    detail="; ".join(reasons),
                    remediation=(f"enable BucketPublicAccessBlock for "
                                 f"{name}."),
                    bucket=name))
        return out


@_register
class S3EncryptionCheck(Check):
    """Flag S3 buckets without default server-side encryption."""
    name = "s3_encryption"

    def run(self, aws):
        out = []
        for b in aws.list_buckets():
            name = b.get("Name")
            enc = aws.get_bucket_encryption(name) or {}
            if "_error" in enc and "ServerSideEncryptionConfigurationNotFound" \
                    in str(enc["_error"]):
                out.append(Finding.make(
                    self.name, f"s3://{name}",
                    f"S3 bucket {name} has no default encryption",
                    Severity.MEDIUM,
                    detail="GetBucketEncryption returned NotFound",
                    remediation=(f"enable SSE: `aws s3api put-bucket-"
                                 f"encryption --bucket {name} ...`."),
                    bucket=name))
            elif "_error" in enc:
                continue
            else:
                rules = (enc.get(
                    "ServerSideEncryptionConfiguration", {})
                    .get("Rules", []))
                if not rules:
                    out.append(Finding.make(
                        self.name, f"s3://{name}",
                        f"S3 bucket {name} encryption rules empty",
                        Severity.MEDIUM, bucket=name))
        return out


@_register
class SGOpenIngressCheck(Check):
    """Flag security groups with 0.0.0.0/0 on sensitive ports (22, 3389,
    3306, 5432, 6379, 27017, 1433)."""
    name = "sg_open_ingress"
    SENSITIVE_PORTS = (22, 3389, 3306, 5432, 6379, 27017, 1433, 9200,
                       11211)

    def run(self, aws):
        out = []
        for sg in aws.describe_security_groups():
            sg_id = sg.get("GroupId")
            for perm in sg.get("IpPermissions", []):
                from_p = perm.get("FromPort")
                to_p = perm.get("ToPort")
                # Wide-open all-ports counts too.
                if from_p is None and to_p is None:
                    cidrs = [r.get("CidrIp") for r in
                             perm.get("IpRanges", [])]
                    if "0.0.0.0/0" in cidrs:
                        out.append(Finding.make(
                            self.name, f"sg:{sg_id}",
                            f"SG {sg_id} allows ALL ports from 0.0.0.0/0",
                            Severity.CRITICAL,
                            detail=("IpPermissions entry covers all "
                                    "protocols/ports."),
                            remediation=(f"narrow the rule to specific "
                                         f"ports and source CIDRs."),
                            sg_id=sg_id))
                    continue
                for port in self.SENSITIVE_PORTS:
                    if from_p is not None and to_p is not None and \
                            from_p <= port <= to_p:
                        cidrs = [r.get("CidrIp") for r in
                                 perm.get("IpRanges", [])]
                        if "0.0.0.0/0" in cidrs or "::/0" in [
                                r.get("CidrIpv6") for r in
                                perm.get("Ipv6Ranges", [])]:
                            out.append(Finding.make(
                                self.name, f"sg:{sg_id}",
                                f"SG {sg_id} exposes port {port} to "
                                "0.0.0.0/0",
                                Severity.HIGH,
                                detail=(f"IpPermissions: {from_p}-{to_p} "
                                        f"open to public."),
                                remediation=("restrict the source CIDR "
                                             "to a corporate range."),
                                sg_id=sg_id, port=port))
        return out


@_register
class EC2PublicIPCheck(Check):
    """Inform on EC2 instances with a public IP."""
    name = "ec2_public_ip"

    def run(self, aws):
        out = []
        for ins in aws.describe_instances():
            pub_ip = ins.get("PublicIpAddress")
            if pub_ip:
                out.append(Finding.make(
                    self.name,
                    f"ec2:instance/{ins.get('InstanceId')}",
                    f"EC2 instance {ins.get('InstanceId')} has "
                    f"public IP {pub_ip}",
                    Severity.LOW,
                    detail=("public IP itself isn't a misconfig; "
                            "review SG rules."),
                    remediation="if not internet-facing, remove the EIP.",
                    instance_id=ins.get("InstanceId"),
                    public_ip=pub_ip))
        return out


@_register
class KMSKeyRotationCheck(Check):
    """Flag KMS customer keys without auto rotation."""
    name = "kms_key_rotation"

    def run(self, aws):
        out = []
        for k in aws.list_keys():
            kid = k.get("KeyId")
            try:
                meta = aws.describe_key(kid)
            except Exception:
                continue
            if meta.get("KeyManager") != "CUSTOMER":
                continue
            try:
                rot = aws.get_key_rotation_status(kid)
            except Exception:
                continue
            if not rot.get("KeyRotationEnabled", False):
                out.append(Finding.make(
                    self.name, f"kms:key/{kid}",
                    f"KMS key {kid} does not have auto-rotation enabled",
                    Severity.MEDIUM,
                    remediation=(f"enable rotation: "
                                 f"`aws kms enable-key-rotation "
                                 f"--key-id {kid}`."),
                    key_id=kid))
        return out


@_register
class CloudTrailEnabledCheck(Check):
    """Flag region with no multi-region CloudTrail."""
    name = "cloudtrail_enabled"

    def run(self, aws):
        try:
            trails = aws.describe_trails()
        except Exception as exc:
            return [Finding.make(
                self.name, "cloudtrail:*",
                "could not describe CloudTrail trails",
                Severity.LOW, detail=str(exc))]
        if not trails:
            return [Finding.make(
                self.name, f"cloudtrail:region/{aws.region_name}",
                "no CloudTrail trails configured",
                Severity.HIGH,
                detail=("DescribeTrails returned an empty list."),
                remediation="enable a multi-region CloudTrail.")]
        any_enabled = False
        for t in trails:
            if t.get("IsMultiRegionTrail"):
                try:
                    status = aws.get_trail_status(t.get("Name"))
                except Exception:
                    continue
                if status.get("IsLogging"):
                    any_enabled = True
                    break
        if not any_enabled:
            return [Finding.make(
                self.name, "cloudtrail:*",
                "no multi-region CloudTrail with active logging",
                Severity.HIGH,
                detail=("trails exist but none are multi-region+logging."),
                remediation=("create multi-region trail and call "
                             "StartLogging."))]
        return []


@_register
class RDSPublicAccessCheck(Check):
    """Flag RDS instances with PubliclyAccessible=True."""
    name = "rds_public_access"

    def run(self, aws):
        out = []
        for db in aws.describe_db_instances():
            if db.get("PubliclyAccessible"):
                out.append(Finding.make(
                    self.name,
                    f"rds:db/{db.get('DBInstanceIdentifier')}",
                    f"RDS instance "
                    f"{db.get('DBInstanceIdentifier')} is publicly "
                    "accessible",
                    Severity.HIGH,
                    detail=("PubliclyAccessible=True; the DB has a "
                            "publicly resolvable endpoint."),
                    remediation=(f"set PubliclyAccessible=false on "
                                 f"{db.get('DBInstanceIdentifier')}."),
                    db_id=db.get("DBInstanceIdentifier")))
        return out
