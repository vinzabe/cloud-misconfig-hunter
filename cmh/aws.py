"""Read-only AWS API surface.

We expose only the boto3 calls each Check needs. The wrapper logs every
call so audits can prove no write API was touched.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

import boto3


_READONLY_PREFIXES = ("List", "Get", "Describe")


def _check_readonly(action: str) -> None:
    if not any(action.startswith(p) for p in _READONLY_PREFIXES):
        raise PermissionError(
            f"refusing to call non-read-only API: {action}")


@dataclass
class AWSClient:
    """Thin façade over boto3 with a read-only invariant.

    Pass ``session=`` to inject a moto-backed session in tests."""

    region_name: str = "us-east-1"
    session: Any = None
    audit_log: list[dict] = field(default_factory=list)

    def _session(self):
        return self.session or boto3.Session(region_name=self.region_name)

    def _client(self, service: str):
        return self._session().client(service, region_name=self.region_name)

    def _call(self, service: str, action: str, **kwargs) -> Any:
        _check_readonly(action)
        client = self._client(service)
        method_name = self._snake(action)
        method = getattr(client, method_name)
        self.audit_log.append({"service": service, "action": action,
                               "args": dict(kwargs)})
        return method(**kwargs)

    @staticmethod
    def _snake(action: str) -> str:
        # CamelCase -> snake_case with proper handling of acronym
        # boundaries: "DescribeDBInstances" -> "describe_db_instances".
        out = []
        for i, c in enumerate(action):
            if i > 0 and c.isupper():
                prev = action[i - 1]
                nxt = action[i + 1] if i + 1 < len(action) else ""
                if (not prev.isupper()) or (
                        prev.isupper() and nxt and nxt.islower()):
                    out.append("_")
            out.append(c.lower())
        return "".join(out)

    # ---- IAM ----
    def list_users(self) -> list[dict]:
        return self._call("iam", "ListUsers").get("Users", [])

    def list_access_keys(self, user_name: str) -> list[dict]:
        return self._call("iam", "ListAccessKeys",
                          UserName=user_name).get("AccessKeyMetadata", [])

    def get_role(self, role_name: str) -> dict:
        return self._call("iam", "GetRole", RoleName=role_name).get(
            "Role", {})

    def list_roles(self) -> list[dict]:
        return self._call("iam", "ListRoles").get("Roles", [])

    # ---- S3 ----
    def list_buckets(self) -> list[dict]:
        return self._call("s3", "ListBuckets").get("Buckets", [])

    def get_bucket_acl(self, bucket: str) -> dict:
        return self._call("s3", "GetBucketAcl", Bucket=bucket)

    def get_bucket_policy_status(self, bucket: str) -> dict:
        try:
            return self._call("s3", "GetBucketPolicyStatus", Bucket=bucket)
        except Exception as exc:
            return {"_error": str(exc)}

    def get_bucket_encryption(self, bucket: str) -> dict:
        try:
            return self._call("s3", "GetBucketEncryption", Bucket=bucket)
        except Exception as exc:
            return {"_error": str(exc)}

    def get_public_access_block(self, bucket: str) -> dict:
        try:
            return self._call("s3", "GetPublicAccessBlock", Bucket=bucket)
        except Exception as exc:
            return {"_error": str(exc)}

    # ---- EC2 ----
    def describe_security_groups(self) -> list[dict]:
        return self._call("ec2", "DescribeSecurityGroups").get(
            "SecurityGroups", [])

    def describe_instances(self) -> list[dict]:
        out = []
        rs = self._call("ec2", "DescribeInstances").get(
            "Reservations", [])
        for r in rs:
            for ins in r.get("Instances", []):
                out.append(ins)
        return out

    # ---- KMS ----
    def list_keys(self) -> list[dict]:
        return self._call("kms", "ListKeys").get("Keys", [])

    def get_key_rotation_status(self, key_id: str) -> dict:
        try:
            return self._call("kms", "GetKeyRotationStatus", KeyId=key_id)
        except Exception as exc:
            return {"_error": str(exc)}

    def describe_key(self, key_id: str) -> dict:
        return self._call("kms", "DescribeKey", KeyId=key_id).get(
            "KeyMetadata", {})

    # ---- CloudTrail ----
    def describe_trails(self) -> list[dict]:
        return self._call("cloudtrail", "DescribeTrails").get(
            "trailList", [])

    def get_trail_status(self, trail_name: str) -> dict:
        try:
            return self._call("cloudtrail", "GetTrailStatus",
                              Name=trail_name)
        except Exception as exc:
            return {"_error": str(exc)}

    # ---- RDS ----
    def describe_db_instances(self) -> list[dict]:
        return self._call("rds", "DescribeDBInstances").get(
            "DBInstances", [])
