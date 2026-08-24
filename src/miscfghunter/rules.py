"""Detection rules.

Each rule is a pure predicate over (resource, snapshot) plus metadata. A rule's
*base* severity is what it would be if the resource were internet-reachable; the
engine down-weights it by effective exposure, so the same misconfiguration ranks
differently depending on whether anything can actually reach it. That reachability
adjustment is the whole point (see docs/adr/0002).
"""
from __future__ import annotations

import dataclasses
from collections.abc import Callable

from .model import Resource, Snapshot
from .reachability import is_internet_reachable

Predicate = Callable[[Resource, Snapshot], bool]


@dataclasses.dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    resource_types: tuple[str, ...]
    base_severity: float             # [0,1], severity if internet-reachable
    predicate: Predicate
    remediation: str

    def applies(self, r: Resource) -> bool:
        return "*" in self.resource_types or r.type in self.resource_types


def _attr_true(key: str) -> Predicate:
    return lambda r, _s: r.attr(key).lower() in ("true", "1", "yes", "enabled")


def _attr_false(key: str) -> Predicate:
    return lambda r, _s: r.attr(key).lower() in ("false", "0", "no", "disabled", "")


RULES: tuple[Rule, ...] = (
    Rule("storage-public-acl", "Storage bucket allows public access",
         ("storage.bucket",), 0.9,
         lambda r, s: is_internet_reachable(r, s),
         "Remove the public ACL / add a deny-all bucket policy."),
    Rule("storage-no-encryption", "Storage bucket is not encrypted at rest",
         ("storage.bucket",), 0.5, _attr_false("encryption"),
         "Enable default encryption (SSE-KMS or provider default)."),
    Rule("storage-no-versioning", "Storage bucket has no versioning",
         ("storage.bucket",), 0.3, _attr_false("versioning"),
         "Enable object versioning to survive accidental/malicious deletion."),
    Rule("compute-public-ssh", "Instance exposes SSH to the internet",
         ("compute.instance",), 0.85,
         lambda r, s: is_internet_reachable(r, s) and "22" in r.attr("open_ports"),
         "Restrict port 22 to a bastion / VPN CIDR."),
    Rule("compute-no-imdsv2", "Instance allows IMDSv1 (SSRF credential theft)",
         ("compute.instance",), 0.7, _attr_false("imdsv2"),
         "Require IMDSv2 (hop limit 1, tokens required)."),
    Rule("db-public", "Database is internet-reachable",
         ("db.instance",), 0.95, lambda r, s: is_internet_reachable(r, s),
         "Move the database to a private subnet; remove public accessibility."),
    Rule("db-no-encryption", "Database is not encrypted at rest",
         ("db.instance",), 0.6, _attr_false("encryption"),
         "Enable storage encryption (may require a snapshot/restore)."),
    Rule("iam-wildcard-admin", "IAM principal has wildcard admin (*:*)",
         ("iam.role", "iam.user"), 0.8,
         lambda r, _s: r.attr("actions") == "*" and r.attr("resources") == "*",
         "Scope actions and resources to least privilege."),
    Rule("iam-no-mfa", "Privileged IAM user has no MFA",
         ("iam.user",), 0.65,
         lambda r, _s: r.attr("privileged").lower() == "true"
         and r.attr("mfa").lower() != "true",
         "Enforce MFA for all human principals, especially privileged ones."),
    Rule("logging-disabled", "Audit logging disabled",
         ("*",), 0.4,
         lambda r, _s: r.attr("logging").lower() in ("false", "disabled"),
         "Enable audit/flow logs; you cannot investigate what you did not record."),
)
