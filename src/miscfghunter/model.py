"""Provider-agnostic resource model.

A snapshot is a set of resources plus the policies that gate access to them.
Keeping this abstract (rather than AWS-specific) means the same rule engine and
reachability analysis serve any provider whose resources can be projected onto
this shape.
"""
from __future__ import annotations

import dataclasses
import enum


class Exposure(enum.Enum):
    """How a resource can be reached, worst-case, before policy analysis."""
    PUBLIC = "public"          # internet-facing
    VPC = "vpc"                # reachable within a private network
    ACCOUNT = "account"        # reachable only within the owning account
    PRIVATE = "private"        # no inbound path

    @property
    def rank(self) -> int:
        return {"public": 3, "vpc": 2, "account": 1, "private": 0}[self.value]


class Severity(enum.Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0

    @classmethod
    def from_score(cls, score: float) -> Severity:
        if score >= 0.85:
            return cls.CRITICAL
        if score >= 0.6:
            return cls.HIGH
        if score >= 0.35:
            return cls.MEDIUM
        if score >= 0.15:
            return cls.LOW
        return cls.INFO


@dataclasses.dataclass(frozen=True, slots=True)
class Resource:
    id: str
    type: str                       # e.g. "storage.bucket", "compute.instance"
    provider: str                   # "aws" | "gcp" | "azure" | ...
    exposure: Exposure
    tags: tuple[str, ...] = ()
    attributes: tuple[tuple[str, str], ...] = ()   # frozen key/value config

    def attr(self, key: str, default: str = "") -> str:
        for k, v in self.attributes:
            if k == key:
                return v
        return default

    def has_tag(self, tag: str) -> bool:
        return tag in self.tags


@dataclasses.dataclass(frozen=True, slots=True)
class Policy:
    """A gate that can allow or deny reachability to resources it targets.

    `effect` is 'allow' or 'deny'; deny always wins (as in every real cloud IAM
    evaluation). `principals` of ('*',) means anyone."""
    id: str
    effect: str
    principals: tuple[str, ...]
    targets: tuple[str, ...]        # resource ids or '*'
    def applies_to(self, resource_id: str) -> bool:
        return "*" in self.targets or resource_id in self.targets


@dataclasses.dataclass(frozen=True, slots=True)
class Snapshot:
    resources: tuple[Resource, ...]
    policies: tuple[Policy, ...] = ()

    def policies_for(self, resource_id: str) -> tuple[Policy, ...]:
        return tuple(p for p in self.policies if p.applies_to(resource_id))
