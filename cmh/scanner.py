"""Scanner + Finding model."""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Iterable

from .aws import AWSClient


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2,
                "high": 3, "critical": 4}[self.value]


@dataclass
class Finding:
    finding_id: str
    check_name: str
    resource: str
    title: str
    severity: Severity
    detail: str = ""
    remediation: str = ""
    metadata: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    @classmethod
    def make(cls, check_name: str, resource: str, title: str,
             severity: Severity, detail: str = "",
             remediation: str = "", **meta) -> "Finding":
        return cls(
            finding_id=uuid.uuid4().hex[:12],
            check_name=check_name, resource=resource, title=title,
            severity=severity, detail=detail, remediation=remediation,
            metadata=dict(meta),
        )

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "check_name": self.check_name,
            "resource": self.resource,
            "title": self.title,
            "severity": self.severity.value,
            "detail": self.detail,
            "remediation": self.remediation,
            "metadata": dict(self.metadata),
            "timestamp": self.timestamp,
        }


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def by_severity(self) -> dict[str, int]:
        out: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def critical_count(self) -> int:
        return sum(1 for f in self.findings
                   if f.severity == Severity.CRITICAL)

    def to_dict(self) -> dict:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "checks_run": list(self.checks_run),
            "errors": list(self.errors),
            "by_severity": self.by_severity(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class Scanner:
    """Runs all registered :class:`Check` instances against an AWSClient."""

    def __init__(self, aws: AWSClient,
                 checks: Iterable | None = None):
        self.aws = aws
        from .checks import CheckRegistry
        self.checks = list(checks) if checks is not None else \
            list(CheckRegistry.all())

    def scan(self) -> ScanResult:
        result = ScanResult()
        for check in self.checks:
            result.checks_run.append(check.name)
            try:
                for f in check.run(self.aws):
                    result.findings.append(f)
            except Exception as exc:
                result.errors.append({
                    "check": check.name,
                    "error": f"{type(exc).__name__}: {exc}",
                })
        result.finished_at = time.time()
        result.findings.sort(
            key=lambda f: (-f.severity.rank, f.check_name, f.resource))
        return result
