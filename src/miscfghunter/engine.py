"""The scoring engine and stateful baseline.

Findings are scored by base severity DOWN-WEIGHTED by effective exposure, so the
same misconfiguration is CRITICAL when internet-reachable and INFO when isolated.
A baseline of accepted findings lets CI report only new exposure, and a re-scan
reopens anything that regressed.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from .model import Exposure, Severity, Snapshot
from .reachability import effective_exposure
from .rules import RULES, Rule

# Exposure multiplier: a finding on an unreachable resource is real but not urgent.
_EXPOSURE_WEIGHT = {
    Exposure.PUBLIC: 1.0, Exposure.VPC: 0.6,
    Exposure.ACCOUNT: 0.35, Exposure.PRIVATE: 0.15,
}


@dataclasses.dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    resource_id: str
    resource_type: str
    raw_exposure: Exposure
    effective_exposure: Exposure
    score: float
    severity: Severity
    remediation: str

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}:{self.resource_id}"

    @property
    def reachability_note(self) -> str:
        if self.raw_exposure is self.effective_exposure:
            return f"{self.effective_exposure.value}"
        return (f"{self.raw_exposure.value} by config, "
                f"{self.effective_exposure.value} after policy")


def evaluate(snapshot: Snapshot, rules: tuple[Rule, ...] = RULES) -> list[Finding]:
    findings: list[Finding] = []
    for r in snapshot.resources:
        eff = effective_exposure(r, snapshot)
        for rule in rules:
            if not rule.applies(r):
                continue
            if not rule.predicate(r, snapshot):
                continue
            score = round(rule.base_severity * _EXPOSURE_WEIGHT[eff], 3)
            findings.append(Finding(
                rule_id=rule.id, title=rule.title, resource_id=r.id,
                resource_type=r.type, raw_exposure=r.exposure,
                effective_exposure=eff, score=score,
                severity=Severity.from_score(score), remediation=rule.remediation,
            ))
    findings.sort(key=lambda f: f.score, reverse=True)
    return findings


class Baseline:
    """Accepted findings, keyed by fingerprint. Committed to git to share
    accepted-risk decisions with the team."""

    def __init__(self, entries: dict[str, str] | None = None) -> None:
        self._entries = dict(entries or {})

    @classmethod
    def load(cls, path: Path | str) -> Baseline:
        p = Path(path)
        if not p.exists():
            return cls()
        return cls(json.loads(p.read_text()).get("accepted", {}))

    def save(self, path: Path | str) -> None:
        Path(path).write_text(json.dumps(
            {"version": 1, "accepted": self._entries}, indent=2, sort_keys=True))

    def accept(self, f: Finding, reason: str) -> None:
        self._entries[f.fingerprint] = reason

    def is_accepted(self, f: Finding) -> bool:
        return f.fingerprint in self._entries

    def new_only(self, findings: list[Finding]) -> list[Finding]:
        return [f for f in findings if not self.is_accepted(f)]

    def __len__(self) -> int:
        return len(self._entries)
