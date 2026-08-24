"""Text, JSON, and SARIF reporters."""
from __future__ import annotations

import json

from .engine import Finding
from .model import Severity

_C = {Severity.CRITICAL: "\033[31m", Severity.HIGH: "\033[33m",
      Severity.MEDIUM: "\033[36m", Severity.LOW: "\033[2m", Severity.INFO: "\033[2m"}
_RST = "\033[0m"


def render_text(findings: list[Finding], *, use_color: bool = True) -> str:
    if not findings:
        return "No misconfigurations above threshold."
    lines = [f"{len(findings)} finding(s), highest severity first:\n"]
    for f in findings:
        c = _C.get(f.severity, "") if use_color else ""
        r = _RST if use_color else ""
        lines.append(f"  {c}[{f.severity.name:^8}]{r} {f.score:.2f}  "
                     f"{f.resource_id}")
        lines.append(f"      {f.title}")
        lines.append(f"      exposure: {f.reachability_note}")
        lines.append(f"      fix: {f.remediation}\n")
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    return json.dumps([{
        "rule": f.rule_id, "title": f.title, "resource": f.resource_id,
        "resource_type": f.resource_type, "severity": f.severity.name,
        "score": f.score, "raw_exposure": f.raw_exposure.value,
        "effective_exposure": f.effective_exposure.value,
        "remediation": f.remediation, "fingerprint": f.fingerprint,
    } for f in findings], indent=2)


def render_sarif(findings: list[Finding]) -> str:
    level = {Severity.CRITICAL: "error", Severity.HIGH: "error",
             Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "miscfghunter", "version": "1.0.0",
                                "rules": [{"id": rid} for rid in
                                          sorted({f.rule_id for f in findings})]}},
            "results": [{
                "ruleId": f.rule_id, "level": level[f.severity],
                "message": {"text": f"{f.title} ({f.reachability_note})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.resource_id}}}],
            } for f in findings],
        }],
    }, indent=2)


def remediation_plan(findings: list[Finding]) -> str:
    """A prioritized, deduplicated action list — the actual deliverable."""
    from collections import OrderedDict
    steps: OrderedDict[str, list[str]] = OrderedDict()
    for f in findings:
        steps.setdefault(f.remediation, []).append(f.resource_id)
    out = ["# Remediation plan (highest-impact first)\n"]
    for i, (fix, resources) in enumerate(steps.items(), 1):
        out.append(f"{i}. {fix}")
        out.append(f"   affects {len(resources)}: {', '.join(resources[:6])}"
                   + (" …" if len(resources) > 6 else ""))
    return "\n".join(out)
