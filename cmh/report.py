"""Report writers (markdown, JSON, SARIF)."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass

from .scanner import ScanResult, Severity


SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


@dataclass
class Report:
    result: ScanResult

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.result.to_dict(), indent=indent, default=str)

    def to_markdown(self) -> str:
        lines = ["# Cloud Misconfig Scan Report"]
        sev = self.result.by_severity()
        lines.append("")
        lines.append(f"- Total findings: **{len(self.result.findings)}**")
        for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO):
            lines.append(f"- {s.value.upper()}: {sev[s.value]}")
        lines.append(f"- Checks run: {len(self.result.checks_run)}")
        if self.result.errors:
            lines.append(f"- Check errors: {len(self.result.errors)}")
        lines.append("")
        if not self.result.findings:
            lines.append("No findings.")
            return "\n".join(lines)
        lines.append("## Findings")
        for f in self.result.findings:
            lines.append("")
            lines.append(
                f"### `{f.severity.value.upper()}` "
                f"`{f.check_name}` — {f.title}")
            lines.append(f"- Resource: `{f.resource}`")
            if f.detail:
                lines.append(f"- Detail: {f.detail}")
            if f.remediation:
                lines.append(f"- Remediation: {f.remediation}")
        return "\n".join(lines)

    def to_sarif(self) -> str:
        runs = [{
            "tool": {"driver": {
                "name": "cmh",
                "version": "0.1.0",
                "informationUri": ("https://github.com/vinzabe/"
                                   "cloud-misconfig-hunter"),
                "rules": [{"id": c} for c in
                          sorted(set(f.check_name
                                     for f in self.result.findings))],
            }},
            "results": [{
                "ruleId": f.check_name,
                "level": SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.title}: {f.detail}"},
                "locations": [{
                    "logicalLocations": [{
                        "name": f.resource,
                        "kind": "resource",
                    }]
                }],
            } for f in self.result.findings],
        }]
        return json.dumps({
            "version": "2.1.0",
            "$schema": ("https://json.schemastore.org/sarif-2.1.0.json"),
            "runs": runs,
        }, indent=2)
