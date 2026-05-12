"""LLM-augmented blast-radius explainer.

Given a :class:`Finding`, ask the LLM to estimate:

- ``exposure``: ``internet`` / ``vpc`` / ``account`` / ``unknown``
- ``lateral_movement``: ``high`` / ``medium`` / ``low`` / ``none``
- a 1-paragraph rationale.

The LLM is **advisory**; it cannot change a finding's severity or
delete it. It can only annotate. Anti-hallucination guards reject
exposure escalations that contradict the heuristic (e.g. claiming
internet exposure for an iam_user_key_age finding).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .scanner import Finding


@dataclass
class BlastRadiusReport:
    finding_id: str
    exposure: str = "unknown"
    lateral_movement: str = "none"
    rationale: str = ""
    used_llm: bool = False
    raw_response: str = ""

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "exposure": self.exposure,
            "lateral_movement": self.lateral_movement,
            "rationale": self.rationale,
            "used_llm": self.used_llm,
        }


_VALID_EXPOSURE = {"internet", "vpc", "account", "unknown"}
_VALID_MOVEMENT = {"high", "medium", "low", "none"}


# Heuristic upper-bounds: a check can never expose more than this.
_HEURISTIC_MAX_EXPOSURE = {
    "iam_user_key_age": "account",
    "kms_key_rotation": "account",
    "cloudtrail_enabled": "account",
    "ec2_public_ip": "internet",
    "rds_public_access": "internet",
    "s3_public_access": "internet",
    "s3_encryption": "vpc",
    "sg_open_ingress": "internet",
}
_EXPOSURE_RANK = {"unknown": -1, "account": 0, "vpc": 1, "internet": 2}


class BlastRadiusExplainer:
    PROMPT = (
        "You are a defensive cloud-security analyst. Estimate the blast "
        "radius of this misconfiguration. Reply STRICTLY as JSON: "
        '{{"exposure": "<internet|vpc|account|unknown>", '
        '"lateral_movement": "<high|medium|low|none>", '
        '"rationale": "<1 paragraph, <= 5 sentences>"}}\n\n'
        "Finding:\n```\n{finding}\n```"
    )

    def __init__(self, llm: Any = None, model: str = "glm-5.1"):
        self.llm = llm
        self.model = model

    def explain(self, finding: Finding) -> BlastRadiusReport:
        report = BlastRadiusReport(finding_id=finding.finding_id)
        if self.llm is None:
            self._heuristic(finding, report)
            return report
        prompt = self.PROMPT.format(
            finding=json.dumps(finding.to_dict(), indent=2, default=str))
        try:
            if hasattr(self.llm, "chat_simple"):
                raw = self.llm.chat_simple(
                    prompt, max_tokens=400, temperature=0.0)
            else:
                raw = str(self.llm(prompt))
        except Exception as exc:
            self._heuristic(
                finding, report,
                rationale_suffix=f" [llm error: {exc!r}]")
            return report
        report.raw_response = raw[:600]
        m = re.search(r"\{.*?\}", raw, re.DOTALL)
        if not m:
            self._heuristic(
                finding, report,
                rationale_suffix=" [llm response unparseable]")
            return report
        try:
            obj = json.loads(m.group(0))
        except json.JSONDecodeError:
            self._heuristic(
                finding, report,
                rationale_suffix=" [llm json invalid]")
            return report
        exposure = str(obj.get("exposure", "unknown")).strip().lower()
        movement = str(
            obj.get("lateral_movement", "none")).strip().lower()
        rationale = str(obj.get("rationale", ""))[:600]
        if exposure not in _VALID_EXPOSURE:
            exposure = "unknown"
        if movement not in _VALID_MOVEMENT:
            movement = "none"
        # Anti-hallucination: cap exposure by heuristic ceiling for the
        # check.
        cap = _HEURISTIC_MAX_EXPOSURE.get(finding.check_name, "internet")
        if _EXPOSURE_RANK[exposure] > _EXPOSURE_RANK[cap]:
            rationale += (f" [llm exposure capped from {exposure!r} "
                          f"to {cap!r} by check ceiling]")
            exposure = cap
        report.exposure = exposure
        report.lateral_movement = movement
        report.rationale = rationale or "(no rationale provided)"
        report.used_llm = True
        return report

    def _heuristic(self, finding: Finding,
                   report: BlastRadiusReport,
                   rationale_suffix: str = "") -> None:
        cap = _HEURISTIC_MAX_EXPOSURE.get(finding.check_name, "unknown")
        report.exposure = cap
        if cap == "internet":
            movement = "medium"
        elif cap == "vpc":
            movement = "low"
        elif cap == "account":
            movement = "low"
        else:
            movement = "none"
        report.lateral_movement = movement
        report.rationale = (
            f"Heuristic blast-radius estimate from check ceiling "
            f"({cap}). {rationale_suffix}")
