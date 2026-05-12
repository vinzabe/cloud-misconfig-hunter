"""BlastRadiusExplainer tests (mocked LLM)."""
from __future__ import annotations

import json

from cmh.explain import BlastRadiusExplainer
from cmh.scanner import Finding, Severity


class _StubLLM:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0

    def chat_simple(self, prompt, **kw):
        self.calls += 1
        return self.payload


def _f(check="s3_public_access"):
    return Finding.make(check, "s3://b", "title", Severity.HIGH)


def test_no_llm_returns_heuristic():
    rep = BlastRadiusExplainer().explain(_f("s3_public_access"))
    assert not rep.used_llm
    assert rep.exposure == "internet"
    assert rep.lateral_movement in {"high", "medium", "low", "none"}
    assert rep.rationale


def test_heuristic_for_iam_is_account():
    rep = BlastRadiusExplainer().explain(_f("iam_user_key_age"))
    assert rep.exposure == "account"


def test_heuristic_for_unknown_check():
    rep = BlastRadiusExplainer().explain(_f("not_a_known_check"))
    assert rep.exposure == "unknown"
    assert rep.lateral_movement == "none"


def test_llm_response_used():
    payload = json.dumps({
        "exposure": "internet",
        "lateral_movement": "high",
        "rationale": "publicly readable bucket allows data exfiltration.",
    })
    rep = BlastRadiusExplainer(llm=_StubLLM(payload)).explain(_f())
    assert rep.used_llm
    assert rep.exposure == "internet"
    assert rep.lateral_movement == "high"
    assert "exfiltration" in rep.rationale


def test_llm_invalid_json_falls_back_to_heuristic():
    rep = BlastRadiusExplainer(
        llm=_StubLLM("not json at all")).explain(_f())
    assert not rep.used_llm
    assert rep.exposure == "internet"  # heuristic


def test_llm_invalid_exposure_normalised():
    payload = json.dumps({
        "exposure": "moon", "lateral_movement": "high",
        "rationale": "x"})
    rep = BlastRadiusExplainer(llm=_StubLLM(payload)).explain(_f())
    assert rep.used_llm
    assert rep.exposure == "unknown"


def test_llm_invalid_movement_normalised():
    payload = json.dumps({
        "exposure": "internet", "lateral_movement": "OMG",
        "rationale": "x"})
    rep = BlastRadiusExplainer(llm=_StubLLM(payload)).explain(_f())
    assert rep.lateral_movement == "none"


def test_llm_exposure_capped_for_iam():
    """IAM key age can never expose to internet directly."""
    payload = json.dumps({
        "exposure": "internet", "lateral_movement": "high",
        "rationale": "supposedly internet"})
    rep = BlastRadiusExplainer(llm=_StubLLM(payload)).explain(
        _f("iam_user_key_age"))
    assert rep.used_llm
    assert rep.exposure == "account"
    assert "capped" in rep.rationale


def test_llm_exposure_not_capped_when_consistent():
    """LLM may pick a lower or equal exposure to the ceiling."""
    payload = json.dumps({
        "exposure": "account", "lateral_movement": "low",
        "rationale": "reasonable"})
    rep = BlastRadiusExplainer(llm=_StubLLM(payload)).explain(
        _f("iam_user_key_age"))
    assert rep.exposure == "account"
    assert "capped" not in rep.rationale


def test_llm_error_falls_back():
    class _Boom:
        def chat_simple(self, *a, **kw):
            raise RuntimeError("net down")

    rep = BlastRadiusExplainer(llm=_Boom()).explain(_f())
    assert not rep.used_llm
    assert "llm error" in rep.rationale


def test_report_to_dict_has_keys():
    rep = BlastRadiusExplainer().explain(_f())
    d = rep.to_dict()
    assert set(d) == {
        "finding_id", "exposure", "lateral_movement",
        "rationale", "used_llm"}


def test_callable_llm_supported():
    """An LLM that's a plain callable should work too."""
    payload = json.dumps({
        "exposure": "internet", "lateral_movement": "medium",
        "rationale": "ok"})
    rep = BlastRadiusExplainer(llm=lambda p: payload).explain(_f())
    assert rep.used_llm
    assert rep.exposure == "internet"


def test_explainer_does_not_mutate_finding():
    f = _f()
    BlastRadiusExplainer().explain(f)
    assert "blast_radius" not in f.metadata
