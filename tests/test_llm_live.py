"""LLM_LIVE: 5 tests; share LLM round-trips via class-level cache."""
from __future__ import annotations

import os

import pytest

from cmh.explain import BlastRadiusExplainer
from cmh.scanner import Finding, Severity

LIVE = os.environ.get("LLM_LIVE", "0") == "1"
pytestmark = pytest.mark.skipif(not LIVE, reason="LLM_LIVE not set")


_PUBLIC_S3 = Finding.make(
    "s3_public_access", "s3://prod-customer-data",
    "S3 bucket prod-customer-data has public ACL",
    Severity.HIGH,
    detail="ACL grant to AllUsers (READ); no PublicAccessBlock.",
    remediation="enable BucketPublicAccessBlock and remove the grant.",
    bucket="prod-customer-data", public=True,
)

_OLD_IAM_KEY = Finding.make(
    "iam_user_key_age", "iam:user/legacy-deploy",
    "IAM access key for legacy-deploy is 412 days old",
    Severity.MEDIUM,
    detail="key AKIA... created 2024-01-15 status=Active",
    remediation="rotate the access key.",
    age_days=412,
)


class _LiveCache:
    _llm = None
    _r_s3 = None
    _r_iam = None

    @classmethod
    def llm(cls):
        if cls._llm is None:
            from cmh.llm_client import LLMClient
            cls._llm = LLMClient(timeout=180.0)
        return cls._llm

    @classmethod
    def explain_s3(cls):
        if cls._r_s3 is None:
            cls._r_s3 = BlastRadiusExplainer(llm=cls.llm()).explain(
                _PUBLIC_S3)
        return cls._r_s3

    @classmethod
    def explain_iam(cls):
        if cls._r_iam is None:
            cls._r_iam = BlastRadiusExplainer(llm=cls.llm()).explain(
                _OLD_IAM_KEY)
        return cls._r_iam


def test_live_s3_public_used_llm():
    r = _LiveCache.explain_s3()
    assert r.used_llm
    assert r.exposure in {"internet", "vpc", "account", "unknown"}


def test_live_s3_public_marked_internet_or_vpc():
    """Public S3 bucket should NOT be reported below VPC scope."""
    r = _LiveCache.explain_s3()
    assert r.exposure in {"internet", "vpc"}


def test_live_iam_capped_to_account():
    """LLM cannot escalate IAM key age above 'account' exposure."""
    r = _LiveCache.explain_iam()
    assert r.exposure in {"account", "vpc", "unknown"}
    # never internet
    assert r.exposure != "internet"


def test_live_rationales_are_human_readable():
    r1 = _LiveCache.explain_s3()
    r2 = _LiveCache.explain_iam()
    assert len(r1.rationale) > 20
    assert len(r2.rationale) > 20


def test_live_reports_serialise_to_dict():
    import json
    r = _LiveCache.explain_s3()
    d = r.to_dict()
    assert json.dumps(d)
    assert d["used_llm"] is True
