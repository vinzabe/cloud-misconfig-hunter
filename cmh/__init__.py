"""cmh — cloud misconfiguration hunter (AWS).

Read-only AWS scanner that reports IAM, S3, Security Group, EC2, KMS,
CloudTrail, and RDS misconfigurations. Each finding gets a severity
and an LLM-augmented blast-radius explainer that reasons about
exposure, lateral movement potential, and recommended fix.

The scanner is **defensive**: it only calls boto3 read APIs (`List*`,
`Get*`, `Describe*`). It never modifies cloud state. All tests run
against `moto` so no real AWS credentials are touched.

Modules:

- :mod:`cmh.aws` — :class:`AWSClient` wrapper over boto3, scoped to
  read-only API surface.
- :mod:`cmh.checks` — individual :class:`Check` subclasses (IAMUserKeyAge,
  S3PublicAccess, S3Encryption, SGOpenSSH, EC2PublicIP, KMSRotation,
  CloudTrailEnabled, RDSPublicAccess, …).
- :mod:`cmh.scanner` — :class:`Scanner` that runs all checks and
  aggregates :class:`Finding` objects into a :class:`ScanResult`.
- :mod:`cmh.explain` — :class:`BlastRadiusExplainer` (LLM-augmented).
- :mod:`cmh.report` — markdown / JSON / SARIF writers.
- :mod:`cmh.cli` — `python -m cmh.cli scan`.
"""
from __future__ import annotations

from .aws import AWSClient
from .checks import (
    Check,
    CheckRegistry,
    CloudTrailEnabledCheck,
    EC2PublicIPCheck,
    IAMUserKeyAgeCheck,
    KMSKeyRotationCheck,
    RDSPublicAccessCheck,
    S3EncryptionCheck,
    S3PublicAccessCheck,
    SGOpenIngressCheck,
)
from .explain import BlastRadiusExplainer, BlastRadiusReport
from .report import Report
from .scanner import Finding, ScanResult, Scanner, Severity

__all__ = [
    "AWSClient",
    "BlastRadiusExplainer",
    "BlastRadiusReport",
    "Check",
    "CheckRegistry",
    "CloudTrailEnabledCheck",
    "EC2PublicIPCheck",
    "Finding",
    "IAMUserKeyAgeCheck",
    "KMSKeyRotationCheck",
    "RDSPublicAccessCheck",
    "Report",
    "S3EncryptionCheck",
    "S3PublicAccessCheck",
    "ScanResult",
    "Scanner",
    "Severity",
    "SGOpenIngressCheck",
]
