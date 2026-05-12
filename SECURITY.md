# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `cloud-misconfig-hunter`, please
report it privately. **Do not** open a public GitHub issue for
security-sensitive reports.

- Email: **g@abejar.net**
- Include: a clear description, reproduction steps, and the smallest
  proof-of-concept that demonstrates the issue.

We acknowledge reports within 72 hours and aim to publish a fix or
mitigation within 30 days for high-severity issues.

## Scope

This project is a **read-only** AWS misconfiguration scanner. It must
never modify cloud state. The `AWSClient` enforces this by refusing to
call any boto3 action whose name does not start with `List`, `Get`, or
`Describe`. Any code path that bypasses this guard is considered a
high-severity defect; please report it.

The LLM-augmented blast-radius explainer is **advisory** and cannot
escalate finding severity. Anti-hallucination guards cap LLM-claimed
exposure to a per-check ceiling. Reports of guard bypasses are also
in-scope.

## Out of Scope

- Findings that require write access to fix (this project does not
  implement remediation actions).
- Issues in third-party dependencies (please report upstream).
