# 2. Score on effective exposure, not raw configuration

Date: 2026-08-24
Status: Accepted

## Context
CSPM output is famous for being ignored. The reason is rarely missed detections —
it is false urgency. When a scanner flags 900 "public" resources and 880 of them
are gated by an account policy, the operator learns to ignore the tool, and the
20 that matter are lost in the noise.

## Options considered
- **A. Score on raw config (is the bucket ACL public?).** The industry default.
  Rejected: ranks a genuinely-reachable resource identically to one behind a
  deny-all policy. Produces the spreadsheet nobody actions.
- **B. Binary reachable/not filter.** Better, but throws away useful signal — an
  account-reachable misconfig still matters, just less.
- **C. Continuous exposure weight applied to base severity (chosen).**

## Decision
`score = base_severity × exposure_weight(effective_exposure)`, where
`effective_exposure` refines raw config by the gating policies (deny beats allow,
as in real IAM). Weights: public 1.0, vpc 0.6, account 0.35, private 0.15.

## Consequences
- The same rule fires at CRITICAL on a reachable resource and INFO on an isolated
  one, and `--plan` naturally surfaces the reachable ones first.
- A resource that is public by config but gated by deny-all does not appear in the
  remediation plan, because its reachability-sensitive rules are suppressed and
  its other findings drop to a low weight.
- An invariant is machine-checked: `test_more_exposed_never_scores_lower` asserts
  a public resource never scores below the same resource when less exposed. If a
  future weight edit breaks monotonicity, CI catches it.
- Weights are policy, live in one place, and are documented so an org can tune
  them. Changing them requires a new ADR.
