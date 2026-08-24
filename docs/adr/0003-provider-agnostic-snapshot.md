# 3. A provider-agnostic snapshot, evaluated offline

Date: 2026-08-24
Status: Accepted

## Context
A scanner that requires live cloud credentials can only run against deployed
infrastructure, by someone holding those credentials, after the mistake is live.
The highest-value moment to catch a misconfiguration is *before* it ships.

## Decision
The engine consumes a declarative JSON snapshot — resources plus gating policies —
projected onto a small provider-agnostic model (`storage.bucket`,
`compute.instance`, `db.instance`, `iam.role`, `iam.user`). It never calls a cloud
API itself.

## Consequences
- Runs in CI against a converted Terraform plan, catching misconfigurations at PR
  time, before deployment.
- Runs during a design review against a hand-written snapshot, with no account at
  all.
- Deterministic input → deterministic output → a trustworthy gate and a
  reproducible baseline.
- The cost is a projection step: turning provider inventory into the snapshot
  shape lives outside this tool (an importer per provider). That boundary keeps
  the rule engine and reachability analysis provider-independent.
- Non-goal, stated in the threat model: this evaluates the snapshot you give it.
  It cannot find resources absent from the snapshot, so the importer's coverage
  bounds the scan's coverage.
