# Threat model

## What this is
A **design- and CI-time** misconfiguration detector. It evaluates a declarative
snapshot of cloud resources and their gating policies, and reports the ones whose
*effective* exposure makes them risky.

## What this is not
- **A live posture scanner.** It evaluates the snapshot you provide. If your
  importer misses a resource, the scan misses it too. Coverage is bounded by the
  snapshot, and that is stated plainly rather than implied.
- **A replacement for cloud-native guardrails** (SCPs, Config rules, Org
  policies). It is a fast, offline, pre-deployment complement to them.

## Trust boundaries
- **The snapshot is operator-supplied and trusted.** Garbage or incomplete input
  yields garbage or incomplete output. The importer that produces it is part of
  your trust base.
- **No credentials, no network.** The engine makes no cloud API calls, so it
  cannot leak credentials or be a pivot. This is a deliberate design property.
- **Findings and remediations are advice, not automation.** The tool never
  changes cloud state; a human applies fixes.

## Reachability model — assumptions and limits
- Effective exposure is computed from the policies in the snapshot with deny-over-
  allow precedence. This models the common case well.
- It does **not** model: transitive network reachability through peered VPCs or
  load balancers, IAM privilege-escalation chains, condition keys, time-based
  policies, or service-control-policy inheritance across an org tree. These are
  documented non-goals; a resource marked `account` may in reality be reachable
  through a path the snapshot does not encode.
- When in doubt the model errs toward *higher* exposure (a public allow upgrades;
  only an explicit deny downgrades), so it fails loud rather than silent.

## Non-goals
- Exploitation or active verification of any finding.
- Automatic remediation.
- Completeness guarantees. This reduces risk; it does not prove a clean estate.

## Reporting
A false negative (a reachable misconfiguration the engine rates low) is a
security-relevant bug — report to **gabejar@usa.com** with a synthetic snapshot
reproducing it.
