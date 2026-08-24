# cloud-misconfig-hunter

**Multi-cloud misconfiguration detection that ranks by *reachability*, not raw config — so you get a remediation plan, not a 900-row spreadsheet.**

Every CSPM tool can tell you a bucket is public. The problem is that most of them rank a public bucket behind a deny-all account policy exactly the same as a genuinely reachable one, and the operator drowns. This engine computes **effective exposure** — the resource's configuration combined with the policies that actually gate access to it — and scores findings on that. The same misconfiguration is `CRITICAL` when internet-reachable and `INFO` when nothing can reach it.

```
$ miscfghunter plan snapshot.json
# Remediation plan (highest-impact first)

1. Move the database to a private subnet; remove public accessibility.
   affects 1: db-prod
2. Remove the public ACL / add a deny-all bucket policy.
   affects 1: bucket-public-logs
3. Restrict port 22 to a bastion / VPN CIDR.
   affects 1: web-01
```

Note what's missing: `bucket-private-backups` is `exposure: public` by config too, but a deny-all policy gates it — so it doesn't appear in the plan. That distinction is the whole point.

## Runs offline, in CI, on a design

The engine reads a **provider-agnostic JSON snapshot**, so it needs no live cloud credentials. Point it at an inventory export, a converted Terraform plan, or a hand-written snapshot during a design review. Deterministic input means deterministic output means a CI gate you can trust.

## Quickstart (60 seconds)

```bash
git clone https://github.com/vinzabe/cloud-misconfig-hunter && cd cloud-misconfig-hunter
python -m pip install -e ".[dev]"

miscfghunter scan tests/fixtures/snapshot.json          # human report
miscfghunter plan tests/fixtures/snapshot.json          # prioritized fix list
miscfghunter scan tests/fixtures/snapshot.json --sarif  # GitHub code scanning
```

## How scoring works

```
score = base_severity(rule) × exposure_weight(effective_exposure)
```

| Effective exposure | Weight | Meaning |
|---|---|---|
| `public` | 1.00 | internet-reachable after policy evaluation |
| `vpc` | 0.60 | reachable within a private network |
| `account` | 0.35 | reachable only inside the owning account |
| `private` | 0.15 | no inbound path |

A rule's base severity is what it would be *if* the resource were internet-reachable. The exposure weight then reflects whether anything can actually get there. `docs/adr/0002` covers why this beats scoring on raw config, and a property test asserts the invariant that a more-exposed resource never scores lower than the same resource when private.

## Reachability rules (deny beats allow)

The effective-exposure calculation follows the same precedence every real cloud IAM uses:

- A **deny-all** policy on a public resource downgrades it to `account`.
- A **public allow** on an account resource upgrades it to `public`.
- **Deny always wins** when both apply.

## Detections

Storage: public access, no encryption, no versioning · Compute: internet-facing SSH, IMDSv1 (SSRF credential theft) · Databases: public reachability, no encryption · IAM: wildcard `*:*` admin, privileged users without MFA · Cross-cutting: audit logging disabled. Rules are pure predicates over `(resource, snapshot)`; adding one is a few lines in `rules.py`.

## Output & CI

| Flag | Use |
|---|---|
| *(default)* | Human report, severity-coloured |
| `--plan` | Deduplicated, prioritized remediation steps |
| `--json` | Composition; includes raw vs effective exposure |
| `--sarif` | GitHub code scanning / VS Code |
| `--baseline FILE` | Report only findings not already accepted |
| `--fail-severity {critical,high,medium,low,info}` | Exit 2 at/above this level |

```yaml
- run: miscfghunter scan snapshot.json --baseline .miscfg-baseline.json --fail-severity high
```

Exit codes: `0` clean, `2` findings at/above the fail severity, `1` error.

## Snapshot format

```json
{
  "resources": [
    {"id": "db-prod", "type": "db.instance", "provider": "aws",
     "exposure": "public", "attributes": {"encryption": "false"}}
  ],
  "policies": [
    {"id": "deny-x", "effect": "deny", "principals": ["*"], "targets": ["bucket-x"]}
  ]
}
```

## Development

```bash
python -m pip install -e ".[dev]"
pytest --cov=miscfghunter     # 20 tests, ~95% coverage, incl. Hypothesis invariants
mypy --strict src/miscfghunter # clean
ruff check src tests           # clean
```

## License

MIT © vinzabe
