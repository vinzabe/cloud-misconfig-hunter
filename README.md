# cloud-misconfig-hunter (cmh)

Read-only AWS misconfiguration scanner with an LLM-augmented
**blast-radius** explainer.

`cmh` enumerates IAM, S3, EC2 (security groups + instances), KMS,
CloudTrail, and RDS using **only** boto3 read APIs. Each finding has a
severity, a remediation hint, and (optionally) an LLM-written
1-paragraph rationale that estimates exposure (`internet`/`vpc`/
`account`/`unknown`) and lateral-movement potential. Anti-hallucination
guards cap the LLM's claimed exposure to a per-check ceiling.

## Why "read-only"

The `AWSClient` wrapper rejects any boto3 action that does not start
with `List`, `Get`, or `Describe`:

```python
>>> AWSClient()._call("s3", "DeleteBucket", Bucket="x")
PermissionError: refusing to call non-read-only API: DeleteBucket
```

Every API call is appended to `aws.audit_log` so a CI run can prove
no write API was invoked.

## Checks

| Name                    | Severity (max) | What it flags                                                  |
|-------------------------|----------------|----------------------------------------------------------------|
| `iam_user_key_age`      | medium         | active IAM access keys older than 90 days                      |
| `s3_public_access`      | high           | buckets with public ACLs or missing PublicAccessBlock          |
| `s3_encryption`         | medium         | buckets without default server-side encryption                 |
| `sg_open_ingress`       | critical       | security groups exposing 22/3389/3306/5432/etc. to 0.0.0.0/0   |
| `ec2_public_ip`         | low            | instances with a public IP (informational)                     |
| `kms_key_rotation`      | medium         | customer-managed KMS keys without auto-rotation                |
| `cloudtrail_enabled`    | high           | no multi-region CloudTrail with active logging                 |
| `rds_public_access`     | high           | RDS instances with `PubliclyAccessible=true`                   |

Add more by subclassing `cmh.checks.Check` and decorating with the
`@_register` helper.

## Install

```sh
pip install -r requirements.txt
```

## Usage

```sh
python -m cmh.cli scan --region us-east-1 --format markdown
python -m cmh.cli scan --format sarif --out report.sarif
python -m cmh.cli scan --explain --format json --fail-on high
python -m cmh.cli list-checks
```

`--fail-on <severity>` exits 2 if any finding meets/exceeds the
threshold (useful in CI).

`--explain` requires `LLM_API_KEY` and `LLM_BASE_URL` environment
variables. If absent, a heuristic estimate is used.

## Testing

Tests use [moto](https://github.com/getmoto/moto) so no real AWS
credentials are required:

```sh
pytest -q
```

Live LLM tests are gated by `LLM_LIVE=1` and require a working LLM
endpoint.

## Project layout

```
cmh/
  aws.py        # read-only boto3 façade
  checks.py     # Check subclasses
  scanner.py    # Scanner / Finding / Severity / ScanResult
  explain.py    # BlastRadiusExplainer (LLM + heuristic fallback)
  report.py     # Markdown / JSON / SARIF writers
  cli.py        # argparse front-end
```

## License

MIT — see [LICENSE](LICENSE).
