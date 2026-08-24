"""miscfghunter — cloud misconfiguration detection that models *reachability*.

The category's problem is noise and false urgency. A "public S3 bucket" behind a
deny-all account policy is not the same finding as a genuinely reachable one, yet
most scanners rank them identically and drown the operator. This engine computes
*effective exposure* — resource config combined with the network and IAM paths
that could actually reach it — and prioritizes on that, so the output is a short
remediation plan instead of a 900-row spreadsheet.

It reads a declarative snapshot of cloud resources (provider-agnostic JSON), so
it runs offline, deterministically, and in CI — no live credentials required to
evaluate a design or a Terraform plan.
"""
__version__ = "1.0.0"
