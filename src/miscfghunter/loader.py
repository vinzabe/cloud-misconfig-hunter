"""Load a snapshot from provider-agnostic JSON.

The format is intentionally simple so it can be produced from a Terraform plan, a
cloud inventory export, or hand-written for a design review.
"""
from __future__ import annotations

import json
from pathlib import Path

from .model import Exposure, Policy, Resource, Snapshot


def load_snapshot(path: Path | str) -> Snapshot:
    data = json.loads(Path(path).read_text())
    resources = tuple(
        Resource(
            id=r["id"], type=r["type"], provider=r.get("provider", "unknown"),
            exposure=Exposure(r.get("exposure", "private")),
            tags=tuple(r.get("tags", [])),
            attributes=tuple(sorted((str(k), str(v))
                                    for k, v in r.get("attributes", {}).items())),
        )
        for r in data.get("resources", [])
    )
    policies = tuple(
        Policy(id=p["id"], effect=p["effect"],
               principals=tuple(p.get("principals", [])),
               targets=tuple(p.get("targets", ["*"])))
        for p in data.get("policies", [])
    )
    return Snapshot(resources=resources, policies=policies)
