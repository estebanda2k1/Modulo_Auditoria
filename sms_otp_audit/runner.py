from __future__ import annotations

from datetime import datetime, timezone

from .checks import REGISTRY
from .models import Finding, Status

BASELINE = "NIST SP 800-63B-4 (julio 2025)"


def overall(findings: list[Finding]) -> Status:
    statuses = {f.status for f in findings}
    for s in (Status.FAIL, Status.INCONCLUSIVE, Status.WARN):
        if s in statuses:
            return s
    return Status.PASS


def audit(doc: dict, only: set[str] | None = None, meta: dict | None = None) -> dict:
    meta = meta or {}
    findings = [run(doc) for spec, run in REGISTRY if not only or spec.id in only]
    counts = {s.value: sum(1 for f in findings if f.status is s) for s in Status}
    return {
        "system": doc.get("system", "(sin nombre)"),
        "baseline": BASELINE,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inputs": meta.get("inputs", []),
        "warnings": meta.get("warnings", []),
        "overall": overall(findings).value,
        "summary": counts,
        "findings": [
            {
                "id": f.spec.id,
                "title": f.spec.title,
                "status": f.status.value,
                "source": f.spec.source,
                "source_extra": f.spec.source_extra,
                "applicability": f.spec.applicability,
                "method": f.spec.method,
                "fields": list(f.spec.fields),
                "evidence": f.evidence,
                "missing": f.missing,
            }
            for f in findings
        ],
    }
