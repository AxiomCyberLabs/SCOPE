"""Single versioned report contract for CLI and GUI."""

import hashlib
import json
import platform
import sys
from datetime import datetime, timezone

from koaf import __version__
from koaf.assessment import effective_outcome, primary_controls, summarize_coverage
from koaf.controls import CATALOG_VERSION, resolve_observations
from koaf.models import CheckOutcome, Finding, Severity


def state_digest(findings: list[Finding]) -> str:
    states = {
        f.control_id: [
            effective_outcome(f).value,
            f.severity.value,
            f.execution.value,
            f.selected,
            f.reason_code.value,
        ]
        for f in resolve_observations(findings)
        if f.control_id
    }
    payload = json.dumps(states, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def build_report(
    findings: list[Finding], alerts: list[Finding], *, redact: bool,
    generated_at: str | None = None, duration_ms: int = 0,
    run_id: str | None = None,
) -> dict:
    findings = resolve_observations(findings)
    controls = primary_controls(findings)
    actionable = [
        f for f in controls if effective_outcome(f) in {CheckOutcome.REVIEW, CheckOutcome.FAIL}
    ]
    errors = [
        {"collector": f.collector or f.title, "control_id": f.control_id,
         "reason_code": f.reason_code.value}
        for f in findings
        if f.control_id and f.execution.value == "ERROR"
    ]
    return {
        "tool": "SCOPE",
        "schema_version": "1.1",
        "version": __version__,
        "mode": "audit",
        "run_id": run_id or "",
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "duration_ms": max(0, duration_ms),
        "catalog_version": CATALOG_VERSION,
        "state_digest": state_digest(findings),
        "collector_errors": errors,
        "scope": {
            "platform": platform.system(),
            "external_enabled": any(
                f.control_id.startswith("EXT-") and f.selected for f in controls
            ),
            "python_version": sys.version.split()[0],
            "os_version": platform.platform(),
        },
        "redacted": redact,
        "assessment": summarize_coverage(findings),
        "risk_counts": {severity.value: sum(f.severity == severity for f in actionable)
                        for severity in Severity},
        "findings": [item.to_dict(redact=redact) for item in findings],
        "correlation_alerts": [item.to_dict(redact=redact) for item in alerts],
    }
