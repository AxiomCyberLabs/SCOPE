"""Read-only Windows endpoint posture observations."""

from koaf import windows
from koaf.models import CheckOutcome, ExecutionState, Finding, ReasonCode, Severity


def _unknown(cid, title, details, reason=ReasonCode.SOURCE_UNREADABLE):
    return Finding(
        "Endpoint",
        title,
        "Unavailable",
        Severity.INFO,
        details,
        control_id=cid,
        outcome=CheckOutcome.UNKNOWN,
        execution=ExecutionState.ERROR,
        reason_code=reason,
        sensitive_evidence=True,
    )


def _switch(cid, title, rows, field, details, *, expected=True):
    if not isinstance(rows, list) or len(rows) != 1 or not windows._known_state(rows[0].get(field)):
        return _unknown(cid, title, details)
    enabled = not windows._disabled(rows[0][field])
    matches = enabled == expected
    return Finding(
        "Endpoint",
        title,
        "Enabled" if enabled else "Disabled",
        Severity.INFO if matches else Severity.MEDIUM,
        details,
        control_id=cid,
        outcome=CheckOutcome.PASS if matches else CheckOutcome.REVIEW,
        sensitive_evidence=True,
    )


def check_windows_posture() -> list[Finding]:
    tamper = windows._query("Get-MpComputerStatus | Select-Object IsTamperProtected")
    asr = windows._query(
        "Get-MpPreference | "
        "Select-Object AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions"
    )
    mitigations = windows._query(
        "Get-ProcessMitigation -System | Select-Object -ExpandProperty ProcessName"
    )
    tpm = windows._query("Get-Tpm | Select-Object TpmPresent,TpmReady,ManufacturerId")
    update = windows._query("Get-Service wuauserv | Select-Object Status,StartType")
    if (
        isinstance(asr, list)
        and len(asr) == 1
        and "AttackSurfaceReductionRules_Ids" in asr[0]
        and "AttackSurfaceReductionRules_Actions" in asr[0]
    ):
        ids = asr[0]["AttackSurfaceReductionRules_Ids"] or []
        asr_finding = Finding(
            "Endpoint",
            "Defender attack surface reduction rules",
            f"{len(ids)} rule ID(s) configured",
            "Rule presence and modes do not prove that the required exclusions are correct.",
            Severity.INFO if ids else Severity.MEDIUM,
            evidence=str(asr[0]["AttackSurfaceReductionRules_Actions"] or "")[:4096],
            sensitive_evidence=True,
            control_id="WIN-008",
            outcome=CheckOutcome.INFO if ids else CheckOutcome.REVIEW,
        )
    else:
        asr_finding = _unknown(
            "WIN-008",
            "Defender attack surface reduction rules",
            "Attack surface reduction rule configuration could not be read.",
        )
    if isinstance(mitigations, list) and mitigations:
        mitigation_finding = Finding(
            "Endpoint",
            "Windows exploit mitigations",
            "System mitigations observed",
            Severity.INFO,
            "System mitigation settings do not prove protection for every application.",
            sensitive_evidence=True,
            control_id="WIN-009",
            outcome=CheckOutcome.INFO,
        )
    else:
        mitigation_finding = _unknown(
            "WIN-009",
            "Windows exploit mitigations",
            "System exploit-mitigation settings could not be read.",
        )
    if isinstance(tpm, list) and len(tpm) == 1 and windows._known_state(tpm[0].get("TpmPresent")):
        present = not windows._disabled(tpm[0]["TpmPresent"])
        tpm_finding = Finding(
            "Endpoint",
            "TPM availability",
            "Present" if present else "Not present",
            Severity.INFO if present else Severity.MEDIUM,
            "TPM presence does not prove measured-boot coverage.",
            sensitive_evidence=True,
            control_id="WIN-010",
            outcome=CheckOutcome.INFO if present else CheckOutcome.REVIEW,
        )
    else:
        tpm_finding = _unknown(
            "WIN-010",
            "TPM availability",
            "TPM state could not be read.",
        )
    if (
        isinstance(update, list)
        and len(update) == 1
        and "Status" in update[0]
        and "StartType" in update[0]
    ):
        update_finding = Finding(
            "Endpoint",
            "Windows Update service state",
            str(update[0]["Status"]),
            Severity.INFO,
            "Service state does not prove update recency or successful installation.",
            sensitive_evidence=True,
            control_id="WIN-011",
            outcome=CheckOutcome.INFO,
        )
    else:
        update_finding = _unknown(
            "WIN-011",
            "Windows Update service state",
            "Windows Update service state could not be read.",
        )
    return [
        _switch(
            "WIN-007",
            "Defender tamper protection",
            tamper,
            "IsTamperProtected",
            "Tamper Protection state does not prove protection-policy effectiveness.",
        ),
        asr_finding,
        mitigation_finding,
        tpm_finding,
        update_finding,
    ]
