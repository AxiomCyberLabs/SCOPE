"""Bounded Linux endpoint-posture observations."""

import re
from pathlib import Path

from koaf.models import CheckOutcome, ExecutionState, Finding, ReasonCode, Severity
from koaf.shell import run_cmd

_SETTINGS = (
    (
        "LNX-009",
        "Yama ptrace scope",
        "kernel/yama/ptrace_scope",
        {1},
        {0, 1, 2, 3},
        "Ptrace scope limits one debugging path and is not a sandbox.",
    ),
    (
        "LNX-010",
        "Performance monitoring restriction",
        "kernel/perf_event_paranoid",
        {2, 3},
        {0, 1, 2, 3, 4},
        "The perf restriction does not cover every profiling interface.",
    ),
    (
        "LNX-011",
        "Unprivileged BPF",
        "kernel/unprivileged_bpf_disabled",
        {1, 2},
        {0, 1, 2},
        "The BPF setting does not prove verifier correctness for loaded programs.",
    ),
)


def _sysctl(relative: str):
    try:
        with (Path("/proc/sys") / relative).open(encoding="ascii") as stream:
            return int(stream.read(17).strip())
    except (OSError, ValueError):
        return None


def _setting(cid, title, relative, accepted, known, details):
    value = _sysctl(relative)
    if value not in known:
        return Finding(
            "Endpoint",
            title,
            "Setting unavailable",
            Severity.INFO,
            details,
            control_id=cid,
            outcome=CheckOutcome.UNKNOWN,
            execution=ExecutionState.ERROR,
            reason_code=ReasonCode.SOURCE_UNREADABLE,
        )
    matches = value in accepted
    return Finding(
        "Endpoint",
        title,
        f"Configured value: {value}",
        Severity.INFO if matches else Severity.MEDIUM,
        details,
        control_id=cid,
        outcome=CheckOutcome.PASS if matches else CheckOutcome.REVIEW,
    )


def check_linux_posture() -> list[Finding]:
    findings = [
        _setting(cid, title, relative, accepted, known, details)
        for cid, title, relative, accepted, known, details in _SETTINGS
    ]
    blkid = run_cmd(["blkid", "-t", "TYPE=crypto_LUKS", "-o", "device"])
    if blkid.returncode == 0:
        devices = [line for line in blkid.stdout.splitlines() if line]
        findings.append(
            Finding(
                "Endpoint",
                "Disk encryption",
                f"{len(devices)} LUKS device(s) observed",
                Severity.INFO if devices else Severity.MEDIUM,
                "A LUKS header does not prove every volume is encrypted or safely backed up.",
                sensitive_evidence=True,
                control_id="LNX-006",
                outcome=CheckOutcome.INFO if devices else CheckOutcome.REVIEW,
            )
        )
    else:
        findings.append(
            Finding(
                "Endpoint",
                "Disk encryption",
                "LUKS inventory unavailable",
                Severity.INFO,
                "The local block-device inventory could not be read.",
                control_id="LNX-006",
                outcome=CheckOutcome.UNKNOWN,
                execution=ExecutionState.ERROR,
                reason_code=(
                    ReasonCode.COMMAND_UNAVAILABLE
                    if blkid.returncode == 127
                    else ReasonCode.SOURCE_UNREADABLE
                ),
            )
        )
    sshd = Path("/etc/ssh/sshd_config")
    try:
        if sshd.is_file():
            text = sshd.read_text(encoding="utf-8", errors="replace")[:262_144]
            active = [
                line
                for line in text.splitlines()
                if re.match(
                    r"^(?:PasswordAuthentication|PermitRootLogin|PermitEmptyPasswords)\s+(?:yes|no)\b",
                    line.strip(),
                    re.IGNORECASE,
                )
            ]
            findings.append(
                Finding(
                    "Endpoint",
                    "SSH configuration",
                    f"{len(active)} hardening directive(s) set in sshd_config",
                    Severity.INFO if active else Severity.MEDIUM,
                    "Only the main sshd_config file was read. "
                    "Included files and effective settings are not established.",
                    sensitive_evidence=True,
                    control_id="LNX-007",
                    outcome=CheckOutcome.INFO if active else CheckOutcome.REVIEW,
                )
            )
        else:
            findings.append(
                Finding(
                    "Endpoint",
                    "SSH configuration",
                    "sshd_config not found",
                    Severity.INFO,
                    "No main sshd_config file was available to inspect.",
                    control_id="LNX-007",
                    outcome=CheckOutcome.UNKNOWN,
                    execution=ExecutionState.ERROR,
                    reason_code=ReasonCode.SOURCE_UNREADABLE,
                )
            )
    except OSError:
        findings.append(
            Finding(
                "Endpoint",
                "SSH configuration",
                "SSH configuration unreadable",
                Severity.INFO,
                "The main sshd_config file could not be read.",
                control_id="LNX-007",
                outcome=CheckOutcome.UNKNOWN,
                execution=ExecutionState.ERROR,
                reason_code=ReasonCode.SOURCE_UNREADABLE,
            )
        )
    try:
        lockdown = Path("/sys/kernel/security/lockdown").read_text(
            encoding="ascii", errors="replace"
        )[:256]
        active = "integrity" in lockdown or "confidentiality" in lockdown
        findings.append(
            Finding(
                "Endpoint",
                "Secure Boot",
                "Kernel lockdown active" if active else "Kernel lockdown unavailable",
                Severity.INFO,
                "Kernel lockdown is one signal and does not prove firmware policy completeness.",
                control_id="LNX-008",
                outcome=CheckOutcome.INFO if active else CheckOutcome.UNKNOWN,
                execution=ExecutionState.COMPLETED if active else ExecutionState.ERROR,
                reason_code=ReasonCode.OBSERVED if active else ReasonCode.VALUE_UNRECOGNIZED,
            )
        )
    except OSError:
        findings.append(
            Finding(
                "Endpoint",
                "Secure Boot",
                "Kernel lockdown unavailable",
                Severity.INFO,
                "The kernel lockdown interface could not be read.",
                control_id="LNX-008",
                outcome=CheckOutcome.UNKNOWN,
                execution=ExecutionState.ERROR,
                reason_code=ReasonCode.SOURCE_UNREADABLE,
            )
        )
    return findings
