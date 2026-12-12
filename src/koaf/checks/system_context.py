"""Local proxy and time-synchronization observations."""

import os
import platform
import subprocess  # nosec B404

from koaf import windows
from koaf.models import CheckOutcome, ExecutionState, Finding, ReasonCode, Severity


def _simple(cid, title, status, details, *, outcome, execution, reason=ReasonCode.OBSERVED):
    return Finding(
        "Network",
        title,
        status,
        Severity.INFO,
        details,
        control_id=cid,
        outcome=outcome,
        execution=execution,
        reason_code=reason,
        sensitive_evidence=True,
    )


def check_system_context() -> list[Finding]:
    if platform.system() == "Windows":
        settings = windows._query(
            "Get-ItemProperty -LiteralPath "
            "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' "
            "| Select-Object ProxyEnable,ProxyServer,AutoConfigURL"
        )
        service = windows._query("Get-Service w32time | Select-Object Status,StartType")
        proxy_ok = (
            isinstance(settings, list)
            and len(settings) == 1
            and all(
                field in settings[0] for field in ("ProxyEnable", "ProxyServer", "AutoConfigURL")
            )
        )
        time_ok = (
            isinstance(service, list)
            and len(service) == 1
            and str(service[0].get("Status", "")).lower() == "running"
        )
        return [
            _simple(
                "NET-004",
                "Proxy configuration",
                "Proxy configuration observed" if proxy_ok else "Proxy configuration unavailable",
                "User proxy settings only; individual applications may use different settings.",
                outcome=CheckOutcome.INFO if proxy_ok else CheckOutcome.UNKNOWN,
                execution=ExecutionState.COMPLETED if proxy_ok else ExecutionState.ERROR,
                reason=ReasonCode.OBSERVED if proxy_ok else ReasonCode.SOURCE_UNREADABLE,
            ),
            _simple(
                "NET-005",
                "Time synchronization",
                "Time service running" if time_ok else "Time service not observed running",
                "Service state only; it does not prove clock offset or source accuracy.",
                outcome=CheckOutcome.INFO if time_ok else CheckOutcome.UNKNOWN,
                execution=ExecutionState.COMPLETED if time_ok else ExecutionState.ERROR,
                reason=ReasonCode.OBSERVED if time_ok else ReasonCode.VALUE_UNRECOGNIZED,
            ),
        ]

    proxy_keys = (
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    )
    proxy_present = [key for key in proxy_keys if os.environ.get(key)]
    try:
        timedatectl = subprocess.run(  # nosec B603
            ["/usr/bin/timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        synchronized = timedatectl.returncode == 0 and timedatectl.stdout.strip() == "yes"
        time_reason = (
            ReasonCode.OBSERVED if timedatectl.returncode == 0 else ReasonCode.COMMAND_UNAVAILABLE
        )
    except OSError:
        synchronized = False
        time_reason = ReasonCode.COMMAND_UNAVAILABLE
    return [
        _simple(
            "NET-004",
            "Proxy configuration",
            f"{len(proxy_present)} proxy environment setting(s)",
            "Process environment only; configured applications may use other settings.",
            outcome=CheckOutcome.INFO,
            execution=ExecutionState.COMPLETED,
        ),
        _simple(
            "NET-005",
            "Time synchronization",
            "NTP synchronized" if synchronized else "NTP state unavailable",
            "timedatectl state only; it does not prove clock offset or source accuracy.",
            outcome=CheckOutcome.INFO if synchronized else CheckOutcome.UNKNOWN,
            execution=(
                ExecutionState.COMPLETED
                if time_reason == ReasonCode.OBSERVED
                else ExecutionState.ERROR
            ),
            reason=time_reason,
        ),
    ]
