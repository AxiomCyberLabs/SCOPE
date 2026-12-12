from __future__ import annotations

import platform
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from koaf import windows
from koaf.assessment import effective_outcome, primary_controls, summarize_coverage
from koaf.checks import (
    check_dns,
    check_external,
    check_firefox,
    check_host,
    check_network,
    linux_security,
)
from koaf.checks.browser_policy import check_browser_policy, check_chromium_policy
from koaf.checks.dns import check_dns_policy
from koaf.checks.linux_posture import check_linux_posture
from koaf.checks.system_context import check_system_context
from koaf.checks.windows_posture import check_windows_posture
from koaf.controls import normalize_group
from koaf.models import CheckOutcome, ExecutionState, Finding, ReasonCode, Severity


class AuditEngine:
    def __init__(self, logger, external_enabled: bool = False, *,
                 selected_groups: set[str] | None = None,
                 cancel_event: threading.Event | None = None):
        self.logger = logger
        self.external_enabled = external_enabled
        self.selected_groups = selected_groups
        self.cancel_event = cancel_event or threading.Event()
        self.last_duration_ms = 0

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def run(
        self, progress: Callable[[int, int], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[Finding], list[Finding]]:
        self.logger.info("Starting SCOPE audit")
        if cancel_event is not None:
            self.cancel_event = cancel_event
        started = time.monotonic()

        findings: list[Finding] = []

        system = platform.system()
        native = system in {"Linux", "Windows"}
        win = system == "Windows"
        checks = [
            ("network", windows.check_network if win else check_network, native),
            ("dns", windows.check_dns if win else check_dns, native),
            ("external", lambda: check_external(enabled=self.external_enabled), True),
            ("host", windows.check_host if win else check_host, native),
            ("firefox", check_firefox, native),
            ("browser_policy", check_browser_policy, native),
            ("dns_policy", windows.check_dns_policy if win else check_dns_policy, native),
            ("system_context", check_system_context, native),
            ("windows", windows.check_endpoint, win),
            ("windows_security", windows.check_platform_security, win),
            ("windows_posture", check_windows_posture, win),
            ("linux_security", linux_security.check_endpoint, system == "Linux"),
            ("linux_posture", check_linux_posture, system == "Linux"),
            ("chromium_policy", check_chromium_policy, native),
        ]

        if progress:
            progress(0, len(checks))

        def run_group(item):
            index, (group, check, applicable) = item
            selected = applicable and (
                self.selected_groups is None or group in self.selected_groups
            )
            if not applicable:
                return index, normalize_group(group, [], applicable=False)
            if not selected:
                return index, normalize_group(group, [], skipped=True)
            if self.cancelled():
                return index, []
            try:
                rows = normalize_group(
                    group, check(),
                    skipped=group == "external" and not self.external_enabled,
                )
                return index, rows
            except Exception as exc:
                diagnostic = Finding(
                    category="Engine", title=f"{group} collector failed",
                    status=str(exc), severity=Severity.INFO,
                    outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
                    details="Collector failed; its planned controls remain unassessed.",
                    sensitive=True, reason_code=ReasonCode.COLLECTOR_FAILED,
                    collector=group, evidence_type="diagnostic",
                )
                return index, normalize_group(group, [], failed=True) + [diagnostic]

        completed = 0
        grouped: dict[int, list[Finding]] = {}
        pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="scope-collector")
        try:
            futures = {
                pool.submit(run_group, item): item[0]
                for item in enumerate(checks, 1)
            }
            for future, index in futures.items():
                if self.cancelled():
                    break
                _, rows = future.result()
                grouped[index] = rows
                completed += 1
                if progress:
                    progress(completed, len(checks))
        finally:
            pool.shutdown(wait=not self.cancelled(), cancel_futures=self.cancelled())
        if self.cancelled():
            self.last_duration_ms = round((time.monotonic() - started) * 1000)
            return [], []
        for index in range(1, len(checks) + 1):
            findings.extend(grouped.get(index, []))

        correlation = self.correlate(findings)
        correlation.extend(self.score(findings, correlation))
        self.last_duration_ms = round((time.monotonic() - started) * 1000)
        return findings, correlation

    def correlate(self, findings: list[Finding]) -> list[Finding]:
        alerts: list[Finding] = []

        def control(cid: str, legacy_title: str) -> Finding | None:
            return next((
                f for f in findings
                if (f.control_id == cid or (not f.control_id and f.title == legacy_title))
                and f.execution == ExecutionState.COMPLETED and f.selected
            ), None)

        vpn = control("NET-001", "Local VPN interface inside Kali")
        ipv6 = control("NET-003", "IPv6 exposure")
        external = control("EXT-001", "Public IPv4")
        public_ipv6 = control("EXT-003", "Public IPv6")
        provider = control("EXT-002", "External provider classification")
        dns_stub = control("DNS-002", "Local DNS stub resolver")

        if vpn and vpn.reason_code == ReasonCode.NOT_OBSERVED:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="No tunnel-type interface observed",
                    status="Review routing model",
                    severity=Severity.MEDIUM,
                    details=(
                        "No local tunnel-type interface was observed. This does not prove "
                        "that your host VPN is inactive. Compare the external IP results "
                        "with your expected VPN or ISP exit."
                    ),
                )
            )

        global_ipv6_statuses = {
            "Global IPv6 with default route",
            "Global IPv6 address present",
        }
        if ipv6 and (
            ipv6.status in global_ipv6_statuses
            or (ipv6.control_id == "NET-003" and ipv6.outcome == CheckOutcome.REVIEW)
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="Local IPv6 correlation surface",
                    status="Review IPv6 network context",
                    severity=Severity.MEDIUM,
                    details=(
                        "IPv6 may create a separate identity surface if it is not routed "
                        "consistently with IPv4. This matters especially when privacy "
                        "assumptions are based only on IPv4 VPN routing."
                    ),
                )
            )

        if (
            public_ipv6 and public_ipv6.outcome != CheckOutcome.UNKNOWN
            and public_ipv6.status not in {"Not detected or unavailable", "Unable to retrieve"}
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="Public IPv6 visible externally",
                    status="Verify IPv6 route consistency",
                    severity=Severity.MEDIUM,
                    details=(
                        "A public IPv6 address is visible externally. Compare IPv4 and IPv6 "
                        "exit paths to detect split routing or IPv6 leak surfaces."
                    ),
                )
            )

        if dns_stub and dns_stub.status in {"Detected", "Detected, upstream unknown"}:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="DNS stub resolver requires interpretation",
                    status="Inspect upstream DNS",
                    severity=Severity.INFO,
                    details=(
                        "A loopback resolver is configured. An address such as "
                        "127.0.0.53 is not the upstream provider; it typically "
                        "forwards requests upstream through systemd-resolved."
                    ),
                )
            )

        if provider and "Datacenter" in provider.status:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External provider looks datacenter-like",
                    status="Review expected exit provider",
                    severity=Severity.INFO,
                    details=(
                        "The visible external provider looks like hosting or datacenter "
                        "infrastructure. This may be expected for some VPNs, but it is not "
                        "the same as residential ISP traffic."
                    ),
                )
            )

        if any(
            f.control_id == "EXT-001"
            and (
                not f.selected
                or f.reason_code == ReasonCode.LOOKUP_SKIPPED
            )
            for f in findings
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External route check skipped",
                    status="Reduced confidence",
                    severity=Severity.INFO,
                    details=(
                        "External IP lookup was disabled. This is privacy friendly, but "
                        "SCOPE cannot compare the visible internet-facing IP with the local "
                        "routing model."
                    ),
                )
            )
        elif (
            external
            and external.outcome != CheckOutcome.UNKNOWN
            and external.status != "Unable to retrieve"
            and vpn
            and vpn.reason_code == ReasonCode.NOT_OBSERVED
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External IP available without guest VPN interface",
                    status="Host routing may be involved",
                    severity=Severity.INFO,
                    details=(
                        "An external IPv4 address was observed without a local tunnel interface. "
                        "Host routing may explain this; it does not establish a leak."
                    ),
                )
            )

        return alerts

    def score(self, findings: list[Finding], alerts: list[Finding]) -> list[Finding]:
        """Summarize *primary* review items; correlation alerts cannot inflate risk."""
        # Keep the public method signature stable; alerts are explanatory, not primary checks.
        del alerts
        controls = primary_controls(findings)
        needs_attention = [
            f for f in controls if effective_outcome(f) in {CheckOutcome.REVIEW, CheckOutcome.FAIL}
        ]
        counts = Counter(item.severity for item in needs_attention)
        coverage = summarize_coverage(controls)
        selection = coverage["selection"]

        if counts[Severity.HIGH] > 0:
            status = "High-priority findings require review"
            severity = Severity.HIGH
            outcome = CheckOutcome.REVIEW
        elif counts[Severity.MEDIUM] > 0:
            status = "Some findings require review"
            severity = Severity.MEDIUM
            outcome = CheckOutcome.REVIEW
        elif counts[Severity.LOW] > 0 or counts[Severity.INFO] > 0:
            status = "Low-priority findings require review"
            severity = Severity.LOW
            outcome = CheckOutcome.REVIEW
        elif selection["observed_controls"] == 0:
            status = "Insufficient information to assess posture"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif selection["evaluated_controls"] == 0:
            status = "Informational observations only; no controls evaluated"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif selection["unknown_controls"] > 0:
            status = "No prioritized issues in assessed checks; coverage is partial"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        else:
            status = "No prioritized issues found in reported checks"
            severity = Severity.INFO
            outcome = CheckOutcome.INFO

        details = (
            "Only primary controls with REVIEW or FAIL outcomes contribute to this "
            "severity-based overview; correlation alerts are excluded. "
            f"Actionable: HIGH={counts[Severity.HIGH]}, MEDIUM={counts[Severity.MEDIUM]}, "
            f"LOW={counts[Severity.LOW]}, INFO={counts[Severity.INFO]}. "
            f"Selected: {selection['observed_controls']}/{selection['selected_controls']} "
            "observed; "
            f"{selection['evaluated_controls']} evaluated; "
            f"{selection['not_selected_controls']} opted out. "
            "This is not an anonymity score or a proof of safe routing."
        )

        return [
            Finding(
                category="Summary",
                title="Overall privacy surface",
                status=status,
                severity=severity,
                outcome=outcome,
                details=details,
            )
        ]
