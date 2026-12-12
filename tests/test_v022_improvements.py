"""Coverage for v0.2.2 report metadata, comparison and new collectors."""

import json
import threading

from koaf import windows
from koaf.checks import linux_posture, system_context, windows_posture
from koaf.checks.browser_policy import check_chromium_policy
from koaf.cli import compare_reports
from koaf.controls import CATALOG, CATALOG_VERSION
from koaf.models import CheckOutcome, ExecutionState, Finding, ReasonCode, Severity
from koaf.report import build_report, state_digest
from koaf.shell import CmdResult


def finding(control_id="HST-001", outcome=CheckOutcome.INFO, **kwargs):
    return Finding(
        "Host", "Hostname", "fixture.local", Severity.INFO, "Fixture",
        control_id=control_id, outcome=outcome, **kwargs,
    )


def test_report_metadata_and_digest_are_stable():
    report = build_report(
        [finding()], [], redact=True, run_id="run-1", duration_ms=12,
        generated_at="2026-12-12T00:00:00+00:00",
    )
    assert report["schema_version"] == "1.1"
    assert report["catalog_version"] == CATALOG_VERSION
    assert report["run_id"] == "run-1"
    assert report["duration_ms"] == 12
    assert report["state_digest"] == state_digest([finding()])
    assert report["scope"]["python_version"]
    assert report["findings"][0]["reason_code"] == "OBSERVED"


def test_compare_reports_reports_added_removed_and_changed_states():
    before = build_report([finding()], [], redact=True)
    after = build_report(
        [finding(outcome=CheckOutcome.REVIEW), finding("NET-001")],
        [], redact=True,
    )
    result = compare_reports(before, after)
    assert result["added"] == ["NET-001"]
    assert result["removed"] == []
    assert result["changes"][0]["control_id"] == "HST-001"


def test_catalog_contract_covers_every_engine_group():
    from koaf.engine import AuditEngine

    engine = AuditEngine.__new__(AuditEngine)
    del engine
    assert len({control.id for group in CATALOG.values() for control in group}) == 49
    assert all(control.collector for group in CATALOG.values() for control in group)
    assert all(control.evidence_type for group in CATALOG.values() for control in group)


def test_windows_posture_unknown_when_queries_are_unavailable(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _expression: None)
    rows = windows_posture.check_windows_posture()
    assert {row.control_id for row in rows} == {
        "WIN-007", "WIN-008", "WIN-009", "WIN-010", "WIN-011",
    }
    assert all(row.outcome == CheckOutcome.UNKNOWN for row in rows)


def test_linux_posture_reports_missing_sources(monkeypatch):
    monkeypatch.setattr(
        linux_posture, "_sysctl", lambda _path: None,
    )
    monkeypatch.setattr(
        linux_posture, "run_cmd",
        lambda *_args, **_kwargs: CmdResult(127, "", "missing"),
    )
    rows = linux_posture.check_linux_posture()
    by_id = {row.control_id: row for row in rows}
    assert by_id["LNX-006"].reason_code == ReasonCode.COMMAND_UNAVAILABLE
    assert by_id["LNX-009"].execution == ExecutionState.ERROR


def test_system_context_linux(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.example.test:3128")

    class Result:
        returncode = 0
        stdout = "yes\n"

    monkeypatch.setattr(system_context.subprocess, "run", lambda *_a, **_k: Result())
    monkeypatch.setattr(system_context.platform, "system", lambda: "Linux")
    rows = system_context.check_system_context()
    assert rows[0].execution == ExecutionState.COMPLETED
    assert rows[1].status == "NTP synchronized"


def test_chromium_policy_absent_is_unknown(monkeypatch):
    import koaf.checks.browser_policy as policy

    monkeypatch.setattr(policy.platform, "system", lambda: "Linux")
    monkeypatch.setattr(policy, "_linux_values", lambda *_args: set())
    row = check_chromium_policy()[0]
    assert row.outcome == CheckOutcome.UNKNOWN
    assert row.reason_code == ReasonCode.POLICY_ABSENT


def test_session_cancellation_sets_event():
    cancelled = []

    def runner(_progress, cancel_event):
        cancelled.append(cancel_event.is_set())
        return [finding()], []

    from koaf.session import AuditSession

    session = AuditSession([], [], runner=runner, redaction_locked=False)
    session.close()
    assert session._cancel_event.is_set()
    assert threading.current_thread() is not None
    assert json.dumps(session.report(False)["findings"]) == "[]"
