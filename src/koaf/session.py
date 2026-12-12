"""In-memory audit state for one dashboard session."""

from __future__ import annotations

import threading
import uuid
from collections import deque
from collections.abc import Callable

from koaf.assessment import effective_outcome
from koaf.controls import CATALOG, resolve_observations
from koaf.models import Finding
from koaf.report import build_report

Progress = Callable[[int, int], None]
Runner = Callable[[Progress, threading.Event], tuple[list[Finding], list[Finding]]]
_IDS = {control.id for group in CATALOG.values() for control in group}


def _snapshot(findings: list[Finding]) -> dict[str, tuple[str, str, str, bool, str]]:
    """Retain control states, never status text, evidence or identifiers."""
    result = {}
    for item in resolve_observations(findings):
        if item.control_id in _IDS:
            result[item.control_id] = (
                effective_outcome(item).value,
                item.severity.value,
                item.execution.value,
                item.selected,
                item.reason_code.value,
            )
    return result


def compare_controls(before: list[Finding], after: list[Finding]) -> list[dict]:
    old, new = _snapshot(before), _snapshot(after)

    def state(values):
        if values is None:
            return None
        return dict(
            zip(
                ("outcome", "severity", "execution", "selected", "reason_code"),
                values,
                strict=True,
            )
        )

    return [
        {"control_id": cid, "before": state(old.get(cid)), "after": state(new.get(cid))}
        for cid in sorted(old.keys() | new.keys()) if old.get(cid) != new.get(cid)
    ]


class AuditSession:
    def __init__(
        self, findings: list[Finding], alerts: list[Finding],
        *, runner: Runner | None, redaction_locked: bool,
    ):
        self._lock = threading.Lock()
        self._runner = runner
        self._cancel_event = threading.Event()
        self._closed = False
        self._locked = redaction_locked
        self._findings = self._protect(findings)
        self._alerts = self._protect(alerts)
        self._state = "idle"
        self._completed = 0
        self._total = 0
        self._revision = 1
        self._changes: list[dict] = []
        self._history: deque[dict] = deque(maxlen=10)
        self._run_id = uuid.uuid4().hex
        self._duration_ms = 0
        self._remember()

    def _protect(self, items: list[Finding]) -> list[Finding]:
        return [
            item.redacted() if self._locked else item for item in resolve_observations(items)
        ]

    def _remember(self) -> None:
        report = build_report(
            self._findings, [], redact=True,
            run_id=self._run_id, duration_ms=self._duration_ms,
        )
        coverage = report["assessment"]
        self._history.append({
            "revision": self._revision,
            "assessed": coverage["assessed_controls"],
            "total": coverage["total_controls"],
            "risk_counts": report["risk_counts"],
            "changed": len(self._changes),
        })

    def report(self, redact: bool) -> dict:
        with self._lock:
            return {
                **build_report(
                    self._findings,
                    self._alerts,
                    redact=redact or self._locked or self._closed,
                    run_id=self._run_id,
                    duration_ms=self._duration_ms,
                ),
                "audit": {
                    "state": self._state, "completed": self._completed,
                    "total": self._total, "revision": self._revision,
                    "can_run": self._runner is not None,
                },
                "comparison": list(self._changes),
                "history": list(self._history),
            }

    def close(self) -> None:
        """Drop retained report references and reject late results."""
        self._cancel_event.set()
        with self._lock:
            self._closed = True
            self._runner = None
            self._findings.clear()
            self._alerts.clear()
            self._changes.clear()
            self._history.clear()
            self._completed = self._total = 0
            self._state = "idle"

    def start(self) -> bool:
        with self._lock:
            if self._closed or self._runner is None or self._state == "running":
                return False
            self._state = "running"
            self._completed = self._total = 0
            self._cancel_event = threading.Event()
            self._run_id = uuid.uuid4().hex
            self._duration_ms = 0
            try:
                threading.Thread(target=self._run, daemon=True).start()
            except RuntimeError:
                self._state = "error"
                return False
            return True

    def _progress(self, completed: int, total: int) -> None:
        with self._lock:
            if not self._closed:
                self._completed = completed
                self._total = total

    def _run(self) -> None:
        try:
            with self._lock:
                runner = self._runner
                if self._closed or runner is None:
                    return
            cancel = self._cancel_event
            findings, alerts = runner(self._progress, cancel)
            if cancel.is_set():
                return
            findings, alerts = self._protect(findings), self._protect(alerts)
            with self._lock:
                if self._closed or cancel.is_set():
                    return
                self._changes = compare_controls(self._findings, findings)
                self._findings, self._alerts = findings, alerts
                self._revision += 1
                self._remember()
                self._state = "idle"
        except Exception:
            # Keep the last completed report; never expose exception text in the UI.
            with self._lock:
                if not self._closed:
                    self._state = "error"
