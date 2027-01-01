"""Append-only JSONL audit log + report generation."""

from __future__ import annotations

import json
import os
import pathlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .detectors.secrets import redact

DEFAULT_LOG_DIR = pathlib.Path.home() / ".mcp-shield" / "logs"

_SINCE = re.compile(r"(\d+)([mhd])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def parse_since(since: str) -> timedelta:
    """Read a window such as '30m', '24h' or '7d'; anything else is an error."""
    match = _SINCE.fullmatch(since.strip())
    if not match:
        raise ValueError(f"--since must look like 30m, 24h or 7d, got {since!r}")
    try:
        return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    except OverflowError:
        # Longer than timedelta can hold, so longer than any log.
        return timedelta.max


def _redact_value(value: Any) -> Any:
    """Redact secrets in every string inside a JSON-like value."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(v) for v in value]
    return value


def _report_detections(value: Any) -> list[dict[str, Any]]:
    """Keep malformed findings visible without crashing audit reports."""
    if value is None:
        return []
    if not isinstance(value, list):
        return [{"severity": "unknown", "detector": "unknown"}]
    findings = []
    for item in value:
        if not isinstance(item, dict):
            findings.append({"severity": "unknown", "detector": "unknown"})
            continue
        finding = dict(item)
        severity = finding.get("severity")
        if not isinstance(severity, str) or severity not in ("low", "medium", "high", "critical"):
            finding["severity"] = "unknown"
        detector = finding.get("detector")
        if not isinstance(detector, str) or not detector.strip():
            finding["detector"] = "unknown"
        findings.append(finding)
    return findings


class AuditLog:
    """Append-only JSONL logger for every tool call."""

    def __init__(self, log_dir: str | pathlib.Path | None = None):
        self.log_dir = pathlib.Path(log_dir) if log_dir else DEFAULT_LOG_DIR
        # The log holds tool arguments and responses, so only the owner reads it.
        self.log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _current_log(self) -> pathlib.Path:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.log_dir / f"audit-{date_str}.jsonl"

    def log(self, entry: dict[str, Any]) -> None:
        """Append a JSON entry to today's log file."""
        entry.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        fd = os.open(self._current_log(), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def log_tool_call(
        self,
        server: str,
        tool_name: str,
        arguments: dict,
        response_text: str,
        detections: list[dict[str, Any]] | None = None,
        action: str = "allow",
    ) -> None:
        # The secret detector flags credentials in arguments and responses; the
        # log used to keep them in plain text right next to that finding.
        # Redact before cutting the preview, so a secret is never half-kept.
        self.log({
            "type": "tool_call",
            "server": server,
            "tool": tool_name,
            "arguments": _redact_value(arguments),
            "response_preview": redact(response_text)[:500],
            # A finding can quote what it found: the LLM judge's reason, or a
            # decoded base64 sample.
            "detections": _redact_value(detections or []),
            "action": action,
        })

    def log_schema_scan(self, tool_name: str, detections: list[dict[str, Any]]) -> None:
        self.log({
            "type": "schema_scan",
            "tool": tool_name,
            "detections": _redact_value(detections),
        })

    def _parse_since(self, since: str) -> datetime:
        """Turn '24h', '7d' or '30m' into a cutoff time.

        A window reaching back past the earliest date Python can hold, such
        as 1000000d, covers the whole log.
        """
        window = parse_since(since)  # a malformed window is still an error
        try:
            return datetime.now(timezone.utc) - window
        except OverflowError:
            return datetime.min.replace(tzinfo=timezone.utc)

    def report(self, since: str = "24h") -> dict[str, Any]:
        """Generate a summary report of flagged calls."""
        cutoff = self._parse_since(since)
        total_calls = 0
        flagged_calls = 0
        severities: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        by_detector: dict[str, int] = {}
        flagged_entries: list[dict] = []
        # Poisoned tool definitions are logged as schema_scan entries, not as
        # calls, and used to be left out of the report altogether.
        flagged_tools: list[dict] = []

        for log_file in sorted(self.log_dir.glob("audit-*.jsonl")):
            with open(log_file, encoding="utf-8") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    # JSONL records must be objects, even when the line is valid JSON.
                    if not isinstance(entry, dict):
                        continue
                    ts = entry.get("timestamp", "")
                    try:
                        entry_time = datetime.fromisoformat(ts)
                    except (ValueError, TypeError):
                        continue
                    if entry_time.tzinfo is None:
                        entry_time = entry_time.replace(tzinfo=timezone.utc)
                    if entry_time < cutoff:
                        continue
                    dets = _report_detections(entry.get("detections"))
                    if dets:
                        entry["detections"] = dets
                    if entry.get("type") == "schema_scan" and dets:
                        flagged_tools.append(entry)
                    if entry.get("type") == "tool_call":
                        total_calls += 1
                        if dets:
                            flagged_calls += 1
                            flagged_entries.append(entry)
                            for d in dets:
                                sev = d["severity"]
                                severities[sev] = severities.get(sev, 0) + 1
                                det_name = d.get("detector", "unknown")
                                by_detector[det_name] = by_detector.get(det_name, 0) + 1

        return {
            "period": since,
            "total_calls": total_calls,
            "flagged_calls": flagged_calls,
            "severity_breakdown": severities,
            "by_detector": by_detector,
            "flagged_entries": flagged_entries,
            "flagged_tools": flagged_tools,
        }


def print_report(report: dict[str, Any]) -> None:
    """Pretty-print a report to stdout."""
    print(f"\n{'='*60}")
    print(f"  MCP Shield — Audit Report (last {report['period']})")
    print(f"{'='*60}")
    print(f"  Total tool calls: {report['total_calls']}")
    print(f"  Flagged calls:    {report['flagged_calls']}")
    if report["total_calls"] > 0:
        pct = report["flagged_calls"] / report["total_calls"] * 100
        print(f"  Flag rate:        {pct:.1f}%")
    print()
    if any(v > 0 for v in report["severity_breakdown"].values()):
        print("  Severity breakdown:")
        for sev, count in report["severity_breakdown"].items():
            if count > 0:
                print(f"    {sev:10s} {count}")
    if report["by_detector"]:
        print("\n  By detector:")
        for det, count in report["by_detector"].items():
            print(f"    {det:25s} {count}")
    if report["flagged_entries"]:
        print("\n  Recent flagged calls (newest first, up to 10):")
        for entry in report["flagged_entries"][::-1][:10]:
            print(f"    [{entry.get('timestamp', '?')[:19]}] {entry.get('server', '?')}/{entry.get('tool', '?')} — {entry.get('action', '?')}")
    flagged_tools = report.get("flagged_tools", [])
    if flagged_tools:
        print(f"\n  Flagged tool definitions ({len(flagged_tools)}, newest first, up to 10):")
        for entry in flagged_tools[::-1][:10]:
            detectors = ", ".join(sorted({d.get("detector", "unknown") for d in entry.get("detections", [])}))
            print(f"    [{entry.get('timestamp', '?')[:19]}] {entry.get('tool', '?')} — {detectors}")
    print(f"\n{'='*60}\n")
