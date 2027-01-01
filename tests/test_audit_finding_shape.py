"""Malformed findings must not prevent audit reporting or hide valid findings."""
import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from unittest.mock import patch
from mcp_shield.audit import AuditLog, print_report


class AuditFindingShapeTests(unittest.TestCase):
    def test_malformed_findings_remain_visible(self):
        ts = datetime.now(timezone.utc).isoformat()
        rows = [
            {"type": "tool_call", "timestamp": ts, "detections": [None, {"severity": [], "detector": {}}, {"severity": "high", "detector": "test"}]},
            {"type": "schema_scan", "timestamp": ts, "detections": True},
            {"type": "tool_call", "timestamp": ts, "detections": []},
        ]
        content = "\n".join(json.dumps(row) for row in rows)
        with patch("pathlib.Path.mkdir"), patch("pathlib.Path.glob", return_value=["fixture.jsonl"]), patch("builtins.open", return_value=io.StringIO(content)):
            report = AuditLog("fixture").report()
        self.assertEqual(report["total_calls"], 2)
        self.assertEqual(report["flagged_calls"], 1)
        self.assertEqual(report["severity_breakdown"]["unknown"], 2)
        self.assertEqual(report["severity_breakdown"]["high"], 1)
        self.assertEqual(report["by_detector"]["test"], 1)
        self.assertEqual(len(report["flagged_tools"]), 1)
        with redirect_stdout(io.StringIO()) as output:
            print_report(report)
        self.assertIn("unknown", output.getvalue())
        self.assertIn("Flagged tool definitions", output.getvalue())

    def test_falsy_malformed_findings_are_not_silently_ignored(self):
        ts = datetime.now(timezone.utc).isoformat()
        malformed = [False, 0, "", {}]
        rows = [
            {"type": "tool_call", "timestamp": ts, "detections": value}
            for value in malformed + [None, []]
        ]
        rows.append({"type": "tool_call", "timestamp": ts})
        rows.append({"type": "schema_scan", "timestamp": ts, "detections": {}})
        content = "\n".join(json.dumps(row) for row in rows)
        with patch("pathlib.Path.mkdir"), patch("pathlib.Path.glob", return_value=["fixture.jsonl"]), patch("builtins.open", return_value=io.StringIO(content)):
            report = AuditLog("fixture").report()
        self.assertEqual(report["total_calls"], 7)
        self.assertEqual(report["flagged_calls"], 4)
        self.assertEqual(report["severity_breakdown"]["unknown"], 4)
        self.assertEqual(report["by_detector"]["unknown"], 4)
        self.assertEqual(len(report["flagged_tools"]), 1)

    def test_missing_and_invalid_labels_are_unknown_not_low(self):
        ts = datetime.now(timezone.utc).isoformat()
        rows = [
            {"type": "tool_call", "timestamp": ts, "detections": [
                {}, {"severity": "", "detector": " "},
                {"severity": "unexpected", "detector": "custom"},
                {"severity": "low", "detector": "known"},
            ]},
        ]
        content = "\n".join(json.dumps(row) for row in rows)
        with patch("pathlib.Path.mkdir"), patch("pathlib.Path.glob", return_value=["fixture.jsonl"]), patch("builtins.open", return_value=io.StringIO(content)):
            report = AuditLog("fixture").report()
        self.assertEqual(report["flagged_calls"], 1)
        self.assertEqual(report["severity_breakdown"].get("unknown", 0), 3)
        self.assertEqual(report["severity_breakdown"]["low"], 1)
        self.assertNotIn("unexpected", report["severity_breakdown"])
        self.assertEqual(report["by_detector"], {"unknown": 2, "custom": 1, "known": 1})
