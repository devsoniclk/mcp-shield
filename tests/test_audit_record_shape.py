"""Audit reporting survives malformed JSONL records."""

import json
import tempfile
import unittest
from pathlib import Path

from mcp_shield.audit import AuditLog


class AuditRecordShapeTests(unittest.TestCase):
    def test_non_object_json_does_not_hide_following_records(self):
        with tempfile.TemporaryDirectory() as directory:
            audit = AuditLog(directory)
            audit.log_tool_call("server", "first", {}, "ok")
            path = next(Path(directory).glob("audit-*.jsonl"))
            with path.open("a", encoding="utf-8") as stream:
                for record in (None, [], True, 42, "text"):
                    stream.write(json.dumps(record) + "\n")
            audit.log_tool_call(
                "server", "second", {}, "blocked",
                detections=[{"severity": "high", "detector": "test"}],
                action="block",
            )
            report = audit.report("24h")
            self.assertEqual(report["total_calls"], 2)
            self.assertEqual(report["flagged_calls"], 1)
            self.assertEqual(report["severity_breakdown"]["high"], 1)
            self.assertEqual(report["flagged_entries"][0]["tool"], "second")
