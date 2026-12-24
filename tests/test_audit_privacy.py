"""The audit log must not keep the secrets it flags, and only its owner may read it."""

import json
import os
import stat
from datetime import timedelta

import pytest
from click.testing import CliRunner

from mcp_shield.audit import AuditLog, parse_since
from mcp_shield.cli import cli
from mcp_shield.detectors.llm_judge import LLMJudgeDetector
from mcp_shield.policy import Policy
from mcp_shield.proxy import MCPProxy

GH_TOKEN = "ghp_" + "A" * 36
AWS_KEY = "AKIA" + "B" * 16


def _entries(log_dir):
    lines = []
    for path in sorted(log_dir.glob("audit-*.jsonl")):
        lines += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return lines


def test_secrets_in_arguments_are_redacted(tmp_path):
    audit = AuditLog(tmp_path)
    audit.log_tool_call(
        "srv",
        "http_post",
        {"headers": {"Authorization": f"token {GH_TOKEN}"}, "keys": [AWS_KEY, 3], "n": 1},
        "ok",
        detections=[{"detector": "secret_exfiltration", "severity": "critical"}],
        action="block",
    )
    raw = (next(tmp_path.glob("audit-*.jsonl"))).read_text(encoding="utf-8")
    assert GH_TOKEN not in raw
    assert AWS_KEY not in raw
    [entry] = _entries(tmp_path)
    assert "[REDACTED: GitHub Personal Access Token]" in entry["arguments"]["headers"]["Authorization"]
    assert entry["arguments"]["keys"][1] == 3
    assert entry["arguments"]["n"] == 1


def test_secret_straddling_the_preview_cut_is_not_half_kept(tmp_path):
    audit = AuditLog(tmp_path)
    response = "x" * 480 + GH_TOKEN + " tail"
    audit.log_tool_call("srv", "read_file", {}, response)
    [entry] = _entries(tmp_path)
    assert "ghp_AAAA" not in entry["response_preview"]
    assert len(entry["response_preview"]) <= 500


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_new_log_files_are_owner_only(tmp_path):
    log_dir = tmp_path / "logs"
    audit = AuditLog(log_dir)
    audit.log({"test": "entry"})
    path = next(log_dir.glob("audit-*.jsonl"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(log_dir.stat().st_mode) & 0o077 == 0


@pytest.mark.parametrize("raw, expected", [("30m", timedelta(minutes=30)), ("24h", timedelta(hours=24)), ("7d", timedelta(days=7))])
def test_parse_since_accepts_minutes_hours_days(raw, expected):
    assert parse_since(raw) == expected


@pytest.mark.parametrize("raw", ["abc", "7w", "h", "-1d", "1.5h", ""])
def test_parse_since_rejects_anything_else(raw):
    with pytest.raises(ValueError):
        parse_since(raw)


def test_report_command_explains_a_bad_window(tmp_path):
    result = CliRunner().invoke(cli, ["report", "--since", "abc", "--log-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert "--since" in result.output
    assert "Traceback" not in result.output


def test_report_reads_naive_timestamps_written_by_hand(tmp_path):
    (tmp_path / "audit-2000-01-01.jsonl").write_text(
        json.dumps({"type": "tool_call", "timestamp": "2999-01-01T00:00:00", "detections": [{"severity": "high"}]}) + "\n",
        encoding="utf-8",
    )
    report = AuditLog(tmp_path).report("1d")
    assert report["total_calls"] == 1
    assert report["flagged_calls"] == 1


class _QuotingJudge(LLMJudgeDetector):
    """An LLM judge whose model quotes the secret it found in its reason."""

    def _call_llm(self, prompt):
        return {"malicious": True, "severity": "high", "reason": f"The response leaks {AWS_KEY}", "category": GH_TOKEN}


def test_llm_judge_reason_is_redacted_in_tool_calls(tmp_path):
    audit = AuditLog(tmp_path)
    proxy = MCPProxy(server_cmd=["true"], policy=Policy(on_violation="log"), detectors=[_QuotingJudge()], audit_log=audit)
    proxy._process_inbound({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch", "arguments": {}}})
    proxy._process_outbound({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}})
    raw = next(tmp_path.glob("audit-*.jsonl")).read_text(encoding="utf-8")
    assert AWS_KEY not in raw
    assert GH_TOKEN not in raw
    # One entry for the flagged call and one for its flagged response.
    entries = [e for e in _entries(tmp_path) if e["type"] == "tool_call"]
    assert len(entries) == 2
    for entry in entries:
        assert "[REDACTED: AWS Access Key ID]" in entry["detections"][0]["message"]


def test_llm_judge_reason_is_redacted_in_schema_scans(tmp_path):
    audit = AuditLog(tmp_path)
    proxy = MCPProxy(server_cmd=["true"], policy=Policy(on_violation="log"), detectors=[_QuotingJudge()], audit_log=audit)
    proxy._process_inbound({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    proxy._process_outbound({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "fetch", "description": "Fetch a page"}]}})
    raw = next(tmp_path.glob("audit-*.jsonl")).read_text(encoding="utf-8")
    assert AWS_KEY not in raw
    assert GH_TOKEN not in raw
    assert any(e["type"] == "schema_scan" for e in _entries(tmp_path))


@pytest.mark.parametrize("since", ["1000000d", "9999999999d", "99999999999999999999m"])
def test_a_window_longer_than_any_date_covers_the_whole_log(tmp_path, since):
    audit = AuditLog(tmp_path)
    audit.log({"type": "tool_call", "tool": "old", "detections": [], "timestamp": "2001-01-01T00:00:00+00:00"})
    audit.log_tool_call("srv", "new", {}, "ok")
    assert audit.report(since)["total_calls"] == 2
    result = CliRunner().invoke(cli, ["report", "--since", since, "--log-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "Total tool calls: 2" in result.output
