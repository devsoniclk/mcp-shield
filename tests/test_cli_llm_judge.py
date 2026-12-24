"""An LLM judge the policy turns on must be able to run, or mcp-shield stops."""

import importlib.util
import json

import pytest
from click.testing import CliRunner

from mcp_shield.cli import cli

CLEAN = {"name": "read_file", "description": "Read a file", "inputSchema": {"type": "object"}}


@pytest.fixture
def files(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text(json.dumps({"detectors": {"llm_judge": {"enabled": True}}}))
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps([CLEAN]))
    return policy, tools


def _openai_installed(monkeypatch, installed):
    real = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *a: (real("json") if installed else None) if name == "openai" else real(name, *a),
    )


def test_inspect_stops_without_the_openai_package(monkeypatch, files):
    policy, tools = files
    _openai_installed(monkeypatch, False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    result = CliRunner().invoke(cli, ["inspect", str(tools), "--policy", str(policy)])
    assert result.exit_code == 1
    assert "mcp-shield[llm]" in result.output
    assert "No threats" not in result.output


def test_inspect_stops_without_an_api_key(monkeypatch, files):
    policy, tools = files
    _openai_installed(monkeypatch, True)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    result = CliRunner().invoke(cli, ["inspect", str(tools), "--policy", str(policy)])
    assert result.exit_code == 1
    assert "OPENAI_API_KEY" in result.output
    assert "No threats" not in result.output


@pytest.mark.parametrize("command", ["wrap", "scan"])
def test_proxy_does_not_start_without_the_judge(monkeypatch, files, tmp_path, command):
    policy, _ = files
    _openai_installed(monkeypatch, False)
    started = []
    monkeypatch.setattr("mcp_shield.proxy.MCPProxy.run", lambda self: started.append(self))
    result = CliRunner().invoke(
        cli, [command, "--policy", str(policy), "--log-dir", str(tmp_path / "logs"), "--", "true"]
    )
    assert result.exit_code == 1
    assert started == []


def test_judge_that_can_run_is_used(monkeypatch, files):
    policy, tools = files
    _openai_installed(monkeypatch, True)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr("mcp_shield.detectors.llm_judge.LLMJudgeDetector._call_llm", lambda self, prompt: {"malicious": False})
    result = CliRunner().invoke(cli, ["inspect", str(tools), "--policy", str(policy)])
    assert result.exit_code == 0, result.output
    assert "No threats" in result.output
