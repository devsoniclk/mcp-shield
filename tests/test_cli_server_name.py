"""wrap and scan say so when no tool rule in the policy matches the server."""

import json

import pytest
from click.testing import CliRunner

from mcp_shield.cli import cli


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr("mcp_shield.proxy.MCPProxy.run", lambda self: None)
    policy = tmp_path / "policy.yaml"
    policy.write_text(json.dumps({"servers": {"filesystem": {"tools": {"delete_file": {"block": True}}}}}))

    def invoke(command, *names):
        args = [command, "--policy", str(policy), "--log-dir", str(tmp_path / "logs")]
        args += [a for name in names for a in ("--server-name", name)]
        return CliRunner().invoke(cli, args + ["--", "true"])

    return invoke


@pytest.mark.parametrize("command", ["wrap", "scan"])
@pytest.mark.parametrize("names", [(), ("filesytem",)])
def test_warns_when_no_server_rule_matches(run, command, names):
    result = run(command, *names)
    assert result.exit_code == 0, result.output
    assert "no tool rule applies" in result.output
    assert "filesystem" in result.output


@pytest.mark.parametrize("command", ["wrap", "scan"])
def test_quiet_when_the_server_name_matches(run, command):
    result = run(command, "filesystem")
    assert result.exit_code == 0, result.output
    assert "warning" not in result.output


def test_quiet_without_server_rules(tmp_path, monkeypatch):
    monkeypatch.setattr("mcp_shield.proxy.MCPProxy.run", lambda self: None)
    result = CliRunner().invoke(cli, ["wrap", "--log-dir", str(tmp_path), "--", "true"])
    assert result.exit_code == 0, result.output
    assert "warning" not in result.output
