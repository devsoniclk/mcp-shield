"""A mistake in the policy file must stop the proxy, never weaken it."""

import json

import pytest
from click.testing import CliRunner

from mcp_shield.cli import cli
from mcp_shield.policy import PolicyError, load_policy
from mcp_shield.proxy import MCPProxy


def _write(tmp_path, body):
    path = tmp_path / "policy.yaml"
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


def _tools(tools):
    return {"servers": {"fs": {"tools": tools}}}


def test_allow_false_blocks_the_tool(tmp_path):
    p = load_policy(_write(tmp_path, _tools({"rm": {"allow": False}})))
    assert p.is_tool_blocked("fs", "rm") is True


def test_allow_false_is_refused_before_the_server(tmp_path):
    p = load_policy(_write(tmp_path, _tools({"rm": {"allow": False}})))
    proxy = MCPProxy(server_cmd=["true"], policy=p, detectors=[], server_name="fs")
    action, detections = proxy._check_request("rm", {})
    assert action == "block"
    assert detections[0]["detector"] == "policy"


def test_allow_true_still_allows(tmp_path):
    p = load_policy(_write(tmp_path, _tools({"read": {"allow": True}})))
    assert p.is_tool_blocked("fs", "read") is False


@pytest.mark.parametrize("value", ["Block", " WARN ", "log", "redact"])
def test_on_violation_is_normalised(tmp_path, value):
    p = load_policy(_write(tmp_path, {"defaults": {"on_violation": value}}))
    assert p.on_violation == value.strip().lower()


@pytest.mark.parametrize("value", ["blok", "deny", "", 1, None, ["block"]])
def test_unknown_on_violation_raises(tmp_path, value):
    with pytest.raises(PolicyError, match="on_violation"):
        load_policy(_write(tmp_path, {"defaults": {"on_violation": value}}))


def test_tool_with_no_rules_is_a_no_op(tmp_path):
    p = load_policy(_write(tmp_path, "servers:\n  fs:\n    tools:\n      read_file:\n"))
    assert p.is_tool_blocked("fs", "read_file") is False


def test_tool_rule_that_is_not_a_mapping_raises(tmp_path):
    with pytest.raises(PolicyError, match="servers.fs.tools.rm must be a mapping"):
        load_policy(_write(tmp_path, _tools({"rm": "block"})))


def test_misspelled_tool_key_raises(tmp_path):
    with pytest.raises(PolicyError, match="blcok"):
        load_policy(_write(tmp_path, _tools({"rm": {"blcok": True}})))


@pytest.mark.parametrize(
    "body, key",
    [
        ({"server": {"fs": {"tools": {"rm": {"block": True}}}}}, "server"),
        ({"servers": {"fs": {"tool": {"rm": {"block": True}}}}}, "tool"),
        ({"defaults": {"on_violaton": "log"}}, "on_violaton"),
        ({"detectors": {"llm_judge": {"enable": True}}}, "enable"),
    ],
)
def test_misspelled_section_key_raises(tmp_path, body, key):
    # Each of these used to load as a policy without the rule.
    with pytest.raises(PolicyError, match=f"unknown keys: {key} "):
        load_policy(_write(tmp_path, body))


def test_misspelled_tools_key_is_refused_by_the_cli(tmp_path):
    path = _write(tmp_path, {"servers": {"fs": {"tool": {"rm": {"block": True}}}}})
    result = CliRunner().invoke(cli, ["wrap", "--policy", str(path), "--server-name", "fs", "--", "true"])

    assert result.exit_code != 0
    assert "servers.fs has unknown keys: tool" in result.output


def test_string_flag_raises(tmp_path):
    # "false" in quotes is a string, and bool("false") is True.
    with pytest.raises(PolicyError, match="redact_secrets"):
        load_policy(_write(tmp_path, {"defaults": {"redact_secrets": "false"}}))
    with pytest.raises(PolicyError, match="block"):
        load_policy(_write(tmp_path, _tools({"rm": {"block": "yes please"}})))


def test_policy_that_is_not_a_mapping_raises(tmp_path):
    with pytest.raises(PolicyError, match="must be a mapping"):
        load_policy(_write(tmp_path, "- block\n- warn\n"))


def test_invalid_yaml_raises(tmp_path):
    with pytest.raises(PolicyError, match="not valid YAML"):
        load_policy(_write(tmp_path, "defaults: [unclosed\n"))


def test_empty_file_uses_defaults(tmp_path):
    p = load_policy(_write(tmp_path, ""))
    assert p.on_violation == "block"
    assert p.redact_secrets is True


def test_directory_is_not_a_policy(tmp_path):
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path)


def test_cli_reports_a_missing_policy_cleanly(tmp_path):
    result = CliRunner().invoke(cli, ["wrap", "--policy", str(tmp_path / "nope.yaml"), "--", "true"])
    assert result.exit_code != 0
    assert "Policy file not found" in result.output
    assert "Traceback" not in result.output


def test_shipped_default_policy_loads():
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    p = load_policy(root / "policies" / "default.yaml")
    assert p.is_tool_blocked("filesystem", "delete_file") is True
    assert p.is_tool_blocked("filesystem", "read_file") is False


@pytest.mark.parametrize("model", [123, None, "", "   ", ["gpt-4o-mini"], {"name": "gpt-4o-mini"}])
def test_llm_judge_model_must_be_a_name(tmp_path, model):
    path = _write(tmp_path, {"detectors": {"llm_judge": {"enabled": True, "model": model}}})
    with pytest.raises(PolicyError, match="detectors.llm_judge.model"):
        load_policy(path)


def test_llm_judge_model_name_is_kept(tmp_path):
    path = _write(tmp_path, {"detectors": {"llm_judge": {"enabled": True, "model": "gpt-4o"}}})
    assert load_policy(path).detectors["llm_judge"].model == "gpt-4o"


@pytest.mark.parametrize(
    "body, where",
    [
        ("servers:\n  123:\n    tools: {}\n", "server name"),
        ("servers:\n  on:\n    tools: {}\n", "server name"),
        ("servers:\n  '':\n    tools: {}\n", "server name"),
        ("servers:\n  fs:\n    tools:\n      false: {block: true}\n", "tool name"),
        ("servers:\n  fs:\n    tools:\n      ' ': {block: true}\n", "tool name"),
    ],
)
def test_non_string_or_empty_policy_names_raise(tmp_path, body, where):
    with pytest.raises(PolicyError, match=where):
        load_policy(_write(tmp_path, body))


def test_quoted_numeric_policy_names_remain_exact(tmp_path):
    p = load_policy(_write(tmp_path, "servers:\n  '123':\n    tools:\n      '456': {block: true}\n"))
    assert p.is_tool_blocked("123", "456")


@pytest.mark.parametrize(
    "body",
    [
        "defaults:\n  on_violation: block\n  on_violation: log\n",
        "servers:\n  fs: {tools: {rm: {block: true}}}\n  fs: {}\n",
        "servers:\n  fs:\n    tools:\n      rm: {block: true}\n      rm: {allow: true}\n",
        "servers:\n  fs:\n    tools:\n      rm: {block: true, block: false}\n",
        "detectors:\n  prompt_injection: true\n  prompt_injection: false\n",
    ],
)
def test_duplicate_yaml_keys_are_rejected(tmp_path, body):
    with pytest.raises(PolicyError, match="duplicate key"):
        load_policy(_write(tmp_path, body))


def test_yaml_merge_and_explicit_override_still_work(tmp_path):
    p = load_policy(_write(tmp_path, """
servers:
  fs:
    tools:
      rm: &blocked {block: true, allow: false}
      read:
        <<: *blocked
        block: false
        allow: true
"""))
    assert p.is_tool_blocked("fs", "rm")
    assert not p.is_tool_blocked("fs", "read")
