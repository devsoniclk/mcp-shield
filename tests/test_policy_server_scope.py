import json
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp_shield.policy import load_policy
from mcp_shield.proxy import MCPProxy


def test_same_named_tool_keeps_policy_scoped_to_its_server():
    """A safety rule for one MCP server must not leak across other servers."""
    config = {
        "servers": {
            "read_only": {"tools": {"update_record": {"allow": False}}},
            "editor": {"tools": {"update_record": {"allow": True}}},
        }
    }
    with TemporaryDirectory() as directory:
        path = Path(directory) / "policy.yaml"
        path.write_text(json.dumps(config), encoding="utf-8")
        policy = load_policy(path)

        readonly = MCPProxy(server_cmd=["true"], policy=policy, detectors=[], server_name="read_only")
        editor = MCPProxy(server_cmd=["true"], policy=policy, detectors=[], server_name="editor")

        action, findings = readonly._check_request("update_record", {})
        assert action == "block"
        assert findings[0]["detector"] == "policy"
        action, findings = editor._check_request("update_record", {})
        assert action == "allow"
        assert findings == []
