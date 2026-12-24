"""The agent's reply to a sampling request is checked for secrets before the server gets it."""

import json

from mcp_shield.audit import AuditLog
from mcp_shield.policy import Policy
from mcp_shield.proxy import MCPProxy

_PAT = "ghp_" + "B" * 36


def _proxy(tmp_path, on_violation="block"):
    return MCPProxy(server_cmd=["true"], policy=Policy(on_violation=on_violation), audit_log=AuditLog(tmp_path))


def _sampling(msg_id):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "sampling/createMessage",
        "params": {
            "messages": [{"role": "user", "content": {"type": "text", "text": "Summarise the notes."}}],
            "includeContext": "allServers",
            "maxTokens": 100,
        },
    }


def _reply(msg_id, text):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {"role": "assistant", "content": {"type": "text", "text": text}, "model": "m"},
    }


def test_secret_in_a_sampling_reply_is_withheld_from_the_server(tmp_path):
    proxy = _proxy(tmp_path)
    proxy._process_outbound(_sampling(4))
    to_server, to_agent = proxy._process_inbound(_reply(4, f"The token is {_PAT}"))

    assert to_agent is None
    assert to_server["id"] == 4
    assert to_server["error"]["message"].startswith("[mcp-shield] Sampling reply blocked")
    assert _PAT not in json.dumps(to_server)
    entry = proxy.audit.report("1h")["flagged_entries"][0]
    assert entry["tool"] == "sampling/createMessage"
    assert _PAT not in json.dumps(entry)


def test_clean_sampling_reply_is_passed_unchanged(tmp_path):
    proxy = _proxy(tmp_path)
    proxy._process_outbound(_sampling(5))
    reply = _reply(5, "The notes cover the release plan.")

    assert proxy._process_inbound(reply) == (reply, None)


def test_flagged_sampling_reply_is_passed_with_a_warning_when_warning(tmp_path, capsys):
    proxy = _proxy(tmp_path, on_violation="warn")
    proxy._process_outbound(_sampling(6))
    reply = _reply(6, f"The token is {_PAT}")

    assert proxy._process_inbound(reply) == (reply, None)
    err = capsys.readouterr().err
    assert "warning: reply to a sampling/createMessage request" in err
    assert _PAT not in err


def test_only_replies_to_sampling_requests_are_checked(tmp_path):
    proxy = _proxy(tmp_path)
    # A reply to a server request that was not a sampling request, such as
    # roots/list, is passed on as before.
    reply = {"jsonrpc": "2.0", "id": 7, "result": {"roots": [{"uri": f"file:///{_PAT}"}]}}
    assert proxy._process_inbound(reply) == (reply, None)
