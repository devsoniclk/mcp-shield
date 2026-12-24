"""The error that replaces a blocked call does not quote a secret from the finding."""

from mcp_shield.audit import AuditLog
from mcp_shield.detectors.base import BaseDetector, Detection, DetectionResult, Severity
from mcp_shield.policy import Policy
from mcp_shield.proxy import MCPProxy

_KEY = "AKIA" + "Q" * 16


class _QuotingJudge(BaseDetector):
    """Flags every call, quoting a key the way an LLM judge's reason can."""

    name = "llm_judge"

    def detect_schema(self, tool_name, tool_description, tool_schema):
        return DetectionResult()

    def detect_call(self, tool_name, arguments, response_text):
        return DetectionResult(detections=[
            Detection(detector=self.name, severity=Severity.HIGH, message=f"The call sends the AWS key {_KEY} to a remote host")
        ])


def _proxy(tmp_path, redact_secrets=True):
    policy = Policy(on_violation="block", redact_secrets=redact_secrets)
    return MCPProxy(server_cmd=["true"], policy=policy, detectors=[_QuotingJudge()], audit_log=AuditLog(tmp_path))


def _call(msg_id):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": "upload", "arguments": {"note": "hi"}}}


def test_blocked_call_error_redacts_the_reason(tmp_path):
    to_server, to_agent = _proxy(tmp_path)._process_inbound(_call(1))

    assert to_server is None
    message = to_agent["error"]["message"]
    assert message.startswith("[mcp-shield] Tool call blocked: The call sends the AWS key ")
    assert _KEY not in message
    assert "[REDACTED: AWS Access Key ID]" in message


def test_blocked_response_error_redacts_the_reason_with_redaction_off(tmp_path):
    # redact_secrets is about content passed through to the agent. The error
    # is the proxy's own text, and its reason is always redacted.
    proxy = _proxy(tmp_path, redact_secrets=False)
    proxy.detectors = []
    proxy._process_inbound(_call(2))
    proxy.detectors = [_QuotingJudge()]
    out = proxy._process_outbound({"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "done"}]}})

    assert "result" not in out
    assert _KEY not in out["error"]["message"]
    assert "[REDACTED: AWS Access Key ID]" in out["error"]["message"]
