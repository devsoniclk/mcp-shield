"""Transparent MCP proxy — stdio-based, intercepts tool calls and responses.

Architecture:
  stdin (from agent) → proxy reads JSON-RPC → inspects → forwards to real MCP server
  real MCP server stdout → proxy reads JSON-RPC → inspects → forwards to agent stdout
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any

from .audit import AuditLog
from .detectors.base import BaseDetector, DetectionResult
from .detectors.injection import InjectionDetector
from .detectors.secrets import SecretDetector
from .policy import Policy
from .scanner import tool_text


def _detections_to_dicts(result: DetectionResult) -> list[dict[str, Any]]:
    return [
        {"detector": d.detector, "severity": d.severity.value, "message": d.message, "details": d.details}
        for d in result.detections
    ]


def _blocked_response(msg_id: Any, detections: list[dict[str, Any]]) -> dict[str, Any]:
    """JSON-RPC error that stands in for a blocked tool call."""
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": -32000,
            "message": f"[mcp-shield] Tool call blocked: {detections[0].get('message', 'policy violation')}",
        },
    }


class MCPProxy:
    """Transparent stdio MCP proxy that inspects messages."""

    def __init__(
        self,
        server_cmd: list[str],
        policy: Policy,
        detectors: list[BaseDetector] | None = None,
        audit_log: AuditLog | None = None,
        server_name: str = "",
    ):
        self.server_cmd = server_cmd
        self.policy = policy
        self.detectors = detectors or [InjectionDetector(), SecretDetector()]
        self.audit = audit_log or AuditLog()
        # Name of the wrapped server as it appears under `servers:` in the
        # policy. Per-tool rules only apply when it matches.
        self.server_name = server_name
        self._tool_defs: dict[str, dict] = {}  # cached tool definitions
        # Requests forwarded to the server, by JSON-RPC id, waiting for their
        # response. Set here rather than in run() so the message handlers work
        # without a subprocess.
        self._pending_calls: dict[Any, dict] = {}

    def _scan_tool_definitions(self, tools: list[dict]) -> None:
        """Scan and cache tool definitions, log findings."""
        for td in tools:
            name = td.get("name", "<unknown>")
            self._tool_defs[name] = td
            for det in self.detectors:
                # Scan the whole definition, as `mcp-shield inspect` does, not just
                # the top-level description.
                result = det.detect_schema(name, tool_text(td), td.get("inputSchema", {}))
                if result.has_findings:
                    self.audit.log_schema_scan(name, _detections_to_dicts(result))

    def _check_request(self, tool_name: str, arguments: dict) -> tuple[str, list[dict]]:
        """Check a tool call *before* it reaches the server.

        Policy blocks and secrets in the arguments have to be caught here: once
        the request is forwarded the tool has run and the arguments have left.
        Returns (action, detections).
        """
        if self.policy.is_tool_blocked(self.server_name, tool_name):
            return self.policy.on_violation, [
                {"detector": "policy", "severity": "critical", "message": f"Tool {tool_name} is blocked by policy"}
            ]

        detections: list[dict] = []
        for det in self.detectors:
            result = det.detect_call(tool_name, arguments, "")
            if result.has_findings:
                detections.extend(_detections_to_dicts(result))

        if detections:
            return self.policy.on_violation, detections
        return "allow", []

    def _check_call(self, tool_name: str, arguments: dict, response_text: str) -> tuple[str, list[dict]]:
        """Check a tool response against detectors. Returns (action, detections).

        The arguments were already checked by _check_request before the call was
        forwarded, so only the response is scanned here.
        """
        all_detections: list[dict] = []

        for det in self.detectors:
            result = det.detect_call(tool_name, {}, response_text)
            if result.has_findings:
                all_detections.extend(_detections_to_dicts(result))

        if all_detections:
            return self.policy.on_violation, all_detections
        return "allow", []

    def _redact_secrets(self, text: str) -> str:
        """Redact detected secrets from text."""
        if not self.policy.redact_secrets:
            return text
        import re
        text = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED-AWS-KEY]", text)
        text = re.sub(r"ghp_[A-Za-z0-9]{36}", "[REDACTED-GITHUB-TOKEN]", text)
        text = re.sub(r"sk-[A-Za-z0-9]{32,}", "[REDACTED-SECRET-KEY]", text)
        text = re.sub(r"(?i)password\s*[:=]\s*\S{8,}", "password=[REDACTED]", text)
        return text

    def _process_inbound(self, message: Any) -> tuple[Any, Any]:
        """Process a message from the agent on its way to the server.

        Returns (to_server, to_agent). A tool call that policy or the detectors
        block is not forwarded: to_server is None and to_agent is the error
        response that takes its place. Batches are checked element by element.
        """
        if isinstance(message, list):
            forward: list = []
            replies: list = []
            for item in message:
                to_server, to_agent = self._process_inbound(item)
                if to_server is not None:
                    forward.append(to_server)
                if to_agent is not None:
                    replies.append(to_agent)
            return (forward or None), (replies or None)

        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return message, None

        params = message.get("params") or {}
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        msg_id = message.get("id")

        action, detections = self._check_request(tool_name, arguments)

        if action == "block" and detections:
            self.audit.log_tool_call(
                server=self.server_name or "proxied",
                tool_name=tool_name,
                arguments=arguments,
                response_text="",
                detections=detections,
                action=action,
            )
            if msg_id is None:
                # A notification gets no response, but it is still not forwarded.
                return None, None
            return None, _blocked_response(msg_id, detections)

        if msg_id is not None:
            self._pending_calls[msg_id] = {
                "tool": tool_name,
                "arguments": arguments,
                "detections": detections,
            }
        return message, None

    def _process_outbound(self, message: Any) -> Any:
        """Process a message from the server (outbound to agent). Inspect responses."""
        if isinstance(message, list):
            return [self._process_outbound(item) for item in message]
        if not isinstance(message, dict):
            return message

        msg_id = message.get("id")
        # `is not None`: 0 is a valid JSON-RPC id, and a falsy check let its
        # response through unscanned.
        if msg_id is not None and msg_id in self._pending_calls:
            call_info = self._pending_calls.pop(msg_id)
            tool_name = call_info["tool"]
            arguments = call_info["arguments"]

            # Extract response text
            result = message.get("result")
            if not isinstance(result, dict):
                result = {}
            content = result.get("content", [])
            response_text = ""
            if isinstance(content, list):
                response_text = "\n".join(
                    c["text"] for c in content if isinstance(c, dict) and isinstance(c.get("text"), str)
                )
            elif isinstance(content, str):
                response_text = content

            # Check call, keeping what the request check found in the arguments
            action, detections = self._check_call(tool_name, arguments, response_text)
            detections = call_info.get("detections", []) + detections
            if detections and action == "allow":
                action = self.policy.on_violation

            # Log
            self.audit.log_tool_call(
                server=self.server_name or "proxied",
                tool_name=tool_name,
                arguments=arguments,
                response_text=response_text,
                detections=detections,
                action=action,
            )

            if action == "block" and detections:
                # Replace response with error
                message = _blocked_response(msg_id, detections)

            if action == "redact" or self.policy.redact_secrets:
                if isinstance(result, dict) and "content" in result:
                    for item in result.get("content", []):
                        if isinstance(item, dict) and isinstance(item.get("text"), str):
                            item["text"] = self._redact_secrets(item["text"])

        # Scan tool definitions if this is a tools/list response
        result = message.get("result", {})
        if isinstance(result, dict) and "tools" in result:
            self._scan_tool_definitions(result["tools"])

        return message

    def run(self) -> None:
        """Run the proxy: start the real MCP server as subprocess, forward messages."""
        # Both threads write to the agent: responses from the server, and the
        # error that replaces a blocked call.
        agent_lock = threading.Lock()

        def write_to_agent(payload: Any) -> None:
            with agent_lock:
                sys.stdout.buffer.write(json.dumps(payload).encode() + b"\n")
                sys.stdout.buffer.flush()

        proc = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # Inherit stderr. Nothing read a pipe here, so a server that logged
            # more than the pipe buffer blocked on its next write and hung.
            stderr=None,
        )

        def forward_to_server():
            """Read from agent stdin, process, forward to server stdin."""
            try:
                for line in sys.stdin.buffer:
                    try:
                        message = json.loads(line)
                        to_server, to_agent = self._process_inbound(message)
                        if to_agent is not None:
                            write_to_agent(to_agent)
                        if to_server is not None:
                            proc.stdin.write(json.dumps(to_server).encode() + b"\n")
                            proc.stdin.flush()
                    except json.JSONDecodeError:
                        proc.stdin.write(line)
                        proc.stdin.flush()
            except (BrokenPipeError, EOFError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

        def forward_to_agent():
            """Read from server stdout, process, forward to agent stdout."""
            try:
                for line in proc.stdout:
                    try:
                        message = json.loads(line)
                        message = self._process_outbound(message)
                        write_to_agent(message)
                    except json.JSONDecodeError:
                        with agent_lock:
                            sys.stdout.buffer.write(line)
                            sys.stdout.buffer.flush()
            except (BrokenPipeError, EOFError):
                pass

        to_server = threading.Thread(target=forward_to_server, daemon=True)
        to_agent = threading.Thread(target=forward_to_agent, daemon=True)
        to_server.start()
        to_agent.start()

        proc.wait()
        to_server.join(timeout=5)
        to_agent.join(timeout=5)
