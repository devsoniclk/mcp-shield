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
from .detectors.secrets import SecretDetector, redact
from .policy import Policy
from .scanner import tool_text


def _detections_to_dicts(result: DetectionResult) -> list[dict[str, Any]]:
    return [
        {"detector": d.detector, "severity": d.severity.value, "message": d.message, "details": d.details}
        for d in result.detections
    ]


# Requests whose result the agent reads like a tool response, other than
# tools/call, with the words used when one is blocked.
_READ_METHODS = {"resources/read": "Resource read", "prompts/get": "Prompt"}


def _blocked_response(msg_id: Any, detections: list[dict[str, Any]], what: str = "Tool call") -> dict[str, Any]:
    """JSON-RPC error that stands in for a blocked tool call or read.

    The reason is redacted: a finding can quote what it found, such as the
    LLM judge's reason naming a key from the arguments, and the error goes
    to the agent, whose model was not meant to see the secret.
    """
    reason = redact(str(detections[0].get("message", "policy violation")))
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": -32000,
            "message": f"[mcp-shield] {what} blocked: {reason}",
        },
    }


def _string_leaves(value: Any) -> list[str]:
    """Every string value inside a JSON value, depth first."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _string_leaves(v)]
    if isinstance(value, list):
        return [s for v in value for s in _string_leaves(v)]
    return []


def _map_strings(value: Any, fn) -> Any:
    """Apply fn to every string value inside a JSON value, returning the new value."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {k: _map_strings(v, fn) for k, v in value.items()}
    if isinstance(value, list):
        return [_map_strings(v, fn) for v in value]
    return value


def _response_text(message: dict) -> str:
    """The text of a tool response that reaches the agent and so must be scanned.

    That is the text content items, the text of embedded resources, the
    name, title and description of resource links, every string in
    structuredContent, and the message and data of an error.
    """
    parts: list[str] = []
    result = message.get("result")
    if isinstance(result, dict):
        content = result.get("content", [])
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            def collect(text: str) -> str:
                parts.append(text)
                return text

            for item in content:
                _map_content_item(item, collect)
        if "structuredContent" in result:
            parts.extend(_string_leaves(result["structuredContent"]))
    error = message.get("error")
    if isinstance(error, dict):
        if isinstance(error.get("message"), str):
            parts.append(error["message"])
        if "data" in error:
            parts.extend(_string_leaves(error["data"]))
    return "\n".join(parts)


# Fields of a resource_link content item that a client shows the model.
_RESOURCE_LINK_TEXT = ("name", "title", "description")


def _map_content_item(item: Any, fn) -> Any:
    """Apply fn to the text of one content item and of its embedded resource.

    For a resource_link item that is its name, title and description, which
    reach the model like text content.
    """
    if not isinstance(item, dict):
        return item
    item = dict(item)
    if isinstance(item.get("text"), str):
        item["text"] = fn(item["text"])
    if item.get("type") == "resource_link":
        for key in _RESOURCE_LINK_TEXT:
            if isinstance(item.get(key), str):
                item[key] = fn(item[key])
    if isinstance(item.get("resource"), dict):
        resource = dict(item["resource"])
        if isinstance(resource.get("text"), str):
            resource["text"] = fn(resource["text"])
        item["resource"] = resource
    if item.get("type") == "tool_result":
        # A tool result in a sampling message holds content blocks of its own.
        if isinstance(item.get("content"), list):
            item["content"] = [_map_content_item(c, fn) for c in item["content"]]
        if "structuredContent" in item:
            item["structuredContent"] = _map_strings(item["structuredContent"], fn)
    return item


def _map_read_result(message: dict, fn) -> dict:
    """Apply fn to the text a resources/read or prompts/get result gives the agent.

    That is the text of every resource in `contents`, and a prompt's
    description and the text of each of its messages. Returns the new message.
    """
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    result = dict(result)
    if isinstance(result.get("contents"), list):
        result["contents"] = [_map_content_item(c, fn) for c in result["contents"]]
    if isinstance(result.get("description"), str):
        result["description"] = fn(result["description"])
    if isinstance(result.get("messages"), list):
        messages = []
        for m in result["messages"]:
            if isinstance(m, dict) and "content" in m:
                m = dict(m)
                content = m["content"]
                if isinstance(content, list):
                    m["content"] = [_map_content_item(c, fn) for c in content]
                else:
                    m["content"] = _map_content_item(content, fn)
            messages.append(m)
        result["messages"] = messages
    return dict(message, result=result)


def _read_text(message: dict) -> str:
    """The text of a resources/read or prompts/get response, for scanning."""
    parts: list[str] = []

    def collect(text: str) -> str:
        parts.append(text)
        return text

    _map_read_result(message, collect)
    # The error parts are read the same way as for a tool response.
    error_text = _response_text({"error": message.get("error")})
    if error_text:
        parts.append(error_text)
    return "\n".join(parts)


def _invalid_request(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    """JSON-RPC error for a request the proxy refuses to forward unread."""
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": f"[mcp-shield] {message}"}}


def _valid_id(msg_id: Any) -> bool:
    """A JSON-RPC id is a string, a number or null."""
    return msg_id is None or (isinstance(msg_id, (str, int, float)) and not isinstance(msg_id, bool))


_PARSE_ERROR = {
    "jsonrpc": "2.0",
    "id": None,
    "error": {
        "code": -32700,
        "message": "[mcp-shield] Parse error: the message was not valid JSON and was not forwarded",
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
        # None means the built-in pair; an empty list (every detector turned
        # off in the policy) must stay empty.
        self.detectors = [InjectionDetector(), SecretDetector()] if detectors is None else list(detectors)
        self.audit = audit_log or AuditLog()
        # Name of the wrapped server as it appears under `servers:` in the
        # policy. Per-tool rules only apply when it matches.
        self.server_name = server_name
        self._tool_defs: dict[str, dict] = {}  # cached tool definitions
        # Requests forwarded to the server, by JSON-RPC id, waiting for their
        # response. Set here rather than in run() so the message handlers work
        # without a subprocess.
        self._pending_calls: dict[Any, dict] = {}
        # Tools whose definition was flagged while blocking. They are left out
        # of tools/list and calls to them are refused.
        self._withheld_tools: set[str] = set()
        # Ids of every request forwarded to the server that has not been
        # answered yet. A response to any other id answers nothing the agent
        # is waiting for, and is dropped.
        self._open_requests: set[Any] = set()
        # Errors the proxy sends to the server itself, in place of a server
        # request it did not pass to the agent. run() writes them out.
        self._server_replies: list[dict] = []
        # Ids of initialize requests waiting for their answer, whose
        # instructions are scanned like a tool description.
        self._initialize_ids: set[Any] = set()
        # Ids of sampling requests from the server passed to the agent. The
        # agent's reply goes back to the server, so it is checked for secrets
        # like the arguments of a tool call.
        self._sampling_ids: set[Any] = set()

    def _forward(self, message: dict) -> tuple[dict, None]:
        """Pass a message from the agent on to the server, noting its id."""
        msg_id = message.get("id")
        if "method" in message and msg_id is not None and _valid_id(msg_id):
            self._open_requests.add(msg_id)
            if message["method"] == "initialize":
                self._initialize_ids.add(msg_id)
        return message, None

    def _forget_request(self, params: Any) -> None:
        """Stop waiting for the answer to a request the agent cancelled.

        The server need not answer a cancelled request, so its entries used
        to stay for the rest of the session. A late answer is now dropped,
        which is what the agent does with it too.
        """
        request_id = params.get("requestId") if isinstance(params, dict) else None
        if request_id is None or not _valid_id(request_id):
            return
        self._open_requests.discard(request_id)
        self._pending_calls.pop(request_id, None)
        self._initialize_ids.discard(request_id)

    def _warn(self, subject: str, detections: list[dict]) -> None:
        """With on_violation: warn, say on stderr what was flagged.

        The message is still passed on, as in log mode, but the person running
        the agent sees the warning where the client shows server output.
        """
        if self.policy.on_violation != "warn" or not detections:
            return
        found = "; ".join(dict.fromkeys(str(d.get("message", "policy violation")) for d in detections))
        print(redact(f"[mcp-shield] warning: {subject}: {found}"), file=sys.stderr)

    def _check_instructions(self, message: dict) -> dict:
        """Scan the instructions in an initialize result.

        Clients add the server's instructions to the model's context, often
        to its system prompt, so they are scanned like a tool description.
        When blocking, flagged instructions are left out of the result.
        """
        result = message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("instructions"), str):
            return message
        found = False
        for det in self.detectors:
            res = det.detect_schema("<server instructions>", result["instructions"], {})
            if res.has_findings:
                found = True
                self.audit.log_schema_scan("<server instructions>", _detections_to_dicts(res))
                self._warn("server instructions", _detections_to_dicts(res))
        if not found or self.policy.on_violation != "block":
            return message
        print("[mcp-shield] withheld the server's instructions: they were flagged", file=sys.stderr)
        result = {k: v for k, v in result.items() if k != "instructions"}
        return dict(message, result=result)

    def _scan_tool_definitions(self, tools: Any) -> list[dict]:
        """Scan and cache tool definitions, log findings.

        Returns the definitions that were flagged.
        """
        flagged: list[dict] = []
        if not isinstance(tools, list):
            return flagged
        for td in tools:
            if not isinstance(td, dict):
                continue
            name = td.get("name")
            if not isinstance(name, str):
                name = "<unknown>"
            self._tool_defs[name] = td
            found = False
            for det in self.detectors:
                # Scan the whole definition, as `mcp-shield inspect` does, not just
                # the top-level description.
                result = det.detect_schema(name, tool_text(td), td.get("inputSchema", {}))
                if result.has_findings:
                    found = True
                    self.audit.log_schema_scan(name, _detections_to_dicts(result))
                    self._warn(f"definition of tool {name!r}", _detections_to_dicts(result))
            if found:
                flagged.append(td)
            else:
                # A later list (after list_changed) may show the tool clean.
                self._withheld_tools.discard(name)
        return flagged

    def _withhold_tool_definitions(self, message: dict, result: dict) -> dict:
        """Scan a tools/list result; when blocking, drop flagged definitions.

        A poisoned description works as soon as the model reads it, so in
        block mode it must not reach the agent at all, and a call to the tool
        by name is refused.
        """
        flagged = self._scan_tool_definitions(result["tools"])
        if not flagged or self.policy.on_violation != "block":
            return message
        for td in flagged:
            name = td.get("name")
            if isinstance(name, str):
                self._withheld_tools.add(name)
            print(f"[mcp-shield] withheld tool definition {name!r}: it was flagged", file=sys.stderr)
        result = dict(result, tools=[td for td in result["tools"] if not any(td is f for f in flagged)])
        return dict(message, result=result)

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
        if tool_name in self._withheld_tools:
            return self.policy.on_violation, [
                {
                    "detector": "policy",
                    "severity": "critical",
                    "message": f"Tool {tool_name} was withheld because its definition was flagged",
                }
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
        # Same patterns the detector flags, so nothing it reports is left in
        # place. This used to cover four of them.
        return redact(text)

    def _redact_response(self, message: dict) -> dict:
        """Redact secrets everywhere _response_text reads, keeping the shape."""
        message = dict(message)
        result = message.get("result")
        if isinstance(result, dict):
            result = dict(result)
            if isinstance(result.get("content"), str):
                result["content"] = self._redact_secrets(result["content"])
            elif isinstance(result.get("content"), list):
                result["content"] = [_map_content_item(item, self._redact_secrets) for item in result["content"]]
            if "structuredContent" in result:
                result["structuredContent"] = _map_strings(result["structuredContent"], self._redact_secrets)
            message["result"] = result
        error = message.get("error")
        if isinstance(error, dict):
            error = dict(error)
            if isinstance(error.get("message"), str):
                error["message"] = self._redact_secrets(error["message"])
            if "data" in error:
                error["data"] = _map_strings(error["data"], self._redact_secrets)
            message["error"] = error
        return message

    def _handle_inbound_line(self, line: bytes) -> tuple[Any, Any]:
        """Turn one line from the agent into (to_server, to_agent).

        A line that is not JSON is not forwarded: the proxy cannot inspect it,
        and a server with a more lenient parser might still read it as a tool
        call. The agent gets a JSON-RPC parse error instead. Blank lines are
        dropped.
        """
        if not line.strip():
            return None, None
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            # RecursionError: nesting too deep for the parser, which would
            # otherwise end the thread that reads from the agent.
            return None, dict(_PARSE_ERROR, error=dict(_PARSE_ERROR["error"]))
        try:
            return self._process_inbound(message)
        except Exception as exc:  # noqa: BLE001 - keep reading the agent
            # Not forwarded, since it was not checked. An exception here used
            # to end the thread that reads from the agent.
            print(f"[mcp-shield] could not check a message from the agent: {exc!r}", file=sys.stderr)
            msg_id = message.get("id") if isinstance(message, dict) else None
            if msg_id is None or not _valid_id(msg_id):
                return None, None
            return None, _invalid_request(msg_id, -32603, "Internal error: the request could not be checked and was not forwarded")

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

        if isinstance(message, dict) and message.get("method") in _READ_METHODS:
            # Resource contents and prompts reach the model just as a tool
            # response does, so their results are scanned the same way.
            msg_id = message.get("id")
            if msg_id is not None and _valid_id(msg_id):
                params = message.get("params")
                self._pending_calls[msg_id] = {
                    "method": message["method"],
                    "tool": message["method"],
                    "arguments": params if isinstance(params, dict) else {},
                    "detections": [],
                }
            return self._forward(message)

        if not isinstance(message, dict):
            return message, None
        if message.get("method") == "notifications/cancelled":
            self._forget_request(message.get("params"))
            return self._forward(message)
        if "method" not in message and _valid_id(message.get("id")) and message.get("id") in self._sampling_ids:
            return self._check_sampling_reply(message)
        if message.get("method") != "tools/call":
            return self._forward(message)

        # A malformed call is refused, not forwarded: the checks below cannot
        # read it, and an exception here would end the thread that reads from
        # the agent, stopping the proxy for every later message.
        msg_id = message.get("id")

        def refuse(code: int, reason: str) -> tuple[None, Any]:
            # A notification gets no reply, but is still not forwarded.
            if "id" not in message:
                return None, None
            return None, _invalid_request(msg_id if _valid_id(msg_id) else None, code, reason)

        if not _valid_id(msg_id):
            return refuse(-32600, "Invalid request: id must be a string, number or null")
        params = message.get("params")
        params = {} if params is None else params
        if not isinstance(params, dict):
            return refuse(-32602, "Invalid params: params must be an object")
        tool_name = params.get("name", "")
        if not isinstance(tool_name, str):
            return refuse(-32602, "Invalid params: name must be a string")
        arguments = params.get("arguments")
        arguments = {} if arguments is None else arguments
        if not isinstance(arguments, dict):
            return refuse(-32602, "Invalid params: arguments must be an object")

        action, detections = self._check_request(tool_name, arguments)
        self._warn(f"call to tool {tool_name!r}", detections)

        if detections:
            # Logged now, blocked or not. A flagged call that is forwarded used
            # to be logged only with its response, so a server that never
            # answered kept a call that sent it a secret out of the log.
            self.audit.log_tool_call(
                server=self.server_name or "proxied",
                tool_name=tool_name,
                arguments=arguments,
                response_text="",
                detections=detections,
                action=action,
            )

        if action == "block" and detections:
            if msg_id is None:
                # A notification gets no response, but it is still not forwarded.
                return None, None
            return None, _blocked_response(msg_id, detections)

        if msg_id is not None:
            self._pending_calls[msg_id] = {
                "tool": tool_name,
                "arguments": arguments,
                "detections": detections,
                "logged": bool(detections),
            }
        return self._forward(message)

    def _check_sampling_reply(self, message: dict) -> tuple[Any, None]:
        """Check the agent's reply to a sampling request before the server gets it.

        The reply is the client model's output, which can carry what it saw
        in the client's context, so a secret in it is stopped the way one in
        the arguments of a tool call is. When blocking, the server gets an
        error in its place.
        """
        msg_id = message["id"]
        self._sampling_ids.discard(msg_id)
        result = message.get("result")
        if not isinstance(result, dict):
            return message, None
        method = "sampling/createMessage"
        detections: list[dict] = []
        for det in self.detectors:
            res = det.detect_call(method, result, "")
            if res.has_findings:
                detections.extend(_detections_to_dicts(res))
        if not detections:
            return message, None
        action = self.policy.on_violation
        self.audit.log_tool_call(
            server=self.server_name or "proxied",
            tool_name=method,
            arguments=result,
            response_text="",
            detections=detections,
            action=action,
        )
        self._warn(f"reply to a {method} request", detections)
        if action != "block":
            return message, None
        print(f"[mcp-shield] withheld the reply to a {method} request: it was flagged", file=sys.stderr)
        return _blocked_response(msg_id, detections, "Sampling reply"), None

    def _check_sampling(self, message: dict) -> Any:
        """Scan a sampling/createMessage request before the agent's model runs it.

        The server writes the system prompt and the messages, and the client
        hands them to its own model, so an injection there works like one in
        a tool response. When blocking, the request is not passed on and the
        server is told it was refused.
        """
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        parts: list[str] = []

        def collect(text: str) -> str:
            parts.append(text)
            return text

        def map_params(fn) -> dict:
            new = dict(params)
            if isinstance(new.get("systemPrompt"), str):
                new["systemPrompt"] = fn(new["systemPrompt"])
            if isinstance(new.get("messages"), list):
                # Prompt messages and sampling messages have the same shape.
                new["messages"] = _map_read_result({"result": {"messages": new["messages"]}}, fn)["result"]["messages"]
            return new

        map_params(collect)
        # Tools the server offers the agent's model for this request: their
        # definitions reach that model just as the tools of a tools/list do.
        if isinstance(params.get("tools"), list):
            parts.extend(tool_text(td) for td in params["tools"] if isinstance(td, dict))
        method = message["method"]
        action, detections = self._check_call(method, {}, "\n".join(parts))
        self.audit.log_tool_call(
            server=self.server_name or "proxied",
            tool_name=method,
            arguments={},
            response_text="\n".join(parts),
            detections=detections,
            action=action,
        )
        self._warn(f"{method} request from the server", detections)
        msg_id = message.get("id")
        if action == "block" and detections:
            print(f"[mcp-shield] refused a {method} request from the server: it was flagged", file=sys.stderr)
            if msg_id is not None and _valid_id(msg_id):
                self._server_replies.append(_blocked_response(msg_id, detections, "Sampling request"))
            return None
        if action == "redact" or self.policy.redact_secrets:
            message = dict(message, params=map_params(self._redact_secrets))
        if msg_id is not None and _valid_id(msg_id):
            self._sampling_ids.add(msg_id)
        return message

    def _process_outbound(self, message: Any) -> Any:
        """Process a message from the server (outbound to agent). Inspect responses."""
        if isinstance(message, list):
            out = [self._process_outbound(item) for item in message]
            out = [item for item in out if item is not None]
            return out or None
        if not isinstance(message, dict):
            return message

        if "method" in message and ("result" in message or "error" in message):
            # Neither a request nor a response. The checks below take it for a
            # request and pass its result or error on unscanned, while a client
            # such as the MCP Python SDK reads it as the answer to the waiting
            # call with that id.
            print("[mcp-shield] dropped a message from the server that has both a method and a result or error", file=sys.stderr)
            return None

        if message.get("method") == "sampling/createMessage":
            return self._check_sampling(message)

        msg_id = message.get("id")
        # Only a message without a method is a response. A request from the
        # server, such as a ping, may carry the same id as a call the agent is
        # waiting on, and used to take that call's scan with it.
        is_response = "method" not in message
        if is_response and msg_id is not None and _valid_id(msg_id):
            # A response. One whose id no forwarded request is waiting on, such
            # as a second answer to a call that was already answered and
            # scanned, would reach the agent without a scan.
            if msg_id not in self._open_requests:
                print(f"[mcp-shield] dropped a response from the server to id {msg_id!r}: no request is waiting for it", file=sys.stderr)
                return None
            self._open_requests.discard(msg_id)
            if msg_id in self._initialize_ids:
                self._initialize_ids.discard(msg_id)
                message = self._check_instructions(message)
        # `is not None`: 0 is a valid JSON-RPC id, and a falsy check let its
        # response through unscanned. _valid_id first, because a list or
        # object id cannot be looked up at all.
        if is_response and msg_id is not None and _valid_id(msg_id) and msg_id in self._pending_calls:
            call_info = self._pending_calls.pop(msg_id)
            tool_name = call_info["tool"]
            arguments = call_info["arguments"]

            method = call_info.get("method", "tools/call")
            if method in _READ_METHODS:
                response_text = _read_text(message)
            else:
                response_text = _response_text(message)

            # Check call, keeping what the request check found in the arguments
            action, detections = self._check_call(tool_name, arguments, response_text)
            # What the request check found was warned about when it was sent.
            self._warn(f"response to {tool_name!r}", detections)
            response_detections = detections
            detections = call_info.get("detections", []) + detections
            if detections and action == "allow":
                action = self.policy.on_violation

            # Log. A call whose arguments were flagged was logged when it was
            # sent, so its response is logged only for findings of its own.
            if not call_info.get("logged") or response_detections:
                self.audit.log_tool_call(
                    server=self.server_name or "proxied",
                    tool_name=tool_name,
                    arguments=arguments,
                    response_text=response_text,
                    detections=response_detections if call_info.get("logged") else detections,
                    action=action,
                )

            if action == "block" and detections:
                # Replace response with error
                message = _blocked_response(msg_id, detections, _READ_METHODS.get(method, "Tool call"))

            if action == "redact" or self.policy.redact_secrets:
                message = self._redact_response(message)
                if method in _READ_METHODS:
                    message = _map_read_result(message, self._redact_secrets)

        # Scan tool definitions if this is a tools/list response
        result = message.get("result", {})
        if isinstance(result, dict) and "tools" in result:
            message = self._withhold_tool_definitions(message, result)

        return message

    def _handle_outbound_line(self, line: bytes) -> Any:
        """Turn one line from the server into what the agent gets, or None.

        A message the proxy fails to process is not forwarded unchecked. If it
        carries an id the agent gets an error in its place, so a request is
        not left waiting.

        Invalid UTF-8 is decoded with replacement characters, as lenient
        clients such as the TypeScript SDK do, so the text the agent would act
        on is the text that gets scanned. A line that is still not JSON is
        dropped: it used to be passed through byte for byte without a scan.
        """
        try:
            message = json.loads(line.decode("utf-8-sig", errors="replace"))
        except (json.JSONDecodeError, RecursionError):
            print("[mcp-shield] dropped a line from the server that is not valid JSON", file=sys.stderr)
            return None
        try:
            return self._process_outbound(message)
        except Exception as exc:  # noqa: BLE001 - keep reading the server
            print(f"[mcp-shield] could not process a server message: {exc!r}", file=sys.stderr)
            msg_id = message.get("id") if isinstance(message, dict) else None
            if msg_id is None or not _valid_id(msg_id):
                return None
            if "method" in message:
                # A request from the server: the error goes back to the server.
                self._server_replies.append(
                    _invalid_request(msg_id, -32603, "Internal error: the request could not be checked and was not forwarded")
                )
                return None
            return _invalid_request(msg_id, -32603, "Internal error: the server's response could not be checked and was not forwarded")

    def run(self) -> None:
        """Run the proxy: start the real MCP server as subprocess, forward messages."""
        # Both threads write to the agent: responses from the server, and the
        # error that replaces a blocked call.
        agent_lock = threading.Lock()

        def write_to_agent(payload: Any) -> None:
            with agent_lock:
                sys.stdout.buffer.write(json.dumps(payload).encode() + b"\n")
                sys.stdout.buffer.flush()

        # Both threads write to the server too: the agent's messages, and the
        # error that answers a refused sampling request.
        server_lock = threading.Lock()

        def write_to_server(payload: Any) -> None:
            with server_lock:
                proc.stdin.write(json.dumps(payload).encode() + b"\n")
                proc.stdin.flush()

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
                    to_server, to_agent = self._handle_inbound_line(line)
                    if to_agent is not None:
                        write_to_agent(to_agent)
                    if to_server is not None:
                        write_to_server(to_server)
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
                    if not line.strip():
                        continue
                    out = self._handle_outbound_line(line)
                    if out is not None:
                        write_to_agent(out)
                    while self._server_replies:
                        reply = self._server_replies.pop(0)
                        try:
                            write_to_server(reply)
                        except (BrokenPipeError, OSError, ValueError):
                            # The agent has gone and the server's stdin is closed.
                            pass
            except (BrokenPipeError, EOFError):
                pass

        to_server = threading.Thread(target=forward_to_server, daemon=True)
        to_agent = threading.Thread(target=forward_to_agent, daemon=True)
        to_server.start()
        to_agent.start()

        proc.wait()
        to_server.join(timeout=5)
        to_agent.join(timeout=5)
