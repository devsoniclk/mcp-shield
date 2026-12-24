"""Static tool-schema analysis — runs all enabled detectors on tool definitions."""

from __future__ import annotations

from typing import Any

from .detectors.base import BaseDetector, DetectionResult
from .detectors.injection import InjectionDetector
from .detectors.secrets import SecretDetector


def _schema_strings(node: Any, out: list[str], depth: int = 0) -> None:
    """Collect every string in a JSON schema, at any depth.

    Tool poisoning hides instructions wherever the model will read them: nested
    property descriptions, titles, enum values, defaults and examples, not only
    the top-level description. Property names are collected too.
    """
    if depth > 64:
        return
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                out.append(key)
            _schema_strings(value, out, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _schema_strings(item, out, depth + 1)


def tool_text(tool_def: dict) -> str:
    """All text in a tool definition that a model may read, for scanning."""
    parts: list[str] = []
    for key in ("description", "name", "title"):
        if isinstance(tool_def.get(key), str) and tool_def[key]:
            parts.append(tool_def[key])
    for key in ("inputSchema", "outputSchema", "annotations"):
        _schema_strings(tool_def.get(key), parts)
    return "\n".join(parts)


# Kept for callers of the old private name
_get_all_text = tool_text


class Scanner:
    """Runs detectors against tool schemas."""

    def __init__(self, detectors: list[BaseDetector] | None = None):
        # None means the built-in pair; an empty list (every detector turned
        # off in the policy) must stay empty.
        self.detectors = [InjectionDetector(), SecretDetector()] if detectors is None else list(detectors)

    def scan_tool(self, tool_def: dict) -> dict[str, DetectionResult]:
        """Scan a single tool definition. Returns {detector_name: result}."""
        name = tool_def.get("name", "<unknown>")
        desc = tool_text(tool_def)
        schema = tool_def.get("inputSchema", {})
        results: dict[str, DetectionResult] = {}
        for det in self.detectors:
            result = det.detect_schema(name, desc, schema)
            if result.has_findings:
                results[det.name] = result
        return results

    def scan_tools(self, tool_defs: list[dict]) -> dict[str, dict[str, DetectionResult]]:
        """Scan multiple tool definitions. Returns {tool_name: {detector: result}}.

        Definitions that share a name share an entry, holding the findings of
        all of them; a later one used to replace the findings of an earlier one.
        """
        all_results: dict[str, dict[str, DetectionResult]] = {}
        for td in tool_defs:
            name = td.get("name", "<unknown>")
            results = self.scan_tool(td)
            if not results:
                continue
            merged = all_results.setdefault(name, {})
            for det_name, result in results.items():
                if det_name in merged:
                    merged[det_name] = DetectionResult(detections=merged[det_name].detections + result.detections)
                else:
                    merged[det_name] = result
        return all_results
