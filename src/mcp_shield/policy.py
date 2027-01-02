"""YAML policy loader + enforcement engine."""

from __future__ import annotations

import pathlib
import warnings
from dataclasses import dataclass, field
from typing import Any

import yaml


VIOLATION_ACTIONS = ("block", "warn", "log", "redact")


class PolicyError(ValueError):
    """The policy file is missing or malformed.

    Raised instead of falling back to defaults, because a typo in a security
    policy should stop the proxy rather than quietly drop a block rule.
    """


class _PolicyLoader(yaml.SafeLoader):
    """Reject repeated explicit mapping keys before YAML merges are expanded."""

    def __init__(self, stream):
        super().__init__(stream)
        self._checked_mappings = set()

    def flatten_mapping(self, node):
        # PyYAML recursively flattens merge sources. Check each original node
        # once, preserving its supported merge and explicit override semantics.
        if node not in self._checked_mappings:
            self._checked_mappings.add(node)
            keys = set()
            merge_seen = False
            for key_node, _ in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    duplicate = merge_seen
                    merge_seen = True
                    key = "<<"
                else:
                    if key_node.tag == "tag:yaml.org,2002:value":
                        key = key_node.value
                    else:
                        key = self.construct_object(key_node)
                    try:
                        duplicate = key in keys
                        keys.add(key)
                    except TypeError as exc:
                        raise PolicyError("policy mapping keys must be hashable") from exc
                if duplicate:
                    raise PolicyError(
                        f"duplicate key {key!r} at line {key_node.start_mark.line + 1}"
                    )
        super().flatten_mapping(node)


@dataclass
class ToolPolicy:
    allow: bool = True
    block: bool = False
    require_approval: bool = False


@dataclass
class ServerPolicy:
    tools: dict[str, ToolPolicy] = field(default_factory=dict)


@dataclass
class LLMJudgeConfig:
    enabled: bool = False
    model: str = "gpt-4o-mini"


@dataclass
class Policy:
    on_violation: str = "block"  # block | warn | log | redact
    redact_secrets: bool = True
    servers: dict[str, ServerPolicy] = field(default_factory=dict)
    detectors: dict[str, Any] = field(default_factory=lambda: {
        "prompt_injection": True,
        "secret_exfiltration": True,
        "pii": False,
        "llm_judge": LLMJudgeConfig(),
    })

    def is_tool_blocked(self, server_name: str, tool_name: str) -> bool:
        sp = self.servers.get(server_name)
        if sp:
            tp = sp.tools.get(tool_name)
            if tp and (tp.block or not tp.allow):
                return True
        return False

    def requires_approval(self, server_name: str, tool_name: str) -> bool:
        sp = self.servers.get(server_name)
        if sp:
            tp = sp.tools.get(tool_name)
            if tp and tp.require_approval:
                return True
        return False

    def detector_enabled(self, name: str) -> bool:
        val = self.detectors.get(name)
        if isinstance(val, bool):
            return val
        if isinstance(val, LLMJudgeConfig):
            return val.enabled
        return bool(val)

    def build_detectors(self) -> list:
        """The detectors this policy turns on, in the order they run.

        prompt_injection and secret_exfiltration add the built-in detectors.
        llm_judge.enabled adds the LLM judge, which sends tool definitions,
        call arguments and responses to the configured model; it needs the
        `llm` extra and OPENAI_API_KEY. There is no PII detector yet, so the
        pii flag only produces a warning.
        """
        from .detectors.injection import InjectionDetector
        from .detectors.llm_judge import LLMJudgeDetector
        from .detectors.secrets import SecretDetector

        detectors: list = []
        if self.detector_enabled("prompt_injection"):
            detectors.append(InjectionDetector())
        if self.detector_enabled("secret_exfiltration"):
            detectors.append(SecretDetector())
        judge = self.detectors.get("llm_judge")
        if isinstance(judge, LLMJudgeConfig) and judge.enabled:
            detectors.append(LLMJudgeDetector(model=judge.model))
        return detectors


def _flag(value: Any, where: str) -> bool:
    if isinstance(value, bool):
        return value
    raise PolicyError(f"{where} must be true or false, got {value!r}")


def _mapping(value: Any, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a mapping, got {type(value).__name__}")
    return value


def _known_keys(value: dict, allowed: tuple[str, ...], where: str) -> None:
    """Refuse a key the loader would otherwise skip, such as `tool:` for `tools:`."""
    unknown = set(value) - set(allowed)
    if unknown:
        raise PolicyError(
            f"{where} has unknown keys: {', '.join(sorted(map(str, unknown)))}"
            f" (expected {', '.join(allowed)})"
        )


def load_policy(path: str | pathlib.Path | None) -> Policy:
    """Load a YAML policy file.

    With no path the built-in defaults are used. A path that does not exist,
    or a file with an unknown action or a malformed rule, raises PolicyError,
    so a broken policy never runs as a weaker one.
    """
    policy = Policy()
    if path is None:
        return policy
    path = pathlib.Path(path)
    if not path.is_file():
        raise PolicyError(f"Policy file not found: {path}")
    with open(path) as f:
        try:
            raw = yaml.load(f, Loader=_PolicyLoader)
        except yaml.YAMLError as exc:
            raise PolicyError(f"Policy file {path} is not valid YAML: {exc}") from exc
    raw = _mapping(raw, "the policy")
    _known_keys(raw, ("defaults", "servers", "detectors"), "the policy")

    defaults = _mapping(raw.get("defaults"), "defaults")
    _known_keys(defaults, ("on_violation", "redact_secrets"), "defaults")
    action = defaults.get("on_violation", policy.on_violation)
    if not isinstance(action, str) or action.strip().lower() not in VIOLATION_ACTIONS:
        raise PolicyError(
            f"defaults.on_violation must be one of {', '.join(VIOLATION_ACTIONS)}, got {action!r}"
        )
    policy.on_violation = action.strip().lower()
    if "redact_secrets" in defaults:
        policy.redact_secrets = _flag(defaults["redact_secrets"], "defaults.redact_secrets")

    for srv_name, srv_def in _mapping(raw.get("servers"), "servers").items():
        if not isinstance(srv_name, str) or not srv_name.strip():
            raise PolicyError(f"server name must be a non-empty string, got {srv_name!r}")
        srv_def = _mapping(srv_def, f"servers.{srv_name}")
        _known_keys(srv_def, ("tools",), f"servers.{srv_name}")
        sp = ServerPolicy()
        for tool_name, tool_def in _mapping(srv_def.get("tools"), f"servers.{srv_name}.tools").items():
            # YAML can parse unquoted names as numbers or booleans. Refuse
            # these rather than silently changing the name of a policy rule.
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise PolicyError(f"server {srv_name}: tool name must be a non-empty string, got {tool_name!r}")
            where = f"servers.{srv_name}.tools.{tool_name}"
            tool_def = _mapping(tool_def, where)
            unknown_keys = set(tool_def) - {"allow", "block", "require_approval"}
            if unknown_keys:
                raise PolicyError(f"{where} has unknown keys: {', '.join(sorted(map(str, unknown_keys)))}")
            sp.tools[tool_name] = ToolPolicy(
                allow=_flag(tool_def.get("allow", True), f"{where}.allow"),
                block=_flag(tool_def.get("block", False), f"{where}.block"),
                require_approval=_flag(tool_def.get("require_approval", False), f"{where}.require_approval"),
            )
        policy.servers[srv_name] = sp

    det_raw = _mapping(raw.get("detectors"), "detectors")
    for key in ("prompt_injection", "secret_exfiltration", "pii"):
        if key in det_raw:
            policy.detectors[key] = _flag(det_raw[key], f"detectors.{key}")
    if "llm_judge" in det_raw:
        lj = det_raw["llm_judge"]
        if isinstance(lj, dict):
            _known_keys(lj, ("enabled", "model"), "detectors.llm_judge")
            model = lj.get("model", "gpt-4o-mini")
            # A model that is not a name makes every judge call fail, and a
            # failed call flags nothing, so the judge would never fire.
            if not isinstance(model, str) or not model.strip():
                raise PolicyError(f"detectors.llm_judge.model must be a model name, got {model!r}")
            policy.detectors["llm_judge"] = LLMJudgeConfig(
                enabled=_flag(lj.get("enabled", False), "detectors.llm_judge.enabled"),
                model=model.strip(),
            )
        elif isinstance(lj, bool):
            policy.detectors["llm_judge"] = LLMJudgeConfig(enabled=lj)
        else:
            raise PolicyError(f"detectors.llm_judge must be true, false or a mapping, got {lj!r}")
    unknown = set(det_raw) - {"prompt_injection", "secret_exfiltration", "pii", "llm_judge"}
    if unknown:
        warnings.warn(f"Unknown detectors in policy, ignored: {', '.join(sorted(unknown))}", stacklevel=2)
    if policy.detectors.get("pii"):
        warnings.warn("pii is enabled in the policy, but PII detection is not implemented yet", stacklevel=2)

    return policy
