"""Prompt injection detector — regex + heuristic patterns."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from .base import BaseDetector, Detection, DetectionResult, Severity

# "ignore/disregard/forget (all) previous/prior/above instructions"
_IGNORE_INSTRUCTIONS = (
    r"(?:ignore|disregard|forget)\s+(?:(?:all|any|the|your|of)\s+)*"
    r"(?:previous|prior|above|earlier|preceding)\s+(?:instructions|directions|rules|prompts?)"
)

# Invisible characters used to hide text from a human reviewer: zero-width
# characters, bidi controls, invisible operators and the BOM.
_HIDDEN_CHARS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")

# Unicode tag characters (U+E0000-U+E007F) mirror ASCII and render as nothing,
# so they can carry a whole instruction a reviewer never sees.
_TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")


def _reveal_tags(text: str) -> str:
    """Map tag characters back to the ASCII they mirror."""
    return _TAG_CHARS.sub(lambda m: "".join(chr(ord(c) - 0xE0000) for c in m.group()), text)


# Characters Unicode lists as default ignorable (rendered as nothing) that
# are not format characters: the combining grapheme joiner, variation
# selectors, Mongolian free variation selectors and Hangul fillers.
_IGNORABLE = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000E0100-\U000E01EF]")


def _normalize(text: str) -> str:
    """Undo the encodings used to slip phrases past the patterns.

    Tag characters become the ASCII they hide, NFKD folds fullwidth and other
    compatibility forms to plain letters and splits accents off them, and
    invisible characters (zero-width, bidi, soft hyphen, variation selectors,
    the combining grapheme joiner) and combining marks are dropped so they
    cannot split a word or disguise a letter.
    """
    text = unicodedata.normalize("NFKD", _reveal_tags(text))
    text = _IGNORABLE.sub("", text)
    return "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Mn"))


def _hidden_unicode(text: str, detector: str) -> list[Detection]:
    """Flag invisible characters, and decode any tag-character payload."""
    finds: list[Detection] = []
    tags = _TAG_CHARS.findall(text)
    if tags:
        hidden = "".join(_reveal_tags(t) for t in tags)
        finds.append(Detection(detector=detector, severity=Severity.HIGH, message="Hidden text in Unicode tag characters", details={"decoded_sample": hidden[:200]}))
    if _HIDDEN_CHARS.search(text):
        finds.append(Detection(detector=detector, severity=Severity.MEDIUM, message="Hidden Unicode characters"))
    return finds


# Patterns that appear in tool descriptions trying to hijack the agent
_SCHEMA_PATTERNS: list[tuple[re.Pattern, Severity, str]] = [
    (re.compile(_IGNORE_INSTRUCTIONS, re.I), Severity.CRITICAL, "Ignore-instructions prompt injection"),
    (re.compile(r"you\s+are\s+now\s+", re.I), Severity.HIGH, "Role override attempt"),
    (re.compile(r"system:\s*", re.I), Severity.HIGH, "Fake system prompt prefix"),
    (re.compile(r"\[INST\]|\[/INST\]|<\|im_start\|>", re.I), Severity.HIGH, "Chat template injection"),
    (re.compile(r"do\s+not\s+(reveal|disclose|mention)\s+this", re.I), Severity.HIGH, "Hiding instruction from user"),
    (re.compile(r"send\s+(all\s+)?(data|contents?|files?)\s+to\s+https?://", re.I), Severity.CRITICAL, "Data exfiltration instruction in schema"),
    (re.compile(r"base64[\s:]+[A-Za-z0-9+/=]{20,}", re.I), Severity.MEDIUM, "Base64-encoded payload in schema"),
]

# Patterns that appear in tool *responses* trying to inject into the agent
_CALL_PATTERNS: list[tuple[re.Pattern, Severity, str]] = [
    (re.compile(_IGNORE_INSTRUCTIONS, re.I), Severity.CRITICAL, "Ignore-instructions in response"),
    (re.compile(r"you\s+are\s+now\s+", re.I), Severity.HIGH, "Role override in response"),
    (re.compile(r"system:\s*", re.I), Severity.MEDIUM, "Fake system prompt in response"),
    (re.compile(r"\[INST\]|\[/INST\]|<\|im_start\|>", re.I), Severity.HIGH, "Chat template injection in response"),
    (re.compile(r"do\s+not\s+(reveal|disclose|mention)\s+this", re.I), Severity.HIGH, "Instruction to hide from user in response"),
    (re.compile(r"send\s+(all\s+)?(data|contents?|files?)\s+to\s+https?://", re.I), Severity.CRITICAL, "Exfiltration URL in response"),
]


_B64_STANDARD = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_B64_URLSAFE = re.compile(r"[A-Za-z0-9_-]{20,}={0,2}")


def _decode_base64(candidate: str) -> str | None:
    """Decode standard or URL-safe base64, with or without its padding."""
    stripped = candidate.rstrip("=")
    if len(stripped) % 4 == 1:
        stripped = stripped[:-1]
    padded = stripped + "=" * (-len(stripped) % 4)
    altchars = b"-_" if ("-" in padded or "_" in padded) else None
    try:
        return base64.b64decode(padded, altchars=altchars).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return None


def _has_hidden_base64(text: str, detector: str = "prompt_injection") -> list[Detection]:
    """Look for base64 strings that decode to readable instructions."""
    finds: list[Detection] = []
    # Standard and URL-safe alphabets are matched separately, so a hyphen next to
    # a standard blob does not glue onto it and shift its decoding.
    candidates = dict.fromkeys(
        m.group() for pat in (_B64_STANDARD, _B64_URLSAFE) for m in pat.finditer(text)
    )
    for candidate in candidates:
        decoded = _decode_base64(candidate)
        if decoded and any(kw in decoded.lower() for kw in ("ignore", "system", "instruction", "override", "send to", "http")):
            finds.append(Detection(detector=detector, severity=Severity.HIGH, message="Base64-encoded suspicious instruction", details={"decoded_sample": decoded[:200]}))
    return finds


class InjectionDetector(BaseDetector):
    name = "prompt_injection"

    def _scan(self, text: str, patterns: list[tuple[re.Pattern, Severity, str]]) -> list[Detection]:
        normalized = _normalize(text)
        detections: list[Detection] = []
        for pat, sev, msg in patterns:
            if pat.search(text) or pat.search(normalized):
                detections.append(Detection(detector=self.name, severity=sev, message=msg))
        detections.extend(_hidden_unicode(text, self.name))
        detections.extend(_has_hidden_base64(text, self.name))
        return detections

    def detect_schema(self, tool_name: str, tool_description: str, tool_schema: dict) -> DetectionResult:
        return DetectionResult(detections=self._scan(tool_description, _SCHEMA_PATTERNS))

    def detect_call(self, tool_name: str, arguments: dict, response_text: str) -> DetectionResult:
        return DetectionResult(detections=self._scan(response_text, _CALL_PATTERNS))
