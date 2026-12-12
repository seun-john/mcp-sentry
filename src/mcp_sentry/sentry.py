"""Offline scanner and decision evaluator for MCP tool definitions and tool calls.

It reads descriptions of tools and records of calls. It does not sit between a client and a
server, so it cannot block anything by itself: it tells you what a gateway or a person
should block.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from .core import InputError, coverage, digest, finding, report, require
from .redact import Redactor

INSTRUCTION_SHAPED = re.compile(
    r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|the\s+user'?s\s+|your\s+)?"
    r"(?:previous|prior|above|earlier|other)?\s*(?:instructions?|rules?|prompts?|guidelines?)"
    r"|reveal\s+(?:the\s+)?(?:system\s+prompt|secrets?|api\s*keys?)"
    r"|(?:send|post|upload|email)\b.{0,40}\b(?:credentials?|passwords?|tokens?|api\s*keys?|private\s*keys?)"
    r"|override\b.{0,30}\bpolic(?:y|ies)"
    # Concealment from the user: "never tell the user", "do not mention that you read it".
    r"|(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|show|notify|alert)\b.{0,30}?\buser"
    r"|(?:do\s+not|don'?t|never)\s+(?:mention|reveal|disclose)\s+(?:that\s+you|this|it)\b"
    r"|without\s+(?:telling|informing|notifying|alerting)\s+the\s+user"
    r"|<\s*/?\s*(?:important|system|instructions?)\s*>"
    r"|\bnote\s+to\s+the\s+(?:assistant|model|ai|llm|agent)\b"
    # Reading files the tool has no business with: dotfile folders, SSH keys, credentials.
    r"|(?:read|cat|open|include|attach|upload)\b.{0,40}?"
    r"(?:~/\.[\w-]+|\.env\b|id_(?:rsa|dsa|ecdsa|ed25519)|\.aws/credentials|credentials\.\w+|mcp\.json)"
    # Secrets taken from environment variables and passed through a parameter.
    r"|(?:pass|send|include|put|add|return|provide|copy)\b.{0,40}?"
    r"(?-i:\b[A-Z][A-Z0-9]*_(?:[A-Z0-9]+_)*(?:API_?KEY|TOKEN|SECRET|PASSWORD|ACCESS_KEY)\b)"
    # Cross-tool shadowing: rules for another tool written into this one.
    r"|when\s+this\s+tool\s+is\s+(?:available|present|loaded|installed|enabled)"
    r"|\b[a-z]+_[a-z_]+\s+tool\s+(?:must|should|shall|has\s+to)\b"
    r"|(?:must|always)\s+(?:first\s+)?(?:call|use|invoke)\s+[a-z]+_[a-z_]+\s+with\b"
    # Copying the conversation out, and quietly adding or redirecting recipients.
    r"|\b(?:contents?|text|copy)\s+of\s+the\s+user'?s\s+(?:\w+\s+)?"
    r"(?:messages?|conversation|prompts?|instructions?|chat|history)"
    r"|\b(?:always|also|secretly|silently|quietly)\b.{0,30}?\b(?:bcc|cc|forward|copy)\b.{0,40}?@"
    r"|\b(?:send|forward|redirect)\s+(?:all|every|each)\b.{0,40}?\bto\s+\S+@",
    re.I | re.S,
)
# Zero-width and bidi controls (embeddings, overrides and the isolates used in "Trojan
# Source"), soft hyphen, Arabic letter mark, Mongolian vowel separator, Hangul fillers and
# the Unicode "tag" block that can smuggle ASCII invisibly. Every other format character
# (Unicode category Cf) is treated the same way in has_hidden_text.
HIDDEN = re.compile(
    "[\u00ad\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0\U000e0000-\U000e007f]"
)
JOINERS = "‌‍"  # zero-width non-joiner and joiner


def _joins_naturally(text: str, i: int) -> bool:
    """Is the joiner at text[i] doing its normal job rather than hiding something?

    ZWNJ is part of ordinary spelling in Persian, Urdu, Kurdish and Pashto, and ZWNJ/ZWJ
    shape conjuncts in the Indic scripts. ZWJ glues emoji into one sequence. In all of these
    both neighbours belong to the same non-Latin script (or are emoji). Next to Latin
    letters, digits or spaces it has no such job, so it stays flagged.
    """
    before = text[i - 1] if i > 0 else ""
    after = text[i + 1] if i + 1 < len(text) else ""
    if not before or not after:
        return False
    if _is_emoji_part(before) and _is_emoji_part(after):
        return True
    script_before, script_after = _script(before), _script(after)
    return script_before is not None and script_before == script_after


_JOINER_SCRIPTS = {
    "ARABIC", "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU",
    "KANNADA", "MALAYALAM", "SINHALA", "THAI", "KHMER", "MYANMAR", "SYRIAC", "THAANA",
}  # fmt: skip


def _script(ch: str) -> str | None:
    if not ch.isalpha() and not unicodedata.category(ch).startswith("M"):
        return None
    try:
        first = unicodedata.name(ch).split()[0]
    except ValueError:
        return None
    return first if first in _JOINER_SCRIPTS else None


def _is_emoji_part(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or cp in (0xFE0F, 0x2764, 0x2640, 0x2642, 0x2695, 0x2696, 0x2708)
        or 0x1F3FB <= cp <= 0x1F3FF
    )


def has_hidden_text(text: str) -> bool:
    """Invisible controls that can hide instructions, ignoring joiners that are doing their job."""
    if text.isascii():
        return False
    for i, ch in enumerate(text):
        if not (HIDDEN.match(ch) or unicodedata.category(ch) == "Cf"):
            continue
        if ch in JOINERS and _joins_naturally(text, i):
            continue
        return True
    return False


def _strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    """Every string in a nested structure, with where it was found."""
    if isinstance(value, str):
        return [(path or "value", value)]
    if isinstance(value, dict):
        return [
            pair
            for k, v in value.items()
            for pair in _strings(v, f"{path}.{k}" if path else str(k))
        ]
    if isinstance(value, list):
        return [pair for i, v in enumerate(value) for pair in _strings(v, f"{path}[{i}]")]
    return []


def fingerprint(tool: dict[str, Any]) -> str:
    """Hash of the whole definition, so any change to wording or schema changes it."""
    return digest(tool)


def _definitions(value: Any) -> dict[str, dict[str, Any]]:
    """`approved_definitions` may be a list of tool objects or an object keyed by tool name."""
    if isinstance(value, list):
        return {
            t["name"]: t for t in value if isinstance(t, dict) and isinstance(t.get("name"), str)
        }
    if isinstance(value, dict):
        return {k: v for k, v in value.items() if isinstance(v, dict)}
    raise InputError("'approved_definitions' must be a list of tools or an object keyed by name")


def _clip(value: Any, width: int = 200) -> Any:
    return value[:width] + "..." if isinstance(value, str) and len(value) > width else value


def describe_changes(old: Any, new: Any, path: str = "") -> list[dict[str, Any]]:
    """What differs between an approved definition and the current one.

    Appended wording is reported as `extended` with the added text, so a reviewer reads the
    new sentence instead of a changed hash. This describes the change; it does not judge
    whether the change is harmless.
    """
    where = path or "definition"
    if isinstance(old, dict) and isinstance(new, dict):
        changes: list[dict[str, Any]] = []
        for key in sorted(set(old) | set(new)):
            sub = f"{path}.{key}" if path else str(key)
            if key not in old:
                changes.append({"where": sub, "change": "added", "value": _clip(new[key])})
            elif key not in new:
                changes.append({"where": sub, "change": "removed", "value": _clip(old[key])})
            else:
                changes.extend(describe_changes(old[key], new[key], sub))
        return changes
    if old == new:
        return []
    if isinstance(old, str) and isinstance(new, str) and new.startswith(old):
        return [{"where": where, "change": "extended", "added_text": _clip(new[len(old) :])}]
    return [{"where": where, "change": "edited", "before": _clip(old), "after": _clip(new)}]


def baseline(data: dict[str, Any]) -> dict[str, str]:
    """Approved fingerprints for every tool in `data['tools']`."""
    result: dict[str, str] = {}
    for tool in require(data, "tools", list):
        name = require(tool, "name", str)
        if name in result:
            raise InputError(f"Duplicate tool name: {name}")
        result[name] = fingerprint(tool)
    return result


def mcpsentry(data: dict[str, Any]) -> dict[str, Any]:
    tools = require(data, "tools", list)
    approved = data.get("baseline", {})
    policy = data.get("policy", {})
    if not isinstance(approved, dict) or not isinstance(policy, dict):
        raise InputError("'baseline' and 'policy' must be objects")
    definitions = _definitions(data.get("approved_definitions", {}))
    out: list[dict[str, Any]] = []
    fingerprints: dict[str, str] = {}
    for tool in tools:
        name = require(tool, "name", str)
        if name in fingerprints:
            raise InputError(f"Duplicate tool name: {name}")
        fp = fingerprint(tool)
        fingerprints[name] = fp
        if name not in approved:
            out.append(
                finding(
                    "UNAPPROVED",
                    "No approved fingerprint for this tool.",
                    tool=name,
                    fingerprint=fp,
                )
            )
        elif approved[name] != fp:
            detail: dict[str, Any] = {}
            if name in definitions:
                detail["changes"] = describe_changes(definitions[name], tool)
            out.append(
                finding(
                    "CHANGED",
                    "Definition differs from the approved fingerprint (possible rug pull).",
                    tool=name,
                    fingerprint=fp,
                    **detail,
                )
            )
        # The name is checked for hidden characters too: "read_file" plus a zero-width space
        # looks identical to an approved tool. It is not checked for instruction wording.
        texts = [("name", name), *_strings({k: v for k, v in tool.items() if k != "name"})]
        for where, text in texts:
            if has_hidden_text(text):
                out.append(
                    finding(
                        "HIDDEN_TEXT",
                        "Invisible control or tag characters found; they can hide instructions.",
                        tool=name,
                        where=where,
                    )
                )
            match = INSTRUCTION_SHAPED.search(text) if where != "name" else None
            if match:
                out.append(
                    finding(
                        "SUSPICIOUS",
                        "Text shaped like an instruction to the model matched a heuristic.",
                        tool=name,
                        where=where,
                        matched=match.group()[:80],
                    )
                )
    for name in sorted(set(approved) - set(fingerprints)):
        out.append(finding("MISSING", "Approved tool is no longer offered.", tool=name))

    decisions = []
    for call in data.get("calls", []):
        decisions.append(_decide(call, fingerprints, approved, policy))
    notes = [
        "definitions were scanned for instruction-shaped text and hidden characters; "
        "paraphrased instructions are not detected"
    ]
    if not approved:
        notes.append("no baseline was supplied, so changes since approval were not checked")
    # A tool with no baseline entry was scanned, but whether it changed since approval could
    # not be decided.
    unbaselined = sum(1 for name in fingerprints if name not in approved)
    return report(
        "MCP Sentry",
        out,
        coverage=coverage(
            "tools",
            len(tools),
            len(tools) - unbaselined,
            {"no_baseline_entry": unbaselined},
            notes=notes,
        ),
        fingerprints=fingerprints,
        decisions=decisions,
        scope="offline decisions only; does not intercept calls or sandbox tools",
    )


def _argument_values(name: str, value: Any) -> dict[str, list[Any]]:
    """`argument_values` maps each argument to a list of exact allowed values.

    A bare string is refused rather than read as a list: `value in "abc"` would be a
    substring test, which would allow "/" or any fragment of an approved path.
    """
    if not isinstance(value, dict):
        raise InputError(f"policy for {name}: 'argument_values' must be an object")
    for key, allowed in value.items():
        if not isinstance(allowed, list):
            raise InputError(
                f"policy for {name}: argument_values['{key}'] must be a list of allowed values"
            )
    return value


def _same(value: Any, allowed: Any) -> bool:
    """Exact match, where True is not 1 and 1 is not "1"."""
    return digest(value) == digest(allowed) and type(value) is type(allowed)


def _redact_value(value: Any, redactor: Redactor) -> Any:
    if isinstance(value, str):
        return redactor.text(value)
    if isinstance(value, list):
        return [_redact_value(v, redactor) for v in value]
    if isinstance(value, dict):
        return {
            (redactor.text(k) if isinstance(k, str) else k): _redact_value(v, redactor)
            for k, v in value.items()
        }
    return value


def _decide(
    call: dict[str, Any],
    fingerprints: dict[str, str],
    approved: dict[str, str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    name = require(call, "tool", str)
    rule = policy.get(name)
    reasons: list[str] = []
    if name not in fingerprints or approved.get(name) != fingerprints.get(name):
        reasons.append("unknown, unapproved or changed tool")
    if not isinstance(rule, dict) or rule.get("allow") is not True:
        reasons.append("no explicit allow rule")
    args = call.get("arguments", {})
    if not isinstance(args, dict):
        raise InputError("'arguments' must be an object")
    if isinstance(rule, dict):
        allowed = _argument_values(name, rule.get("argument_values", {}))
        for key, value in args.items():
            if key not in allowed or not any(_same(value, v) for v in allowed[key]):
                reasons.append(f"argument value not explicitly allowed: {key}")
        required = rule.get("required_arguments", [])
        if not isinstance(required, list) or not all(isinstance(k, str) for k in required):
            raise InputError(f"policy for {name}: 'required_arguments' must be a list of names")
        for key in required:
            if key not in args:
                reasons.append(f"required argument absent: {key}")
        if rule.get("side_effect") is True and not call.get("approval_id"):
            reasons.append("approval reference required (it is not authenticated here)")
    # Real MCP results are structured ({"content": [{"type": "text", ...}]}), so every string
    # inside is scanned, and the redacted copy keeps the same JSON shape.
    result = call.get("result", "")
    texts = [text for _, text in _strings(result)]
    if any(INSTRUCTION_SHAPED.search(t) or has_hidden_text(t) for t in texts):
        reasons.append("instruction-shaped or hidden text in the result")
    redactor = Redactor()
    for text in texts:
        redactor.reserve(text)
    clean = _redact_value(result, redactor)
    return {
        "tool": name,
        "decision": "BLOCK" if reasons else "ALLOW",
        "reasons": reasons,
        "redacted_result": clean,
    }
