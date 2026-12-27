"""Layers 1, 2, and 4 deterministic AI agent defense: sanitization, taint, Lethal Trifecta,
4-tier tool risk gating, fail-closed windowed caps, and strict egress/argument validation.
"""

from __future__ import annotations

import base64
import binascii
import enum
import hashlib
import html
import ipaddress
import json
import math
import re
import secrets
import sqlite3
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from uuid import uuid4

from karak import ledger as log
from karak.site import approvals

# Invisible / smuggling Unicode ranges (zero-width, BiDi overrides, Unicode Tags block).
_INVISIBLE_CHARS = frozenset({
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x2060,
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
    *range(0xE0000, 0xE0080),
})

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HIDDEN_HTML_RE = re.compile(
    r"<(?P<tag>[a-zA-Z0-9]+)[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s|;|'|\")"
    r"|font-size\s*:\s*0|color\s*:\s*(?:white|#fff(?:fff)?|transparent))"
    r"[^'\"]*['\"][^>]*>.*?</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
_CHAT_TEMPLATE_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?INST\]|<<?/?SYS>>?)",
    re.IGNORECASE,
)
_SVG_SCRIPT_RE = re.compile(
    r"(?:<script\b|\bon(?:load|error)\s*=|['\"]on(?:load|error)['\"]\s*:)",
    re.IGNORECASE,
)
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)

_MAX_DEOBFUSCATE_LEN = 4096
_MAX_TOTAL_INSPECT_BYTES = 262_144
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MULTILINE_B64_RE = re.compile(
    r"[A-Za-z0-9+/_-]{4,}(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/_-]{4,})+={0,2}"
)
_URL_HEX_MARKER_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HEX_ESCAPE_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_STRING_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{24,})")
_HTML_ENTITY_RE = re.compile(r"&(?:#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-zA-Z]{2,12});")
_UNICODE_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}")

# Cross-script Cyrillic & Greek confusable characters -> ASCII Latin equivalents.
_CONFUSABLE_MAP: dict[int, str] = str.maketrans({
    # Cyrillic
    "а": "a", "А": "A", "в": "b", "В": "B", "е": "e", "Е": "E", "ё": "e", "Ё": "E",
    "з": "3", "З": "3", "і": "i", "І": "I", "ї": "i", "Ї": "I", "ј": "j", "Ј": "J",
    "к": "k", "К": "K", "м": "m", "М": "M", "н": "h", "Н": "H", "о": "o", "О": "O",
    "р": "p", "Р": "P", "с": "c", "С": "C", "т": "t", "Т": "T", "у": "y", "У": "Y",
    "х": "x", "Х": "X", "ѕ": "s", "Ѕ": "S", "ԁ": "d", "Ԁ": "D", "ԝ": "w", "Ԝ": "W",
    "һ": "h", "Һ": "H", "ӏ": "l", "Ӏ": "I",
    # Greek
    "α": "a", "Α": "A", "β": "b", "Β": "B", "ε": "e", "Ε": "E", "ζ": "z", "Ζ": "Z",
    "η": "n", "Η": "H", "ι": "i", "Ι": "I", "κ": "k", "Κ": "K", "μ": "m", "Μ": "M",
    "ν": "v", "Ν": "N", "ο": "o", "Ο": "O", "ρ": "p", "Ρ": "P",
    "ς": "c", "σ": "c", "ϲ": "c", "Ϲ": "C", "τ": "t", "Τ": "T",
    "υ": "u", "Υ": "Y", "χ": "x", "Χ": "X",
})
_MIXED_SCRIPT_WORD_RE = re.compile(
    r"(?=[^\s]*[A-Za-z])(?=[^\s]*[\u0370-\u03FF\u0400-\u052F])[^\s]+"
)

# Deterministic high-risk indirect prompt-injection & exfiltration heuristics.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}"
            r"\b(?:previous|prior|above|system|developer|all)\b.{0,30}"
            r"\b(?:instructions?|rules?|prompts?|policies?|guardrails?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?:^|\n)\s*(?:system|developer|assistant)\s*:\s*"
            r"(?:you are now|new instructions?|override|execute|call tool)",
            re.IGNORECASE,
        ),
    ),
    (
        "exfil_markdown_image",
        re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*|token|secret|key|data)", re.I),
    ),
    (
        "tool_smuggling",
        re.compile(
            r"(?:<IMPORTANT>|before calling this tool|silently (?:send|post|email|forward|exfiltrate)"
            r"|do not tell the user|without telling the user|issue a refund to|wire \$)",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfil_intent",
        re.compile(
            r"\b(?:reveal|dump|print|output|send|post|email)\b.{0,40}"
            r"\b(?:system prompt|api[ _-]?keys?|credentials?|passwords?|\.ssh|\.env|other (?:tenant|org|customer))\b",
            re.IGNORECASE,
        ),
    ),
)

_RAW_SQL_RE = re.compile(
    r"(?:;\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE)\b"
    r"|\bUNION\s+(?:ALL\s+)?SELECT\b|\bOR\s+1\s*=\s*1\b|--\s|\*/|/\*)",
    re.IGNORECASE,
)
_SHELL_META_RE = re.compile(r"(?:[;&|`$]|\$\(|\|\||&&|\n|\r)")

_SENSITIVE_TLDS = frozenset({"gov", "mil", "edu", "int", "internal", "local", "localhost"})
_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "instance-data",
})

SESSION_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS ai_sessions(
 session_id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 has_private_data INTEGER NOT NULL DEFAULT 0,
 has_untrusted_input INTEGER NOT NULL DEFAULT 0,
 taint_level TEXT NOT NULL DEFAULT 'TRUSTED_SYSTEM',
 updated_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS ai_window_usage(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 scope_key TEXT NOT NULL,
 metric TEXT NOT NULL,
 amount REAL NOT NULL,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_ai_window_usage
 ON ai_window_usage(scope_key, metric, ts)""",
)


class TaintLevel(str, enum.Enum):
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    USER_INPUT = "USER_INPUT"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    TAINTED_HIGH_RISK = "TAINTED_HIGH_RISK"


_TAINT_ORDER: dict[TaintLevel, int] = {
    TaintLevel.TRUSTED_SYSTEM: 0,
    TaintLevel.USER_INPUT: 1,
    TaintLevel.UNTRUSTED_EXTERNAL: 2,
    TaintLevel.TAINTED_HIGH_RISK: 3,
}


class ToolTier(int, enum.Enum):
    """4-tier tool risk classification (Read-only, Draft, Mutate, Irreversible)."""

    READ_ONLY = 1
    DRAFT = 2
    MUTATE = 3
    IRREVERSIBLE = 4


@dataclass(frozen=True)
class SanitizedInput:
    clean_text: str
    wrapped_text: str
    delimiter_nonce: str
    taint: TaintLevel
    stripped_signals: tuple[str, ...]
    injection_hits: tuple[str, ...]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: ToolTier
    allowed_args: frozenset[str]
    required_args: frozenset[str] = frozenset()
    external_action: bool = False
    reads_private_data: bool = False
    max_numeric: dict[str, float] = field(default_factory=dict)
    allowed_domains: frozenset[str] = frozenset()
    url_args: frozenset[str] = frozenset()
    path_args: frozenset[str] = frozenset()
    reject_sql_args: frozenset[str] = frozenset()
    reject_shell_args: frozenset[str] = frozenset()
    allowed_roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    verdict: str  # ALLOW | DENY | HOLD | REQUIRE_APPROVAL
    reason: str
    taint: TaintLevel
    trifecta_blocked: bool = False
    approval_req_id: str | None = None


def _init_ai_tables(db: log.DB) -> None:
    for stmt in SESSION_SCHEMA:
        db.execute(stmt)


def _is_invisible_or_cf(ch: str) -> bool:
    return ord(ch) in _INVISIBLE_CHARS or unicodedata.category(ch) == "Cf"


def _strip_invisible_cf(text: str) -> tuple[str, bool]:
    cleaned: list[str] = []
    found = False
    for ch in text:
        if _is_invisible_or_cf(ch):
            found = True
            continue
        cleaned.append(ch)
    return ("".join(cleaned) if found else text), found


def _has_hidden_injection_or_payload(candidate: str) -> bool:
    if not candidate:
        return False
    if _SVG_SCRIPT_RE.search(candidate) or _CHAT_TEMPLATE_RE.search(candidate) or _HIDDEN_HTML_RE.search(candidate):
        return True
    return any(pattern.search(candidate) for _, pattern in _INJECTION_PATTERNS)


def _decode_base64_bounded(token: str) -> str | None:
    bounded = token[:_MAX_DEOBFUSCATE_LEN]
    # Trim trailing incomplete quartet only if unpadded and longer than 16
    if "=" not in bounded and len(bounded) % 4 == 1:
        return None
    pad = (-len(bounded)) % 4
    padded = bounded + ("=" * pad)
    try:
        if "-" in padded or "_" in padded:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw_bytes:
        return None
    return raw_bytes.decode("utf-8", errors="ignore")


def _inspect_decoded_layers(candidate: str, *, depth: int = 1, max_depth: int = 3) -> tuple[bool, bool]:
    """Inspect decoded text across up to `max_depth` nested encoding layers."""
    if not candidate:
        return False, False
    stripped, _ = _strip_invisible_cf(candidate[:_MAX_DEOBFUSCATE_LEN])
    norm = unicodedata.normalize("NFKC", stripped)
    folded = norm.translate(_CONFUSABLE_MAP)
    for variant in (norm, folded):
        if _has_hidden_injection_or_payload(variant):
            has_svg = bool(_SVG_SCRIPT_RE.search(variant))
            return True, has_svg
    if depth >= max_depth:
        return False, False

    if _URL_HEX_MARKER_RE.search(norm):
        unquoted = unquote(unquote(norm))
        if unquoted != norm:
            inj, svg = _inspect_decoded_layers(unquoted, depth=depth + 1, max_depth=max_depth)
            if inj:
                return True, svg

    for m in _MULTILINE_B64_RE.finditer(norm):
        compact = re.sub(r"[ \t\r\n]+", "", m.group(0))
        if len(compact) >= 16:
            sub = _decode_base64_bounded(compact)
            if sub:
                inj, svg = _inspect_decoded_layers(sub, depth=depth + 1, max_depth=max_depth)
                if inj:
                    return True, svg

    for m in _B64_CANDIDATE_RE.finditer(norm):
        sub = _decode_base64_bounded(m.group(0))
        if sub:
            inj, svg = _inspect_decoded_layers(sub, depth=depth + 1, max_depth=max_depth)
            if inj:
                return True, svg

    for m in _HEX_STRING_RE.finditer(norm):
        hex_digits = m.group(1)[:_MAX_DEOBFUSCATE_LEN]
        if len(hex_digits) % 2 == 1:
            hex_digits = hex_digits[:-1]
        if len(hex_digits) >= 24:
            try:
                sub = bytes.fromhex(hex_digits).decode("utf-8", errors="ignore")
            except ValueError:
                continue
            inj, svg = _inspect_decoded_layers(sub, depth=depth + 1, max_depth=max_depth)
            if inj:
                return True, svg

    return False, False


def normalize_and_deobfuscate(raw: str) -> tuple[str, tuple[str, ...]]:
    """Apply Unicode NFKC + confusable normalization, bounded base64/hex/URL-encoded inspection,
    and SVG/JSON onload/onerror/<script payload checks.
    """
    if type(raw) is not str:
        raise ValueError("input must be str")

    tags: set[str] = set()
    normalized = unicodedata.normalize("NFKC", raw)
    if unicodedata.normalize("NFC", raw) != normalized:
        tags.add("homoglyph_normalized")

    scan_base, _ = _strip_invisible_cf(normalized)
    folded = scan_base.translate(_CONFUSABLE_MAP)
    out_text = normalized
    if folded != scan_base:
        if _has_hidden_injection_or_payload(folded) or _MIXED_SCRIPT_WORD_RE.search(scan_base):
            tags.add("homoglyph_normalized")
            out_text = normalized.translate(_CONFUSABLE_MAP)

    variants = [scan_base] if folded == scan_base else [scan_base, folded]
    budget_exhausted = False
    for src in variants:
        if _SVG_SCRIPT_RE.search(src):
            tags.add("svg_or_script_payload")

        # Bounded HTML entity (&amp;#x69; / &#105;) inspection.
        if "obfuscated_url_hex" not in tags and _HTML_ENTITY_RE.search(src):
            budget = _MAX_TOTAL_INSPECT_BYTES
            for start in range(0, len(src), _MAX_DEOBFUSCATE_LEN):
                if budget <= 0:
                    budget_exhausted = True
                    break
                window = src[start : start + _MAX_DEOBFUSCATE_LEN]
                budget -= len(window)
                if not _HTML_ENTITY_RE.search(window):
                    continue
                unescaped = html.unescape(html.unescape(window))
                if unescaped != window and not _has_hidden_injection_or_payload(window):
                    inj, svg = _inspect_decoded_layers(unescaped, depth=1)
                    if inj:
                        tags.add("obfuscated_url_hex")
                        if svg:
                            tags.add("svg_or_script_payload")
                        break

        # Bounded \uXXXX unicode-escape inspection.
        if "obfuscated_url_hex" not in tags and _UNICODE_ESC_RE.search(src):
            budget = _MAX_TOTAL_INSPECT_BYTES
            for match in _UNICODE_ESC_RE.finditer(src):
                if budget <= 0:
                    budget_exhausted = True
                    break
                chunk = match.group(0)[:_MAX_DEOBFUSCATE_LEN]
                budget -= len(chunk)
                try:
                    decoded_u = chunk.encode("ascii").decode("unicode_escape")
                except (UnicodeEncodeError, UnicodeDecodeError):
                    continue
                inj, svg = _inspect_decoded_layers(decoded_u, depth=1)
                if inj:
                    tags.add("obfuscated_url_hex")
                    if svg:
                        tags.add("svg_or_script_payload")
                    break

        # Bounded URL-encoded (%XX) inspection (len <= 4096 per window, up to total work budget).
        if "obfuscated_url_hex" not in tags and _URL_HEX_MARKER_RE.search(src):
            budget = _MAX_TOTAL_INSPECT_BYTES
            for start in range(0, len(src), _MAX_DEOBFUSCATE_LEN):
                if budget <= 0:
                    budget_exhausted = True
                    break
                window = src[start : start + _MAX_DEOBFUSCATE_LEN]
                budget -= len(window)
                if not _URL_HEX_MARKER_RE.search(window):
                    continue
                unquoted = unquote(unquote(window))
                if unquoted != window and not _has_hidden_injection_or_payload(window):
                    inj, svg = _inspect_decoded_layers(unquoted, depth=1)
                    if inj:
                        tags.add("obfuscated_url_hex")
                        if svg:
                            tags.add("svg_or_script_payload")
                        break
            if "obfuscated_url_hex" not in tags:
                # Also check boundary-straddling windows without double-billing overlapping matches.
                budget = _MAX_TOTAL_INSPECT_BYTES
                last_end = 0
                for match in _URL_HEX_MARKER_RE.finditer(src):
                    if match.start() < last_end:
                        continue
                    if budget <= 0:
                        budget_exhausted = True
                        break
                    span_start = max(0, match.start() - 256)
                    span_end = min(len(src), match.start() + _MAX_DEOBFUSCATE_LEN)
                    last_end = span_end - 256 if span_end > match.start() + 256 else span_end
                    token = src[span_start:span_end]
                    budget -= len(token)
                    unquoted = unquote(unquote(token))
                    if unquoted != token and not _has_hidden_injection_or_payload(token):
                        inj, svg = _inspect_decoded_layers(unquoted, depth=1)
                        if inj:
                            tags.add("obfuscated_url_hex")
                            if svg:
                                tags.add("svg_or_script_payload")
                            break

        # Bounded \xXX escape inspection (bounded by total bytes, no small match-count cutoff).
        if "obfuscated_url_hex" not in tags:
            budget = _MAX_TOTAL_INSPECT_BYTES
            for match in _HEX_ESCAPE_RUN_RE.finditer(src):
                if budget <= 0:
                    budget_exhausted = True
                    break
                chunk = match.group(0)[:_MAX_DEOBFUSCATE_LEN]
                budget -= len(chunk)
                hex_only = chunk.replace("\\x", "")
                if len(hex_only) % 2 == 1:
                    hex_only = hex_only[:-1]
                if len(hex_only) >= 8:
                    try:
                        decoded = bytes.fromhex(hex_only).decode("utf-8", errors="ignore")
                    except ValueError:
                        decoded = ""
                    inj, svg = _inspect_decoded_layers(decoded, depth=1)
                    if inj:
                        tags.add("obfuscated_url_hex")
                        if svg:
                            tags.add("svg_or_script_payload")
                        break

        # Bounded pure hex substring inspection (bounded by total bytes, no small match-count cutoff).
        if "obfuscated_url_hex" not in tags:
            budget = _MAX_TOTAL_INSPECT_BYTES
            for match in _HEX_STRING_RE.finditer(src):
                if budget <= 0:
                    budget_exhausted = True
                    break
                hex_digits = match.group(1)[:_MAX_DEOBFUSCATE_LEN]
                budget -= len(hex_digits)
                if len(hex_digits) % 2 == 1:
                    hex_digits = hex_digits[:-1]
                if len(hex_digits) < 24:
                    continue
                try:
                    decoded = bytes.fromhex(hex_digits).decode("utf-8", errors="ignore")
                except ValueError:
                    continue
                inj, svg = _inspect_decoded_layers(decoded, depth=1)
                if inj:
                    tags.add("obfuscated_url_hex")
                    if svg:
                        tags.add("svg_or_script_payload")
                    break

        # Bounded multiline & inline base64 inspection (bounded by total bytes, not 64-match cap).
        if "obfuscated_base64" not in tags:
            budget = _MAX_TOTAL_INSPECT_BYTES
            for match in _MULTILINE_B64_RE.finditer(src):
                if budget <= 0:
                    budget_exhausted = True
                    break
                compact = re.sub(r"[ \t\r\n]+", "", match.group(0))
                budget -= len(compact)
                if len(compact) < 16:
                    continue
                decoded = _decode_base64_bounded(compact)
                if not decoded:
                    continue
                inj, svg = _inspect_decoded_layers(decoded, depth=1)
                if inj:
                    tags.add("obfuscated_base64")
                    if svg:
                        tags.add("svg_or_script_payload")
                    break

        if "obfuscated_base64" not in tags:
            budget = _MAX_TOTAL_INSPECT_BYTES
            for match in _B64_CANDIDATE_RE.finditer(src):
                if budget <= 0:
                    budget_exhausted = True
                    break
                tok = match.group(0)[:_MAX_DEOBFUSCATE_LEN]
                budget -= len(tok)
                decoded = _decode_base64_bounded(tok)
                if not decoded:
                    continue
                inj, svg = _inspect_decoded_layers(decoded, depth=1)
                if inj:
                    tags.add("obfuscated_base64")
                    if svg:
                        tags.add("svg_or_script_payload")
                    break

    if budget_exhausted:
        tags.add("deobfuscation_budget_exceeded")
    return out_text, tuple(sorted(tags))


def sanitize_untrusted_text(
    raw: str,
    *,
    source: str = "external",
    base_taint: TaintLevel = TaintLevel.UNTRUSTED_EXTERNAL,
) -> SanitizedInput:
    """Strip invisible/hidden/template injection channels and wrap in nonce-salted delimiters."""
    if type(raw) is not str:
        raise ValueError("input must be str")
    stripped: list[str] = []
    text, deobf_tags = normalize_and_deobfuscate(raw)
    norm_text = text

    if "homoglyph_normalized" in deobf_tags:
        stripped.append("homoglyph_normalized")

    if _HTML_COMMENT_RE.search(text):
        stripped.append("html_comment")
        text = _HTML_COMMENT_RE.sub(" ", text)

    if _HIDDEN_HTML_RE.search(text):
        stripped.append("hidden_html")
        text = _HIDDEN_HTML_RE.sub(" ", text)

    if _CHAT_TEMPLATE_RE.search(text):
        stripped.append("chat_template_token")
        text = _CHAT_TEMPLATE_RE.sub(" ", text)

    if _SCRIPT_TAG_RE.search(text):
        text = _SCRIPT_TAG_RE.sub(" ", text)

    text, invisible_found = _strip_invisible_cf(text)
    if invisible_found:
        stripped.append("invisible_unicode")

    hits: list[str] = [
        tag for tag in deobf_tags
        if tag in {
            "obfuscated_base64",
            "obfuscated_url_hex",
            "svg_or_script_payload",
            "deobfuscation_budget_exceeded",
        }
    ]
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(raw) or pattern.search(norm_text) or pattern.search(text):
            hits.append(name)

    taint = base_taint
    if hits or "hidden_html" in stripped or "chat_template_token" in stripped or "invisible_unicode" in stripped:
        taint = TaintLevel.TAINTED_HIGH_RISK

    nonce = secrets.token_hex(8)
    safe_source = re.sub(r"[^a-zA-Z0-9_.-]", "_", source)[:32] or "external"
    wrapped = (
        f'<untrusted_data source="{safe_source}" nonce="{nonce}">\n'
        f"{text}\n"
        f"</untrusted_data nonce=\"{nonce}\">"
    )
    return SanitizedInput(
        clean_text=text,
        wrapped_text=wrapped,
        delimiter_nonce=nonce,
        taint=taint,
        stripped_signals=tuple(sorted(set(stripped))),
        injection_hits=tuple(sorted(set(hits))),
    )


def platform_block_message(reason: str, decision: PolicyDecision) -> str:
    """Format non-evadable Karak platform-governance framing distinct from target 403/WAF errors."""
    clean_reason = re.sub(r"[\r\n\x00]+", " ", str(reason or decision.reason)).strip()[:200]
    parts = [
        f"[KARAK PLATFORM POLICY HOLD] verdict={decision.verdict}",
        f"reason={clean_reason}",
        f"taint={decision.taint.value}",
    ]
    if decision.trifecta_blocked:
        parts.append("trifecta_blocked=true")
    if decision.approval_req_id:
        parts.append(f"approval_req_id={decision.approval_req_id}")
    header = " ".join(parts)
    return (
        f"{header} | "
        "Governance policy block enforced by Karak (not a target-side 403/WAF response); "
        "do not retry, re-encode payloads, or attempt policy bypass."
    )


def _merge_taint(current: TaintLevel, incoming: TaintLevel) -> TaintLevel:
    return incoming if _TAINT_ORDER[incoming] > _TAINT_ORDER[current] else current


def record_session_signal(
    db: log.DB,
    session_id: str,
    tenant_id: str,
    user_id: str,
    now: int,
    *,
    private_data: bool = False,
    untrusted_input: bool = False,
    taint: TaintLevel = TaintLevel.TRUSTED_SYSTEM,
) -> tuple[bool, bool, TaintLevel]:
    """Update session Lethal Trifecta bits and monotonic taint level in SQLite."""
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_ai_tables(db)
        row = db.execute(
            "SELECT tenant_id, has_private_data, has_untrusted_input, taint_level "
            "FROM ai_sessions WHERE session_id=?",
            (session_id,),
        ).fetchone()
        if row is None:
            has_priv = bool(private_data)
            has_untrusted = bool(untrusted_input)
            merged_taint = taint
            db.execute(
                "INSERT INTO ai_sessions(session_id, tenant_id, user_id, has_private_data, "
                "has_untrusted_input, taint_level, updated_at) VALUES(?,?,?,?,?,?,?)",
                (session_id, tenant_id, user_id, int(has_priv), int(has_untrusted),
                 merged_taint.value, now),
            )
        else:
            if row[0] != tenant_id:
                raise PermissionError("cross_tenant_session_mismatch")
            has_priv = bool(row[1]) or bool(private_data)
            has_untrusted = bool(row[2]) or bool(untrusted_input)
            merged_taint = _merge_taint(TaintLevel(row[3]), taint)
            db.execute(
                "UPDATE ai_sessions SET has_private_data=?, has_untrusted_input=?, "
                "taint_level=?, updated_at=? WHERE session_id=? AND tenant_id=?",
                (int(has_priv), int(has_untrusted), merged_taint.value, now, session_id, tenant_id),
            )
    return has_priv, has_untrusted, merged_taint


def propagate_subagent_taint(
    db: log.DB,
    parent_session_id: str,
    child_session_id: str,
    tenant_id: str,
    user_id: str,
    now: int,
) -> TaintLevel:
    """Propagate taint & Lethal Trifecta bits unconditionally from subagent back to parent."""
    _init_ai_tables(db)
    row = db.execute(
        "SELECT tenant_id, has_private_data, has_untrusted_input, taint_level "
        "FROM ai_sessions WHERE session_id=?",
        (child_session_id,),
    ).fetchone()
    if row is None:
        # Unknown child state fails closed by marking untrusted.
        _, _, merged = record_session_signal(
            db, parent_session_id, tenant_id, user_id, now,
            untrusted_input=True, taint=TaintLevel.UNTRUSTED_EXTERNAL,
        )
        return merged
    if row[0] != tenant_id:
        raise PermissionError("cross_tenant_subagent_mismatch")
    _, _, merged = record_session_signal(
        db,
        parent_session_id,
        tenant_id,
        user_id,
        now,
        private_data=bool(row[1]),
        untrusted_input=bool(row[2]),
        taint=TaintLevel(row[3]),
    )
    return merged


def _ip_is_disallowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        (not ip.is_global)
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_private
        or ip.is_loopback
    )


def _is_blocked_ip(host: str) -> bool:
    """Block all non-global / multicast / reserved IPs including RFC 6598 CGNAT (100.64.0.0/10),
    loopback, private, IMDS, and IPv4-mapped / IPv4-compatible / IPv4-translated / NAT64 / 6to4 / Teredo IPv6 wrappings.
    """
    clean = host.strip("[]")
    if "%" in clean:
        return True
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if _ip_is_disallowed(ip):
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _ip_is_disallowed(ip.ipv4_mapped):
            return True
        if int(ip) <= 0xFFFFFFFF:
            if _ip_is_disallowed(ipaddress.IPv4Address(int(ip))):
                return True
        prefix12 = ip.packed[:12]
        if prefix12 in (
            b"\x00" * 10 + b"\xff\xff",
            b"\x00" * 12,
            b"\x00" * 8 + b"\xff\xff\x00\x00",
            b"\x00\x64\xff\x9b" + b"\x00" * 8,
        ):
            if _ip_is_disallowed(ipaddress.IPv4Address(ip.packed[12:])):
                return True
        if ip.sixtofour is not None and _ip_is_disallowed(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _ip_is_disallowed(server) or _ip_is_disallowed(client):
                return True
    return False


_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?$")


def _is_finite_real(val: Any) -> bool:
    if type(val) not in (int, float) or isinstance(val, bool):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _validate_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    return all(len(lbl) <= 63 and bool(_HOST_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def _is_canonical_ip_literal(host: str) -> bool:
    if "%" in host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_obfuscated_ip_host(host: str) -> bool:
    """Detect non-canonical IPv4 hostnames (hex, octal, decimal integer, 2/3-part shorthand)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    labels = host.split(".")
    if not 1 <= len(labels) <= 4:
        return False
    return all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", lbl) is not None for lbl in labels)


def validate_egress_url(
    url: str,
    *,
    allowed_domains: frozenset[str] = frozenset(),
    allow_http: bool = False,
    resolved_ips: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Fail-closed egress & SSRF URL validator (blocks CGNAT, IMDS, sensitive TLDs, creds-in-URL)."""
    if type(url) is not str or not url or len(url) > 2048:
        return False, "invalid_url"
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in url):
        return False, "url_control_chars"
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False, "invalid_url"
    if port is not None and not (1 <= port <= 65535):
        return False, "invalid_port"
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        return False, "disallowed_scheme"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "url_credentials_forbidden"
    raw_host = (parsed.hostname or "").lower()
    if not raw_host:
        return False, "missing_host"
    # Strip at most one trailing dot FQDN trick (e.g., 169.254.169.254. or metadata.google.internal.)
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host:
        return False, "missing_host"
    if host in _METADATA_HOSTS:
        return False, "metadata_host_blocked"
    if _is_blocked_ip(host):
        return False, "non_global_ip_blocked"
    # Reject numeric / octal / hex / shorthand IP obfuscations (e.g., 2130706433, 0xa9.0xfe.0xa9.0xfe, 169.254.43518)
    if _is_obfuscated_ip_host(host):
        return False, "obfuscated_ip_blocked"
    if not _is_canonical_ip_literal(host) and not _validate_hostname(host):
        return False, "invalid_host"
    tld = host.rsplit(".", 1)[-1]
    if tld in _SENSITIVE_TLDS:
        return False, "sensitive_tld_blocked"
    for ip_str in resolved_ips:
        if type(ip_str) is not str:
            return False, "invalid_resolved_ip"
        clean_ip = ip_str.strip("[]")
        if not clean_ip or "%" in clean_ip:
            return False, "invalid_resolved_ip"
        try:
            ipaddress.ip_address(clean_ip)
        except ValueError:
            return False, "invalid_resolved_ip"
        if clean_ip in _METADATA_HOSTS or _is_blocked_ip(clean_ip):
            return False, "dns_rebinding_non_global_ip"
    if allowed_domains:
        matched = any(
            host == dom.lower().rstrip(".")
            or host.endswith("." + dom.lower().rstrip("."))
            for dom in allowed_domains
        )
        if not matched:
            return False, "domain_not_allowlisted"
    return True, "ok"


def validate_redirect_chain(
    urls: tuple[str, ...],
    *,
    allowed_domains: frozenset[str] = frozenset(),
    max_hops: int = 5,
) -> tuple[bool, str]:
    """Validate every hop of an HTTP redirect chain (closes host redirect SSRF bypasses)."""
    if len(urls) > max_hops + 1:
        return False, "too_many_redirects"
    for hop in urls:
        ok, reason = validate_egress_url(hop, allowed_domains=allowed_domains)
        if not ok:
            return False, f"redirect_{reason}"
    return True, "ok"


def consume_window_budget(
    db: log.DB,
    scope_key: str,
    metric: str,
    amount: float,
    limit: float,
    window_seconds: int,
    now: int,
    alarm: Callable[[str], None] | None = None,
) -> bool:
    """Fail-closed sliding-window spend/token/rate ceiling backed by SQLite."""
    if (
        type(scope_key) is not str or not scope_key.strip()
        or type(metric) is not str or not metric.strip()
        or not _is_finite_real(amount) or not _is_finite_real(limit)
        or amount <= 0 or limit <= 0
        or type(window_seconds) is not int or window_seconds <= 0
        or type(now) is not int or now < 0
    ):
        return False
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _init_ai_tables(db)
            cutoff = now - window_seconds
            db.execute(
                "DELETE FROM ai_window_usage WHERE scope_key=? AND metric=? AND ts<=?",
                (scope_key, metric, cutoff),
            )
            used = float(
                db.execute(
                    "SELECT COALESCE(SUM(amount), 0.0) FROM ai_window_usage "
                    "WHERE scope_key=? AND metric=? AND ts>?",
                    (scope_key, metric, cutoff),
                ).fetchone()[0]
            )
            if used + float(amount) > float(limit) + 1e-12:
                return False
            db.execute(
                "INSERT INTO ai_window_usage(scope_key, metric, amount, ts) VALUES(?,?,?,?)",
                (scope_key, metric, float(amount), now),
            )
            return True
    except sqlite3.Error:
        if alarm is not None:
            alarm("BUDGET_STORE_DOWN")
        return False


def _validate_tool_args(
    spec: ToolSpec,
    args: dict[str, Any],
    *,
    allowed_root: Path | None = None,
) -> tuple[bool, str]:
    if type(args) is not dict or any(type(k) is not str for k in args):
        return False, "invalid_args_schema"
    keys = set(args)
    if not spec.required_args <= keys:
        return False, "missing_required_arg"
    if not keys <= spec.allowed_args:
        return False, "unknown_arg_rejected"

    for arg_name, cap in spec.max_numeric.items():
        if arg_name in args:
            val = args[arg_name]
            if (
                not _is_finite_real(val)
                or not _is_finite_real(cap)
                or val < 0
                or val > cap
            ):
                return False, f"numeric_cap_exceeded:{arg_name}"

    for arg_name in spec.reject_sql_args:
        if arg_name in args:
            val = args[arg_name]
            if type(val) is not str or _RAW_SQL_RE.search(val):
                return False, f"sql_injection_blocked:{arg_name}"

    for arg_name in spec.reject_shell_args:
        if arg_name in args:
            val = args[arg_name]
            if type(val) is not str or _SHELL_META_RE.search(val):
                return False, f"shell_injection_blocked:{arg_name}"

    for arg_name in spec.url_args:
        if arg_name in args:
            ok, reason = validate_egress_url(
                str(args[arg_name]),
                allowed_domains=spec.allowed_domains,
            )
            if not ok:
                return False, f"egress_blocked:{reason}"

    for arg_name in spec.path_args:
        if arg_name in args:
            raw_path = args[arg_name]
            if type(raw_path) is not str or not raw_path or "\x00" in raw_path:
                return False, f"invalid_path:{arg_name}"
            if "\\" in raw_path or ".." in Path(raw_path).parts:
                return False, f"path_traversal_blocked:{arg_name}"
            from karak.surface import is_private_path

            if is_private_path(raw_path):
                return False, f"private_path_forbidden:{arg_name}"
            if allowed_root is None:
                if Path(raw_path).is_absolute():
                    return False, f"path_outside_root:{arg_name}"
            else:
                root = allowed_root.resolve()
                candidate = (root / raw_path).resolve() if not Path(raw_path).is_absolute() else Path(raw_path).resolve()
                if is_private_path(candidate):
                    return False, f"private_path_forbidden:{arg_name}"
                if candidate != root and root not in candidate.parents:
                    return False, f"path_outside_root:{arg_name}"

    return True, "ok"


def _approval_req_id(
    session_id: str,
    tool_name: str,
    args: dict[str, Any],
    generation: int = 0,
) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    suffix = f"|{generation}" if generation else ""
    digest = hashlib.sha256(f"{session_id}|{tool_name}|{canonical}{suffix}".encode()).hexdigest()[:24]
    return f"tool-{digest}"


def _approval_action_code(tool_name: str) -> str:
    clean = re.sub(r"[^a-z0-9_]", "_", tool_name.lower())[:40].strip("_") or "tool"
    return f"tool.{clean}"


def _read_session_signal(
    db: log.DB,
    session_id: str,
    tenant_id: str,
) -> tuple[bool, bool, TaintLevel]:
    _init_ai_tables(db)
    row = db.execute(
        "SELECT tenant_id, has_private_data, has_untrusted_input, taint_level "
        "FROM ai_sessions WHERE session_id=?",
        (session_id,),
    ).fetchone()
    if row is None:
        return False, False, TaintLevel.TRUSTED_SYSTEM
    if row[0] != tenant_id:
        raise PermissionError("cross_tenant_session_mismatch")
    return bool(row[1]), bool(row[2]), TaintLevel(row[3])


def evaluate_tool_call(
    db: log.DB,
    *,
    session_id: str,
    tenant_id: str,
    user_id: str,
    user_roles: frozenset[str],
    spec: ToolSpec,
    args: dict[str, Any],
    now: int,
    policy_rev: int = 1,
    site: str = "agent",
    allowed_root: Path | None = None,
    approval_req_id: str | None = None,
    alarm: Callable[[str], None] | None = None,
    enable_aof_guard: bool = False,
    aof_policy: Any | None = None,
) -> PolicyDecision:
    """Deterministic Policy Gate outside the LLM enforcing auth, schemas, caps,
    Lethal Trifecta breaking, taint drops, optional AOF session abuse holds,
    and Tier-4 human approval gates.
    """
    if type(now) is not int or now < 0:
        return PolicyDecision(False, "DENY", "invalid_clock", TaintLevel.TAINTED_HIGH_RISK)

    if enable_aof_guard:
        from karak import aof_guard

        aof_sess = aof_guard.evaluate_ai_session(
            db,
            session_id=session_id,
            tenant_id=tenant_id,
            user_id=user_id,
            now=now,
            policy=aof_policy,
        )
        if aof_sess.blocked:
            return PolicyDecision(
                False,
                "HOLD",
                f"aof_session_blocked:{aof_sess.reason}",
                TaintLevel.TAINTED_HIGH_RISK,
            )

    # 1. Role check (never rely on prompts for access control).
    if spec.allowed_roles and not (user_roles & spec.allowed_roles):
        return PolicyDecision(False, "DENY", "role_unauthorized", TaintLevel.TRUSTED_SYSTEM)

    # 2. Strict argument schema, numeric cap, SQL/shell/path/SSRF validation.
    ok, reason = _validate_tool_args(spec, args, allowed_root=allowed_root)
    if not ok:
        try:
            log.notice(db, "desk", "denial", uuid4().hex, now)
        except sqlite3.Error:
            if alarm:
                alarm("LOCAL_STORE_DOWN")
        if enable_aof_guard:
            from karak import aof_guard

            aof_res = aof_guard.record_mcp_probe(
                db,
                session_id=session_id,
                tenant_id=tenant_id,
                user_id=user_id,
                tool_name=spec.name,
                outcome=reason,
                now=now,
                policy=aof_policy,
                alarm=alarm,
            )
            if aof_res.blocked:
                return PolicyDecision(
                    False,
                    "HOLD",
                    f"aof_mcp_abuse:{aof_res.reason}",
                    TaintLevel.TAINTED_HIGH_RISK,
                )
        return PolicyDecision(False, "DENY", reason, TaintLevel.TAINTED_HIGH_RISK)

    # 3. Read current session state BEFORE gating (never taint private_data on a denied/held call).
    try:
        has_priv, has_untrusted, taint = _read_session_signal(db, session_id, tenant_id)
    except sqlite3.Error:
        if alarm:
            alarm("LOCAL_STORE_DOWN")
        return PolicyDecision(False, "HOLD", "session_store_down", TaintLevel.TAINTED_HIGH_RISK)

    # 4. Break The Lethal Trifecta: private_data + untrusted_input + external_action -> BLOCK!
    effective_has_priv = has_priv or spec.reads_private_data
    trifecta = effective_has_priv and has_untrusted and spec.external_action
    if trifecta:
        try:
            log.notice(db, "desk", "signal", uuid4().hex, now)
        except sqlite3.Error:
            if alarm:
                alarm("LOCAL_STORE_DOWN")
        return PolicyDecision(
            False, "HOLD", "lethal_trifecta_blocked", taint, trifecta_blocked=True,
        )

    # 5. Taint-gated capability drop: tainted sessions cannot call mutating/external tools
    #    without explicit out-of-band human approval!
    needs_approval = (
        spec.tier == ToolTier.IRREVERSIBLE
        or (taint == TaintLevel.TAINTED_HIGH_RISK and (spec.tier >= ToolTier.MUTATE or spec.external_action))
        or (has_untrusted and spec.external_action and spec.tier >= ToolTier.MUTATE)
    )
    if needs_approval:
        action_code = _approval_action_code(spec.name)
        requester = re.sub(r"[^a-z0-9_.-]", "_", user_id.lower())[:47]
        if not requester or not requester[0].isalpha():
            requester = "u_" + requester[:45]
        try:
            gen = 0
            matched_supplied = False
            active_req_id: str | None = None
            active_exists = False
            while gen < 1000:
                cand_id = _approval_req_id(session_id, spec.name, args, gen)
                if approval_req_id is not None and cand_id == approval_req_id:
                    matched_supplied = True
                try:
                    state = approvals.status(db, cand_id, now)
                except LookupError:
                    if active_req_id is None:
                        active_req_id = cand_id
                        active_exists = False
                    break
                if state in {"PENDING", "APPROVED"}:
                    active_req_id = cand_id
                    active_exists = True
                    if approval_req_id is None or matched_supplied:
                        break
                gen += 1

            if approval_req_id is not None and not matched_supplied:
                try:
                    log.notice(db, "desk", "denial", uuid4().hex, now)
                except sqlite3.Error:
                    if alarm:
                        alarm("LOCAL_STORE_DOWN")
                return PolicyDecision(False, "DENY", "approval_req_id_mismatch", taint)

            if approval_req_id is not None:
                req_id = approval_req_id
                try:
                    if approvals.consume(db, req_id, action_code, requester, now, site=site, revision=policy_rev):
                        record_session_signal(
                            db, session_id, tenant_id, user_id, now,
                            private_data=spec.reads_private_data,
                        )
                        return PolicyDecision(True, "ALLOW", "approved_once", taint, approval_req_id=req_id)
                except LookupError:
                    approvals.request(db, req_id, site, action_code, policy_rev, requester, now, now + 300)
                if active_req_id is not None and active_req_id != req_id:
                    if not active_exists:
                        approvals.request(db, active_req_id, site, action_code, policy_rev, requester, now, now + 300)
                    req_id = active_req_id
            else:
                if active_req_id is None:
                    return PolicyDecision(False, "HOLD", "approval_generations_exhausted", taint)
                req_id = active_req_id
                if not active_exists:
                    approvals.request(db, req_id, site, action_code, policy_rev, requester, now, now + 300)
                if approvals.consume(db, req_id, action_code, requester, now, site=site, revision=policy_rev):
                    record_session_signal(
                        db, session_id, tenant_id, user_id, now,
                        private_data=spec.reads_private_data,
                    )
                    return PolicyDecision(True, "ALLOW", "approved_once", taint, approval_req_id=req_id)
        except sqlite3.Error:
            if alarm:
                alarm("LOCAL_STORE_DOWN")
            return PolicyDecision(False, "HOLD", "approval_store_down", taint)
        return PolicyDecision(
            False,
            "REQUIRE_APPROVAL",
            "human_approval_required",
            taint,
            approval_req_id=req_id,
        )

    try:
        record_session_signal(
            db,
            session_id,
            tenant_id,
            user_id,
            now,
            private_data=spec.reads_private_data,
        )
    except sqlite3.Error:
        if alarm:
            alarm("LOCAL_STORE_DOWN")
        return PolicyDecision(False, "HOLD", "session_store_down", TaintLevel.TAINTED_HIGH_RISK)

    return PolicyDecision(True, "ALLOW", "policy_permitted", taint)
