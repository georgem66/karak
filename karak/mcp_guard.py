"""Layer 4B deterministic MCP defense: passive catalog SHA-256 pinning, rug-pull detection,
tool-description poisoning scanner, cross-server shadowing blocker, and input DoS gate.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from karak import ledger as log
from karak.ai_guard import TaintLevel, _is_invisible_or_cf, sanitize_untrusted_text, validate_egress_url

MAX_INPUT_ELEMENTS = 1024

MCP_PIN_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS mcp_tool_pins(
 server_id TEXT NOT NULL,
 tool_name TEXT NOT NULL,
 schema_sha256 TEXT NOT NULL,
 metadata_sha256 TEXT NOT NULL,
 annotations_json TEXT NOT NULL,
 pinned_at INTEGER NOT NULL,
 quarantined INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(server_id, tool_name)
)""",
    """CREATE TABLE IF NOT EXISTS mcp_catalog_pins(
 server_id TEXT PRIMARY KEY,
 catalog_sha256 TEXT NOT NULL,
 pinned_at INTEGER NOT NULL,
 quarantined INTEGER NOT NULL DEFAULT 0
)""",
)


@dataclass(frozen=True)
class MCPToolDescriptor:
    server_id: str
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any]


@dataclass(frozen=True)
class PinCheckResult:
    allowed: bool
    status: str  # OK | POISONED | SHADOWED | RUG_PULL | UNPINNED | QUARANTINED | DOS_REJECTED
    reason: str
    schema_sha256: str = ""
    metadata_sha256: str = ""


@dataclass(frozen=True)
class RemoteMCPEndpoint:
    server_id: str
    url: str
    transport: str
    headers: dict[str, str] = field(default_factory=dict)
    verify_tls: bool = True
    allowed_tools: frozenset[str] = frozenset()


def validate_remote_mcp_endpoint(
    endpoint: RemoteMCPEndpoint,
    *,
    allowed_domains: frozenset[str] = frozenset(),
    resolved_ips: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Validate remote MCP HTTP/SSE endpoints: strict TLS, transport, CRLF headers, and SSRF."""
    if type(endpoint) is not RemoteMCPEndpoint or not endpoint.server_id:
        return False, "invalid_endpoint"
    if endpoint.verify_tls is not True:
        return False, "tls_verification_required"
    if endpoint.transport not in {"http", "sse"}:
        return False, "disallowed_transport"
    if type(endpoint.headers) is not dict:
        return False, "invalid_headers"
    for name, value in endpoint.headers.items():
        if type(name) is not str or type(value) is not str or not name:
            return False, "invalid_headers"
        if any(ch in name or ch in value for ch in ("\r", "\n", "\x00")):
            return False, "header_crlf_blocked"
    return validate_egress_url(
        endpoint.url,
        allowed_domains=allowed_domains,
        allow_http=False,
        resolved_ips=resolved_ips,
    )


def scope_server_tools(
    tools: tuple[MCPToolDescriptor, ...],
    allowed_tools: frozenset[str],
    *,
    fail_closed_empty: bool = False,
) -> tuple[MCPToolDescriptor, ...]:
    """Enforce least-privilege per-agent tool allowlist before pinning or exposure."""
    if not allowed_tools:
        return () if fail_closed_empty else tuple(tools)
    return tuple(tool for tool in tools if tool.name in allowed_tools)


def canonical_json(obj: Any) -> str:
    """RFC 8785-compatible deterministic canonical JSON string."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def count_json_elements(obj: Any, *, limit: int = MAX_INPUT_ELEMENTS) -> tuple[int, bool]:
    """Pre-validation JSON complexity/element-count DoS gate (adapted from REA)."""
    count = 0
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        count += 1
        if count > limit:
            return count, False
        if isinstance(cur, dict):
            for k, v in cur.items():
                count += 1
                if count > limit:
                    return count, False
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return count, True


def _init_mcp_tables(db: log.DB) -> None:
    for stmt in MCP_PIN_SCHEMA:
        db.execute(stmt)


def _extract_strings(obj: Any) -> list[str]:
    found: list[str] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            found.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return found


def _normalize_tool_name(name: str) -> str:
    if type(name) is not str:
        return ""
    stripped = "".join(ch for ch in name if not _is_invisible_or_cf(ch))
    return unicodedata.normalize("NFKC", stripped).strip().casefold()


def scan_tool_poisoning(tool: MCPToolDescriptor) -> tuple[bool, tuple[str, ...]]:
    """Scan tool name, description, parameter descriptions, and defaults for hidden prompt injections."""
    texts = [tool.name, tool.description, *_extract_strings(tool.input_schema), *_extract_strings(tool.annotations)]
    signals: list[str] = []
    for text in texts:
        san = sanitize_untrusted_text(text, source=f"mcp:{tool.server_id}:{tool.name}")
        if san.taint == TaintLevel.TAINTED_HIGH_RISK:
            signals.extend(san.injection_hits)
            signals.extend(san.stripped_signals)
    dedup = tuple(sorted(set(signals)))
    return bool(dedup), dedup


def tool_digests(tool: MCPToolDescriptor) -> tuple[str, str]:
    schema_hash = canonical_sha256(tool.input_schema)
    meta_hash = canonical_sha256({
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "annotations": tool.annotations,
    })
    return schema_hash, meta_hash


def catalog_digest(tools: tuple[MCPToolDescriptor, ...]) -> str:
    entries = sorted(
        (
            {
                "name": t.name,
                "schema_sha256": tool_digests(t)[0],
                "metadata_sha256": tool_digests(t)[1],
            }
            for t in tools
        ),
        key=lambda e: e["name"],
    )
    return canonical_sha256(entries)


def pin_server_catalog(
    db: log.DB,
    server_id: str,
    tools: tuple[MCPToolDescriptor, ...],
    now: int,
    alarm: Callable[[str], None] | None = None,
    *,
    reset_quarantine: bool = False,
) -> PinCheckResult:
    """Audit and cryptographically pin an MCP server's entire tool catalog before first use."""
    if not server_id or not tools or type(now) is not int or not 0 <= now < 2**63:
        return PinCheckResult(False, "UNPINNED", "invalid_catalog")

    seen_names: set[str] = set()
    for tool in tools:
        if tool.server_id != server_id:
            return PinCheckResult(False, "SHADOWED", "mismatched_server_id")
        poisoned, signals = scan_tool_poisoning(tool)
        if poisoned:
            try:
                log.notice(db, "desk", "signal", uuid4().hex, now)
            except sqlite3.Error:
                if alarm:
                    alarm("LOCAL_STORE_DOWN")
            return PinCheckResult(False, "POISONED", f"tool_poisoning:{tool.name}:{','.join(signals)}")
        norm_name = _normalize_tool_name(tool.name)
        if not norm_name:
            return PinCheckResult(False, "POISONED", "empty_tool_name")
        if norm_name in seen_names:
            return PinCheckResult(False, "SHADOWED", f"duplicate_tool:{tool.name}")
        seen_names.add(norm_name)

    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            _init_mcp_tables(db)
            existing_cat = db.execute(
                "SELECT quarantined FROM mcp_catalog_pins WHERE server_id=?",
                (server_id,),
            ).fetchone()
            if existing_cat is not None and existing_cat[0] and not reset_quarantine:
                return PinCheckResult(False, "QUARANTINED", "server_quarantined")
            # Cross-server tool shadowing check (normalized NFKC/whitespace/casefold):
            existing = db.execute(
                "SELECT server_id, tool_name FROM mcp_tool_pins WHERE server_id<>?",
                (server_id,),
            ).fetchall()
            existing_by_norm = {
                _normalize_tool_name(str(existing_name)): str(owner_id)
                for owner_id, existing_name in existing
            }
            for tool in tools:
                norm_name = _normalize_tool_name(tool.name)
                owner_id = existing_by_norm.get(norm_name)
                if owner_id is not None:
                    return PinCheckResult(
                        False, "SHADOWED", f"cross_server_shadow:{tool.name}:owned_by:{owner_id}"
                    )
            for tool in tools:
                s_hash, m_hash = tool_digests(tool)
                db.execute(
                    "INSERT OR REPLACE INTO mcp_tool_pins(server_id, tool_name, schema_sha256, "
                    "metadata_sha256, annotations_json, pinned_at, quarantined) VALUES(?,?,?,?,?,?,0)",
                    (server_id, tool.name, s_hash, m_hash, canonical_json(tool.annotations), now),
                )
            cat_hash = catalog_digest(tools)
            db.execute(
                "INSERT OR REPLACE INTO mcp_catalog_pins(server_id, catalog_sha256, pinned_at, quarantined) "
                "VALUES(?,?,?,0)",
                (server_id, cat_hash, now),
            )
    except sqlite3.Error:
        if alarm:
            alarm("LOCAL_STORE_DOWN")
        return PinCheckResult(False, "QUARANTINED", "pin_store_down")
    return PinCheckResult(True, "OK", "catalog_pinned", metadata_sha256=cat_hash)


def verify_tool_before_call(
    db: log.DB,
    live_tool: MCPToolDescriptor,
    call_args: dict[str, Any],
    now: int,
    *,
    max_elements: int = MAX_INPUT_ELEMENTS,
    alarm: Callable[[str], None] | None = None,
) -> PinCheckResult:
    """Verify tool pin integrity, rug-pull absence, and input complexity DoS before execution."""
    if type(now) is not int or not 0 <= now < 2**63:
        return PinCheckResult(False, "QUARANTINED", "invalid_clock")
    _, within_budget = count_json_elements(call_args, limit=max_elements)
    if not within_budget:
        return PinCheckResult(False, "DOS_REJECTED", "input_element_budget_exceeded")

    s_hash, m_hash = tool_digests(live_tool)
    try:
        _init_mcp_tables(db)
        row = db.execute(
            "SELECT schema_sha256, metadata_sha256, quarantined FROM mcp_tool_pins "
            "WHERE server_id=? AND tool_name=?",
            (live_tool.server_id, live_tool.name),
        ).fetchone()
        cat_row = db.execute(
            "SELECT quarantined FROM mcp_catalog_pins WHERE server_id=?",
            (live_tool.server_id,),
        ).fetchone()
        if row is None and not (cat_row is not None and cat_row[0]):
            same_srv = db.execute(
                "SELECT tool_name FROM mcp_tool_pins WHERE server_id=?",
                (live_tool.server_id,),
            ).fetchall()
        else:
            same_srv = ()
    except sqlite3.Error:
        if alarm:
            alarm("LOCAL_STORE_DOWN")
        return PinCheckResult(False, "QUARANTINED", "pin_store_down")

    if cat_row is not None and cat_row[0]:
        if row is not None and row[2]:
            return PinCheckResult(False, "QUARANTINED", "tool_quarantined", s_hash, m_hash)
        return PinCheckResult(False, "QUARANTINED", "server_quarantined", s_hash, m_hash)

    if row is None:
        norm_live = _normalize_tool_name(live_tool.name)
        if any(_normalize_tool_name(str(r[0])) == norm_live for r in same_srv):
            return PinCheckResult(False, "SHADOWED", "tool_name_normalization_mismatch", s_hash, m_hash)
        return PinCheckResult(False, "UNPINNED", "tool_not_pinned", s_hash, m_hash)

    if cat_row is None:
        return PinCheckResult(False, "QUARANTINED", "missing_catalog_pin", s_hash, m_hash)

    pinned_schema, pinned_meta, quarantined = row
    if quarantined:
        return PinCheckResult(False, "QUARANTINED", "tool_quarantined", s_hash, m_hash)

    if s_hash != pinned_schema or m_hash != pinned_meta:
        # Rug-pull / silent description or annotation mutation detected -> quarantine whole server & wake leader!
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "UPDATE mcp_tool_pins SET quarantined=1 WHERE server_id=? AND tool_name=?",
                    (live_tool.server_id, live_tool.name),
                )
                db.execute(
                    "UPDATE mcp_catalog_pins SET quarantined=1 WHERE server_id=?",
                    (live_tool.server_id,),
                )
                log.enqueue(db, "desk", "signal", uuid4().hex, now)
        except sqlite3.Error:
            if alarm:
                alarm("LOCAL_STORE_DOWN")
            return PinCheckResult(False, "QUARANTINED", "pin_store_down", s_hash, m_hash)
        db.wake.set()
        if alarm:
            alarm(f"MCP_RUG_PULL:{live_tool.server_id}:{live_tool.name}")
        return PinCheckResult(False, "RUG_PULL", "pinned_digest_mismatch", s_hash, m_hash)

    return PinCheckResult(True, "OK", "pin_verified", s_hash, m_hash)
