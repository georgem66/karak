"""Phase 3 — Drop-In AI Security Gateway & LLMJacking Shield.

Plug-and-play HTTP reverse proxy (OpenAI / Anthropic / Ollama compatible) that lets any
app or coding agent gain Karak's 5-layer protection simply by pointing BASE_URL at Karak:
  - Server-side provider key vault (raw provider keys never reach client code/bundles)
  - Canary decoy API keys & honeypot endpoints -> instant HOLD + AOF block
  - Inline Layer-1 prompt sanitization & PII/secret scrubbing before upstream forwarding
  - Real-time LLMJacking TPM / RPM / USD spend & off-hours burst circuit breakers
  - Inline model tool_calls validation against ai_guard (Lethal Trifecta & arg safety)
  - AssetGate egress validation & trust_env=False (anti-SSRF / anti-proxy-hijack)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from karak import ai_guard, aof_guard, audit, ledger, network_guard, rag_guard, watch

MAX_GATEWAY_BODY_BYTES = 2 * 1024 * 1024
MAX_UPSTREAM_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_SCRUB_DEPTH = 16

_SUPPORTED_PATHS = frozenset({
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/api/chat",
    "/api/generate",
})
_HONEYPOT_PATHS = frozenset({
    "/v1/internal/admin/keys",
    "/v1/models/debug-dump",
    "/api/pull-unauth",
})


@dataclass(frozen=True)
class GatewayTenantPolicy:
    tenant_id: str
    client_token: str
    upstream_provider: str  # openai | anthropic | ollama | custom
    upstream_base_url: str
    max_rpm: int = 60
    max_tpm: int = 100_000
    max_usd_per_window: float = 25.0
    window_seconds: int = 60
    usd_per_1k_tokens: float = 0.01
    allowed_models: frozenset[str] = frozenset()
    block_on_high_risk_injection: bool = False
    off_hours_utc: frozenset[int] = frozenset()
    off_hours_max_tpm: int = 10_000
    tool_specs: dict[str, ai_guard.ToolSpec] = field(default_factory=dict)


@dataclass(frozen=True)
class GatewayResponse:
    status_code: int
    body: dict[str, Any]
    decision: str  # ALLOW | BLOCK | RATE_LIMIT | HOLD
    reason: str
    taint_level: str = "clean"
    redacted_fields: int = 0
    tokens_accounted: int = 0
    usd_accounted: float = 0.0


def _ensure_gateway_tables(db: ledger.DB) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS gateway_usage_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            model TEXT NOT NULL,
            tokens INTEGER NOT NULL,
            usd REAL NOT NULL,
            source_ip TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS gateway_circuit_breakers (
            tenant_id TEXT PRIMARY KEY,
            tripped_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        )
        """
    )


def _collect_strings_recursive(obj: Any, out: list[str], *, depth: int = 0) -> None:
    if depth > MAX_SCRUB_DEPTH:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for item in obj[:512]:
            _collect_strings_recursive(item, out, depth=depth + 1)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in {"text", "content", "input", "prompt", "instructions", "system", "arguments", "output"}:
                _collect_strings_recursive(v, out, depth=depth + 1)


def _extract_prompt_strings(payload: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    for key in ("prompt", "input", "instructions", "system", "messages"):
        if key in payload:
            _collect_strings_recursive(payload[key], texts, depth=0)
    return texts


def _scrub_payload_for_upstream(payload: dict[str, Any]) -> tuple[dict[str, Any], int, ai_guard.TaintLevel]:
    """Deep-scrub secrets/PII & inspect prompt injection signals across inbound LLM messages,
    including OpenAI Responses `instructions` and list-typed `input`.
    """
    redacted_count = 0
    max_taint = ai_guard.TaintLevel.TRUSTED_SYSTEM

    def _bump(t: ai_guard.TaintLevel) -> None:
        nonlocal max_taint
        order = {
            ai_guard.TaintLevel.TRUSTED_SYSTEM: 0,
            ai_guard.TaintLevel.USER_INPUT: 1,
            ai_guard.TaintLevel.UNTRUSTED_EXTERNAL: 2,
            ai_guard.TaintLevel.TAINTED_HIGH_RISK: 3,
        }
        if order[t] > order[max_taint]:
            max_taint = t

    def _scrub_str(text: str) -> str:
        nonlocal redacted_count
        san = ai_guard.sanitize_untrusted_text(text)
        _bump(san.taint)
        red = rag_guard.redact_pii_and_secrets(san.clean_text)
        if red.findings:
            redacted_count += len(red.findings)
        return red.text

    def _scrub_node(node: Any, *, depth: int = 0) -> Any:
        if depth > MAX_SCRUB_DEPTH:
            return node
        if isinstance(node, str):
            return _scrub_str(node)
        if isinstance(node, list):
            return [_scrub_node(item, depth=depth + 1) for item in node]
        if isinstance(node, dict):
            out_dict: dict[str, Any] = {}
            for k, v in node.items():
                if k in {"text", "content", "input", "prompt", "instructions", "system", "output"}:
                    out_dict[k] = _scrub_node(v, depth=depth + 1)
                else:
                    out_dict[k] = v
            return out_dict
        return node

    cloned = json.loads(json.dumps(payload))
    for key in ("prompt", "input", "instructions", "system", "messages"):
        if key in cloned:
            cloned[key] = _scrub_node(cloned[key], depth=0)
    return cloned, redacted_count, max_taint


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args) if raw_args.strip() else {}
        except ValueError:
            return {"__invalid_json__": raw_args[:128]}
        return parsed if isinstance(parsed, dict) else {}
    if isinstance(raw_args, dict):
        return raw_args
    return {}


def _extract_model_tool_calls(resp_json: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Extract OpenAI Chat, OpenAI Responses (`output[].function_call`), Anthropic (`tool_use`),
    and Ollama (`message.tool_calls`) tool calls returned by an upstream model response.
    """
    calls: list[tuple[str, dict[str, Any]]] = []

    def _append_tool_calls_list(tcalls: Any) -> None:
        if not isinstance(tcalls, list):
            return
        for tc in tcalls:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                calls.append((fn["name"], _parse_tool_args(fn.get("arguments", "{}"))))

    # OpenAI Chat Completions format
    choices = resp_json.get("choices")
    if isinstance(choices, list):
        for ch in choices:
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message")
            if isinstance(msg, dict):
                _append_tool_calls_list(msg.get("tool_calls"))

    # Ollama `/api/chat` top-level message.tool_calls format
    top_msg = resp_json.get("message")
    if isinstance(top_msg, dict):
        _append_tool_calls_list(top_msg.get("tool_calls"))

    # OpenAI Responses API `/v1/responses` output[].type == "function_call" (or nested content)
    outputs = resp_json.get("output")
    if isinstance(outputs, list):
        for item in outputs:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "function_call" and isinstance(item.get("name"), str):
                calls.append((item["name"], _parse_tool_args(item.get("arguments", "{}"))))
            elif isinstance(item.get("content"), list):
                for part in item["content"]:
                    if (
                        isinstance(part, dict)
                        and part.get("type") in {"function_call", "tool_use"}
                        and isinstance(part.get("name"), str)
                    ):
                        raw = part.get("arguments") if "arguments" in part else part.get("input", {})
                        calls.append((part["name"], _parse_tool_args(raw)))

    # Anthropic `/v1/messages` format
    content = resp_json.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                calls.append((block["name"], _parse_tool_args(block.get("input", {}))))
    return calls


def _estimate_tokens(payload: dict[str, Any], resp_json: dict[str, Any] | None = None) -> int:
    if isinstance(resp_json, dict):
        usage = resp_json.get("usage")
        if isinstance(usage, dict):
            total = usage.get("total_tokens")
            if isinstance(total, int) and total > 0:
                return total
            inp = int(usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0)
            out = int(usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0)
            if inp + out > 0:
                return inp + out
    chars = sum(len(s) for s in _extract_prompt_strings(payload))
    return max(1, (chars + 3) // 4)


def _detect_db_file_path(db: ledger.DB) -> Path | None:
    try:
        rows = db.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        name = str(row[1]) if len(row) > 1 else ""
        file_str = str(row[2]) if len(row) > 2 else ""
        if name == "main" and file_str and file_str != ":memory:":
            return Path(file_str)
    return None


class AIGateway:
    """Zero-trust AI Security Reverse Proxy & LLMJacking Circuit Breaker."""

    def __init__(
        self,
        db: ledger.DB,
        *,
        tenants: tuple[GatewayTenantPolicy, ...],
        provider_vault: dict[str, str],
        asset_gate: network_guard.AssetGate,
        canary_keys: frozenset[str] = frozenset(),
        aof_policy: aof_guard.AofPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = 15.0,
        db_path: Path | str | None = None,
    ) -> None:
        self._db = db
        self._db_owner_tid = threading.get_ident()
        self._db_path = Path(db_path) if db_path is not None else _detect_db_file_path(db)
        self._lock = threading.Lock()
        self._tenants = tuple(tenants)
        self._vault = dict(provider_vault)
        self._gate = asset_gate
        self._canary_keys = frozenset(k for k in canary_keys if k)
        self._aof_policy = aof_policy
        self._transport = transport
        self._timeout = float(timeout_seconds)
        _ensure_gateway_tables(db)
        db.commit()

    def _with_db_connection(self) -> tuple[ledger.DB, bool]:
        """Return a thread-safe DB handle: reuses `self._db` on owner thread, or opens
        a per-request handle when backed by a file so `ThreadingHTTPServer` never crashes.
        """
        if threading.get_ident() == self._db_owner_tid:
            return self._db, False
        if self._db_path is not None:
            conn = ledger.open_db(self._db_path)
            _ensure_gateway_tables(conn)
            return conn, True
        return self._db, False

    def _match_tenant(self, presented_token: str) -> GatewayTenantPolicy | None:
        if not presented_token:
            return None
        for policy in self._tenants:
            if hmac.compare_digest(presented_token, policy.client_token):
                return policy
        return None

    def _is_canary_key(self, presented_token: str) -> bool:
        if not presented_token:
            return False
        return any(hmac.compare_digest(presented_token, c) for c in self._canary_keys)

    def _trip_hold(
        self,
        db: ledger.DB,
        tenant_id: str,
        session_id: str,
        reason: str,
        now: int,
        args: dict[str, Any],
    ) -> None:
        db.execute(
            """
            INSERT INTO gateway_circuit_breakers(tenant_id, tripped_at, reason)
            VALUES (?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET tripped_at = excluded.tripped_at, reason = excluded.reason
            """,
            (tenant_id, int(now), reason[:128]),
        )
        db.commit()
        watch.intercept(
            db,
            (tenant_id, "ai_gateway"),
            reason[:64],
            False,
            frozenset(),
            uuid4().hex,
            int(now),
            lambda _a: None,
            lambda _al: None,
        )
        audit.log_tool_call(
            db,
            ts=int(now),
            tenant_id=tenant_id,
            user_id="karak.ai_gateway",
            session_id=session_id,
            job_id=session_id,
            retrieved_doc_ids=(),
            tool_name="ai_gateway",
            validated_args=args,
            policy_verdict="HOLD",
            policy_reason=reason,
            policy_rev=1,
        )

    def reset_circuit_breaker(self, tenant_id: str) -> None:
        with self._lock:
            db, should_close = self._with_db_connection()
            try:
                db.execute("DELETE FROM gateway_circuit_breakers WHERE tenant_id = ?", (tenant_id,))
                db.commit()
            finally:
                if should_close:
                    db.close()

    def handle_request(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
        body_bytes: bytes,
        source_ip: str = "127.0.0.1",
        now: int | None = None,
    ) -> GatewayResponse:
        ts = int(time.time()) if now is None else int(now)
        norm_headers = {k.lower(): v for k, v in headers.items()}
        auth_hdr = norm_headers.get("authorization", "")
        presented = (
            auth_hdr[7:].strip()
            if auth_hdr.lower().startswith("bearer ")
            else norm_headers.get("x-api-key", "").strip()
        )
        session_id = norm_headers.get("x-karak-session", f"gw-{hashlib.sha256(source_ip.encode()).hexdigest()[:12]}")
        user_id = norm_headers.get("x-karak-user", "anonymous")

        # Phase A (under DB lock): auth, canary/honeypot, scrubbing, pre-flight velocity checks.
        with self._lock:
            db, should_close = self._with_db_connection()
            try:
                if path in _HONEYPOT_PATHS or self._is_canary_key(presented):
                    reason = "LLMJACKING_CANARY_TRIGGERED"
                    self._trip_hold(db, "canary_trap", session_id, reason, ts, {"path": path, "source_ip": source_ip})
                    if self._aof_policy is not None:
                        aof_guard.evaluate_request(
                            db,
                            aof_guard.AofRequestEvent(
                                ts=ts,
                                source_ip=source_ip,
                                method=method.upper(),
                                path=path,
                                user_agent=norm_headers.get("user-agent", ""),
                                headers=tuple(norm_headers.items()),
                                session_id=session_id,
                                tenant_id="canary_trap",
                            ),
                            policy=self._aof_policy,
                        )
                    return GatewayResponse(403, {"error": reason}, "HOLD", reason)

                if method.upper() != "POST" or path not in _SUPPORTED_PATHS:
                    return GatewayResponse(404, {"error": "unsupported_gateway_route"}, "BLOCK", "unsupported_route")

                if len(body_bytes) > MAX_GATEWAY_BODY_BYTES:
                    return GatewayResponse(413, {"error": "payload_too_large"}, "BLOCK", "payload_too_large")

                policy = self._match_tenant(presented)
                if policy is None:
                    return GatewayResponse(401, {"error": "invalid_gateway_token"}, "BLOCK", "invalid_gateway_token")

                tripped = db.execute(
                    "SELECT reason FROM gateway_circuit_breakers WHERE tenant_id = ?",
                    (policy.tenant_id,),
                ).fetchone()
                if tripped is not None:
                    reason = f"circuit_open:{tripped['reason']}"
                    return GatewayResponse(403, {"error": reason}, "HOLD", reason)

                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    return GatewayResponse(400, {"error": "invalid_json"}, "BLOCK", "invalid_json")
                if not isinstance(payload, dict):
                    return GatewayResponse(400, {"error": "json_object_required"}, "BLOCK", "json_object_required")

                model_name = str(payload.get("model", "")).strip()
                if policy.allowed_models and model_name not in policy.allowed_models:
                    return GatewayResponse(403, {"error": "model_not_allowlisted"}, "BLOCK", "model_not_allowlisted")

                scrubbed, redacted_count, max_taint = _scrub_payload_for_upstream(payload)
                if max_taint == ai_guard.TaintLevel.TAINTED_HIGH_RISK:
                    ai_guard.record_session_signal(
                        db,
                        session_id,
                        policy.tenant_id,
                        user_id,
                        ts,
                        untrusted_input=True,
                        taint=ai_guard.TaintLevel.TAINTED_HIGH_RISK,
                    )
                    if policy.block_on_high_risk_injection:
                        audit.log_tool_call(
                            db,
                            ts=ts,
                            tenant_id=policy.tenant_id,
                            user_id=user_id,
                            session_id=session_id,
                            job_id=session_id,
                            retrieved_doc_ids=(),
                            tool_name="ai_gateway.inbound",
                            validated_args={"model": model_name, "taint": max_taint.value},
                            policy_verdict="DENY",
                            policy_reason="high_risk_prompt_injection_blocked",
                            policy_rev=1,
                        )
                        return GatewayResponse(
                            403,
                            {"error": "high_risk_prompt_injection_blocked"},
                            "BLOCK",
                            "high_risk_prompt_injection_blocked",
                            taint_level=max_taint.value,
                            redacted_fields=redacted_count,
                        )

                est_in_tokens = _estimate_tokens(scrubbed)
                est_usd = (est_in_tokens / 1000.0) * policy.usd_per_1k_tokens
                if not math.isfinite(est_usd) or est_usd < 0:
                    return GatewayResponse(400, {"error": "invalid_cost_estimate"}, "BLOCK", "invalid_cost_estimate")

                win_start = ts - max(1, int(policy.window_seconds))
                agg = db.execute(
                    """
                    SELECT COUNT(*) AS cnt, COALESCE(SUM(tokens), 0) AS toks, COALESCE(SUM(usd), 0.0) AS spend
                    FROM gateway_usage_events
                    WHERE tenant_id = ? AND ts >= ?
                    """,
                    (policy.tenant_id, win_start),
                ).fetchone()
                cur_rpm = int(agg["cnt"]) if agg else 0
                cur_tpm = int(agg["toks"]) if agg else 0
                cur_usd = float(agg["spend"]) if agg else 0.0

                utc_hour = time.gmtime(ts).tm_hour
                effective_tpm_cap = (
                    policy.off_hours_max_tpm if utc_hour in policy.off_hours_utc else policy.max_tpm
                )
                if (cur_rpm + 1) > policy.max_rpm:
                    return GatewayResponse(429, {"error": "gateway_rpm_exceeded"}, "RATE_LIMIT", "gateway_rpm_exceeded")
                if (cur_tpm + est_in_tokens) > effective_tpm_cap:
                    reason = "LLMJACKING_TPM_VELOCITY_BREACH"
                    self._trip_hold(
                        db,
                        policy.tenant_id,
                        session_id,
                        reason,
                        ts,
                        {"cur_tpm": cur_tpm, "est_tokens": est_in_tokens, "cap": effective_tpm_cap},
                    )
                    return GatewayResponse(429, {"error": reason}, "HOLD", reason)
                if (cur_usd + est_usd) > policy.max_usd_per_window:
                    reason = "LLMJACKING_SPEND_CAP_BREACH"
                    self._trip_hold(
                        db,
                        policy.tenant_id,
                        session_id,
                        reason,
                        ts,
                        {"cur_usd": round(cur_usd, 4), "est_usd": round(est_usd, 4), "cap": policy.max_usd_per_window},
                    )
                    return GatewayResponse(403, {"error": reason}, "HOLD", reason)

                upstream_url = policy.upstream_base_url.rstrip("/") + path
                parsed = urlparse(upstream_url)
                allow_loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
                gate_ok, gate_reason = self._gate.evaluate(
                    upstream_url, allow_local_loopback=allow_loopback
                )
                if not gate_ok:
                    return GatewayResponse(
                        403,
                        {"error": f"upstream_egress_blocked:{gate_reason}"},
                        "BLOCK",
                        f"upstream_egress_blocked:{gate_reason}",
                    )
            finally:
                if should_close:
                    db.close()

        # Phase B (lock RELEASED during blocking upstream HTTP I/O; DNS-pinned via SafeHttpClient!)
        upstream_headers: dict[str, str] = {"Content-Type": "application/json"}
        provider_key = self._vault.get(policy.upstream_provider, "")
        if provider_key:
            if policy.upstream_provider == "anthropic":
                upstream_headers["x-api-key"] = provider_key
                upstream_headers["anthropic-version"] = "2023-06-01"
            else:
                upstream_headers["Authorization"] = f"Bearer {provider_key}"

        try:
            with network_guard.SafeHttpClient(
                gate=self._gate,
                allow_local_loopback=allow_loopback,
                max_bytes=MAX_UPSTREAM_RESPONSE_BYTES,
                max_redirects=0,
                timeout_seconds=self._timeout,
                transport=self._transport,
            ) as client:
                up_resp = client.post(upstream_url, headers=upstream_headers, json_body=scrubbed)
        except network_guard.NetworkBlockedError as exc:
            return GatewayResponse(
                403,
                {"error": f"upstream_egress_blocked:{exc}"},
                "BLOCK",
                f"upstream_egress_blocked:{exc}",
            )
        except (
            network_guard.ResponseTooLargeError,
            network_guard.DecompressionBombError,
            httpx.HTTPError,
            OSError,
        ) as exc:
            return GatewayResponse(502, {"error": f"upstream_error:{type(exc).__name__}"}, "BLOCK", "upstream_error")

        try:
            resp_json = json.loads(up_resp.content.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return GatewayResponse(502, {"error": "upstream_non_json"}, "BLOCK", "upstream_non_json")
        if not isinstance(resp_json, dict):
            return GatewayResponse(502, {"error": "upstream_non_object"}, "BLOCK", "upstream_non_object")

        # Phase C (re-acquire DB lock): usage accounting + retention pruning + tool-call validation + audit.
        actual_tokens = max(est_in_tokens, _estimate_tokens(scrubbed, resp_json))
        actual_usd = (actual_tokens / 1000.0) * policy.usd_per_1k_tokens
        with self._lock:
            db, should_close = self._with_db_connection()
            try:
                prune_cut = ts - max(int(policy.window_seconds) * 10, 86400)
                db.execute("DELETE FROM gateway_usage_events WHERE ts < ?", (prune_cut,))
                db.execute(
                    """
                    INSERT INTO gateway_usage_events(ts, tenant_id, user_id, model, tokens, usd, source_ip)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, policy.tenant_id, user_id, model_name, actual_tokens, actual_usd, source_ip),
                )
                db.commit()

                if policy.tool_specs:
                    proposed_calls = _extract_model_tool_calls(resp_json)
                    for tool_name, tool_args in proposed_calls:
                        spec = policy.tool_specs.get(tool_name)
                        if spec is None:
                            audit.log_tool_call(
                                db,
                                ts=ts,
                                tenant_id=policy.tenant_id,
                                user_id=user_id,
                                session_id=session_id,
                                job_id=session_id,
                                retrieved_doc_ids=(),
                                tool_name=tool_name,
                                validated_args=tool_args,
                                policy_verdict="DENY",
                                policy_reason="unregistered_gateway_tool_call",
                                policy_rev=1,
                            )
                            return GatewayResponse(
                                403,
                                {"error": f"tool_call_blocked:unregistered:{tool_name}"},
                                "BLOCK",
                                "unregistered_gateway_tool_call",
                                taint_level=max_taint.value,
                                redacted_fields=redacted_count,
                                tokens_accounted=actual_tokens,
                                usd_accounted=actual_usd,
                            )
                        decision = ai_guard.evaluate_tool_call(
                            db,
                            session_id=session_id,
                            tenant_id=policy.tenant_id,
                            user_id=user_id,
                            user_roles=frozenset({"gateway_client"}),
                            spec=spec,
                            args=tool_args,
                            now=ts,
                        )
                        if not decision.allowed:
                            return GatewayResponse(
                                403,
                                {"error": f"tool_call_blocked:{decision.reason}", "trifecta": decision.trifecta_blocked},
                                "HOLD" if decision.trifecta_blocked else "BLOCK",
                                decision.reason,
                                taint_level=max_taint.value,
                                redacted_fields=redacted_count,
                                tokens_accounted=actual_tokens,
                                usd_accounted=actual_usd,
                            )

                audit.log_tool_call(
                    db,
                    ts=ts,
                    tenant_id=policy.tenant_id,
                    user_id=user_id,
                    session_id=session_id,
                    job_id=session_id,
                    retrieved_doc_ids=(),
                    tool_name=f"ai_gateway:{policy.upstream_provider}",
                    validated_args={"model": model_name, "tokens": actual_tokens, "redacted": redacted_count},
                    policy_verdict="ALLOW",
                    policy_reason="gateway_forwarded_clean",
                    policy_rev=1,
                )
            finally:
                if should_close:
                    db.close()

        return GatewayResponse(
            status_code=up_resp.status_code,
            body=resp_json,
            decision="ALLOW",
            reason="ok",
            taint_level=max_taint.value,
            redacted_fields=redacted_count,
            tokens_accounted=actual_tokens,
            usd_accounted=actual_usd,
        )


def _open_cross_thread_db(path: Path) -> ledger.DB:
    db = sqlite3.connect(path, isolation_level="IMMEDIATE", timeout=5.0, check_same_thread=False, factory=ledger.DB)
    import asyncio

    db.wake = asyncio.Event()
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(ledger.SCHEMA)
    _ensure_gateway_tables(db)
    return db


def create_gateway_http_server(
    gateway: AIGateway,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> HTTPServer:
    """Create a thread-safe bounded HTTP server exposing AIGateway for drop-in BASE_URL usage.

    When `gateway` is backed by a file DB, worker threads open per-request connections so
    `ThreadingHTTPServer` handles concurrent requests without `sqlite3.ProgrammingError`.
    When `gateway` was constructed with an `:memory:` DB (single-thread SQLite), backs it
    automatically with a private temp SQLite file copied via `backup()` so HTTP worker
    threads can safely serve requests concurrently.
    """
    temp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    temp_db_file: Path | None = None
    orig_owner_tid = gateway._db_owner_tid
    if gateway._db_path is None:
        temp_dir_obj = tempfile.TemporaryDirectory(prefix="karak_gw_http_")
        temp_db_file = Path(temp_dir_obj.name) / "gateway.sqlite"
        dest_conn = _open_cross_thread_db(temp_db_file)
        try:
            gateway._db.backup(dest_conn)
        finally:
            dest_conn.close()
        gateway._db_path = temp_db_file
        gateway._db_owner_tid = -1

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_GATEWAY_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return
            body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            src_ip = self.client_address[0] if self.client_address else "127.0.0.1"
            res = gateway.handle_request(
                method="POST",
                path=self.path.split("?", 1)[0],
                headers=hdrs,
                body_bytes=body,
                source_ip=src_ip,
            )
            self._send_json(res.status_code, res.body)

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class _GatewayHTTPServer(ThreadingHTTPServer):
        def server_close(self) -> None:
            super().server_close()
            if temp_dir_obj is not None:
                try:
                    if temp_db_file is not None and threading.get_ident() == orig_owner_tid:
                        src_conn = _open_cross_thread_db(temp_db_file)
                        try:
                            src_conn.backup(gateway._db)
                        finally:
                            src_conn.close()
                except sqlite3.Error:
                    pass
                finally:
                    gateway._db_path = None
                    gateway._db_owner_tid = orig_owner_tid
                    temp_dir_obj.cleanup()

    return _GatewayHTTPServer((host, int(port)), _Handler)
