"""Phase 7 — Bi-Directional Developer & SecOps Integrations + Compliance Evidence Packs.

Provides turnkey operational mobilization on top of Karak's deterministic core:
  - GitHub App / PR Security Review Bot formatter (grounded inline comments + merge gate)
  - Signed ChatOps interactive approval callbacks (Slack/Discord/Teams/PagerDuty -> site/approvals)
  - SIEM CEF & OpenTelemetry (OTLP) log exporters with CRLF/delimiter injection escaping
  - SHA-256-sealed Compliance Evidence Bundles mapped to OWASP Agentic Top 10, NIST AI RMF,
    SOC 2 CC6/CC7/CC8, and EU AI Act.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from karak import audit, ledger, network_guard, rag_guard, scanner
from karak.site import approvals

SIEM_STREAM_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS siem_stream_cursor(
 sink_name TEXT PRIMARY KEY,
 last_seq INTEGER NOT NULL DEFAULT 0,
 buffered_count INTEGER NOT NULL DEFAULT 0,
 last_status TEXT NOT NULL DEFAULT 'IDLE',
 updated_at INTEGER NOT NULL
)""",
)

SIEM_STREAM_BUFFERED_VAULT_LOCKED = "SIEM_STREAM_BUFFERED_VAULT_LOCKED"
VALID_SIEM_FORMATS = frozenset({"otlp", "cef", "syslog_tls"})


def _safe_cef(val: str) -> str:
    clean = rag_guard.redact_pii_and_secrets(str(val or "")).text
    return clean.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


# ---------------------------------------------------------------------------
# 1. GitHub App / PR Security Review Bot Formatter
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GitHubPRReviewPayload:
    merge_blocked: bool
    summary_markdown: str
    inline_comments: tuple[dict[str, Any], ...]


def format_github_pr_review(
    report: scanner.ScanReport,
    *,
    block_severities: frozenset[str] = frozenset({"critical", "high"}),
) -> GitHubPRReviewPayload:
    """Format a Karak ScanReport into a GitHub PR review summary & grounded inline comments."""
    blocking = [f for f in report.findings if f.severity.lower() in block_severities]
    merge_blocked = len(blocking) > 0
    comments: list[dict[str, Any]] = []
    for f in report.findings:
        fix = rag_guard.redact_pii_and_secrets(f.deterministic_fix).text
        title = rag_guard.redact_pii_and_secrets(f.title).text
        comments.append(
            {
                "path": f.file,
                "line": max(1, int(f.line)),
                "body": (
                    f"**Karak Security [{f.severity.upper()} · {f.cwe} · CVSS {f.cvss_score:.1f}]** — `{f.rule_id}`\n\n"
                    f"- **Finding:** {title}\n"
                    f"- **Fix:** {fix}\n"
                    f"- **Evidence ID:** `{f.evidence_id}`"
                ),
            }
        )

    status_line = "BLOCKED — Critical/High findings must be resolved before merge." if merge_blocked else "PASSED — Zero blocking findings."
    lines = [
        "## Karak Security PR Guard",
        "",
        f"**Gate Status:** {status_line}",
        f"- **Validated Findings:** `{len(report.findings)}` (Blocking: `{len(blocking)}`)",
        f"- **Routes Discovered:** `{report.routes_count}` | **Omitted Files:** `{report.omitted_files}`",
        f"- **Snapshot SHA-256:** `{report.source_hash[:16]}...`",
    ]
    return GitHubPRReviewPayload(
        merge_blocked=merge_blocked,
        summary_markdown="\n".join(lines),
        inline_comments=tuple(comments),
    )


# ---------------------------------------------------------------------------
# 2. Signed ChatOps Interactive Human Approval Callback (Slack / PagerDuty)
# ---------------------------------------------------------------------------

def verify_slack_signature(
    body_bytes: bytes,
    *,
    timestamp_header: str,
    signature_header: str,
    signing_secret: bytes,
    now: int,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    """Verify Slack v0=HMAC-SHA256 webhook signature with strict anti-replay timestamp check."""
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False, "invalid_slack_timestamp"
    if abs(int(now) - ts) > max_skew_seconds:
        return False, "slack_replay_window_exceeded"
    base = b"v0:" + str(ts).encode("ascii") + b":" + body_bytes
    expected = "v0=" + hmac.new(signing_secret, base, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, (signature_header or "").strip()):
        return False, "invalid_slack_signature"
    return True, "ok"


def handle_chatops_approval_callback(
    db: ledger.DB,
    *,
    body_bytes: bytes,
    timestamp_header: str,
    signature_header: str,
    signing_secret: bytes,
    approvers: frozenset[str],
    now: int,
) -> tuple[bool, str]:
    """Verify signed Slack/ChatOps approval payload and route strictly to site/approvals.decide()."""
    ok_sig, sig_reason = verify_slack_signature(
        body_bytes,
        timestamp_header=timestamp_header,
        signature_header=signature_header,
        signing_secret=signing_secret,
        now=now,
    )
    if not ok_sig:
        return False, sig_reason
    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, "invalid_json_callback"
    if not isinstance(payload, dict):
        return False, "invalid_callback_object"

    req_id = str(payload.get("req_id", "")).strip()
    approver = str(payload.get("approver", "")).strip()
    decision = str(payload.get("decision", "")).strip().upper()
    alarms: list[str] = []
    try:
        result = approvals.decide(db, req_id, approver, decision, int(now), approvers, alarms.append)
    except (PermissionError, ValueError, LookupError) as exc:
        return False, f"approval_rejected:{exc}"
    return True, result


# ---------------------------------------------------------------------------
# 3. SIEM (CEF) & OpenTelemetry (OTLP) Audit Exporters
# ---------------------------------------------------------------------------

def export_audit_to_cef(db: ledger.DB, *, limit: int = 500) -> tuple[str, ...]:
    """Export tamper-evident ai_audit_log rows to ArcSight/Splunk/Sentinel CEF lines."""
    audit._init_audit_tables(db)
    rows = db.execute(
        """
        SELECT seq, ts, tenant_id, user_id, session_id, tool_name, policy_verdict, policy_reason, entry_hash
        FROM ai_audit_log
        ORDER BY seq DESC
        LIMIT ?
        """,
        (max(1, min(10_000, int(limit))),),
    ).fetchall()
    lines: list[str] = []
    for r in reversed(rows):
        verdict = str(r["policy_verdict"])
        sev = 9 if verdict in {"HOLD", "DENY"} else 3
        ext = (
            f"rt={int(r['ts']) * 1000} "
            f"suser={_safe_cef(str(r['user_id']))} "
            f"cs1Label=tenant cs1={_safe_cef(str(r['tenant_id']))} "
            f"cs2Label=session cs2={_safe_cef(str(r['session_id']))} "
            f"outcome={_safe_cef(verdict)} "
            f"msg={_safe_cef(str(r['policy_reason']))} "
            f"externalId={_safe_cef(str(r['entry_hash'])[:16])}"
        )
        lines.append(
            f"CEF:0|Enternovate|Karak|5.0.0|{_safe_cef(str(r['tool_name']))}|"
            f"{_safe_cef(verdict)}|{sev}|{ext}"
        )
    return tuple(lines)


def export_audit_to_otlp_logs(db: ledger.DB, *, limit: int = 500) -> dict[str, Any]:
    """Export ai_audit_log entries as an OpenTelemetry OTLP/JSON LogsData envelope,
    joining non-breaking audit_otel_links sidecar rows when present.
    """
    audit._init_audit_tables(db)
    rows = db.execute(
        """
        SELECT seq, ts, tenant_id, user_id, session_id, tool_name, policy_verdict, policy_reason, entry_hash
        FROM ai_audit_log
        ORDER BY seq DESC
        LIMIT ?
        """,
        (max(1, min(10_000, int(limit))),),
    ).fetchall()
    otel_links = audit.get_audit_otel_links(db, seqs=[int(r["seq"]) for r in rows])
    log_records: list[dict[str, Any]] = []
    for r in reversed(rows):
        seq = int(r["seq"])
        verdict = str(r["policy_verdict"])
        attrs: list[dict[str, Any]] = [
            {"key": "karak.seq", "value": {"intValue": seq}},
            {"key": "karak.tenant_id", "value": {"stringValue": str(r["tenant_id"])}},
            {"key": "karak.tool", "value": {"stringValue": str(r["tool_name"])}},
            {"key": "karak.verdict", "value": {"stringValue": verdict}},
            {"key": "karak.entry_hash", "value": {"stringValue": str(r["entry_hash"])}},
        ]
        record: dict[str, Any] = {
            "timeUnixNano": str(int(r["ts"]) * 1_000_000_000),
            "severityText": "ERROR" if verdict in {"HOLD", "DENY"} else "INFO",
            "body": {"stringValue": rag_guard.redact_pii_and_secrets(str(r["policy_reason"])).text},
            "attributes": attrs,
        }
        link = otel_links.get(seq)
        if link is not None:
            record["traceId"] = link.trace_id
            record["spanId"] = link.span_id
            attrs.append({"key": "karak.evidence_id", "value": {"stringValue": link.evidence_id}})
        log_records.append(record)
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "karak-guard"}},
                        {"key": "service.version", "value": {"stringValue": "5.0.0"}},
                    ]
                },
                "scopeLogs": [{"scope": {"name": "karak.audit"}, "logRecords": log_records}],
            }
        ]
    }


# ---------------------------------------------------------------------------
# 3b. Batched SIEM Streaming Sink (OTLP / CEF / Syslog-TLS) with SQLite Cursor
# ---------------------------------------------------------------------------

def _init_siem_stream_tables(db: ledger.DB) -> None:
    audit._init_audit_tables(db)
    for stmt in SIEM_STREAM_SCHEMA:
        db.execute(stmt)


def _safe_syslog_param(val: str) -> str:
    clean = rag_guard.redact_pii_and_secrets(str(val or "")).text
    return (
        clean.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("]", "\\]")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _format_syslog_5424_line(row: Any, link: audit.AuditOtelLink | None) -> str:
    verdict = str(row["policy_verdict"])
    pri = 131 if verdict in {"HOLD", "DENY"} else 134  # local0.err / local0.info
    ts_iso = datetime.datetime.fromtimestamp(int(row["ts"]), tz=datetime.UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    sd_parts = [
        f'tenant="{_safe_syslog_param(str(row["tenant_id"]))}"',
        f'tool="{_safe_syslog_param(str(row["tool_name"]))}"',
        f'verdict="{_safe_syslog_param(verdict)}"',
        f'entryHash="{_safe_syslog_param(str(row["entry_hash"])[:16])}"',
    ]
    if link is not None:
        sd_parts.append(f'traceId="{_safe_syslog_param(link.trace_id)}"')
        sd_parts.append(f'spanId="{_safe_syslog_param(link.span_id)}"')
        sd_parts.append(f'evidenceId="{_safe_syslog_param(link.evidence_id)}"')
    msg = (
        rag_guard.redact_pii_and_secrets(str(row["policy_reason"]))
        .text.replace("\r", " ")
        .replace("\n", " ")
    )
    return f"<{pri}>1 {ts_iso} karak karak-audit - {int(row['seq'])} [karak@0 {' '.join(sd_parts)}] {msg}"


def _format_cef_line(row: Any, link: audit.AuditOtelLink | None) -> str:
    verdict = str(row["policy_verdict"])
    sev = 9 if verdict in {"HOLD", "DENY"} else 3
    ext = (
        f"rt={int(row['ts']) * 1000} "
        f"suser={_safe_cef(str(row['user_id']))} "
        f"cs1Label=tenant cs1={_safe_cef(str(row['tenant_id']))} "
        f"cs2Label=session cs2={_safe_cef(str(row['session_id']))} "
        f"outcome={_safe_cef(verdict)} "
        f"msg={_safe_cef(str(row['policy_reason']))} "
        f"externalId={_safe_cef(str(row['entry_hash'])[:16])}"
    )
    if link is not None:
        ext += (
            f" cs3Label=traceId cs3={_safe_cef(link.trace_id)}"
            f" cs4Label=evidenceId cs4={_safe_cef(link.evidence_id)}"
        )
    return (
        f"CEF:0|Enternovate|Karak|5.0.0|{_safe_cef(str(row['tool_name']))}|"
        f"{_safe_cef(verdict)}|{sev}|{ext}"
    )


def _format_otlp_batch(rows: list[Any], links: dict[int, audit.AuditOtelLink]) -> bytes:
    records: list[dict[str, Any]] = []
    for r in rows:
        seq = int(r["seq"])
        verdict = str(r["policy_verdict"])
        attrs: list[dict[str, Any]] = [
            {"key": "karak.seq", "value": {"intValue": seq}},
            {"key": "karak.tenant_id", "value": {"stringValue": str(r["tenant_id"])}},
            {"key": "karak.tool", "value": {"stringValue": str(r["tool_name"])}},
            {"key": "karak.verdict", "value": {"stringValue": verdict}},
            {"key": "karak.entry_hash", "value": {"stringValue": str(r["entry_hash"])}},
        ]
        rec: dict[str, Any] = {
            "timeUnixNano": str(int(r["ts"]) * 1_000_000_000),
            "severityText": "ERROR" if verdict in {"HOLD", "DENY"} else "INFO",
            "body": {"stringValue": rag_guard.redact_pii_and_secrets(str(r["policy_reason"])).text},
            "attributes": attrs,
        }
        link = links.get(seq)
        if link is not None:
            rec["traceId"] = link.trace_id
            rec["spanId"] = link.span_id
            attrs.append({"key": "karak.evidence_id", "value": {"stringValue": link.evidence_id}})
        records.append(rec)
    envelope = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "karak-guard"}},
                        {"key": "service.version", "value": {"stringValue": "5.0.0"}},
                    ]
                },
                "scopeLogs": [{"scope": {"name": "karak.audit"}, "logRecords": records}],
            }
        ]
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class SiemStreamResult:
    sink_name: str
    format_kind: str
    status: str
    sent_count: int
    buffered_count: int
    dropped_count: int
    cursor_seq: int
    backpressure_active: bool
    error: str = ""


class SiemStreamSink:
    """Batched SIEM streaming sink (OTLP, CEF, Syslog-TLS) with persistent SQLite cursor,
    bounded backpressure, injectable transport, and graceful VAULT_LOCKED degradation.
    """

    def __init__(
        self,
        db: ledger.DB,
        *,
        sink_name: str = "default",
        format_kind: str = "otlp",
        endpoint: str = "https://siem.example.com/v1/logs",
        batch_size: int = 100,
        max_backlog: int = 2000,
        drop_oldest_on_backpressure: bool = False,
        transport: Callable[[str, bytes, dict[str, str]], tuple[bool, str]] | httpx.BaseTransport | None = None,
        ssl_context: ssl.SSLContext | None = None,
        asset_gate: network_guard.AssetGate | None = None,
        allow_loopback: bool = False,
        timeout_seconds: float = 5.0,
        auth_token_provider: Callable[[], str | None] | None = None,
        vault_locked: bool = False,
        vault_state_fn: Callable[[], str] | None = None,
        alarm: Callable[[str], None] | None = None,
    ) -> None:
        if type(sink_name) is not str or not sink_name.strip() or len(sink_name) > 64:
            raise ValueError("invalid sink_name")
        if format_kind not in VALID_SIEM_FORMATS:
            raise ValueError(f"unsupported SIEM format: {format_kind!r}")
        if type(batch_size) is not int or not (1 <= batch_size <= 1000):
            raise ValueError("batch_size must be in [1, 1000]")
        if type(max_backlog) is not int or not (1 <= max_backlog <= 100_000):
            raise ValueError("max_backlog must be in [1, 100000]")
        if type(timeout_seconds) not in (int, float) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("invalid timeout_seconds")

        self.db = db
        self.sink_name = sink_name.strip()
        self.format_kind = format_kind
        self.endpoint = endpoint.strip()
        self.batch_size = batch_size
        self.max_backlog = max_backlog
        self.drop_oldest_on_backpressure = bool(drop_oldest_on_backpressure)
        self.transport = transport
        self.ssl_context = ssl_context
        self.asset_gate = asset_gate if asset_gate is not None else network_guard.AssetGate()
        self.allow_loopback = bool(allow_loopback)
        self.timeout_seconds = min(float(timeout_seconds), 30.0)
        self.auth_token_provider = auth_token_provider
        self.vault_locked = bool(vault_locked)
        self.vault_state_fn = vault_state_fn
        self.alarm = alarm

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_siem_stream_tables(self.db)

    def _is_vault_locked(self) -> bool:
        if self.vault_locked:
            return True
        if self.vault_state_fn is not None:
            return str(self.vault_state_fn()).strip().upper() == "VAULT_LOCKED"
        return False

    def _get_cursor(self) -> int:
        row = self.db.execute(
            "SELECT last_seq FROM siem_stream_cursor WHERE sink_name=?",
            (self.sink_name,),
        ).fetchone()
        return int(row[0]) if row is not None else 0

    def _save_cursor(
        self,
        *,
        last_seq: int,
        buffered_count: int,
        status: str,
        now: int,
    ) -> None:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_siem_stream_tables(self.db)
            self.db.execute(
                "INSERT INTO siem_stream_cursor(sink_name, last_seq, buffered_count, last_status, updated_at) "
                "VALUES(?,?,?,?,?) "
                "ON CONFLICT(sink_name) DO UPDATE SET "
                "last_seq=excluded.last_seq, "
                "buffered_count=excluded.buffered_count, "
                "last_status=excluded.last_status, "
                "updated_at=excluded.updated_at",
                (self.sink_name, last_seq, buffered_count, status, now),
            )

    def cursor_status(self) -> dict[str, Any]:
        _init_siem_stream_tables(self.db)
        row = self.db.execute(
            "SELECT sink_name, last_seq, buffered_count, last_status, updated_at "
            "FROM siem_stream_cursor WHERE sink_name=?",
            (self.sink_name,),
        ).fetchone()
        if row is None:
            return {
                "sink_name": self.sink_name,
                "last_seq": 0,
                "buffered_count": 0,
                "last_status": "IDLE",
                "updated_at": 0,
            }
        return {
            "sink_name": str(row[0]),
            "last_seq": int(row[1]),
            "buffered_count": int(row[2]),
            "last_status": str(row[3]),
            "updated_at": int(row[4]),
        }

    def _encode_batch(self, rows: list[Any], links: dict[int, audit.AuditOtelLink]) -> tuple[bytes, str]:
        if self.format_kind == "otlp":
            return _format_otlp_batch(rows, links), "application/json"
        if self.format_kind == "cef":
            lines = [_format_cef_line(r, links.get(int(r["seq"]))) for r in rows]
            return ("\n".join(lines) + "\n").encode("utf-8"), "text/plain; charset=utf-8"
        # syslog_tls (RFC 5424 octet-counted framing)
        frames: list[bytes] = []
        for r in rows:
            line_b = _format_syslog_5424_line(r, links.get(int(r["seq"]))).encode("utf-8")
            frames.append(f"{len(line_b)} ".encode("ascii") + line_b)
        return b"".join(frames), "application/octet-stream"

    def _dispatch(self, payload: bytes, content_type: str) -> tuple[bool, str]:
        headers: dict[str, str] = {"Content-Type": content_type}
        if self.auth_token_provider is not None:
            token = self.auth_token_provider()
            if token:
                headers["Authorization"] = f"Bearer {token}"

        if isinstance(self.transport, httpx.BaseTransport):
            try:
                with network_guard.SafeHttpClient(
                    gate=self.asset_gate,
                    allow_local_loopback=self.allow_loopback,
                    max_bytes=1024 * 1024,
                    max_redirects=0,
                    timeout_seconds=self.timeout_seconds,
                    transport=self.transport,
                ) as client:
                    resp = client.post(self.endpoint, content=payload, headers=headers)
                if 200 <= resp.status_code < 300:
                    return True, f"http_{resp.status_code}"
                return False, f"http_{resp.status_code}"
            except (
                network_guard.NetworkBlockedError,
                network_guard.ResponseTooLargeError,
                network_guard.DecompressionBombError,
                httpx.HTTPError,
            ) as exc:
                return False, f"http_error:{exc}"

        if self.transport is not None:
            return self.transport(self.endpoint, payload, headers)

        if self.format_kind == "syslog_tls":
            parsed = urlparse(self.endpoint if "://" in self.endpoint else f"tls://{self.endpoint}")
            host = parsed.hostname or ""
            port = parsed.port or 6514
            if not host:
                return False, "invalid_syslog_endpoint"
            backend = network_guard.AssetGatedNetworkBackend(
                gate=self.asset_gate,
                allow_local_loopback=self.allow_loopback,
            )
            try:
                validated_ips = backend.resolve_and_validate(host, port)
            except network_guard.NetworkBlockedError as exc:
                return False, f"gate_denied:{exc}"
            ctx = self.ssl_context
            if ctx is None:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            last_err: OSError | None = None
            for ip_addr in validated_ips:
                try:
                    with (
                        socket.create_connection((ip_addr, port), timeout=self.timeout_seconds) as raw_sock,
                        ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
                    ):
                        tls_sock.sendall(payload)
                    return True, "syslog_tls_sent"
                except OSError as exc:
                    last_err = exc
                    continue
            return False, f"syslog_tls_error:{type(last_err).__name__ if last_err else 'connect_failed'}"

        try:
            if self.ssl_context is not None:
                # Honor explicit mTLS/custom SSLContext while still DNS-pinning via AssetGatedNetworkBackend.
                parsed_ep = urlparse(self.endpoint)
                ep_host = (parsed_ep.hostname or "").strip().lower()
                ep_port = parsed_ep.port or (443 if parsed_ep.scheme == "https" else 80)
                if parsed_ep.scheme not in {"http", "https"} or not ep_host:
                    return False, "invalid_endpoint"
                backend = network_guard.AssetGatedNetworkBackend(
                    gate=self.asset_gate,
                    allow_local_loopback=self.allow_loopback,
                )
                backend.resolve_and_validate(ep_host, ep_port)
                transport_tls = httpx.HTTPTransport(verify=self.ssl_context, trust_env=False)
                import httpcore

                transport_tls._pool = httpcore.ConnectionPool(
                    ssl_context=self.ssl_context,
                    http1=True,
                    http2=False,
                    network_backend=backend,
                )
                with network_guard.SafeHttpClient(
                    gate=self.asset_gate,
                    allow_local_loopback=self.allow_loopback,
                    max_bytes=1024 * 1024,
                    max_redirects=0,
                    timeout_seconds=self.timeout_seconds,
                    transport=transport_tls,
                ) as client:
                    resp = client.post(self.endpoint, content=payload, headers=headers)
            else:
                with network_guard.SafeHttpClient(
                    gate=self.asset_gate,
                    allow_local_loopback=self.allow_loopback,
                    max_bytes=1024 * 1024,
                    max_redirects=0,
                    timeout_seconds=self.timeout_seconds,
                ) as client:
                    resp = client.post(self.endpoint, content=payload, headers=headers)
            if 200 <= resp.status_code < 300:
                return True, f"http_{resp.status_code}"
            return False, f"http_{resp.status_code}"
        except (
            network_guard.NetworkBlockedError,
            network_guard.ResponseTooLargeError,
            network_guard.DecompressionBombError,
        ) as exc:
            return False, f"gate_denied:{exc}"
        except httpx.HTTPError as exc:
            return False, f"http_error:{type(exc).__name__}"

    def flush(self, *, now: int | None = None) -> SiemStreamResult:
        """Stream up to `batch_size` audit entries past the checkpoint cursor."""
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        _init_siem_stream_tables(self.db)

        last_seq = self._get_cursor()
        pending_total = int(
            self.db.execute(
                "SELECT COUNT(*) FROM ai_audit_log WHERE seq > ?",
                (last_seq,),
            ).fetchone()[0]
        )
        backpressure = pending_total > self.max_backlog
        dropped = 0

        if backpressure and self.drop_oldest_on_backpressure:
            overflow = pending_total - self.max_backlog
            skip_row = self.db.execute(
                "SELECT seq FROM ai_audit_log WHERE seq > ? ORDER BY seq ASC LIMIT 1 OFFSET ?",
                (last_seq, overflow - 1),
            ).fetchone()
            if skip_row is not None:
                last_seq = int(skip_row[0])
                dropped = overflow
                pending_total = self.max_backlog
                self._save_cursor(
                    last_seq=last_seq,
                    buffered_count=pending_total,
                    status="BACKPRESSURE_TRIMMED",
                    now=ts,
                )
        if backpressure and self.alarm is not None:
            self.alarm(f"SIEM_STREAM_BACKPRESSURE:{self.sink_name}:{pending_total}")

        if pending_total == 0:
            self._save_cursor(last_seq=last_seq, buffered_count=0, status="IDLE", now=ts)
            return SiemStreamResult(
                sink_name=self.sink_name,
                format_kind=self.format_kind,
                status="IDLE",
                sent_count=0,
                buffered_count=0,
                dropped_count=dropped,
                cursor_seq=last_seq,
                backpressure_active=False,
            )

        if self._is_vault_locked():
            buffered_capped = min(pending_total, self.max_backlog)
            self._save_cursor(
                last_seq=last_seq,
                buffered_count=buffered_capped,
                status=SIEM_STREAM_BUFFERED_VAULT_LOCKED,
                now=ts,
            )
            return SiemStreamResult(
                sink_name=self.sink_name,
                format_kind=self.format_kind,
                status=SIEM_STREAM_BUFFERED_VAULT_LOCKED,
                sent_count=0,
                buffered_count=buffered_capped,
                dropped_count=dropped,
                cursor_seq=last_seq,
                backpressure_active=backpressure,
                error="vault_locked",
            )

        limit = min(self.batch_size, self.max_backlog)
        rows = self.db.execute(
            """
            SELECT seq, ts, tenant_id, user_id, session_id, tool_name, policy_verdict, policy_reason, entry_hash
            FROM ai_audit_log
            WHERE seq > ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (last_seq, limit),
        ).fetchall()
        links = audit.get_audit_otel_links(self.db, seqs=[int(r["seq"]) for r in rows])
        payload, content_type = self._encode_batch(list(rows), links)

        try:
            ok, detail = self._dispatch(payload, content_type)
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"transport_error:{type(exc).__name__}"

        if not ok:
            buffered_capped = min(pending_total, self.max_backlog)
            self._save_cursor(
                last_seq=last_seq,
                buffered_count=buffered_capped,
                status="DELIVERY_FAILED",
                now=ts,
            )
            if self.alarm is not None:
                self.alarm(f"SIEM_STREAM_ERROR:{self.sink_name}:{detail}")
            return SiemStreamResult(
                sink_name=self.sink_name,
                format_kind=self.format_kind,
                status="DELIVERY_FAILED",
                sent_count=0,
                buffered_count=buffered_capped,
                dropped_count=dropped,
                cursor_seq=last_seq,
                backpressure_active=backpressure,
                error=detail,
            )

        new_cursor = int(rows[-1]["seq"])
        remaining = max(0, pending_total - len(rows))
        self._save_cursor(
            last_seq=new_cursor,
            buffered_count=min(remaining, self.max_backlog),
            status="DELIVERED",
            now=ts,
        )
        return SiemStreamResult(
            sink_name=self.sink_name,
            format_kind=self.format_kind,
            status="DELIVERED",
            sent_count=len(rows),
            buffered_count=min(remaining, self.max_backlog),
            dropped_count=dropped,
            cursor_seq=new_cursor,
            backpressure_active=remaining > self.max_backlog,
        )


# ---------------------------------------------------------------------------
# 4. SHA-256-Sealed Compliance Evidence Bundle
# ---------------------------------------------------------------------------

def build_compliance_evidence_pack(
    db: ledger.DB,
    *,
    now: int,
    hmac_key: bytes | None = None,
    redteam_passed: int = 0,
    redteam_total: int = 0,
) -> dict[str, Any]:
    """Build a sealed compliance posture bundle mapped to OWASP ASI, NIST AI RMF, SOC 2, and EU AI Act."""
    audit._init_audit_tables(db)
    chain_ok, _chain_cnt, chain_detail = audit.verify_audit_chain(db, hmac_key=hmac_key)
    audit_count = int(db.execute("SELECT COUNT(*) FROM ai_audit_log").fetchone()[0])

    controls = {
        "OWASP_AGENTIC_TOP_10": {
            "ASI01_GoalHijack": "ENFORCED (karak/ai_guard.py L1 sanitization + nonce delimiters)",
            "ASI02_ToolMisuse": "ENFORCED (karak/ai_guard.py 4-tier tool gate + arg validators)",
            "ASI03_IdentityPrivilege": "ENFORCED (karak/a2a_nhi_guard.py monotonic delegation + RFC 8707)",
            "ASI04_SupplyChain": "ENFORCED (karak/agentic_supply_chain.py + karak/mcp_guard.py pinning)",
            "ASI05_CodeExecution": "ENFORCED (karak/adapters/ebpf_runtime.py Tetragon Sigkill + seccomp)",
            "ASI06_MemoryPoisoning": "ENFORCED (karak/rag_guard.py composite-PK ACL + TTL factual memory)",
            "ASI07_InterAgentComms": "ENFORCED (karak/a2a_nhi_guard.py JWS Agent Card pinning)",
            "ASI08_CascadingFailures": "ENFORCED (karak/a2a_nhi_guard.py fan-out/error circuit breaker)",
            "ASI09_HumanTrust": "ENFORCED (karak/site/approvals.py distinct human operator + AI role block)",
            "ASI10_RogueAgents": "ENFORCED (karak/a2a_nhi_guard.py oscillation revocation + ai_gateway caps)",
        },
        "NIST_AI_RMF": ["GOVERN-1.2", "MAP-2.3", "MEASURE-2.6", "MANAGE-2.4"],
        "SOC2_TRUST_SERVICES": ["CC6.1", "CC6.6", "CC7.2", "CC8.1"],
        "EU_AI_ACT": ["Art.9 Risk Management", "Art.12 Record-Keeping", "Art.14 Human Oversight", "Art.15 Robustness"],
    }
    body: dict[str, Any] = {
        "schema": "karak.compliance_evidence_pack.v1",
        "generated_at": int(now),
        "audit_chain_valid": bool(chain_ok),
        "audit_chain_detail": str(chain_detail),
        "audit_entries_count": audit_count,
        "redteam_evals": {"passed": int(redteam_passed), "total": int(redteam_total)},
        "framework_controls": controls,
    }
    seal = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    body["bundle_sha256"] = seal
    return body
