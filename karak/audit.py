"""Layer 5 deterministic AI defense: short-lived HMAC-signed per-user capability tokens with
durable SQLite job-family revocation, 5-field HMAC-chained audit ledger, and anomaly alerting.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from karak import ledger as log

GENESIS_HASH = "0" * 64
MAX_TOKEN_TTL = 300
_OTEL_TRACE_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_OTEL_SPAN_ID_RE = re.compile(r"^[0-9a-fA-F]{16}$")

AUDIT_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS revoked_jobs(
 job_id TEXT PRIMARY KEY,
 parent_job_id TEXT NOT NULL DEFAULT '',
 revoked_at INTEGER NOT NULL,
 reason TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS job_lineage(
 job_id TEXT PRIMARY KEY,
 parent_job_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 created_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS ai_audit_log(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 session_id TEXT NOT NULL,
 job_id TEXT NOT NULL,
 retrieved_doc_ids TEXT NOT NULL,
 tool_name TEXT NOT NULL,
 validated_args_digest TEXT NOT NULL,
 policy_verdict TEXT NOT NULL,
 policy_reason TEXT NOT NULL,
 policy_rev INTEGER NOT NULL,
 prev_hash TEXT NOT NULL,
 entry_hash TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS audit_otel_links(
 seq INTEGER PRIMARY KEY,
 trace_id TEXT NOT NULL,
 span_id TEXT NOT NULL,
 evidence_id TEXT NOT NULL
)""",
)


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    tenant_id: str
    user_id: str
    job_id: str
    scopes: tuple[str, ...]
    issued_at: int
    expires_at: int
    signature: str


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: int
    tenant_id: str
    user_id: str
    session_id: str
    job_id: str
    retrieved_doc_ids: tuple[str, ...]
    tool_name: str
    validated_args_digest: str
    policy_verdict: str
    policy_reason: str
    policy_rev: int
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class AuditOtelLink:
    seq: int
    trace_id: str
    span_id: str
    evidence_id: str


def _init_audit_tables(db: log.DB) -> None:
    for stmt in AUDIT_SCHEMA:
        db.execute(stmt)


def _token_payload(
    token_id: str,
    tenant_id: str,
    user_id: str,
    job_id: str,
    scopes: tuple[str, ...],
    issued_at: int,
    expires_at: int,
) -> bytes:
    body = {
        "token_id": token_id,
        "tenant_id": tenant_id,
        "user_id": user_id,
        "job_id": job_id,
        "scopes": sorted(scopes),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue_token(
    db: log.DB,
    *,
    signing_key: bytes,
    tenant_id: str,
    user_id: str,
    job_id: str,
    scopes: tuple[str, ...],
    now: int,
    ttl_seconds: int = 120,
    parent_job_id: str = "",
) -> CapabilityToken:
    """Issue a short-lived (<=300s), per-user, per-tenant, per-scope HMAC-signed token."""
    if not signing_key or len(signing_key) < 16:
        raise ValueError("weak signing key")
    if type(now) is not int or now < 0 or type(ttl_seconds) is not int or not 0 < ttl_seconds <= MAX_TOKEN_TTL:
        raise ValueError("invalid ttl")
    if not tenant_id or not user_id or not job_id or not scopes:
        raise ValueError("invalid token scope")
    if any(type(s) is not str or not s.strip() or "*" in s for s in scopes):
        raise ValueError("wildcard scopes forbidden")

    token_id = f"tok-{uuid4().hex[:24]}"
    expires_at = now + ttl_seconds
    clean_scopes = tuple(sorted(set(scopes)))
    sig = hmac.new(
        signing_key,
        _token_payload(token_id, tenant_id, user_id, job_id, clean_scopes, now, expires_at),
        hashlib.sha256,
    ).hexdigest()

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_audit_tables(db)
        db.execute(
            "INSERT OR IGNORE INTO job_lineage(job_id, parent_job_id, tenant_id, user_id, created_at) "
            "VALUES(?,?,?,?,?)",
            (job_id, parent_job_id, tenant_id, user_id, now),
        )
    return CapabilityToken(
        token_id=token_id,
        tenant_id=tenant_id,
        user_id=user_id,
        job_id=job_id,
        scopes=clean_scopes,
        issued_at=now,
        expires_at=expires_at,
        signature=sig,
    )


def revoke_job_family(db: log.DB, root_job_id: str, now: int, reason: str = "revoked") -> list[str]:
    """Durably revoke a job AND every descendant child job in SQLite."""
    if type(now) is not int or now < 0 or not root_job_id:
        raise ValueError("invalid revocation")
    revoked: list[str] = []
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_audit_tables(db)
        frontier = [root_job_id]
        visited: set[str] = set()
        while frontier:
            cur = frontier.pop()
            if cur in visited:
                continue
            visited.add(cur)
            revoked.append(cur)
            parent_row = db.execute(
                "SELECT parent_job_id FROM job_lineage WHERE job_id=?", (cur,)
            ).fetchone()
            parent_id = str(parent_row[0]) if parent_row else ""
            db.execute(
                "INSERT OR REPLACE INTO revoked_jobs(job_id, parent_job_id, revoked_at, reason) "
                "VALUES(?,?,?,?)",
                (cur, parent_id, now, reason),
            )
            children = db.execute(
                "SELECT job_id FROM job_lineage WHERE parent_job_id=?", (cur,)
            ).fetchall()
            frontier.extend(str(c[0]) for c in children)
    return sorted(revoked)


def verify_token(
    db: log.DB,
    token: CapabilityToken,
    *,
    signing_key: bytes,
    required_scope: str,
    tenant_id: str,
    now: int,
) -> tuple[bool, str]:
    """Verify HMAC signature, expiry, tenant, scope, and durable job-family revocation."""
    if type(token) is not CapabilityToken or type(now) is not int or now < 0:
        return False, "invalid_token"
    if not (token.issued_at <= now < token.expires_at):
        return False, "token_expired"
    if token.tenant_id != tenant_id:
        return False, "tenant_mismatch"
    if required_scope not in token.scopes:
        return False, "scope_denied"
    expected_sig = hmac.new(
        signing_key,
        _token_payload(
            token.token_id, token.tenant_id, token.user_id, token.job_id,
            token.scopes, token.issued_at, token.expires_at,
        ),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, token.signature):
        return False, "invalid_signature"
    try:
        _init_audit_tables(db)
        # Walk job ancestry in case parent was revoked before child was checked.
        cur = token.job_id
        seen: set[str] = set()
        while cur and cur not in seen:
            seen.add(cur)
            if db.execute("SELECT 1 FROM revoked_jobs WHERE job_id=?", (cur,)).fetchone():
                return False, "job_revoked"
            row = db.execute("SELECT parent_job_id FROM job_lineage WHERE job_id=?", (cur,)).fetchone()
            cur = str(row[0]) if row else ""
    except sqlite3.Error:
        return False, "revocation_store_down"
    return True, "ok"


def _compute_entry_hash(
    prev_hash: str,
    ts: int,
    tenant_id: str,
    user_id: str,
    session_id: str,
    job_id: str,
    retrieved_doc_ids_json: str,
    tool_name: str,
    validated_args_digest: str,
    policy_verdict: str,
    policy_reason: str,
    policy_rev: int,
    hmac_key: bytes | None,
) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "ts": ts,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "session_id": session_id,
            "job_id": job_id,
            "retrieved_doc_ids": retrieved_doc_ids_json,
            "tool_name": tool_name,
            "validated_args_digest": validated_args_digest,
            "policy_verdict": policy_verdict,
            "policy_reason": policy_reason,
            "policy_rev": policy_rev,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if hmac_key:
        return hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def log_tool_call(
    db: log.DB,
    *,
    ts: int,
    tenant_id: str,
    user_id: str,
    session_id: str,
    job_id: str,
    retrieved_doc_ids: tuple[str, ...],
    tool_name: str,
    validated_args: dict[str, Any],
    policy_verdict: str,
    policy_reason: str,
    policy_rev: int,
    hmac_key: bytes | None = None,
) -> AuditEntry:
    """Append a tamper-evident 5-field AI tool-call audit record (redacting secrets first)."""
    if type(ts) is not int or ts < 0:
        raise ValueError("invalid clock")
    from karak.rag_guard import sanitize_for_model_context

    # Redact before hashing/logging so raw secrets and private/ paths never enter the log!
    redacted_args = {
        str(k): sanitize_for_model_context(str(v)) for k, v in validated_args.items()
    }
    args_digest = hashlib.sha256(
        json.dumps(redacted_args, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    docs_json = json.dumps(sorted(set(retrieved_doc_ids)), separators=(",", ":"))
    safe_reason = sanitize_for_model_context(policy_reason)[:128]
    safe_user = sanitize_for_model_context(user_id)[:128]
    safe_session = sanitize_for_model_context(session_id)[:128]
    safe_job = sanitize_for_model_context(job_id)[:128]

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_audit_tables(db)
        last = db.execute("SELECT entry_hash FROM ai_audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(last[0]) if last else GENESIS_HASH
        entry_hash = _compute_entry_hash(
            prev_hash, ts, tenant_id, safe_user, safe_session, safe_job,
            docs_json, tool_name, args_digest, policy_verdict, safe_reason,
            policy_rev, hmac_key,
        )
        seq = db.execute(
            "INSERT INTO ai_audit_log(ts, tenant_id, user_id, session_id, job_id, "
            "retrieved_doc_ids, tool_name, validated_args_digest, policy_verdict, "
            "policy_reason, policy_rev, prev_hash, entry_hash) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                ts, tenant_id, safe_user, safe_session, safe_job, docs_json, tool_name,
                args_digest, policy_verdict, safe_reason, policy_rev, prev_hash, entry_hash,
            ),
        ).lastrowid
        if seq is None:
            raise sqlite3.OperationalError("missing audit seq")
    return AuditEntry(
        seq=int(seq),
        ts=ts,
        tenant_id=tenant_id,
        user_id=safe_user,
        session_id=safe_session,
        job_id=safe_job,
        retrieved_doc_ids=tuple(sorted(set(retrieved_doc_ids))),
        tool_name=tool_name,
        validated_args_digest=args_digest,
        policy_verdict=policy_verdict,
        policy_reason=safe_reason,
        policy_rev=policy_rev,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def verify_audit_chain(db: sqlite3.Connection, *, hmac_key: bytes | None = None) -> tuple[bool, int, str]:
    """Cryptographically verify the entire audit chain has zero tampering or deletions (read-only)."""
    if not _table_exists(db, "ai_audit_log"):
        return True, 0, "ok"
    rows = db.execute(
        "SELECT seq, ts, tenant_id, user_id, session_id, job_id, retrieved_doc_ids, "
        "tool_name, validated_args_digest, policy_verdict, policy_reason, policy_rev, "
        "prev_hash, entry_hash FROM ai_audit_log ORDER BY seq ASC"
    ).fetchall()
    expected_prev = GENESIS_HASH
    for row in rows:
        (
            seq, ts, tenant_id, user_id, session_id, job_id, docs_json, tool_name,
            args_digest, verdict, reason, rev, prev_hash, entry_hash,
        ) = row
        if prev_hash != expected_prev:
            return False, int(seq), "broken_prev_hash"
        recomputed = _compute_entry_hash(
            prev_hash, ts, tenant_id, user_id, session_id, job_id, docs_json,
            tool_name, args_digest, verdict, reason, rev, hmac_key,
        )
        if not hmac.compare_digest(recomputed, entry_hash):
            return False, int(seq), "tampered_entry_hash"
        expected_prev = entry_hash
    return True, len(rows), "ok"


def _table_exists(db: sqlite3.Connection, table_name: str) -> bool:
    row = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def link_audit_otel(
    db: log.DB,
    *,
    seq: int,
    trace_id: str,
    span_id: str,
    evidence_id: str,
) -> AuditOtelLink:
    """Attach non-breaking OpenTelemetry trace/span and evidence IDs to an audit seq sidecar."""
    if type(seq) is not int or seq <= 0:
        raise ValueError("invalid_audit_seq")
    if type(trace_id) is not str or not _OTEL_TRACE_ID_RE.fullmatch(trace_id.strip()):
        raise ValueError("invalid_otel_trace_id")
    norm_trace = trace_id.strip().lower()
    if norm_trace == "0" * 32:
        raise ValueError("zero_otel_trace_id")
    if type(span_id) is not str or not _OTEL_SPAN_ID_RE.fullmatch(span_id.strip()):
        raise ValueError("invalid_otel_span_id")
    norm_span = span_id.strip().lower()
    if norm_span == "0" * 16:
        raise ValueError("zero_otel_span_id")
    if (
        type(evidence_id) is not str
        or not evidence_id.strip()
        or len(evidence_id.strip()) > 128
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in evidence_id)
    ):
        raise ValueError("invalid_evidence_id")
    norm_ev = evidence_id.strip()

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_audit_tables(db)
        exists = db.execute("SELECT 1 FROM ai_audit_log WHERE seq=?", (seq,)).fetchone()
        if exists is None:
            raise LookupError("unknown_audit_seq")
        db.execute(
            "INSERT OR REPLACE INTO audit_otel_links(seq, trace_id, span_id, evidence_id) "
            "VALUES(?,?,?,?)",
            (seq, norm_trace, norm_span, norm_ev),
        )
    return AuditOtelLink(seq=seq, trace_id=norm_trace, span_id=norm_span, evidence_id=norm_ev)


def get_audit_otel_links(
    db: sqlite3.Connection,
    *,
    seqs: tuple[int, ...] | list[int] | None = None,
) -> dict[int, AuditOtelLink]:
    """Read-only lookup of sidecar OpenTelemetry/evidence links keyed by audit seq."""
    if not _table_exists(db, "audit_otel_links"):
        return {}
    out: dict[int, AuditOtelLink] = {}
    if seqs is None:
        rows = db.execute(
            "SELECT seq, trace_id, span_id, evidence_id FROM audit_otel_links ORDER BY seq ASC"
        ).fetchall()
        for row in rows:
            link = AuditOtelLink(
                seq=int(row[0]),
                trace_id=str(row[1]),
                span_id=str(row[2]),
                evidence_id=str(row[3]),
            )
            out[link.seq] = link
        return out

    clean_seqs = sorted({int(s) for s in seqs if type(s) is int and s > 0})
    if not clean_seqs:
        return {}

    # Chunk in batches of <= 500 using static bound range + set membership (zero dynamic SQL!).
    chunk_size = 500
    for start in range(0, len(clean_seqs), chunk_size):
        chunk = clean_seqs[start : start + chunk_size]
        wanted = set(chunk)
        rows = db.execute(
            "SELECT seq, trace_id, span_id, evidence_id FROM audit_otel_links "
            "WHERE seq BETWEEN ? AND ? ORDER BY seq ASC",
            (chunk[0], chunk[-1]),
        ).fetchall()
        for row in rows:
            seq_val = int(row[0])
            if seq_val in wanted:
                out[seq_val] = AuditOtelLink(
                    seq=seq_val,
                    trace_id=str(row[1]),
                    span_id=str(row[2]),
                    evidence_id=str(row[3]),
                )
    return out


def detect_session_anomalies(
    db: log.DB,
    *,
    session_id: str,
    now: int,
    window_seconds: int = 300,
    denial_threshold: int = 3,
    token_spike_threshold: int = 50_000,
    outbound_burst_threshold: int = 10,
    outbound_tools: frozenset[str] = frozenset(),
    alarm: Callable[[str], None] | None = None,
) -> list[str]:
    """Alert when a session triggers repeated policy denials, token spikes, or outbound tool bursts."""
    _init_audit_tables(db)
    cutoff = now - window_seconds
    anomalies: list[str] = []

    denials = int(
        db.execute(
            "SELECT count(*) FROM ai_audit_log "
            "WHERE session_id=? AND ts>=? AND policy_verdict IN ('DENY','HOLD','REQUIRE_APPROVAL')",
            (session_id, cutoff),
        ).fetchone()[0]
    )
    if denials >= denial_threshold:
        anomalies.append("REPEATED_POLICY_DENIALS")

    trifecta_hits = int(
        db.execute(
            "SELECT count(*) FROM ai_audit_log "
            "WHERE session_id=? AND ts>=? AND policy_reason='lethal_trifecta_blocked'",
            (session_id, cutoff),
        ).fetchone()[0]
    )
    if trifecta_hits >= 1:
        anomalies.append("LETHAL_TRIFECTA_ATTEMPT")

    window_tokens = 0.0
    if _table_exists(db, "ai_window_usage"):
        window_tokens = float(
            db.execute(
                "SELECT COALESCE(SUM(amount), 0.0) FROM ai_window_usage "
                "WHERE scope_key=? AND metric='tokens' AND ts>=?",
                (session_id, cutoff),
            ).fetchone()[0]
        )
    llm_tokens = 0
    if _table_exists(db, "llm_usage"):
        llm_tokens = int(
            db.execute(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM llm_usage "
                "WHERE session_id=? AND ts>=?",
                (session_id, cutoff),
            ).fetchone()[0]
        )
    if token_spike_threshold > 0 and max(window_tokens, float(llm_tokens)) >= float(token_spike_threshold):
        anomalies.append("TOKEN_COST_SPIKE")

    if outbound_burst_threshold > 0:
        if outbound_tools:
            rows = db.execute(
                "SELECT tool_name FROM ai_audit_log WHERE session_id=? AND ts>=?",
                (session_id, cutoff),
            ).fetchall()
            outbound_hits = sum(1 for row in rows if str(row[0]) in outbound_tools)
        else:
            outbound_hits = int(
                db.execute(
                    "SELECT count(*) FROM ai_audit_log "
                    "WHERE session_id=? AND ts>=?",
                    (session_id, cutoff),
                ).fetchone()[0]
            )
        if outbound_hits >= outbound_burst_threshold:
            anomalies.append("OUTBOUND_TOOL_BURST")

    if anomalies:
        try:
            log.notice(db, "desk", "signal", uuid4().hex, now)
        except sqlite3.Error:
            if alarm:
                alarm("LOCAL_STORE_DOWN")
        if alarm:
            for code in anomalies:
                alarm(f"ANOMALY:{code}")
    return anomalies
