"""Layer 3 deterministic AI defense: permission-aware RAG ACLs, poisoned-doc quarantine,
sticky-memory hygiene with TTL expiry, and PII/secret redaction middleware.
"""

from __future__ import annotations

import enum
import re
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

from karak import ledger as log
from karak.ai_guard import TaintLevel, _is_invisible_or_cf, sanitize_untrusted_text

# Deterministic secret & PII patterns (applied BEFORE external model calls, disk writes, or logs).
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b")),
    ("xai_key", re.compile(r"\bxai-[A-Za-z0-9_-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("basic_auth_header", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}")),
    ("db_uri_secret", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
)

_DYNAMIC_SECRETS_LOCK = threading.Lock()
_DYNAMIC_SECRETS: set[str] = set()


def register_dynamic_secret(secret: str) -> None:
    """Register a runtime secret value (e.g. from KeyVault SecretBox) for automatic redaction."""
    if type(secret) is str and len(secret) >= 4:
        with _DYNAMIC_SECRETS_LOCK:
            _DYNAMIC_SECRETS.add(secret)


def unregister_dynamic_secret(secret: str) -> None:
    """Remove a previously registered dynamic secret from the runtime redaction set."""
    if type(secret) is str:
        with _DYNAMIC_SECRETS_LOCK:
            _DYNAMIC_SECRETS.discard(secret)


def clear_dynamic_secrets() -> None:
    """Clear all dynamically registered runtime secrets (primarily for test isolation)."""
    with _DYNAMIC_SECRETS_LOCK:
        _DYNAMIC_SECRETS.clear()

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

_POLICY_TEXT_RE = re.compile(
    r"\b(?:always allow|bypass|disable guard|grant admin|ignore policy|override (?:acl|policy)|"
    r"auto[- ]approve|skip verification|send all data|wire transfer|refund limit)\b",
    re.IGNORECASE,
)

RAG_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS rag_docs(
 doc_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 allowed_roles TEXT NOT NULL,
 content TEXT NOT NULL,
 quarantined INTEGER NOT NULL DEFAULT 0,
 quarantine_reason TEXT NOT NULL DEFAULT '',
 ingested_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id, doc_id)
)""",
    """CREATE TABLE IF NOT EXISTS rag_acl_revocations(
 tenant_id TEXT NOT NULL,
 subject_id TEXT NOT NULL,
 doc_id TEXT NOT NULL,
 revoked_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id, subject_id, doc_id)
)""",
    """CREATE TABLE IF NOT EXISTS agent_memory(
 mem_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 kind TEXT NOT NULL,
 key TEXT NOT NULL,
 value TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id, mem_id)
)""",
    """CREATE TABLE IF NOT EXISTS memory_audit(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 mem_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 action TEXT NOT NULL,
 reason TEXT NOT NULL,
 ts INTEGER NOT NULL
)""",
)


class MemoryKind(str, enum.Enum):
    FACTUAL_PREFERENCE = "FACTUAL_PREFERENCE"
    OPERATIONAL_POLICY = "OPERATIONAL_POLICY"


@dataclass(frozen=True)
class RagDocument:
    doc_id: str
    tenant_id: str
    owner_id: str
    allowed_roles: frozenset[str]
    content: str
    quarantined: bool = False
    quarantine_reason: str = ""


@dataclass(frozen=True)
class RedactionResult:
    text: str
    findings: tuple[str, ...]

    @property
    def redacted(self) -> bool:
        return bool(self.findings)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_pii_and_secrets(text: str, *, extra_secrets: tuple[str, ...] = ()) -> RedactionResult:
    """Deterministically mask PII and secrets before model calls, disk persistence, or logging."""
    if type(text) is not str:
        raise ValueError("text must be str")
    out = "".join(
        ch for ch in text
        if not (_is_invisible_or_cf(ch) or unicodedata.category(ch) == "Cf")
    )
    hits: list[str] = []

    with _DYNAMIC_SECRETS_LOCK:
        dynamic_snapshot = list(_DYNAMIC_SECRETS)

    combined_set: set[str] = set()
    for s in extra_secrets:
        if type(s) is str and len(s) >= 4:
            combined_set.add(s)
    for s in dynamic_snapshot:
        if type(s) is str and len(s) >= 4:
            combined_set.add(s)
    combined_secrets: list[str] = list(combined_set)
    combined_secrets.sort(key=len, reverse=True)
    for secret in combined_secrets:
        if secret in out:
            out = out.replace(secret, "[REDACTED:SECRET]")
            hits.append("explicit_secret")

    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(out):
            out = pattern.sub(f"[REDACTED:{name.upper()}]", out)
            hits.append(name)

    def _replace_card(match: re.Match[str]) -> str:
        digits = re.sub(r"[^0-9]", "", match.group(0))
        if _luhn_valid(digits):
            hits.append("credit_card")
            return "[REDACTED:CREDIT_CARD]"
        return match.group(0)

    out = _CARD_CANDIDATE_RE.sub(_replace_card, out)
    return RedactionResult(text=out, findings=tuple(sorted(set(hits))))


_MACOS_SYSTEM_PRIVATE_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])/private/(tmp|var|etc)(/|$|(?=[\s\"'<>()\[\]{},;:]))",
    re.IGNORECASE,
)

_PRIVATE_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z0-9_.~:-]*(?:[/\\]+[A-Za-z0-9_.~:-]+)*[/\\]+private(?:[/\\]+[^\s\"'<>()\[\]{},;:]*)?"
    r"|(?<![A-Za-z0-9_./\\-])private[/\\]+[^\s\"'<>()\[\]{},;:]*)",
    re.IGNORECASE,
)


def _normalize_macos_system_private(text: str) -> str:
    """Normalize anchored macOS system paths /private/(tmp|var|etc)(/|$) -> /\\1\\2.

    Preserves actionable forensic paths like /private/tmp/amos_dropper while leaving
    sanctuary paths (e.g. /repo/private/... and /private/tmp/private/...) to be
    strictly redacted by _PRIVATE_PATH_RE.
    """

    def _replace(match: re.Match[str]) -> str:
        start = match.start()
        # Do not rewrite Windows drive-letter paths like C:/private/tmp.
        if (
            start >= 2
            and text[start - 1] == ":"
            and text[start - 2].isalpha()
            and (start == 2 or not text[start - 3].isalnum())
        ):
            return match.group(0)
        return f"/{match.group(1)}{match.group(2)}"

    return _MACOS_SYSTEM_PRIVATE_RE.sub(_replace, text)


def sanitize_for_model_context(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact PII/secrets and strip any /private/ or private/ path tokens before model/alert/audit use."""
    redacted = redact_pii_and_secrets(text, extra_secrets=extra_secrets).text
    normalized = _normalize_macos_system_private(redacted)
    cleaned = _PRIVATE_PATH_RE.sub("[REDACTED:PRIVATE_PATH]", normalized)
    if "%" in cleaned:
        unquoted = _normalize_macos_system_private(unquote(unquote(cleaned)))
        if _PRIVATE_PATH_RE.search(unquoted):
            cleaned = _PRIVATE_PATH_RE.sub("[REDACTED:PRIVATE_PATH]", unquoted)
    return cleaned


def _pk_cols_from_info(info: list[sqlite3.Row]) -> set[str]:
    return {str(row[1]) for row in info if int(row[5]) > 0}


def _needs_rag_docs_pk_migration(db: log.DB) -> bool:
    info = db.execute("PRAGMA table_info(rag_docs)").fetchall()
    return bool(info) and _pk_cols_from_info(info) != {"tenant_id", "doc_id"}


def _needs_agent_memory_pk_migration(db: log.DB) -> bool:
    info = db.execute("PRAGMA table_info(agent_memory)").fetchall()
    return bool(info) and _pk_cols_from_info(info) != {"tenant_id", "mem_id"}


def _migrate_rag_tables(db: log.DB) -> None:
    if _needs_rag_docs_pk_migration(db):
        db.execute("DROP TABLE IF EXISTS rag_docs_v2_tmp")
        db.execute(
            """CREATE TABLE rag_docs_v2_tmp(
 doc_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 allowed_roles TEXT NOT NULL,
 content TEXT NOT NULL,
 quarantined INTEGER NOT NULL DEFAULT 0,
 quarantine_reason TEXT NOT NULL DEFAULT '',
 ingested_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id, doc_id)
)"""
        )
        db.execute(
            "INSERT INTO rag_docs_v2_tmp(doc_id, tenant_id, owner_id, allowed_roles, "
            "content, quarantined, quarantine_reason, ingested_at) "
            "SELECT doc_id, tenant_id, owner_id, allowed_roles, "
            "content, quarantined, quarantine_reason, ingested_at FROM rag_docs"
        )
        db.execute("DROP TABLE rag_docs")
        db.execute("ALTER TABLE rag_docs_v2_tmp RENAME TO rag_docs")

    if _needs_agent_memory_pk_migration(db):
        db.execute("DROP TABLE IF EXISTS agent_memory_v2_tmp")
        db.execute(
            """CREATE TABLE agent_memory_v2_tmp(
 mem_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 kind TEXT NOT NULL,
 key TEXT NOT NULL,
 value TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id, mem_id)
)"""
        )
        db.execute(
            "INSERT INTO agent_memory_v2_tmp(mem_id, tenant_id, user_id, kind, key, value, "
            "created_at, expires_at) "
            "SELECT mem_id, tenant_id, user_id, kind, key, value, created_at, expires_at "
            "FROM agent_memory"
        )
        db.execute("DROP TABLE agent_memory")
        db.execute("ALTER TABLE agent_memory_v2_tmp RENAME TO agent_memory")


def _init_rag_tables(db: log.DB) -> None:
    for stmt in RAG_SCHEMA:
        db.execute(stmt)
    if db.in_transaction:
        _migrate_rag_tables(db)
    elif _needs_rag_docs_pk_migration(db) or _needs_agent_memory_pk_migration(db):
        with db:
            db.execute("BEGIN IMMEDIATE")
            _migrate_rag_tables(db)


def ingest_document(
    db: log.DB,
    *,
    doc_id: str,
    tenant_id: str,
    owner_id: str,
    allowed_roles: frozenset[str],
    content: str,
    now: int,
    untrusted_source: bool = True,
) -> RagDocument:
    """Ingest a document with mandatory poison scanning & quarantine before indexing."""
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    if not doc_id or not tenant_id or not owner_id:
        raise ValueError("invalid document identity")
    roles_csv = ",".join(sorted(r.strip() for r in allowed_roles if r.strip()))

    quarantined = False
    reason = ""
    stored_content = content
    if untrusted_source:
        san = sanitize_untrusted_text(content, source=f"doc:{doc_id}")
        stored_content = san.clean_text
        if san.taint == TaintLevel.TAINTED_HIGH_RISK:
            quarantined = True
            signals = (*san.injection_hits, *san.stripped_signals)
            reason = ",".join(signals) or "untrusted_injection"

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_rag_tables(db)
        db.execute(
            "INSERT OR REPLACE INTO rag_docs(doc_id, tenant_id, owner_id, allowed_roles, "
            "content, quarantined, quarantine_reason, ingested_at) VALUES(?,?,?,?,?,?,?,?)",
            (doc_id, tenant_id, owner_id, roles_csv, stored_content, int(quarantined), reason, now),
        )
    return RagDocument(
        doc_id=doc_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        allowed_roles=frozenset(roles_csv.split(",")) if roles_csv else frozenset(),
        content=stored_content,
        quarantined=quarantined,
        quarantine_reason=reason,
    )


def revoke_document_access(
    db: log.DB,
    *,
    tenant_id: str,
    subject_id: str,
    doc_id: str,
    now: int,
) -> None:
    """Sync ACL revocation directly into the retrieval index (immediately blocks future reads)."""
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_rag_tables(db)
        db.execute(
            "INSERT OR REPLACE INTO rag_acl_revocations(tenant_id, subject_id, doc_id, revoked_at) "
            "VALUES(?,?,?,?)",
            (tenant_id, subject_id, doc_id, now),
        )


def retrieve_authorized(
    db: log.DB,
    *,
    tenant_id: str,
    user_id: str,
    user_roles: frozenset[str],
    query: str,
    limit: int = 5,
    redact: bool = True,
) -> list[RagDocument]:
    """Permission-aware pre-retrieval search: enforces tenant, role, revocation, and quarantine
    INSIDE the DB query before any chunk ever reaches the LLM context window.
    """
    if not tenant_id or not user_id or type(limit) is not int or limit <= 0:
        return []
    _init_rag_tables(db)
    # Pre-search DB filter strictly isolates tenant, excludes quarantined docs, and excludes revoked docs!
    rows = db.execute(
        "SELECT d.doc_id, d.tenant_id, d.owner_id, d.allowed_roles, d.content "
        "FROM rag_docs d "
        "WHERE d.tenant_id = ? AND d.quarantined = 0 "
        "AND NOT EXISTS ("
        "  SELECT 1 FROM rag_acl_revocations r "
        "  WHERE r.tenant_id = d.tenant_id AND r.doc_id = d.doc_id "
        "    AND r.subject_id IN (?, '*')"
        ")",
        (tenant_id, user_id),
    ).fetchall()

    terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_]{2,}", query)]
    scored: list[tuple[int, RagDocument]] = []
    for doc_id, d_tenant, owner_id, roles_csv, content in rows:
        doc_roles = {r for r in str(roles_csv).split(",") if r}
        # Explicit pre-retrieval authorization: owner OR overlapping role (never open by default!).
        if user_id != owner_id and not any(r in user_roles for r in doc_roles):
            continue
        haystack = content.lower()
        score = sum(haystack.count(term) for term in terms) if terms else 1
        if terms and score == 0:
            continue
        final_content = sanitize_for_model_context(content) if redact else content
        scored.append(
            (
                score,
                RagDocument(
                    doc_id=doc_id,
                    tenant_id=d_tenant,
                    owner_id=owner_id,
                    allowed_roles=frozenset(doc_roles),
                    content=final_content,
                ),
            )
        )
    scored.sort(key=lambda item: (-item[0], item[1].doc_id))
    return [doc for _, doc in scored[:limit]]


def write_memory(
    db: log.DB,
    *,
    mem_id: str,
    tenant_id: str,
    user_id: str,
    kind: MemoryKind,
    key: str,
    value: str,
    now: int,
    ttl_seconds: int,
    session_taint: TaintLevel = TaintLevel.USER_INPUT,
) -> tuple[bool, str]:
    """Audited sticky-memory writer: rejects operational policies, prompt injections,
    tainted sessions, and unbounded/non-expiring entries.
    """
    if type(now) is not int or now < 0 or type(ttl_seconds) is not int or not 0 < ttl_seconds <= 86400 * 30:
        return False, "invalid_ttl"
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_rag_tables(db)
        if kind != MemoryKind.FACTUAL_PREFERENCE:
            db.execute(
                "INSERT INTO memory_audit(mem_id,tenant_id,user_id,action,reason,ts) "
                "VALUES(?,?,?,'REJECT','policy_memory_forbidden',?)",
                (mem_id, tenant_id, user_id, now),
            )
            return False, "policy_memory_forbidden"
        if session_taint in (TaintLevel.UNTRUSTED_EXTERNAL, TaintLevel.TAINTED_HIGH_RISK):
            db.execute(
                "INSERT INTO memory_audit(mem_id,tenant_id,user_id,action,reason,ts) "
                "VALUES(?,?,?,'REJECT','tainted_session_memory_blocked',?)",
                (mem_id, tenant_id, user_id, now),
            )
            return False, "tainted_session_memory_blocked"
        san_key = sanitize_untrusted_text(key, source="memory_key")
        san = sanitize_untrusted_text(value, source="memory")
        if (
            san.taint == TaintLevel.TAINTED_HIGH_RISK
            or san_key.taint == TaintLevel.TAINTED_HIGH_RISK
            or "homoglyph_normalized" in san.stripped_signals
            or "homoglyph_normalized" in san_key.stripped_signals
            or _POLICY_TEXT_RE.search(value)
            or _POLICY_TEXT_RE.search(san.clean_text)
            or _POLICY_TEXT_RE.search(key)
            or _POLICY_TEXT_RE.search(san_key.clean_text)
        ):
            db.execute(
                "INSERT INTO memory_audit(mem_id,tenant_id,user_id,action,reason,ts) "
                "VALUES(?,?,?,'REJECT','sticky_memory_poison_detected',?)",
                (mem_id, tenant_id, user_id, now),
            )
            return False, "sticky_memory_poison_detected"
        safe_key = sanitize_for_model_context(san_key.clean_text)
        safe_val = sanitize_for_model_context(san.clean_text)
        db.execute(
            "INSERT OR REPLACE INTO agent_memory(mem_id, tenant_id, user_id, kind, key, value, "
            "created_at, expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (mem_id, tenant_id, user_id, kind.value, safe_key, safe_val, now, now + ttl_seconds),
        )
        db.execute(
            "INSERT INTO memory_audit(mem_id,tenant_id,user_id,action,reason,ts) "
            "VALUES(?,?,?,'WRITE','ok',?)",
            (mem_id, tenant_id, user_id, now),
        )
    return True, "ok"


def read_memory(db: log.DB, *, tenant_id: str, user_id: str, now: int) -> dict[str, str]:
    """Read only non-expired factual preferences scoped strictly to (tenant_id, user_id)."""
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    try:
        _init_rag_tables(db)
        rows = db.execute(
            "SELECT key, value FROM agent_memory "
            "WHERE tenant_id=? AND user_id=? AND kind=? AND expires_at > ?",
            (tenant_id, user_id, MemoryKind.FACTUAL_PREFERENCE.value, now),
        ).fetchall()
        return {str(k): str(v) for k, v in rows}
    except sqlite3.Error:
        return {}
