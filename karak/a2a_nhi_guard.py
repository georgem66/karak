"""Phase 4 — Multi-Agent A2A v1.0, Non-Human Identity (NHI) & OWASP ASI07-ASI10 Guard.

Completes 10/10 coverage of the OWASP Top 10 for Agentic Applications:
  - ASI07 (Insecure Inter-Agent Communication): JWS-signed A2A Agent Card verification
    (Ed25519 or HS256), egress validation, and canonical SHA-256 pinning with server quarantine.
  - ASI03 (Agent Identity & Privilege Abuse / Confused Deputy): Cryptographic Proof-of-Intent
    delegation receipt chains enforcing strict monotonic scope/budget/TTL attenuation at every hop
    plus RFC 8707 audience/resource-indicator binding (blocks downstream token passthrough).
  - ASI08 / ASI10 (Cascading Failures & Rogue Agents): Sub-agent fan-out, error-cascade, and
    A<->B oscillation circuit breakers with immediate job-family revocation and synchronous HOLD.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from dataclasses import dataclass, replace
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from karak import ai_guard, audit, ledger, watch

SignerType = Ed25519PrivateKey | bytes
VerifierType = Ed25519PublicKey | bytes

_BLOCKED_PRINCIPAL_PREFIXES = frozenset({"model", "assistant", "agent", "leader", "llm", "bot"})
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._:/@-]{1,128}$")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _ensure_a2a_tables(db: ledger.DB) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS a2a_agent_card_pins (
            agent_id TEXT PRIMARY KEY,
            agent_url TEXT NOT NULL,
            card_sha256 TEXT NOT NULL,
            pinned_at INTEGER NOT NULL,
            quarantined INTEGER NOT NULL DEFAULT 0,
            last_reason TEXT NOT NULL DEFAULT ''
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS a2a_revoked_families (
            job_family_id TEXT PRIMARY KEY,
            revoked_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS a2a_cascade_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            job_family_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            peer_agent_id TEXT NOT NULL,
            action TEXT NOT NULL,
            failed INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_a2a_cascade_family_ts
        ON a2a_cascade_events(job_family_id, ts)
        """
    )


# ---------------------------------------------------------------------------
# 1. A2A v1.0 JWS-Signed Agent Card Verification & Pinning (ASI07)
# ---------------------------------------------------------------------------

def sign_agent_card(
    card: dict[str, Any],
    signing_key: SignerType,
) -> str:
    """Create a compact JWS (EdDSA for Ed25519PrivateKey, HS256 for bytes) over an A2A Agent Card."""
    alg = "EdDSA" if isinstance(signing_key, Ed25519PrivateKey) else "HS256"
    header_b64 = _b64u_encode(_canonical_json({"alg": alg, "typ": "a2a-agent-card+jwt"}))
    payload_b64 = _b64u_encode(_canonical_json(card))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if isinstance(signing_key, Ed25519PrivateKey):
        sig = signing_key.sign(signing_input)
    else:
        sig = hmac.new(signing_key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64u_encode(sig)}"


def verify_agent_card_jws(
    jws_token: str,
    verify_key: VerifierType,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Verify an A2A Agent Card compact JWS strictly matching the expected key type (no alg=none)."""
    parts = jws_token.split(".")
    if len(parts) != 3:
        return False, None, "malformed_jws"
    try:
        header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
        sig = _b64u_decode(parts[2])
    except Exception:
        return False, None, "invalid_jws_encoding"
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False, None, "invalid_jws_structure"
    alg = header.get("alg")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if isinstance(verify_key, Ed25519PublicKey):
        if alg != "EdDSA":
            return False, None, "jws_alg_mismatch"
        try:
            verify_key.verify(sig, signing_input)
        except InvalidSignature:
            return False, None, "invalid_ed25519_signature"
    else:
        if alg != "HS256":
            return False, None, "jws_alg_mismatch"
        expected = hmac.new(verify_key, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            return False, None, "invalid_hmac_signature"
    return True, payload, "ok"


@dataclass(frozen=True)
class AgentCardPinOutcome:
    ok: bool
    agent_id: str
    card_sha256: str
    quarantined: bool
    reason: str


def verify_and_pin_agent_card(
    db: ledger.DB,
    *,
    agent_id: str,
    card_jws: str,
    verify_key: VerifierType,
    now: int,
    allow_domains: frozenset[str] = frozenset(),
    reset_quarantine: bool = False,
) -> AgentCardPinOutcome:
    """Verify JWS signature + egress URL, pin canonical Agent Card digest, and quarantine on rug-pull."""
    if not _SAFE_ID_RE.match(agent_id):
        return AgentCardPinOutcome(False, agent_id, "", False, "invalid_agent_id")
    ok_sig, card, sig_reason = verify_agent_card_jws(card_jws, verify_key)
    if not ok_sig or card is None:
        return AgentCardPinOutcome(False, agent_id, "", False, sig_reason)

    agent_url = str(card.get("url", "")).strip()
    if not agent_url:
        return AgentCardPinOutcome(False, agent_id, "", False, "missing_agent_url")
    egress_ok, egress_reason = ai_guard.validate_egress_url(agent_url, allowed_domains=allow_domains)
    if not egress_ok:
        return AgentCardPinOutcome(False, agent_id, "", False, f"egress_blocked:{egress_reason}")

    # Strip volatile signature timestamps if any, hash canonical card capabilities & endpoint
    digest = hashlib.sha256(_canonical_json(card)).hexdigest()
    _ensure_a2a_tables(db)
    row = db.execute(
        "SELECT card_sha256, quarantined FROM a2a_agent_card_pins WHERE agent_id = ?",
        (agent_id,),
    ).fetchone()

    if row is None:
        db.execute(
            """
            INSERT INTO a2a_agent_card_pins(agent_id, agent_url, card_sha256, pinned_at, quarantined, last_reason)
            VALUES (?, ?, ?, ?, 0, 'pinned')
            """,
            (agent_id, agent_url, digest, int(now)),
        )
        db.commit()
        return AgentCardPinOutcome(True, agent_id, digest, False, "pinned")

    if int(row["quarantined"]) == 1:
        if not reset_quarantine:
            return AgentCardPinOutcome(False, agent_id, digest, True, "agent_card_quarantined")
        db.execute(
            """
            UPDATE a2a_agent_card_pins
            SET agent_url = ?, card_sha256 = ?, pinned_at = ?, quarantined = 0, last_reason = 'repinned'
            WHERE agent_id = ?
            """,
            (agent_url, digest, int(now), agent_id),
        )
        db.commit()
        return AgentCardPinOutcome(True, agent_id, digest, False, "repinned")

    if str(row["card_sha256"]) != digest:
        db.execute(
            "UPDATE a2a_agent_card_pins SET quarantined = 1, last_reason = 'a2a_card_mutation' WHERE agent_id = ?",
            (agent_id,),
        )
        db.commit()
        watch.intercept(
            db,
            ("a2a", agent_id),
            "A2A_CARD_MUTATION",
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
            tenant_id="a2a",
            user_id="karak.a2a",
            session_id=f"a2a:{agent_id}",
            job_id=f"a2a:{agent_id}",
            retrieved_doc_ids=(),
            tool_name="verify_and_pin_agent_card",
            validated_args={"agent_id": agent_id, "expected": str(row["card_sha256"])[:16], "actual": digest[:16]},
            policy_verdict="HOLD",
            policy_reason="A2A_CARD_MUTATION",
            policy_rev=1,
        )
        return AgentCardPinOutcome(False, agent_id, digest, True, "a2a_card_mutation_quarantined")

    return AgentCardPinOutcome(True, agent_id, digest, False, "verified")


# ---------------------------------------------------------------------------
# 2. Cryptographic Proof-of-Intent Delegation Receipts & RFC 8707 (ASI03)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DelegationReceipt:
    receipt_id: str
    parent_receipt_id: str
    parent_sig_sha256: str
    hop: int
    max_depth: int
    principal_id: str
    tenant_id: str
    job_family_id: str
    issuer_agent: str
    subject_agent: str
    audience_uri: str  # RFC 8707 strict resource/audience binding
    scopes: tuple[str, ...]
    max_usd_budget: float
    issued_at: int
    expires_at: int
    signature: str


def _receipt_signing_bytes(r: DelegationReceipt) -> bytes:
    return _canonical_json(
        {
            "receipt_id": r.receipt_id,
            "parent_receipt_id": r.parent_receipt_id,
            "parent_sig_sha256": r.parent_sig_sha256,
            "hop": r.hop,
            "max_depth": r.max_depth,
            "principal_id": r.principal_id,
            "tenant_id": r.tenant_id,
            "job_family_id": r.job_family_id,
            "issuer_agent": r.issuer_agent,
            "subject_agent": r.subject_agent,
            "audience_uri": r.audience_uri,
            "scopes": sorted(r.scopes),
            "max_usd_budget": round(float(r.max_usd_budget), 6),
            "issued_at": r.issued_at,
            "expires_at": r.expires_at,
        }
    )


def _sign_bytes(data: bytes, key: SignerType) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return _b64u_encode(key.sign(data))
    return _b64u_encode(hmac.new(key, data, hashlib.sha256).digest())


def _verify_bytes(data: bytes, sig_b64: str, key: VerifierType) -> bool:
    try:
        sig = _b64u_decode(sig_b64)
    except Exception:
        return False
    if isinstance(key, Ed25519PublicKey):
        try:
            key.verify(sig, data)
            return True
        except InvalidSignature:
            return False
    expected = hmac.new(key, data, hashlib.sha256).digest()
    return hmac.compare_digest(sig, expected)


def _validate_scopes(scopes: tuple[str, ...]) -> tuple[str, ...]:
    if not scopes:
        raise ValueError("scopes_required")
    cleaned: list[str] = []
    for s in scopes:
        if not isinstance(s, str) or not s.strip() or "*" in s or not _SAFE_ID_RE.match(s):
            raise ValueError(f"invalid_or_wildcard_scope:{s!r}")
        cleaned.append(s)
    return tuple(sorted(set(cleaned)))


def issue_delegation_receipt(
    *,
    principal_id: str,
    tenant_id: str,
    job_family_id: str,
    subject_agent: str,
    audience_uri: str,
    scopes: tuple[str, ...],
    max_usd_budget: float,
    now: int,
    ttl_seconds: int = 300,
    max_depth: int = 3,
    signing_key: SignerType,
) -> DelegationReceipt:
    """Issue a root human-authorized Proof-of-Intent receipt bound to an RFC 8707 audience."""
    prefix = re.split(r"[._:/@-]", principal_id.lower(), maxsplit=1)[0]
    if prefix in _BLOCKED_PRINCIPAL_PREFIXES or not _SAFE_ID_RE.match(principal_id):
        raise PermissionError("root_principal_must_be_human")
    if not (1 <= ttl_seconds <= 3600):
        raise ValueError("invalid_ttl_seconds")
    if not (0 <= max_depth <= 8):
        raise ValueError("invalid_max_depth")
    if not math.isfinite(max_usd_budget) or max_usd_budget <= 0:
        raise ValueError("invalid_budget")
    if not audience_uri or not _SAFE_ID_RE.match(audience_uri):
        raise ValueError("invalid_audience_uri")
    clean_scopes = _validate_scopes(scopes)
    draft = DelegationReceipt(
        receipt_id=f"rcpt_{uuid4().hex[:20]}",
        parent_receipt_id="",
        parent_sig_sha256="",
        hop=0,
        max_depth=max_depth,
        principal_id=principal_id,
        tenant_id=tenant_id,
        job_family_id=job_family_id,
        issuer_agent=principal_id,
        subject_agent=subject_agent,
        audience_uri=audience_uri,
        scopes=clean_scopes,
        max_usd_budget=float(max_usd_budget),
        issued_at=int(now),
        expires_at=int(now) + int(ttl_seconds),
        signature="",
    )
    sig = _sign_bytes(_receipt_signing_bytes(draft), signing_key)
    return replace(draft, signature=sig)


def attenuate_delegation_receipt(
    parent: DelegationReceipt,
    *,
    next_agent: str,
    next_audience_uri: str,
    requested_scopes: tuple[str, ...],
    requested_budget: float,
    requested_expires_at: int,
    now: int,
    signing_key: SignerType,
) -> DelegationReceipt:
    """Create a child delegation hop strictly narrowing (never widening) scopes, budget, TTL, and depth."""
    if parent.hop + 1 > parent.max_depth:
        raise PermissionError("delegation_depth_exceeded")
    clean_scopes = _validate_scopes(requested_scopes)
    if not set(clean_scopes).issubset(set(parent.scopes)):
        raise PermissionError("scope_widening_forbidden")
    if not math.isfinite(requested_budget) or requested_budget <= 0 or requested_budget > parent.max_usd_budget:
        raise PermissionError("budget_widening_forbidden")
    if requested_expires_at <= now or requested_expires_at > parent.expires_at:
        raise PermissionError("ttl_extension_forbidden")
    if not next_audience_uri or not _SAFE_ID_RE.match(next_audience_uri):
        raise ValueError("invalid_audience_uri")

    parent_sig_hash = hashlib.sha256(parent.signature.encode("ascii")).hexdigest()
    draft = DelegationReceipt(
        receipt_id=f"rcpt_{uuid4().hex[:20]}",
        parent_receipt_id=parent.receipt_id,
        parent_sig_sha256=parent_sig_hash,
        hop=parent.hop + 1,
        max_depth=parent.max_depth,
        principal_id=parent.principal_id,
        tenant_id=parent.tenant_id,
        job_family_id=parent.job_family_id,
        issuer_agent=parent.subject_agent,
        subject_agent=next_agent,
        audience_uri=next_audience_uri,
        scopes=clean_scopes,
        max_usd_budget=float(requested_budget),
        issued_at=int(now),
        expires_at=int(requested_expires_at),
        signature="",
    )
    sig = _sign_bytes(_receipt_signing_bytes(draft), signing_key)
    return replace(draft, signature=sig)


@dataclass(frozen=True)
class ChainVerificationResult:
    allowed: bool
    reason: str
    principal_id: str = ""
    job_family_id: str = ""
    hops: int = 0


def verify_delegation_chain(
    db: ledger.DB,
    chain: tuple[DelegationReceipt, ...],
    *,
    expected_audience: str,
    required_scope: str,
    verify_key: VerifierType,
    now: int,
) -> ChainVerificationResult:
    """Verify full Proof-of-Intent chain, monotonic attenuation, revocation, and RFC 8707 audience."""
    if not chain:
        return ChainVerificationResult(False, "empty_delegation_chain")
    _ensure_a2a_tables(db)

    root = chain[0]
    root_prefix = re.split(r"[._:/@-]", root.principal_id.lower(), maxsplit=1)[0]
    if root_prefix in _BLOCKED_PRINCIPAL_PREFIXES or root.hop != 0 or root.parent_receipt_id != "":
        return ChainVerificationResult(False, "invalid_root_receipt")

    # Check family revocation
    rev = db.execute(
        "SELECT reason FROM a2a_revoked_families WHERE job_family_id = ?",
        (root.job_family_id,),
    ).fetchone()
    if rev is not None:
        return ChainVerificationResult(
            False,
            f"job_family_revoked:{rev['reason']}",
            root.principal_id,
            root.job_family_id,
            len(chain),
        )

    prev: DelegationReceipt | None = None
    for idx, r in enumerate(chain):
        if r.hop != idx or r.hop > root.max_depth:
            return ChainVerificationResult(False, "invalid_hop_sequence")
        if r.tenant_id != root.tenant_id or r.job_family_id != root.job_family_id or r.principal_id != root.principal_id:
            return ChainVerificationResult(False, "chain_identity_mismatch")
        if now < r.issued_at or now >= r.expires_at:
            return ChainVerificationResult(False, "receipt_expired")
        if any("*" in s for s in r.scopes):
            return ChainVerificationResult(False, "wildcard_scope_forbidden")
        if not _verify_bytes(_receipt_signing_bytes(r), r.signature, verify_key):
            return ChainVerificationResult(False, "invalid_receipt_signature")
        if prev is not None:
            if r.parent_receipt_id != prev.receipt_id:
                return ChainVerificationResult(False, "broken_parent_link")
            expected_hash = hashlib.sha256(prev.signature.encode("ascii")).hexdigest()
            if not hmac.compare_digest(r.parent_sig_sha256, expected_hash):
                return ChainVerificationResult(False, "broken_parent_sig_hash")
            if r.issuer_agent != prev.subject_agent:
                return ChainVerificationResult(False, "issuer_subject_mismatch")
            if not set(r.scopes).issubset(set(prev.scopes)):
                return ChainVerificationResult(False, "scope_widening_detected")
            if r.max_usd_budget > prev.max_usd_budget:
                return ChainVerificationResult(False, "budget_widening_detected")
            if r.expires_at > prev.expires_at:
                return ChainVerificationResult(False, "ttl_widening_detected")
        prev = r

    leaf = chain[-1]
    # RFC 8707: strict audience/resource-indicator match prevents token passthrough to wrong service!
    if leaf.audience_uri != expected_audience:
        return ChainVerificationResult(
            False,
            "rfc8707_audience_mismatch",
            root.principal_id,
            root.job_family_id,
            len(chain),
        )
    if required_scope not in leaf.scopes:
        return ChainVerificationResult(
            False,
            "missing_required_scope",
            root.principal_id,
            root.job_family_id,
            len(chain),
        )
    return ChainVerificationResult(True, "verified", root.principal_id, root.job_family_id, len(chain))


# ---------------------------------------------------------------------------
# 3. Cascading Failure & Rogue Agent Circuit Breaker (ASI08 / ASI10)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CascadeDecision:
    allowed: bool
    verdict: str  # ALLOW | HOLD
    reason: str
    family_revoked: bool = False


def revoke_job_family(db: ledger.DB, job_family_id: str, reason: str, now: int) -> None:
    """Revoke an entire multi-agent job family and trigger synchronous HOLD."""
    _ensure_a2a_tables(db)
    db.execute(
        """
        INSERT INTO a2a_revoked_families(job_family_id, revoked_at, reason)
        VALUES (?, ?, ?)
        ON CONFLICT(job_family_id) DO UPDATE SET revoked_at = excluded.revoked_at, reason = excluded.reason
        """,
        (job_family_id, int(now), reason[:128]),
    )
    db.commit()
    watch.intercept(
        db,
        ("a2a_family", job_family_id),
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
        tenant_id="a2a",
        user_id="karak.a2a",
        session_id=job_family_id,
        job_id=job_family_id,
        retrieved_doc_ids=(),
        tool_name="revoke_job_family",
        validated_args={"job_family_id": job_family_id, "reason": reason},
        policy_verdict="HOLD",
        policy_reason=reason,
        policy_rev=1,
    )


def record_agent_hop_event(
    db: ledger.DB,
    *,
    job_family_id: str,
    agent_id: str,
    peer_agent_id: str,
    action: str,
    failed: bool = False,
    now: int,
    window_seconds: int = 60,
    max_fanout: int = 12,
    max_errors: int = 3,
    oscillation_threshold: int = 4,
) -> CascadeDecision:
    """Track multi-agent hops; trip synchronous HOLD + family revocation on fanout/cascade/oscillation."""
    _ensure_a2a_tables(db)
    rev = db.execute(
        "SELECT reason FROM a2a_revoked_families WHERE job_family_id = ?",
        (job_family_id,),
    ).fetchone()
    if rev is not None:
        return CascadeDecision(False, "HOLD", f"family_already_revoked:{rev['reason']}", True)

    prune_cutoff = int(now) - max(int(window_seconds) * 10, 3600)
    db.execute("DELETE FROM a2a_cascade_events WHERE ts < ?", (prune_cutoff,))
    db.execute(
        """
        INSERT INTO a2a_cascade_events(ts, job_family_id, agent_id, peer_agent_id, action, failed)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(now), job_family_id, agent_id, peer_agent_id, action[:64], 1 if failed else 0),
    )
    db.commit()

    since = int(now) - max(1, int(window_seconds))
    rows = db.execute(
        """
        SELECT agent_id, peer_agent_id, failed
        FROM a2a_cascade_events
        WHERE job_family_id = ? AND ts >= ?
        ORDER BY seq ASC
        """,
        (job_family_id, since),
    ).fetchall()

    distinct_peers = {str(r["peer_agent_id"]) for r in rows}
    if len(distinct_peers) > max_fanout:
        revoke_job_family(db, job_family_id, "ASI08_FANOUT_EXPLOSION", now)
        return CascadeDecision(False, "HOLD", "ASI08_FANOUT_EXPLOSION", True)

    fail_count = sum(int(r["failed"]) for r in rows)
    if fail_count >= max_errors:
        revoke_job_family(db, job_family_id, "ASI08_CASCADE_FAILURE", now)
        return CascadeDecision(False, "HOLD", "ASI08_CASCADE_FAILURE", True)

    # Detect A <-> B rogue oscillation loop
    pair_hits = sum(
        1
        for r in rows
        if {str(r["agent_id"]), str(r["peer_agent_id"])} == {agent_id, peer_agent_id}
    )
    if pair_hits >= oscillation_threshold:
        revoke_job_family(db, job_family_id, "ASI10_ROGUE_OSCILLATION", now)
        return CascadeDecision(False, "HOLD", "ASI10_ROGUE_OSCILLATION", True)

    return CascadeDecision(True, "ALLOW", "ok", False)
