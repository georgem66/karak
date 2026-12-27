"""Tests for Layer 5 defense: short-lived tokens, job-family revocation, HMAC audit chain, anomalies."""

from contextlib import closing
from dataclasses import replace

import pytest

from karak import ai_guard, audit, ledger

SIGN_KEY = b"karak-test-signing-key-32-bytes!"
HMAC_KEY = b"karak-audit-hmac-chain-32-bytes!"


def test_short_lived_token_and_durable_job_family_revocation() -> None:
    with closing(ledger.open_db()) as db:
        # Wildcard scope refused!
        with pytest.raises(ValueError):
            audit.issue_token(
                db, signing_key=SIGN_KEY, tenant_id="acme", user_id="alice",
                job_id="job-root", scopes=("*",), now=100,
            )

        parent = audit.issue_token(
            db, signing_key=SIGN_KEY, tenant_id="acme", user_id="alice",
            job_id="job-root", scopes=("orders:read",), now=100, ttl_seconds=60,
        )
        child = audit.issue_token(
            db, signing_key=SIGN_KEY, tenant_id="acme", user_id="alice",
            job_id="job-child-1", scopes=("orders:read",), now=101, ttl_seconds=60,
            parent_job_id="job-root",
        )

        # Valid check passes; wrong tenant / wrong scope / expired / tampered sig fail.
        assert audit.verify_token(
            db, child, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="acme", now=110
        ) == (True, "ok")
        assert audit.verify_token(
            db, child, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="other", now=110
        ) == (False, "tenant_mismatch")
        assert audit.verify_token(
            db, child, signing_key=SIGN_KEY, required_scope="refund:write", tenant_id="acme", now=110
        ) == (False, "scope_denied")
        assert audit.verify_token(
            db, child, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="acme", now=161
        ) == (False, "token_expired")
        tampered = replace(child, signature="0" * 64)
        assert audit.verify_token(
            db, tampered, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="acme", now=110
        ) == (False, "invalid_signature")

        # Revoking parent durably revokes entire child lineage!
        revoked = audit.revoke_job_family(db, "job-root", now=115, reason="rogue_tool")
        assert revoked == ["job-child-1", "job-root"]
        assert audit.verify_token(
            db, parent, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="acme", now=116
        ) == (False, "job_revoked")
        assert audit.verify_token(
            db, child, signing_key=SIGN_KEY, required_scope="orders:read", tenant_id="acme", now=116
        ) == (False, "job_revoked")


def test_five_field_hmac_chained_audit_log_detects_tampering_and_anomalies() -> None:
    with closing(ledger.open_db()) as db:
        alarms: list[str] = []
        # Log 3 denied tool calls (including secret arg that must never appear raw in DB!).
        for i, reason in enumerate(("numeric_cap_exceeded:amount", "role_unauthorized", "lethal_trifecta_blocked")):
            synth_token = "sk-" + "live-" + "secretvalue1234567890"
            entry = audit.log_tool_call(
                db, ts=200 + i, tenant_id="acme", user_id="alice", session_id="sess-9",
                job_id="job-1", retrieved_doc_ids=("doc-1", "doc-2"), tool_name="wire_refund",
                validated_args={"amount": 9999, "token": synth_token},
                policy_verdict="HOLD" if i == 2 else "DENY", policy_reason=reason,
                policy_rev=3, hmac_key=HMAC_KEY,
            )
            assert entry.seq == i + 1
            assert entry.retrieved_doc_ids == ("doc-1", "doc-2")

        assert ("sk-" + "live-" + "secretvalue") not in "\n".join(db.iterdump())
        assert audit.verify_audit_chain(db, hmac_key=HMAC_KEY) == (True, 3, "ok")

        # Anomaly detector alerts on repeated denials + Lethal Trifecta attempt.
        anomalies = audit.detect_session_anomalies(
            db, session_id="sess-9", now=210, alarm=alarms.append
        )
        assert "REPEATED_POLICY_DENIALS" in anomalies
        assert "LETHAL_TRIFECTA_ATTEMPT" in anomalies
        assert db.wake.is_set()

        # Tampering with a single historical audit row immediately breaks cryptographic verification!
        with db:
            db.execute("UPDATE ai_audit_log SET policy_verdict='ALLOW' WHERE seq=2")
        ok, bad_seq, err = audit.verify_audit_chain(db, hmac_key=HMAC_KEY)
        assert not ok and bad_seq == 2 and err == "tampered_entry_hash"


def test_detect_session_anomalies_token_spike_and_outbound_burst() -> None:
    with closing(ledger.open_db()) as db:
        alarms: list[str] = []
        assert ai_guard.consume_window_budget(
            db, "sess-tok", "tokens", 60_000, 100_000, 300, 500
        )
        anoms = audit.detect_session_anomalies(
            db, session_id="sess-tok", now=510, token_spike_threshold=50_000, alarm=alarms.append
        )
        assert "TOKEN_COST_SPIKE" in anoms
        assert "ANOMALY:TOKEN_COST_SPIKE" in alarms

    with closing(ledger.open_db()) as db:
        with db:
            db.execute(
                "CREATE TABLE llm_usage(id INTEGER PRIMARY KEY, ts INTEGER, session_id TEXT, "
                "profile_id TEXT, model TEXT, lane TEXT, latency_ms INTEGER, "
                "input_tokens INTEGER, output_tokens INTEGER, status TEXT)"
            )
            db.execute(
                "INSERT INTO llm_usage(ts, session_id, profile_id, model, lane, latency_ms, "
                "input_tokens, output_tokens, status) VALUES(100, 'sess-llm', 'p1', 'm1', 'a', 10, 35000, 20000, 'ok')"
            )
        anoms_llm = audit.detect_session_anomalies(
            db, session_id="sess-llm", now=120, token_spike_threshold=50_000
        )
        assert "TOKEN_COST_SPIKE" in anoms_llm

    with closing(ledger.open_db()) as db:
        for i in range(10):
            audit.log_tool_call(
                db, ts=100 + i, tenant_id="acme", user_id="alice", session_id="sess-burst",
                job_id="j1", retrieved_doc_ids=(), tool_name="send_email",
                validated_args={"i": i}, policy_verdict="ALLOW", policy_reason="ok", policy_rev=1,
            )
        assert audit.detect_session_anomalies(
            db, session_id="sess-burst", now=120, outbound_burst_threshold=10,
            outbound_tools=frozenset({"read_doc"}),
        ) == []
        anoms_burst = audit.detect_session_anomalies(
            db, session_id="sess-burst", now=120, outbound_burst_threshold=10,
            outbound_tools=frozenset({"send_email", "http_post"}),
        )
        assert "OUTBOUND_TOOL_BURST" in anoms_burst
