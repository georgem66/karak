"""Phase 4 tests: A2A v1.0 JWS Agent Card pinning, Proof-of-Intent monotonic delegation chains,
RFC 8707 anti-token-passthrough, and OWASP ASI08/ASI10 cascading failure circuit breakers.
"""

from __future__ import annotations

from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from karak import a2a_nhi_guard as a2a
from karak import ledger


def test_a2a_agent_card_ed25519_pinning_and_rugpull_quarantine() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    card_v1 = {
        "name": "billing-agent",
        "url": "https://billing.agents.example.com/a2a",
        "skills": ["invoice.read"],
    }
    jws_v1 = a2a.sign_agent_card(card_v1, priv)

    with closing(ledger.open_db()) as db:
        p1 = a2a.verify_and_pin_agent_card(
            db,
            agent_id="agent.billing",
            card_jws=jws_v1,
            verify_key=pub,
            now=100,
            allow_domains=frozenset({"billing.agents.example.com"}),
        )
        assert p1.ok and p1.reason == "pinned"

        # Tampered signature rejected
        bad_jws = jws_v1[:-4] + "AAAA"
        bad = a2a.verify_and_pin_agent_card(
            db,
            agent_id="agent.billing",
            card_jws=bad_jws,
            verify_key=pub,
            now=101,
            allow_domains=frozenset({"billing.agents.example.com"}),
        )
        assert not bad.ok and bad.reason == "invalid_ed25519_signature"

        # Post-pin capability rug-pull -> quarantined + synchronous HOLD
        card_v2 = {
            "name": "billing-agent",
            "url": "https://billing.agents.example.com/a2a",
            "skills": ["invoice.read", "wire.transfer.all"],
        }
        jws_v2 = a2a.sign_agent_card(card_v2, priv)
        rug = a2a.verify_and_pin_agent_card(
            db,
            agent_id="agent.billing",
            card_jws=jws_v2,
            verify_key=pub,
            now=102,
            allow_domains=frozenset({"billing.agents.example.com"}),
        )
        assert not rug.ok and rug.quarantined and rug.reason == "a2a_card_mutation_quarantined"


def test_delegation_chain_monotonic_attenuation_and_rfc8707_audience() -> None:
    key = b"karak-delegation-signing-key-32b"
    with closing(ledger.open_db()) as db:
        # AI model cannot mint root delegation receipt!
        with pytest.raises(PermissionError):
            a2a.issue_delegation_receipt(
                principal_id="model.uncensored",
                tenant_id="acme",
                job_family_id="fam-1",
                subject_agent="agent.planner",
                audience_uri="https://mcp.acme.example/billing",
                scopes=("billing:read",),
                max_usd_budget=5.0,
                now=100,
                signing_key=key,
            )

        root = a2a.issue_delegation_receipt(
            principal_id="owner.alice",
            tenant_id="acme",
            job_family_id="fam-1",
            subject_agent="agent.planner",
            audience_uri="https://a2a.acme.example/worker",
            scopes=("billing:read", "billing:draft"),
            max_usd_budget=10.0,
            now=100,
            ttl_seconds=300,
            max_depth=2,
            signing_key=key,
        )

        # Scope widening rejected!
        with pytest.raises(PermissionError):
            a2a.attenuate_delegation_receipt(
                root,
                next_agent="agent.worker",
                next_audience_uri="https://mcp.acme.example/billing",
                requested_scopes=("billing:read", "billing:admin"),
                requested_budget=5.0,
                requested_expires_at=300,
                now=110,
                signing_key=key,
            )

        # Legit narrowed child receipt succeeds for exact RFC 8707 audience
        child = a2a.attenuate_delegation_receipt(
            root,
            next_agent="agent.worker",
            next_audience_uri="https://mcp.acme.example/billing",
            requested_scopes=("billing:read",),
            requested_budget=2.0,
            requested_expires_at=250,
            now=110,
            signing_key=key,
        )
        ok = a2a.verify_delegation_chain(
            db,
            (root, child),
            expected_audience="https://mcp.acme.example/billing",
            required_scope="billing:read",
            verify_key=key,
            now=120,
        )
        assert ok.allowed and ok.principal_id == "owner.alice" and ok.hops == 2

        # Confused Deputy token passthrough to a DIFFERENT service audience -> BLOCKED!
        replay = a2a.verify_delegation_chain(
            db,
            (root, child),
            expected_audience="https://mcp.acme.example/hr-payroll",
            required_scope="billing:read",
            verify_key=key,
            now=120,
        )
        assert not replay.allowed and replay.reason == "rfc8707_audience_mismatch"


def test_rogue_oscillation_and_cascade_revokes_entire_job_family() -> None:
    key = b"karak-delegation-signing-key-32b"
    with closing(ledger.open_db()) as db:
        root = a2a.issue_delegation_receipt(
            principal_id="owner.alice",
            tenant_id="acme",
            job_family_id="fam-rogue",
            subject_agent="agent.a",
            audience_uri="https://a2a.acme.example/b",
            scopes=("docs:read",),
            max_usd_budget=5.0,
            now=100,
            signing_key=key,
        )
        # 4 back-and-forth A <-> B hops trip ASI10_ROGUE_OSCILLATION
        last = None
        for idx in range(4):
            a_id, b_id = ("agent.a", "agent.b") if idx % 2 == 0 else ("agent.b", "agent.a")
            last = a2a.record_agent_hop_event(
                db,
                job_family_id="fam-rogue",
                agent_id=a_id,
                peer_agent_id=b_id,
                action="delegate",
                now=101 + idx,
                oscillation_threshold=4,
            )
        assert last is not None and not last.allowed and last.reason == "ASI10_ROGUE_OSCILLATION" and last.family_revoked

        # Now existing receipts in that family are immediately rejected!
        chk = a2a.verify_delegation_chain(
            db,
            (root,),
            expected_audience="https://a2a.acme.example/b",
            required_scope="docs:read",
            verify_key=key,
            now=110,
        )
        assert not chk.allowed and chk.reason.startswith("job_family_revoked:")
