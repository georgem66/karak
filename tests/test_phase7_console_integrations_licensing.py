"""Phase 7 tests: MIT-reconciled Ed25519 commercial support entitlements,
GitHub PR bot, Slack signed approval callbacks, SIEM CEF/OTLP export, compliance bundles,
and hardened Web Command Console (auth, CSRF, stored-XSS escaping).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from karak import console as console_mod
from karak import integrations, ledger, licensing, scanner, watch
from karak.site import approvals


def test_ed25519_commercial_licensing_and_restricted_entities() -> None:
    import pytest

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    # Source-available license: Anthropic & OpenAI are explicitly excluded; everyone else is permitted.
    assert licensing.OSS_LICENSE == "Karak-Source-Available-1.0"
    assert licensing.all_oss_features_enabled() == licensing.OSS_FEATURES
    for banned_org in ("Anthropic, PBC", "OpenAI, Inc.", "OpenAI OpCo, LLC", "Open AI Labs"):
        assert licensing.is_entity_excluded(banned_org)
        with pytest.raises(ValueError, match="excluded_entity_prohibited"):
            licensing.sign_support_entitlement(
                licensing.SupportEntitlementPayload(
                    entitlement_id="sup-ban-001",
                    org_name=banned_org,
                    support_tier="enterprise",
                    max_hosts=100,
                    entitlements=("sla_24x7",),
                    issued_at=1000,
                    expires_at=9000,
                ),
                priv,
            )

    # Even a signed token naming an excluded entity MUST fail closed with zero granted features.
    for banned_org in ("Anthropic, PBC", "OpenAI OpCo, LLC"):
        raw_body = json.dumps(
            {
                "entitlement_id": "sup-ban-002",
                "org_name": banned_org,
                "support_tier": "enterprise",
                "max_hosts": 100,
                "entitlements": ["sla_24x7"],
                "issued_at": 1000,
                "expires_at": 9000,
                "issuer": "test",
                "oss_license": licensing.OSS_LICENSE,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        b64_body = licensing._b64u_enc(raw_body)
        sig_b64 = licensing._b64u_enc(priv.sign(f"{licensing.SUPPORT_TOKEN_PREFIX}.{b64_body}".encode("ascii")))
        banned_tok = f"{licensing.SUPPORT_TOKEN_PREFIX}.{b64_body}.{sig_b64}"
        res = licensing.verify_support_entitlement(banned_tok, pub, now=2000, required_entitlement="sla_24x7")
        assert not res.valid and res.reason == "excluded_entity_prohibited" and res.oss_features == frozenset()

    # Non-excluded organizations run all features freely and may hold an Ed25519 support token.
    for org_name in ("Google LLC", "Alphabet Inc.", "Acme Financial Corp"):
        assert not licensing.is_entity_excluded(org_name)
        sup_tok = licensing.sign_support_entitlement(
            licensing.SupportEntitlementPayload(
                entitlement_id="sup-ok-001",
                org_name=org_name,
                support_tier="enterprise",
                max_hosts=100,
                entitlements=("sla_24x7", "fleet_support"),
                issued_at=1000,
                expires_at=9000,
            ),
            priv,
        )
        verified = licensing.verify_support_entitlement(
            sup_tok, pub, now=2000, required_entitlement="sla_24x7", requested_hosts=25
        )
        assert verified.valid and verified.org_name == org_name and verified.oss_license == licensing.OSS_LICENSE

    # Commercial SLA/fleet support entitlement token verification (fail-closed on tamper/expiry/quota).
    sup_token = licensing.sign_support_entitlement(
        licensing.SupportEntitlementPayload(
            entitlement_id="sup-ent-001",
            org_name="Acme Financial Corp",
            support_tier="enterprise",
            max_hosts=50,
            entitlements=("sla_24x7", "fleet_support", "compliance_attestation"),
            issued_at=1000,
            expires_at=5000,
        ),
        priv,
    )
    ok = licensing.verify_support_entitlement(
        sup_token, pub, now=2000, required_entitlement="fleet_support", requested_hosts=20
    )
    assert ok.valid and ok.support_tier == "enterprise" and ok.org_name == "Acme Financial Corp"
    assert ok.oss_features == licensing.OSS_FEATURES

    # Tampered signature rejected fail-closed while preserving non-excluded feature access.
    bad_sig = licensing.verify_support_entitlement(sup_token[:-4] + "ZZZZ", pub, now=2000)
    assert not bad_sig.valid and bad_sig.reason == "invalid_ed25519_signature"
    assert bad_sig.oss_license == licensing.OSS_LICENSE and bad_sig.oss_features == licensing.OSS_FEATURES

    # Expired entitlement token rejected.
    exp = licensing.verify_support_entitlement(sup_token, pub, now=6000)
    assert not exp.valid and exp.reason == "support_entitlement_expired"

    # Over host quota rejected.
    quota = licensing.verify_support_entitlement(sup_token, pub, now=2000, requested_hosts=80)
    assert not quota.valid and quota.reason == "support_host_quota_exceeded"

    # Missing required entitlement rejected.
    missing = licensing.verify_support_entitlement(sup_token, pub, now=2000, required_entitlement="dedicated_tam")
    assert not missing.valid and missing.reason == "entitlement_not_included:dedicated_tam"


def test_integrations_pr_bot_slack_approvals_siem_and_compliance(tmp_path: Path) -> None:
    app = tmp_path / "pr_app"
    app.mkdir()
    (app / "db.py").write_text(
        "def find_order(conn, oid):\n"
        '    return conn.execute(f"SELECT * FROM orders WHERE id={oid}").fetchall()\n',
        encoding="utf-8",
    )
    scan = scanner.scan_workspace(app)
    pr = integrations.format_github_pr_review(scan)
    assert pr.merge_blocked is True
    assert pr.inline_comments
    assert "Karak Security PR Guard" in pr.summary_markdown

    secret = b"slack-signing-secret-32-bytes!!!"
    with closing(ledger.open_db()) as db:
        approvals.request(db, "req-chat-1", "site1", "apply_rls", 1, "dev.bob", 1000, 2000)
        body = json.dumps({"req_id": "req-chat-1", "approver": "owner.alice", "decision": "APPROVE"}).encode()
        ts = "1050"
        sig = "v0=" + hmac.new(secret, b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()

        # Replayed timestamp rejected
        stale_ok, stale_reason = integrations.handle_chatops_approval_callback(
            db,
            body_bytes=body,
            timestamp_header=ts,
            signature_header=sig,
            signing_secret=secret,
            approvers=frozenset({"owner.alice"}),
            now=1900,
        )
        assert not stale_ok and stale_reason == "slack_replay_window_exceeded"

        # Valid signed Slack approval succeeds
        ok, verdict = integrations.handle_chatops_approval_callback(
            db,
            body_bytes=body,
            timestamp_header=ts,
            signature_header=sig,
            signing_secret=secret,
            approvers=frozenset({"owner.alice"}),
            now=1060,
        )
        assert ok and verdict == "APPROVED"

        cef = integrations.export_audit_to_cef(db)
        assert isinstance(cef, tuple)
        otlp = integrations.export_audit_to_otlp_logs(db)
        assert "resourceLogs" in otlp

        pack = integrations.build_compliance_evidence_pack(db, now=1070, redteam_passed=102, redteam_total=102)
        assert pack["audit_chain_valid"] is True
        assert len(pack["bundle_sha256"]) == 64
        assert len(pack["framework_controls"]["OWASP_AGENTIC_TOP_10"]) == 10


def test_command_console_auth_csrf_xss_and_human_approval() -> None:
    with closing(ledger.open_db()) as db:
        # Inject an XSS payload inside a watch_state subject to verify HTML escaping!
        watch.intercept(
            db,
            ("acme", "<script>alert(1)</script>"),
            "DRIFT",
            False,
            frozenset(),
            "a" * 32,
            1000,
            lambda _a: None,
            lambda _al: None,
        )
        approvals.request(db, "req-web-1", "site1", "apply_patch", 1, "dev.bob", 1000, 2000)

        con = console_mod.CommandConsole(
            db,
            operator_tokens={"op-secret-tok": "owner.alice"},
            approvers=frozenset({"owner.alice"}),
            csrf_token="csrf-secret-xyz",
            license_tier="enterprise",
        )

        # Unauthenticated blocked
        r401 = con.handle_request(method="GET", path="/api/v1/status", headers={}, now=1050)
        assert r401.status_code == 401

        # HTML dashboard escapes XSS & sets CSP/X-Frame-Options headers
        r_html = con.handle_request(
            method="GET",
            path="/",
            headers={"Authorization": "Bearer op-secret-tok"},
            now=1050,
        )
        assert r_html.status_code == 200
        html_txt = r_html.body.decode("utf-8")
        assert "<script>alert(1)</script>" not in html_txt
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt
        assert r_html.headers["X-Frame-Options"] == "DENY"

        # POST without valid CSRF blocked
        r_nocsrf = con.handle_request(
            method="POST",
            path="/api/v1/approvals/decide",
            headers={"Authorization": "Bearer op-secret-tok"},
            body_bytes=json.dumps({"req_id": "req-web-1", "decision": "APPROVE"}).encode(),
            now=1050,
        )
        assert r_nocsrf.status_code == 403

        # POST with valid bearer + CSRF approves cleanly
        r_ok = con.handle_request(
            method="POST",
            path="/api/v1/approvals/decide",
            headers={"Authorization": "Bearer op-secret-tok", "X-Karak-CSRF": "csrf-secret-xyz"},
            body_bytes=json.dumps({"req_id": "req-web-1", "decision": "APPROVE"}).encode(),
            now=1050,
        )
        assert r_ok.status_code == 200
        assert json.loads(r_ok.body.decode())["decision"] == "APPROVED"
