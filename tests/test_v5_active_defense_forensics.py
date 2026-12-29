"""100% offline tests for Wave 2B:
- karak/active_defense.py (DynamicSafeList, TarpitListener 128-conn cap & <=512B cap, Linux/macOS/Windows BLOCK_ONLY redirect/block)
- karak/containment.py (confidence gate, canonical approvals HOLD, scoped revocation invariant vs HARD_SWARM_CONTAIN,
  safe-IP & protected-PID & PID-reuse hard-stops, blast-radius circuit breaker, atomic 0700 quarantine, self-check rollback, 3600s TTL sweep)
- karak/forensics.py (AssetGate + public-unicast IP validation, RDAP PINNED_RIR_RDAP_HOSTS redirect guard + offline UNKNOWN,
  passive DNS UNKNOWN, JA3/JA4/X.509, OS-policy MEMORY_CAPTURE_BLOCKED_BY_OS_POLICY, RFC 3161 mock TSA + offline seal,
  Ed25519 dossier tamper detection, anti-spoofing peer-socket/trusted-proxy gate, 24h/20-hr caps, grace cancellation via rollback,
  headless VAULT_LOCKED -> ABUSE_REPORT_QUEUED_VAULT_LOCKED, post-send retraction).
"""

from __future__ import annotations

import os
import socket
import sqlite3
import stat
import time
from collections.abc import Sequence
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from karak import (
    active_defense,
    containment,
    forensics,
    jit_access,
    ledger,
    patrol,
    pki_ca,
    providers,
)
from karak.adapters import host_os
from karak.evidence import CheckState


def _make_signal(
    *,
    signal_id: str = "sig-1",
    rule_code: str = "KEYSQUID_SWARM",
    confidence: float = 0.98,
    attribution_verified: bool = True,
    entity_key: str = "93.184.216.34",
) -> patrol.PatrolSignal:
    return patrol.build_patrol_signal(
        detector="aof",
        rule_code=rule_code,
        severity="CRITICAL",
        confidence=confidence,
        attribution_verified=attribution_verified,
        entity_key=entity_key,
        target_id="edge-api",
        raw_summary="High-confidence verified attack",
        structured_facts={"count": 1600},
        evidence_id="ev_" + "a" * 64,
        mitre_tags=("T1595",),
        ts=1_770_000_000,
        signal_id=signal_id,
    )


# ============================================================================
# 1. karak/active_defense.py: SafeList, Tarpit 128-conn cap, Cross-OS Redirect
# ============================================================================
def test_active_defense_dynamic_safelist_and_cross_os_perimeter_rules() -> None:
    sl = active_defense.resolve_dynamic_safelist(
        gateways=("192.168.1.1",),
        dns_servers=("9.9.9.10",),
        active_ssh_peers=("45.33.32.10",),
        cdn_waf_cidrs=("104.16.0.0/12",),
        protected_pids=(4242,),
    )

    # Every protected IP (including IPv4-mapped, NAT64, 6to4) MUST be refused!
    for protected_ip in (
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:1.1.1.1",
        "64:ff9b::169.254.169.254",
        "2002:7f00:0001::1",
        "192.168.1.1",
        "9.9.9.10",
        "45.33.32.10",
        "104.16.1.2",
        "169.254.169.254",
        "100.64.0.5",
        "1.1.1.1",
        "8.8.8.8",
        "224.0.0.1",
    ):
        safe, _ = active_defense.is_ip_safelisted(protected_ip, sl)
        assert safe is True, f"expected {protected_ip} safelisted"

    # Public attacker IP is NOT safelisted
    safe_atk, _ = active_defense.is_ip_safelisted("93.184.216.34", sl)
    assert safe_atk is False

    # Protected OS & Karak PIDs
    assert active_defense.is_pid_protected(1, safelist=sl)[0] is True
    assert active_defense.is_pid_protected(os.getpid(), safelist=sl)[0] is True
    assert active_defense.is_pid_protected(4242, safelist=sl)[0] is True
    assert active_defense.is_pid_protected(9999, exe_path="/sbin/launchd", safelist=sl)[0] is True
    assert active_defense.is_pid_protected(9999, comm="lsass.exe", safelist=sl)[0] is True
    assert active_defense.is_pid_protected(9999, exe_path="/tmp/dropper", safelist=sl)[0] is False

    # Refused safelist block
    ref = active_defense.build_perimeter_block_action("127.0.0.1", platform_name="linux", safelist=sl)
    assert ref.mode == "REFUSED_SAFELIST"
    assert ref.apply_commands == ()

    # Linux nftables redirect + per-lease handle rollback (NEVER flushes entire prerouting chain!)
    lnx_rdr = active_defense.build_perimeter_redirect_action(
        "93.184.216.34", target_port=443, decoy_port=8443, platform_name="linux", safelist=sl
    )
    assert lnx_rdr.mode == "ENFORCE" and lnx_rdr.engine == "nftables"
    assert "redirect" in lnx_rdr.rule_text and "8443" in lnx_rdr.rule_text
    assert lnx_rdr.check_state == CheckState.NOT_OBSERVED
    nft_rb_cmds: list[tuple[str, ...]] = []

    def nft_rb_runner(argv: Sequence[str]) -> active_defense.CommandResult:
        nft_rb_cmds.append(tuple(argv))
        if "list" in argv:
            return active_defense.CommandResult(
                0,
                f'ip saddr 93.184.216.34 tcp dport 443 redirect to :8443 comment "{lnx_rdr.rule_comment}" # handle 42\n'
                'ip saddr 45.33.32.156 tcp dport 443 redirect to :8443 comment "other_lease" # handle 99\n',
            )
        return active_defense.CommandResult(0, "")

    ok_nft_rb, _ = active_defense.rollback_perimeter_action(lnx_rdr, runner=nft_rb_runner)
    assert ok_nft_rb
    assert ("nft", "delete", "rule", "inet", "karak_guard", "prerouting", "handle", "42") in nft_rb_cmds
    assert all("flush" not in c for c in nft_rb_cmds)

    # macOS pf rdr pass writes anchor file before pfctl -f and regenerates remaining rules on rollback
    mac_written: dict[str, str] = {}
    mac_rdr1 = active_defense.build_perimeter_redirect_action(
        "93.184.216.34", target_port=443, decoy_port=8443, platform_name="macos", safelist=sl, anchor_file_path="/tmp/karak.rdr"
    )
    mac_rdr2 = active_defense.build_perimeter_redirect_action(
        "45.33.32.156", target_port=443, decoy_port=8443, platform_name="macos", safelist=sl, anchor_file_path="/tmp/karak.rdr"
    )
    assert mac_rdr1.mode == "ENFORCE" and mac_rdr1.engine == "pf"
    assert "rdr pass" in mac_rdr1.rule_text and "127.0.0.1 port 8443" in mac_rdr1.rule_text
    assert active_defense.apply_perimeter_action(
        mac_rdr1, runner=lambda _a: active_defense.CommandResult(0), file_writer=mac_written.__setitem__
    )[0]
    assert active_defense.apply_perimeter_action(
        mac_rdr2, runner=lambda _a: active_defense.CommandResult(0), file_writer=mac_written.__setitem__
    )[0]
    assert "93.184.216.34" in mac_written["/tmp/karak.rdr"] and "45.33.32.156" in mac_written["/tmp/karak.rdr"]
    assert active_defense.rollback_perimeter_action(
        mac_rdr1, runner=lambda _a: active_defense.CommandResult(0), file_writer=mac_written.__setitem__
    )[0]
    assert "93.184.216.34" not in mac_written["/tmp/karak.rdr"] and "45.33.32.156" in mac_written["/tmp/karak.rdr"]
    active_defense.rollback_perimeter_action(
        mac_rdr2, runner=lambda _a: active_defense.CommandResult(0), file_writer=mac_written.__setitem__
    )

    # Windows redirect -> BLOCK_ONLY + CheckState.UNKNOWN (NEVER netsh portproxy!)
    win_rdr = active_defense.build_perimeter_redirect_action(
        "93.184.216.34", target_port=443, decoy_port=8443, platform_name="windows", safelist=sl
    )
    assert win_rdr.mode == "BLOCK_ONLY"
    assert win_rdr.check_state == CheckState.UNKNOWN
    assert win_rdr.limitation_code == active_defense.WINDOWS_RDR_UNSUPPORTED_CODE
    assert "portproxy" not in win_rdr.rule_text.lower()
    assert all("portproxy" not in " ".join(c).lower() for c in win_rdr.apply_commands)


def test_tarpit_listener_128_concurrency_cap_and_512_byte_bound() -> None:
    # Reject invalid limits > 128 or > 512 bytes
    with pytest.raises(ValueError, match="invalid_tarpit_max_concurrent"):
        active_defense.TarpitListener(max_concurrent=129)
    with pytest.raises(ValueError, match="invalid_tarpit_max_bytes_out"):
        active_defense.TarpitListener(max_bytes_out=513)

    held: list[socket.socket] = []
    overflow_socks: list[socket.socket] = []
    with active_defense.TarpitListener(
        bind_host="127.0.0.1",
        bind_port=0,
        max_concurrent=128,
        idle_timeout_seconds=3.0,
        max_bytes_out=64,
        drip_interval_seconds=0.05,
        banner_chunk=b"WAIT\r\n",
    ) as tarpit:
        port = tarpit.port
        assert port > 0
        try:
            # Hold 128 concurrent connections
            for _ in range(128):
                s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                s.settimeout(0.5)
                held.append(s)

            # Wait briefly for accept loop to admit all 128 slots
            deadline = time.monotonic() + 3.0
            while tarpit.stats().active_connections < 128 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert tarpit.stats().active_connections == 128

            # Connections #129..132 MUST be dropped immediately without exceeding 128!
            for _ in range(4):
                ov = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                ov.settimeout(0.5)
                overflow_socks.append(ov)
                data = ov.recv(64)
                assert data == b""  # immediately closed on overflow!

            st = tarpit.stats()
            assert st.active_connections <= 128
            assert st.dropped_overflow >= 4

            # Verify egress bounded <= max_bytes_out (64 <= 512)
            sample_sock = held[0]
            received = bytearray()
            t_end = time.monotonic() + 0.4
            while time.monotonic() < t_end:
                try:
                    chunk = sample_sock.recv(256)
                    if not chunk:
                        break
                    received.extend(chunk)
                except TimeoutError:
                    break
            assert 0 < len(received) <= 64
        finally:
            for s in held + overflow_socks:
                try:
                    s.close()
                except OSError:
                    pass


# ============================================================================
# 2. karak/containment.py: Confidence Gate, Scoped Revocation, Hard-Stops, Rollback
# ============================================================================
def test_containment_confidence_gate_and_scoped_revocation_invariant(tmp_path: Path) -> None:
    db = ledger.open_db(":memory:")
    t0 = 1_770_000_000

    # Setup JIT leases & SSH JIT leases across multiple principals and sessions
    l_alice_bad = jit_access.issue_jit_lease(
        db, target_kind="db", principal="alice", session_id="sess-bad", scope={"db": "prod"}, now=t0
    )
    l_alice_good = jit_access.issue_jit_lease(
        db, target_kind="github", principal="alice", session_id="sess-good", scope={"repo": "app"}, now=t0
    )
    l_bob = jit_access.issue_jit_lease(
        db, target_kind="cloud_sts", principal="bob", session_id="sess-1", scope={"role": "ro"}, now=t0
    )

    ca_priv, _ = jit_access.generate_ssh_ed25519_keypair("ca")
    _, u_pub = jit_access.generate_ssh_ed25519_keypair("user")
    with jit_access.SshCaSigner.from_private_pem(ca_priv) as signer:
        ssh_alice_bad = signer.sign_certificate(
            db, subject_public_key_openssh=u_pub, principals=("primary-ops", "alice"), session_id="sess-bad", now=t0
        )
        ssh_bob = signer.sign_certificate(
            db, subject_public_key_openssh=u_pub, principals=("bob",), session_id="sess-1", now=t0
        )

    # Setup vault with incident-bound secret + unrelated global secret
    v = providers.KeyVault(tmp_path / "vault.enc", master_key=b"\x11" * 32)
    v.set_secret("incident_api_token", "orig-incident-val")
    v.set_secret("unrelated_prod_key", "must-stay-unchanged")

    executed_cmds: list[tuple[str, ...]] = []

    def ok_runner(argv: Sequence[str]) -> active_defense.CommandResult:
        executed_cmds.append(tuple(argv))
        return active_defense.CommandResult(0, "ok")

    # 1. Confidence < 0.70 -> OBSERVE
    obs = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-low", confidence=0.55, attribution_verified=True),
            action_kind="perimeter_block",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
        ),
        command_runner=ok_runner,
        now=t0,
    )
    assert obs.decision == "OBSERVE" and obs.status == "OBSERVED"
    assert not executed_cmds

    # 2. 0.70 <= confidence < 0.95 -> HOLD_APPROVAL via canonical approvals.py
    hold_band = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-mid", confidence=0.85, attribution_verified=True),
            action_kind="perimeter_block",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
        ),
        command_runner=ok_runner,
        now=t0,
    )
    assert hold_band.decision == "HOLD_APPROVAL"
    assert hold_band.approval_req_id.startswith("k5-")
    assert hold_band.approval_action.startswith("contain.perimeter_block.")
    assert not executed_cmds

    # 3. confidence >= 0.95 WITHOUT verified attribution -> STILL HOLD_APPROVAL!
    hold_unver = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-unver", confidence=0.99, attribution_verified=False),
            action_kind="perimeter_block",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
        ),
        command_runner=ok_runner,
        now=t0,
    )
    assert hold_unver.decision == "HOLD_APPROVAL"
    assert hold_unver.reason_code == "UNVERIFIED_ATTRIBUTION_HOLD"

    # 4. Unauthenticated 404 flood (`HARD_SWARM_CONTAIN`) -> perimeter IP block ONLY, ZERO leases/secrets wiped!
    swarm_out = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-swarm", rule_code="HARD_SWARM_CONTAIN", confidence=0.98, attribution_verified=True),
            action_kind="scoped_1h_contain",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
            scoped_principal="alice",  # Even if passed, HARD_SWARM_CONTAIN must NEVER wipe leases!
            scoped_session_id="sess-bad",
            incident_secret_names=("unrelated_prod_key",),
        ),
        command_runner=ok_runner,
        vault=v,
        now=t0,
    )
    assert swarm_out.decision == "AUTO_EXECUTED"
    assert swarm_out.revoked_jit_ids == ()
    assert swarm_out.revoked_ssh_serials == ()
    assert swarm_out.rotated_secrets == ()
    assert jit_access.is_jit_lease_active(db, l_alice_bad.lease_id, now=t0 + 5) is True
    unrelated_box = v.get_secret("unrelated_prod_key")
    assert unrelated_box is not None and unrelated_box.reveal() == "must-stay-unchanged"

    # 5. Attributed compromised session -> revokes ONLY (alice, sess-bad) & incident_api_token!
    scoped_out = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-scoped", rule_code="INFOSTEALER_SWEEP", confidence=0.99, attribution_verified=True),
            action_kind="scoped_1h_contain",
            target_ref="45.33.32.156",
            target_ip="45.33.32.156",
            platform_name="macos",
            scoped_principal="alice",
            scoped_session_id="sess-bad",
            incident_secret_names=("incident_api_token",),
        ),
        command_runner=ok_runner,
        vault=v,
        now=t0,
    )
    assert scoped_out.decision == "AUTO_EXECUTED"
    assert scoped_out.revoked_jit_ids == (l_alice_bad.lease_id,)
    assert scoped_out.revoked_ssh_serials == (ssh_alice_bad.serial,)
    assert scoped_out.rotated_secrets == ("incident_api_token",)
    # Negative controls: unrelated leases & secrets remain 100% intact!
    assert jit_access.is_jit_lease_active(db, l_alice_bad.lease_id, now=t0 + 5) is False
    assert jit_access.is_jit_lease_active(db, l_alice_good.lease_id, now=t0 + 5) is True
    assert jit_access.is_jit_lease_active(db, l_bob.lease_id, now=t0 + 5) is True
    bob_ssh_row = db.execute("SELECT status FROM ssh_jit_leases WHERE serial=?", (ssh_bob.serial,)).fetchone()
    assert bob_ssh_row[0] == "ACTIVE"
    unrelated_box2 = v.get_secret("unrelated_prod_key")
    incident_box = v.get_secret("incident_api_token")
    assert unrelated_box2 is not None and unrelated_box2.reveal() == "must-stay-unchanged"
    assert incident_box is not None and incident_box.reveal() != "orig-incident-val"


def test_containment_hard_stops_quarantine_blast_radius_and_ttl_rollback(tmp_path: Path) -> None:
    db = ledger.open_db(":memory:")
    t0 = 1_770_000_000

    # Empty target_ip on perimeter_block MUST raise ValueError (never record fake AUTO_EXECUTED lease!)
    with pytest.raises(ValueError, match="perimeter_block_requires_non_empty_target_ip"):
        containment.evaluate_and_contain(
            db,
            containment.ContainmentRequest(
                signal=_make_signal(signal_id="s-empty-ip"),
                action_kind="perimeter_block",
                target_ref="empty",
                target_ip="",
                platform_name="linux",
            ),
            now=t0,
        )

    # Safe-IP hard-stop
    ref_ip = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-ip"),
            action_kind="perimeter_block",
            target_ref="1.1.1.1",
            target_ip="1.1.1.1",
            platform_name="linux",
        ),
        now=t0,
    )
    assert ref_ip.decision == "REFUSED_SAFELIST"

    # Protected PID hard-stop
    ref_pid = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-pid"),
            action_kind="process_freeze",
            target_ref="pid:1",
            pid=1,
            proc_start_ns=100,
        ),
        now=t0,
    )
    assert ref_pid.decision == "REFUSED_SAFELIST"

    # PID-reuse protection via FakeHostOSBackend
    fake_os = host_os.FakeHostOSBackend(
        platform_name="linux",
        processes={
            5555: host_os.RawProcessInfo(pid=5555, proc_start_ns=999_999, exe_path="/tmp/evil"),
        },
    )
    ref_reuse = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-reuse"),
            action_kind="process_freeze",
            target_ref="pid:5555",
            pid=5555,
            proc_start_ns=111_111,  # mismatched start_ns -> PID reused!
            exe_path="/tmp/evil",
        ),
        os_backend=fake_os,
        now=t0,
    )
    assert ref_reuse.status == "REFUSED"
    assert "PROCESS_FREEZE_ABORTED" in ref_reuse.reason_code

    # Atomic 0700 file quarantine rejects Windows FILE_ATTRIBUTE_REPARSE_POINT
    reparse_file = tmp_path / "junction_dropper.bin"
    reparse_file.write_bytes(b"reparse-test")
    win_backend = host_os.FakeHostOSBackend(
        platform_name="windows",
        file_checks={
            str(reparse_file): host_os.FileSecurityCheck(
                path=str(reparse_file),
                exists=True,
                is_symlink_or_reparse=True,
                reparse_point=True,
                mode=0,
                owner_uid=0,
                acl_strict=False,
                check_state=CheckState.EXPOSED,
            )
        },
    )
    with pytest.raises(PermissionError, match="reparse_or_symlink_quarantine_forbidden"):
        containment.quarantine_file_atomic(
            reparse_file,
            tmp_path / "q_win",
            lease_id="cnt_win_rp",
            os_backend=win_backend,
        )

    # Atomic 0700 file quarantine + SHA-256 verified restore rollback
    suspect = tmp_path / "dropper.bin"
    suspect.write_bytes(b"malicious-sample-bytes")
    q_dir = tmp_path / "quarantine"
    q_out = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-q"),
            action_kind="file_quarantine",
            target_ref=str(suspect),
            quarantine_source_path=str(suspect),
            quarantine_vault_dir=str(q_dir),
        ),
        now=t0,
    )
    assert q_out.decision == "AUTO_EXECUTED"
    assert not suspect.exists()
    assert stat.S_IMODE(q_dir.stat().st_mode) == 0o700

    rb_q = containment.rollback_containment(db, q_out.lease_id, now=t0 + 10)
    assert rb_q.rolled_back is True and rb_q.errors == ()
    assert suspect.exists() and suspect.read_bytes() == b"malicious-sample-bytes"

    # Post-apply self-check failure triggers automatic rollback
    rb_cmds: list[tuple[str, ...]] = []
    self_fail = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-self-fail"),
            action_kind="perimeter_block",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
        ),
        command_runner=lambda argv: (rb_cmds.append(tuple(argv)) or active_defense.CommandResult(0, "ok")),
        self_check_fn=lambda _sl: (False, ("gateway_lost",)),
        now=t0,
    )
    assert self_fail.rolled_back is True and self_fail.status == "ROLLED_BACK"
    assert any("delete" in cmd for cmd in rb_cmds)

    # Unattended 3600s TTL sweep + blast-radius circuit breaker
    ok_blk = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-ttl"),
            action_kind="perimeter_block",
            target_ref="45.33.32.156",
            target_ip="45.33.32.156",
            platform_name="linux",
            ttl_seconds=3600,
        ),
        command_runner=lambda _argv: active_defense.CommandResult(0, "ok"),
        blast_radius_limit=3,
        now=t0,
    )
    assert ok_blk.status == "ACTIVE"

    # Next auto-execution trips blast_radius_limit=3 (q_out + self_fail + ok_blk already auto-executed!)
    br = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-br"),
            action_kind="perimeter_block",
            target_ref="93.184.216.35",
            target_ip="93.184.216.35",
            platform_name="linux",
        ),
        command_runner=lambda _argv: active_defense.CommandResult(0, "ok"),
        blast_radius_limit=3,
        now=t0 + 1,
    )
    assert br.decision == "REFUSED_BLAST_RADIUS" and br.status == "HOLD"

    # Sweep after 3600s TTL automatically rolls back and expires active lease
    swept = containment.sweep_expired_containments(
        db,
        now=t0 + 3601,
        command_runner=lambda _argv: active_defense.CommandResult(0, "ok"),
    )
    assert len(swept) == 1 and swept[0].lease_id == ok_blk.lease_id and swept[0].status == "EXPIRED"


# ============================================================================
# 3. karak/forensics.py: RDAP Redirect Guard, OS-Policy UNKNOWN, RFC 3161, Abuse Gates
# ============================================================================
def test_forensics_target_ip_rdap_redirect_guard_and_offline_unknown() -> None:
    # Public-global unicast accepted
    assert forensics.validate_forensic_target_ip("93.184.216.34")[0] is True
    assert forensics.validate_forensic_target_ip("45.33.32.156")[0] is True

    # Non-public / RFC1918 / loopback / CGNAT / link-local / IMDS / IMMUTABLE_SAFE_IPS rejected
    for forbidden in (
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "127.0.0.1",
        "::1",
        "100.64.0.10",
        "169.254.169.254",
        "169.254.1.2",
        "1.1.1.1",
        "8.8.8.8",
    ):
        ok, _, _ = forensics.validate_forensic_target_ip(forbidden)
        assert ok is False, f"expected {forbidden} rejected"

    # Pinned RDAP lookup with redirect to another pinned RIR host succeeds
    def pinned_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.db.ripe.net":
            return httpx.Response(302, headers={"Location": "https://rdap.arin.net/ip/93.184.216.34"})
        body = {
            "handle": "NET-93-184-216-0-1",
            "name": "EDGECAST-NETBLK",
            "country": "US",
            "arin_originas0_originautnums": [15133],
            "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
            "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@edgecast.test"]]]}],
        }
        return httpx.Response(200, json=body)

    rdap_ok = forensics.lookup_rdap_attribution(
        "93.184.216.34",
        transport=httpx.MockTransport(pinned_handler),
        resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.1", 443))],
    )
    assert rdap_ok.check_state == CheckState.NOT_OBSERVED
    assert rdap_ok.asn == "AS15133"
    assert rdap_ok.abuse_email == "abuse@edgecast.test"
    assert rdap_ok.cidr == "93.184.216.0/24"

    # Redirect to non-pinned host MUST be blocked!
    def evil_redirect(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.attacker.invalid/rdap"})

    rdap_blocked = forensics.lookup_rdap_attribution(
        "93.184.216.34",
        transport=httpx.MockTransport(evil_redirect),
        resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.1", 443))],
    )
    assert rdap_blocked.check_state == CheckState.UNKNOWN
    assert "RDAP_REDIRECT_BLOCKED" in rdap_blocked.limitation_code

    # Offline RDAP & offline passive DNS degrade cleanly to CheckState.UNKNOWN
    def offline_err(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    rdap_off = forensics.lookup_rdap_attribution(
        "93.184.216.34",
        transport=httpx.MockTransport(offline_err),
        resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.1", 443))],
    )
    assert rdap_off.check_state == CheckState.UNKNOWN
    assert "RDAP_OFFLINE_UNKNOWN" in rdap_off.limitation_code
    assert forensics.lookup_passive_dns("93.184.216.34").check_state == CheckState.UNKNOWN


def test_forensics_volatile_os_policy_dossier_rfc3161_and_tamper_detection(tmp_path: Path) -> None:
    # OS-policy volatile capture under macOS SIP, Linux Yama >=1, Windows PPL -> CheckState.UNKNOWN + env keys ONLY
    vol_mac = forensics.capture_volatile_metadata(
        platform_name="macos",
        pid=4321,
        proc_start_ns=123456,
        exe_path="/private/tmp/dropper",
        env_keys=["PATH", "SECRET_TOKEN=must_not_appear"],
        os_policy_flags={"sip_enabled": True},
        os_permitted_metadata={"open_files": ["/tmp/out"]},
    )
    assert vol_mac.memory_capture_state == CheckState.UNKNOWN
    assert vol_mac.memory_limitation_code == forensics.MEMORY_CAPTURE_BLOCKED_CODE
    assert "SECRET_TOKEN" in vol_mac.env_key_names
    assert all("must_not_appear" not in k for k in vol_mac.env_key_names)

    vol_lnx = forensics.capture_volatile_metadata(
        platform_name="linux", pid=4321, os_policy_flags={"yama_ptrace_scope": 1}
    )
    assert vol_lnx.memory_capture_state == CheckState.UNKNOWN
    assert vol_lnx.memory_limitation_code == forensics.MEMORY_CAPTURE_BLOCKED_CODE

    vol_win = forensics.capture_volatile_metadata(
        platform_name="windows", pid=4321, os_policy_flags={"is_ppl": True}
    )
    assert vol_win.memory_capture_state == CheckState.UNKNOWN
    assert vol_win.memory_limitation_code == forensics.MEMORY_CAPTURE_BLOCKED_CODE

    # TLS JA3/JA4 + X.509 fingerprinting
    pki_db = sqlite3.connect(":memory:")
    ca = pki_ca.create_ca_hierarchy(pki_db, now=1_770_000_000)
    tls_fp = forensics.fingerprint_tls_connection(cert_pem=ca.intermediate_cert.cert_pem)
    assert len(tls_fp.ja3_hash) == 32
    assert tls_fp.ja4_fingerprint.startswith("t13d")
    assert len(tls_fp.cert_sha256) == 64

    # Mock RFC 3161 TSA server + Ed25519 custody dossier sealing & verification
    sign_key = Ed25519PrivateKey.generate()
    pub_key = sign_key.public_key()

    def mock_tsa(request: httpx.Request) -> httpx.Response:
        assert request.headers["content-type"] == "application/timestamp-query"
        assert request.content[0] == 0x30  # DER SEQUENCE TimeStampReq
        req_digest, req_nonce = forensics.extract_rfc3161_req_imprint_and_nonce(request.content)
        resp_der = forensics.build_mock_rfc3161_timestamp_resp(req_digest, status=0, nonce=req_nonce)
        return httpx.Response(200, content=resp_der, headers={"Content-Type": "application/timestamp-reply"})

    dossier = forensics.collect_forensic_dossier(
        incident_id="inc-001",
        out_dir=tmp_path / "dossier_tsa",
        target_ip="93.184.216.34",
        timeline=[{"ts": 1_770_000_000, "stage": "recon", "mitre": "T1595", "note": "leaked /private/secret.txt"}],
        volatile=vol_mac,
        tls_fingerprint=tls_fp,
        rdap_transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("offline"))),
        rdap_resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.1", 443))],
        tsa_url="https://tsa.example.org/tsr",
        tsa_transport=httpx.MockTransport(mock_tsa),
        tsa_resolver=lambda _h, _p: [(2, 1, 6, "", ("93.184.216.2", 443))],
        signing_key=sign_key,
        now=1_770_000_000,
    )
    assert dossier.tsa.status == "TSA_GRANTED"
    assert dossier.check_states["rdap"] == CheckState.UNKNOWN
    assert dossier.check_states["volatile_memory"] == CheckState.UNKNOWN
    assert forensics.MEMORY_CAPTURE_BLOCKED_CODE in dossier.limitations
    for fname in ("incident_summary.md", "timeline.json", "iocs_stix21.json", "custody_manifest.json", "tsa_token.tsr"):
        assert (dossier.out_dir / fname).is_file()
    # Timeline recursively sanitized
    assert "/private/secret.txt" not in (dossier.out_dir / "timeline.json").read_text(encoding="utf-8")

    # RFC 3161 response with mismatched digest OR mismatched nonce MUST fail verification!
    wrong_dig = forensics.build_mock_rfc3161_timestamp_resp(b"\x99" * 32, status=0, nonce=12345)
    assert forensics.verify_rfc3161_timestamp_resp(wrong_dig, expected_digest_bytes=b"\x11" * 32, expected_nonce=12345)[0] is False
    assert forensics.verify_rfc3161_timestamp_resp(wrong_dig, expected_digest_bytes=b"\x99" * 32, expected_nonce=99999)[0] is False
    assert forensics.verify_rfc3161_timestamp_resp(wrong_dig, expected_digest_bytes=b"\x99" * 32, expected_nonce=12345)[0] is True

    ok_ver, errs_ver = forensics.verify_forensic_dossier(dossier.out_dir, public_key=pub_key)
    assert ok_ver and errs_ver == ()

    # Tamper 1 byte in timeline.json -> verification MUST fail!
    tl_path = dossier.out_dir / "timeline.json"
    tl_path.write_text(tl_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    ok_tamper, errs_tamper = forensics.verify_forensic_dossier(dossier.out_dir, public_key=pub_key)
    assert not ok_tamper and "artifact_hash_mismatch:timeline.json" in errs_tamper

    # Offline TSA fallback -> TSA_OFFLINE_LOCAL_SHA256_SEAL (local dossier still seals!)
    dossier_off = forensics.collect_forensic_dossier(
        incident_id="inc-002",
        out_dir=tmp_path / "dossier_offline",
        signing_key=sign_key,
        now=1_770_000_000,
    )
    assert dossier_off.tsa.status == forensics.TSA_OFFLINE_SEAL_CODE
    assert dossier_off.check_states["tsa"] == CheckState.UNKNOWN
    assert forensics.verify_forensic_dossier(dossier_off.out_dir, public_key=pub_key) == (True, ())


def test_forensics_abuse_anti_spoofing_cooldown_grace_vault_locked_and_retraction() -> None:
    db = ledger.open_db(":memory:")
    t0 = 1_770_000_000
    dossier_sha = "d" * 64

    # 1. Anti-spoofing: raw X-Forwarded-For, unauthenticated UDP, and untrusted proxy MUST be rejected!
    rej_raw_xff = forensics.stage_abuse_report(
        db,
        incident_id="inc-1",
        target_ip="93.184.216.34",
        channel="rfc5965_arf",
        attribution_proof=forensics.AttributionProof(source="raw_xff", protocol="TCP", peer_ip="10.0.0.5"),
        summary="Attack",
        dossier_sha256=dossier_sha,
        now=t0,
    )
    assert rej_raw_xff.status == "REJECTED"
    assert "ABUSE_ATTRIBUTION_SPOOFING_RISK" in rej_raw_xff.reason_code

    rej_udp = forensics.stage_abuse_report(
        db,
        incident_id="inc-1",
        target_ip="93.184.216.34",
        channel="rfc5965_arf",
        attribution_proof=forensics.AttributionProof(source="kernel_tcp_peer", protocol="UDP", peer_ip="93.184.216.34"),
        summary="UDP flood",
        dossier_sha256=dossier_sha,
        now=t0,
    )
    assert rej_udp.status == "REJECTED" and "non_tcp_unauthenticated" in rej_udp.reason_code

    rej_untrusted_proxy = forensics.stage_abuse_report(
        db,
        incident_id="inc-1",
        target_ip="93.184.216.34",
        channel="abuseipdb_v2",
        attribution_proof=forensics.AttributionProof(
            source="trusted_proxy_edge",
            protocol="TCP",
            peer_ip="45.33.32.99",  # NOT in trusted_proxy_cidrs!
            headers={"X-Forwarded-For": "93.184.216.34"},
            trusted_proxy_cidrs=("10.10.0.0/16",),
        ),
        summary="Spoofed proxy",
        dossier_sha256=dossier_sha,
        now=t0,
    )
    assert rej_untrusted_proxy.status == "REJECTED" and "peer_outside_trusted_proxy_cidrs" in rej_untrusted_proxy.reason_code

    # 2. Private/safe IP rejected even with verified kernel TCP peer!
    rej_priv = forensics.stage_abuse_report(
        db,
        incident_id="inc-1",
        target_ip="100.64.0.5",
        channel="abuseipdb_v2",
        attribution_proof=forensics.AttributionProof(source="kernel_tcp_peer", protocol="TCP", peer_ip="100.64.0.5"),
        summary="CGNAT",
        dossier_sha256=dossier_sha,
        now=t0,
    )
    assert rej_priv.status == "REJECTED" and "ABUSE_TARGET_IP_FORBIDDEN" in rej_priv.reason_code

    # 3. Trusted proxy edge verified staging + RFC 5965 ARF redaction + containment rollback grace cancellation!
    cnt = containment.evaluate_and_contain(
        db,
        containment.ContainmentRequest(
            signal=_make_signal(signal_id="s-grace"),
            action_kind="perimeter_block",
            target_ref="93.184.216.34",
            target_ip="93.184.216.34",
            platform_name="linux",
        ),
        command_runner=lambda _argv: active_defense.CommandResult(0, "ok"),
        now=t0,
    )
    staged_arf = forensics.stage_abuse_report(
        db,
        incident_id="inc-grace",
        target_ip="93.184.216.34",
        channel="rfc5965_arf",
        attribution_proof=forensics.AttributionProof(
            source="trusted_proxy_edge",
            protocol="TCP",
            peer_ip="10.10.1.5",
            headers={"X-Forwarded-For": "93.184.216.34"},
            trusted_proxy_cidrs=("10.10.0.0/16",),
        ),
        summary="Keysquid 1600-404 swarm",
        dossier_sha256=dossier_sha,
        lease_id=cnt.lease_id,
        grace_seconds=120,
        now=t0,
    )
    assert staged_arf.status == "STAGED"
    assert "multipart/report; report-type=feedback-report" in staged_arf.payload["arf_message"]

    # Inside grace window -> NOT dispatched yet!
    assert forensics.dispatch_due_abuse_reports(db, now=t0 + 60) == ()

    # Duplicate report for same IP within 24h rejected!
    dup = forensics.stage_abuse_report(
        db,
        incident_id="inc-dup",
        target_ip="93.184.216.34",
        channel="abuseipdb_v2",
        attribution_proof=forensics.AttributionProof(source="kernel_tcp_peer", protocol="TCP", peer_ip="93.184.216.34"),
        summary="Duplicate",
        dossier_sha256=dossier_sha,
        now=t0 + 10,
    )
    assert dup.status == "REJECTED" and dup.reason_code == "ABUSE_REPORT_IP_COOLDOWN_24H"

    # Rollback containment cancels the staged abuse report automatically!
    rb = containment.rollback_containment(
        db, cnt.lease_id, command_runner=lambda _a: active_defense.CommandResult(0, "ok"), now=t0 + 30
    )
    assert staged_arf.report_id in rb.cancelled_abuse_reports
    assert forensics.dispatch_due_abuse_reports(db, now=t0 + 500) == ()

    # 4. Headless VAULT_LOCKED -> ABUSE_REPORT_QUEUED_VAULT_LOCKED, then dispatch on unlock + post-send retraction!
    staged_ab = forensics.stage_abuse_report(
        db,
        incident_id="inc-vault",
        target_ip="45.33.32.156",
        channel="abuseipdb_v2",
        attribution_proof=forensics.AttributionProof(source="kernel_tcp_peer", protocol="TCP", peer_ip="45.33.32.156"),
        summary="Verified swarm attack",
        dossier_sha256=dossier_sha,
        grace_seconds=60,
        now=t0,
    )
    assert staged_ab.status == "STAGED"

    class LockedVaultStub:
        is_locked = True
        state = providers.VaultState.VAULT_LOCKED

    dispatched_calls: list[str] = []
    q_res = forensics.dispatch_due_abuse_reports(
        db,
        now=t0 + 61,
        vault=LockedVaultStub(),
        dispatcher=lambda ch, _p: (dispatched_calls.append(ch) or (True, "sent")),
    )
    assert len(q_res) == 1
    assert q_res[0].status == "QUEUED_VAULT_LOCKED"
    assert q_res[0].reason_code == forensics.ABUSE_VAULT_LOCKED_CODE
    assert dispatched_calls == []

    # ARF CRLF / email / header injection MUST raise ValueError!
    with pytest.raises(ValueError, match="invalid_arf_email"):
        forensics.build_rfc5965_arf_report(
            incident_id="inc-1",
            source_ip="93.184.216.34",
            summary="x",
            dossier_sha256=dossier_sha,
            arrival_ts=t0,
            abuse_to_email="abuse@example.org\r\nBcc: evil@attacker.org",
        )
    with pytest.raises(ValueError, match="invalid_arf_header"):
        forensics.build_rfc5965_arf_report(
            incident_id="inc-1\r\nX-Evil: 1",
            source_ip="93.184.216.34",
            summary="x",
            dossier_sha256=dossier_sha,
            arrival_ts=t0,
        )

    # Without dispatcher (and allow_local_sink=False), due reports stay STAGED (never falsely DISPATCHED!)
    no_disp = forensics.dispatch_due_abuse_reports(db, now=t0 + 65, vault_state="UNLOCKED", dispatcher=None)
    assert len(no_disp) == 1 and no_disp[0].status == "STAGED" and no_disp[0].reason_code == "NO_DISPATCHER_CONFIGURED"

    # Once unlocked -> dispatches cleanly!
    sent_res = forensics.dispatch_due_abuse_reports(
        db,
        now=t0 + 65,
        vault_state="UNLOCKED",
        dispatcher=lambda ch, _p: (dispatched_calls.append(ch) or (True, "200_ok")),
    )
    assert len(sent_res) == 1 and sent_res[0].status == "DISPATCHED"
    assert dispatched_calls == ["abuseipdb_v2"]

    # Post-send retraction hook
    retracted_ids: list[str] = []
    ok_ret, ret_status = forensics.retract_abuse_report(
        db,
        staged_ab.report_id,
        reason="verified_benign_researcher",
        retract_hook=lambda rid, _ip, _rsn: (retracted_ids.append(rid) or True),
        now=t0 + 70,
    )
    assert ok_ret is True and ret_status == "RETRACTED"
    assert retracted_ids == [staged_ab.report_id]

    # 5. Global 20/hr rate cap enforced!
    db_cap = ledger.open_db(":memory:")
    for i in range(1, 22):
        ip = f"45.33.33.{i}"
        r = forensics.stage_abuse_report(
            db_cap,
            incident_id=f"inc-cap-{i}",
            target_ip=ip,
            channel="cert_dossier",
            attribution_proof=forensics.AttributionProof(source="kernel_tcp_peer", protocol="TCP", peer_ip=ip),
            summary="Burst",
            dossier_sha256=dossier_sha,
            now=t0,
        )
        if i <= 20:
            assert r.status == "STAGED"
        else:
            assert r.status == "REJECTED" and r.reason_code == "ABUSE_REPORT_GLOBAL_CAP_20_HR"
