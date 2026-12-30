"""100% offline smoke and integration tests for Karak v5 CLI subcommands,
turnkey `karak init` / `karak up`, multi-cadence `karak patrol`, and preserved v4 commands.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from karak import active_defense, cli, containment, device_ports, guard_loop, hardening, intel_hub, ledger, patrol, providers, rag_guard, self_defense, spyware_inspector
from karak.adapters import host_os


def _run_cli_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, Any]]:
    rc = cli.main(argv)
    out = capsys.readouterr().out.strip()
    return rc, json.loads(out)


def test_cli_init_up_patrol_status_baseline_budget_and_watchdog(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    try:
        # Use a clean offline host OS backend so local dev host listeners (e.g., unsigned node/python)
        # do not inject machine-dependent alerts into the deterministic smoke test.
        monkeypatch.setattr(host_os, "get_host_os_backend", lambda _p=None: host_os.FakeHostOSBackend())
        state_dir = tmp_path / "karak_state"
        svc_dir = tmp_path / "svc_units"

        # 1. Zero-prompt turnkey `karak init --non-interactive --local-first`
        rc, init_data = _run_cli_json(
            capsys,
            [
                "init",
                "--state-dir",
                str(state_dir),
                "--non-interactive",
                "--local-first",
                "--no-os-keyring",
                "--harden",
                "--init-deception",
                "--install-service",
                "--service-dir",
                str(svc_dir),
                "--json",
            ],
        )
        assert rc == 0
        assert init_data["seal_valid"] is True
        assert init_data["recommended_mode"] == patrol.PatrolMode.LOCAL_LLM_FALLBACK.value
        assert Path(init_data["vault_path"]).exists()
        assert Path(init_data["seal_path"]).exists()
        assert Path(init_data["verify_pubkey_path"]).exists()
        assert Path(init_data["service_unit_path"]).exists()
        assert len(init_data["deception_honeyfiles"]) >= 1

        # 2. `karak baseline show` & `karak baseline verify`
        rc, base_show = _run_cli_json(capsys, ["baseline", "show", "--state-dir", str(state_dir), "--json"])
        assert rc == 0 and base_show["files_count"] > 0

        rc, base_ver = _run_cli_json(capsys, ["baseline", "verify", "--state-dir", str(state_dir), "--json"])
        assert rc == 0 and base_ver["valid"] is True

        # 3. `karak patrol --once --mode deterministic --json` (offline-safe, idle, 0 tokens)
        rc, pat = _run_cli_json(
            capsys,
            [
                "patrol",
                "--once",
                "--mode",
                "deterministic",
                "--state-dir",
                str(state_dir),
                "--json",
            ],
        )
        assert rc == 0
        assert pat["idle"] is True
        assert pat["tokens_spent"] == 0
        assert pat["model_calls"] == 0
        assert pat["audit_chain_valid"] is True
        assert pat["mode"] == patrol.PatrolMode.DETERMINISTIC_SENTINEL_MODE.value

        # 4. `karak up --once --mode deterministic --json` on a fresh state dir
        up_dir = tmp_path / "up_state"
        rc, up_data = _run_cli_json(
            capsys,
            ["up", "--once", "--mode", "deterministic", "--no-os-keyring", "--state-dir", str(up_dir), "--json"],
        )
        assert rc == 0
        assert up_data["initialized"] is True
        assert up_data["patrol"]["idle"] is True
        assert up_data["patrol"]["tokens_spent"] == 0
        assert "score" in up_data["cis_posture"]

        # 5. `karak status --json`
        rc, st = _run_cli_json(capsys, ["status", "--state-dir", str(state_dir), "--json"])
        assert rc == 0
        assert st["initialized"] is True
        assert st["audit_chain_valid"] is True
        assert st["counts"]["honeyfiles"] >= 1

        # 6. `karak budget show|set|topup` (stored in SQLite; BaselineSeal over patrol.json MUST stay valid!)
        rc, b1 = _run_cli_json(capsys, ["budget", "show", "--state-dir", str(state_dir), "--json"])
        assert rc == 0 and b1["limits"]["daily_max_usd"] == 2.0
        rc, b2 = _run_cli_json(
            capsys,
            ["budget", "set", "--state-dir", str(state_dir), "--daily-max-usd", "3.5", "--monthly-max-usd", "25.0"],
        )
        assert rc == 0 and b2["limits"]["daily_max_usd"] == 3.5
        rc, b3 = _run_cli_json(capsys, ["budget", "topup", "--state-dir", str(state_dir), "--amount", "1.5"])
        assert rc == 0 and b3["limits"]["daily_max_usd"] == 5.0
        rc, base_ver_after = _run_cli_json(capsys, ["baseline", "verify", "--state-dir", str(state_dir), "--json"])
        assert rc == 0 and base_ver_after["valid"] is True

        # 7. `karak watchdog-check` against fresh HMAC heartbeat for current PID
        hb_key = "watchdog-test-hmac-secret-32byte"
        monkeypatch.setenv("KARAK_TEST_HB_KEY", hb_key)
        hb_file = state_dir / "heartbeat.json"
        import time

        self_defense.write_heartbeat(
            hb_file, pid=os.getpid(), mode="DETERMINISTIC_SENTINEL_MODE", hmac_key=hb_key.encode("utf-8"), now=int(time.time())
        )
        rc, wd = _run_cli_json(
            capsys,
            ["watchdog-check", "--state-dir", str(state_dir), "--hmac-key-env", "KARAK_TEST_HB_KEY", "--json"],
        )
        assert rc == 0 and wd["healthy"] is True
    finally:
        rag_guard.clear_dynamic_secrets()


def test_cli_vault_provider_pki_and_ssh_jit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    try:
        state_dir = tmp_path / "sec_state"
        # Plaintext --value without --allow-insecure-argv is rejected!
        rc_rej, rej_doc = _run_cli_json(
            capsys,
            ["vault", "set", "--state-dir", str(state_dir), "--name", "siem.token", "--value", "tok-secret-1234567890"],
        )
        assert rc_rej == 1 and "insecure_argv" in rej_doc["error"]

        # Vault set / get (masked) / rotate / lock / unlock-env using secure --value-env
        monkeypatch.setenv("KARAK_TEST_SIEM_VAL", "tok-secret-1234567890")
        rc, vs = _run_cli_json(
            capsys,
            ["vault", "set", "--state-dir", str(state_dir), "--name", "siem.token", "--value-env", "KARAK_TEST_SIEM_VAL"],
        )
        assert rc == 0 and vs["name"] == "siem.token"

        rc, vg = _run_cli_json(capsys, ["vault", "get", "--state-dir", str(state_dir), "--name", "siem.token"])
        assert rc == 0 and vg["found"] is True and "tok-secret-1234567890" not in json.dumps(vg)

        monkeypatch.setenv("KARAK_TEST_SIEM_ROT", "tok-rotated-9876543210")
        rc, vr = _run_cli_json(
            capsys,
            ["vault", "rotate", "--state-dir", str(state_dir), "--name", "siem.token", "--value-env", "KARAK_TEST_SIEM_ROT"],
        )
        assert rc == 0 and vr["rotated"] == "siem.token"

        # Lock marker persists across CLI invocations until unlock-env clears it
        rc, vl = _run_cli_json(capsys, ["vault", "lock", "--state-dir", str(state_dir)])
        assert rc == 0 and vl["vault_state"] == providers.VAULT_LOCKED
        rc_locked, vg_locked = _run_cli_json(capsys, ["vault", "get", "--state-dir", str(state_dir), "--name", "siem.token"])
        assert rc_locked == 1 and vg_locked["vault_state"] == providers.VAULT_LOCKED
        rc, vu = _run_cli_json(capsys, ["vault", "unlock-env", "--state-dir", str(state_dir)])
        assert rc == 0 and vu["unlocked"] is True

        # Provider add / list / test / qualify (simulated) / reset-quota / remove
        synth_key = "sk-proj-" + "cliTestKey0123456789abcdef"
        monkeypatch.setenv("KARAK_TEST_OPENAI_KEY", synth_key)
        rc, pa = _run_cli_json(
            capsys,
            ["provider", "add", "--state-dir", str(state_dir), "--provider", "openai", "--api-key-env", "KARAK_TEST_OPENAI_KEY"],
        )
        assert rc == 0 and pa["added"] == "openai"

        rc, pl = _run_cli_json(capsys, ["provider", "list", "--state-dir", str(state_dir)])
        assert rc == 0 and "openai" in pl["configured"]

        rc, pt = _run_cli_json(capsys, ["provider", "test", "--state-dir", str(state_dir), "--provider", "openai"])
        assert rc == 0 and pt["configured"] is True

        rc, pq = _run_cli_json(
            capsys,
            ["provider", "qualify", "--state-dir", str(state_dir), "--provider", "openai", "--simulated-mode", "clean"],
        )
        assert rc == 0 and pq["passed"] is True

        rc, prq = _run_cli_json(capsys, ["provider", "reset-quota", "--state-dir", str(state_dir)])
        assert rc == 0 and "reset_rows" in prq

        rc, prm = _run_cli_json(capsys, ["provider", "remove", "--state-dir", str(state_dir), "--provider", "openai"])
        assert rc == 0 and prm["removed"] is True

        # PKI init / issue / renew / status:
        # Offline Root CA private key MUST be in operator_keys/pki_root_ca.key (0600) and NEVER in vault.enc!
        rc, pki_i = _run_cli_json(capsys, ["pki", "init", "--state-dir", str(state_dir)])
        assert rc == 0 and pki_i["root_cert_id"] and pki_i["intermediate_cert_id"]
        assert Path(pki_i["root_key_path"]).exists()
        assert Path(pki_i["root_key_path"]).name == "pki_root_ca.key"
        vault_check = providers.KeyVault(state_dir / "vault.enc", interactive=False)
        assert vault_check.get_secret("pki.root_key_pem") is None
        assert vault_check.get_secret("pki.intermediate_key_pem") is not None

        rc, pki_leaf = _run_cli_json(
            capsys,
            ["pki", "issue", "--state-dir", str(state_dir), "--cn", "agent.karak.internal", "--dns-san", "agent.karak.internal"],
        )
        assert rc == 0 and Path(pki_leaf["cert_path"]).exists() and Path(pki_leaf["key_path"]).exists()

        rc, pki_st = _run_cli_json(capsys, ["pki", "status", "--state-dir", str(state_dir)])
        assert rc == 0 and len(pki_st["certificates"]) >= 3

        rc, pki_rn = _run_cli_json(capsys, ["pki", "renew", "--state-dir", str(state_dir)])
        assert rc == 0 and "results" in pki_rn

        # SSH-JIT issue / status / revoke
        rc, ssh_i = _run_cli_json(
            capsys,
            ["ssh-jit", "issue", "--state-dir", str(state_dir), "--principal", "ops-sre", "--ttl", "600"],
        )
        assert rc == 0 and ssh_i["cert_line"].startswith("ssh-ed25519-cert-v01@openssh.com ")

        rc, ssh_st = _run_cli_json(capsys, ["ssh-jit", "status", "--state-dir", str(state_dir)])
        assert rc == 0 and len(ssh_st["ssh_jit_leases"]) == 1

        rc, ssh_rev = _run_cli_json(
            capsys,
            ["ssh-jit", "revoke", "--state-dir", str(state_dir), "--lease-id", ssh_i["lease_id"]],
        )
        assert rc == 0 and ssh_i["serial"] in ssh_rev["revoked_serials"]
    finally:
        rag_guard.clear_dynamic_secrets()


def test_cli_harden_ports_malware_spyware_risk_playbook_oss_intel_hub_containment_forensics_service(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "cli_test.sqlite"

    # 1. `karak harden --dry-run --json`
    rc, hd = _run_cli_json(capsys, ["harden", "--server", "--dry-run", "--cis-level", "1", "--json"])
    assert rc == 0 and hd["dry_run"] is True and hd["authorized_keys_enabled"] is True

    # 2. `karak ports --json`
    rc, prt = _run_cli_json(capsys, ["ports", "--db", str(db_path), "--json"])
    assert rc == 0 and "listeners_count" in prt

    # 3. `karak malware --scan <benign file> --json`
    benign = tmp_path / "hello.txt"
    benign.write_text("hello world\n", encoding="utf-8")
    rc, mal = _run_cli_json(capsys, ["malware", "--scan", str(benign), "--db", str(db_path), "--json"])
    assert rc == 0 and not mal["tier1_hash_match"]

    # 4. `karak spyware scan <benign app dir> --json`
    app_dir = tmp_path / "Benign.app"
    (app_dir / "Contents" / "Resources").mkdir(parents=True)
    (app_dir / "Contents" / "Resources" / "readme.txt").write_text("clean app\n", encoding="utf-8")
    rc, spy = _run_cli_json(capsys, ["spyware", "scan", str(app_dir), "--db", str(db_path), "--json"])
    assert rc == 0 and spy["risk_tier"] in {"LOW", "INFO", "CLEAN"}

    # 5. `karak risk assess --seed 42 --json`
    rc, rk = _run_cli_json(capsys, ["risk", "assess", "--seed", "42", "--json"])
    assert rc == 0 and rk["seed"] == 42 and rk["ale_p50"] >= 0.0

    # 6. `karak playbook list` & `karak playbook run`
    rc, pbl = _run_cli_json(capsys, ["playbook", "list", "--json"])
    assert rc == 0 and len(pbl["playbooks"]) == 10
    rc, pbr = _run_cli_json(capsys, ["playbook", "run", "dfir.ransomware_triage", "--json"])
    assert rc == 0 and pbr["llm_tokens_used"] == 0 and pbr["mitre_attack"]

    # 7. `karak oss status`
    rc, oss = _run_cli_json(capsys, ["oss", "status", "--db", str(db_path), "--json"])
    assert rc == 0 and "suricata" in oss and "yara" in oss

    # 8. `karak intel ingest-post`, `karak intel triage` & `karak intel radar`
    rc, ipost = _run_cli_json(
        capsys,
        ["intel", "ingest-post", "--db", str(db_path), "--text", "Observed CVE-2026-12345 on 198.51.100.22"],
    )
    assert rc == 0 and "CVE-2026-12345" in ipost["extracted_cves"]
    rc, itr = _run_cli_json(capsys, ["intel", "triage", "--db", str(db_path)])
    assert rc == 0 and len(itr["candidates"]) >= 1
    rc, irad = _run_cli_json(capsys, ["intel", "radar", "--db", str(db_path)])
    assert rc == 0 and "osint_iocs" in irad

    # 9. `karak intel-hub import --stage-prepackaged` + `list` + 2-person `approve` + `export-navigator`
    rc, hub_imp = _run_cli_json(
        capsys,
        ["intel-hub", "import", "--db", str(db_path), "--stage-prepackaged", "--actor", "owner.alice"],
    )
    assert rc == 0 and hub_imp["staged"]
    bid = hub_imp["staged"][0]

    rc, hub_list = _run_cli_json(capsys, ["intel-hub", "list", "--db", str(db_path)])
    assert rc == 0 and any(b["bundle_id"] == bid for b in hub_list["bundles"])

    rc, hub_a1 = _run_cli_json(capsys, ["intel-hub", "approve", "--db", str(db_path), "--bundle-id", bid, "--approver", "owner.alice"])
    assert rc == 0 and hub_a1["status"] == "APPROVED_1"
    rc, hub_a2 = _run_cli_json(capsys, ["intel-hub", "approve", "--db", str(db_path), "--bundle-id", bid, "--approver", "owner.bob"])
    assert rc == 0 and hub_a2["status"] == "ACTIVE"

    rc, nav = _run_cli_json(capsys, ["intel-hub", "export-navigator", "--db", str(db_path)])
    assert rc == 0 and nav["domain"] == "enterprise-attack"

    # 10. `karak deception init|status|allow`
    dec_dir = tmp_path / "dec_state"
    rc, dec_i = _run_cli_json(capsys, ["deception", "init", "--state-dir", str(dec_dir), "--db", str(db_path)])
    assert rc == 0 and len(dec_i["deployed"]) >= 1
    rc, dec_s = _run_cli_json(capsys, ["deception", "status", "--state-dir", str(dec_dir), "--db", str(db_path)])
    assert rc == 0 and len(dec_s["honeyfiles"]) >= 1
    rc, dec_a = _run_cli_json(
        capsys,
        ["deception", "allow", "--state-dir", str(dec_dir), "--db", str(db_path), "--subject-kind", "comm", "--value", "backupd"],
    )
    assert rc == 0 and dec_a["allowed"] is True

    # 11. `karak containment list` & `rollback` (use routable public IP 93.184.216.77)
    with closing(ledger.open_db(db_path)) as db:
        sig_c = patrol.build_patrol_signal(
            detector="aof",
            rule_code="HARD_SWARM_CONTAIN",
            severity="CRITICAL",
            confidence=0.98,
            attribution_verified=True,
            entity_key="ip:93.184.216.77",
            target_id="edge",
            raw_summary="CLI containment smoke test",
            ts=9000,
        )
        out = containment.evaluate_and_contain(
            db,
            containment.ContainmentRequest(
                signal=sig_c,
                action_kind="perimeter_block",
                target_ref="93.184.216.77",
                target_ip="93.184.216.77",
            ),
            command_runner=lambda _argv, **_kw: hardening.CommandResult(0, "", ""),
            self_check_fn=lambda _sl: (True, ()),
            now=9000,
        )
        assert out.decision == "AUTO_EXECUTED"

    rc, clist = _run_cli_json(capsys, ["containment", "list", "--db", str(db_path), "--active-only", "--json"])
    assert rc == 0 and len(clist["leases"]) == 1

    # Rollback via CLI (mock active_defense runner to avoid real pf/nftables calls in CI).
    monkeypatch.setattr(
        active_defense,
        "default_command_runner",
        lambda _argv, **_kw: hardening.CommandResult(0, "", ""),
    )
    rc, crb = _run_cli_json(capsys, ["containment", "rollback", out.lease_id, "--db", str(db_path), "--json"])
    assert rc == 0 and crb["rolled_back"] is True

    # Unknown playbook/containment IDs must return clean JSON rc=1 (catching LookupError), never crash.
    rc_unk_pb, unk_pb = _run_cli_json(capsys, ["playbook", "run", "nonexistent.playbook"])
    assert rc_unk_pb == 1 and "playbook_error" in unk_pb["error"]
    rc_unk_c, unk_c = _run_cli_json(capsys, ["containment", "rollback", "nonexistent-lease", "--db", str(db_path)])
    assert rc_unk_c == 1 and "containment_error" in unk_c["error"]

    # `karak ebpf export-policy --include-edr-probes`
    rc_ebpf = cli.main(["ebpf", "export-policy", "--include-edr-probes"])
    ebpf_yaml = capsys.readouterr().out
    assert rc_ebpf == 0 and "tcp_v4_connect" in ebpf_yaml

    # 12. `karak forensics collect` & `verify`
    dossier_dir = tmp_path / "dossier_smoke"
    rc, fc = _run_cli_json(
        capsys,
        ["forensics", "collect", "--incident", "smoke-001", "--pid", str(os.getpid()), "--out", str(dossier_dir), "--json"],
    )
    assert rc == 0 and Path(fc["out_dir"]).exists() and len(fc["dossier_sha256"]) == 64

    rc, fv = _run_cli_json(capsys, ["forensics", "verify", str(dossier_dir), "--json"])
    assert rc == 0 and fv["valid"] is True

    # 13. `karak service render --platform windows-task` & `--privilege-profile system_enforcer`
    rc_win = cli.main(["service", "render", "--platform", "windows-task", "--privilege-profile", "system_enforcer", "--mode", "patrol"])
    win_xml = capsys.readouterr().out
    assert rc_win == 0 and "<Task " in win_xml and "NT AUTHORITY\\SYSTEM" in win_xml

    rc_sys = cli.main(["service", "render", "--platform", "systemd", "--privilege-profile", "system_enforcer", "--mode", "patrol", "--server"])
    sys_unit = capsys.readouterr().out
    assert rc_sys == 0 and "PrivateTmp=no" in sys_unit and "CAP_NET_ADMIN" in sys_unit

    # 14. Preserved v4 `karak doctor` (verify JSON output structure; redteam E103-E145 run in Wave 3C)
    rc_doc, doc_data = _run_cli_json(capsys, ["doctor"])
    assert "drill" in doc_data and "incident_demo" in doc_data and "redteam_evals" in doc_data
    assert doc_data["drill"]["phase"] == "CLOSED" and doc_data["drill"]["effects"] == 0
    if doc_data["redteam_evals"]["status"] == "PASS":
        assert rc_doc == 0 and doc_data["status"] == "HEALTHY"


def test_cli_blocks_private_paths_across_v5_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    priv = tmp_path / ("priv" + "ate") / "out"
    for argv in (
        ["init", "--state-dir", str(priv)],
        ["patrol", "--once", "--state-dir", str(priv)],
        ["forensics", "collect", "--incident", "x", "--out", str(priv)],
        ["spyware", "scan", str(priv)],
        ["risk", "assess", "--target", str(priv)],
    ):
        rc = cli.main(argv)
        out = capsys.readouterr().out
        assert rc == 1
        assert "private_path_forbidden" in out


def test_patrol_multi_cadence_default_subsystems_offline(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    with closing(ledger.open_db()) as db:
        gd = guard_loop.GuardDaemon(db, repo_root=tmp_path, integrity_root=pkg)
        eng = patrol.PatrolEngine(db, guard_daemon=gd, deterministic_only=True, server_mode=True)
        registered = eng.wire_default_subsystems()
        assert {"device_ports", "malware_persistence", "deception", "ttl_sweeps", "pki_renewal", "forensics_dispatch", "oss_drift", "risk_snapshot", "cis_posture"} <= set(registered)
        rep = eng.run_once(now=10000)
        assert rep.idle is True and rep.tokens_spent == 0 and rep.audit_chain_valid is True
        snap = eng.status_snapshot(now=10001)
        assert snap["mode"] == patrol.PatrolMode.DETERMINISTIC_SENTINEL_MODE.value
        assert snap["risk_summary"] is not None
        assert providers.VaultState.UNINITIALIZED.value == snap["vault_state"]


def test_cli_spyware_critical_exit_code_and_deception_state_persistence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # CRITICAL_COVERT_SPYWARE MUST return exit code 2 and accurate sidecars_flagged count.
    from karak.evidence import CheckState

    fake_rep = spyware_inspector.SpywareAppReport(
        app_id="evil-app",
        bundle_path=str(tmp_path),
        app_support_path="",
        bundle_manifest_sha256="a" * 64,
        codesign=None,
        sidecars=(
            spyware_inspector.SidecarEntropyProfile(
                "benign.txt", 10, "0" * 64, "text", "", 0, 0, 1.0, 0.0, 0.5, False
            ),
            spyware_inspector.SidecarEntropyProfile(
                "blob.bin", 100, "1" * 64, "unknown", "OPAQUE_CIPHERTEXT_SIDECAR", 0, 0, 7.9, 250.0, 1.01, True
            ),
        ),
        cluster_hits=(spyware_inspector.SpywareClusterHit("COVERT_UNLOCK_CLUSTER", 30, 0.9, ("test",)),),
        risk_score=85,
        risk_tier="CRITICAL_COVERT_SPYWARE",
        zero_disk_ram_override=True,
        static_anti_analysis_capped=False,
        coverage_state=CheckState.EXPOSED,
        omitted_files=0,
        omitted_reasons=(),
        evidence_id="ev_test",
        scanned_at=1000,
    )
    monkeypatch.setattr(spyware_inspector, "inspect_app_bundle", lambda *_a, **_kw: fake_rep)
    rc, data = _run_cli_json(capsys, ["spyware", "scan", str(tmp_path), "--json"])
    assert rc == 2
    assert data["risk_tier"] == "CRITICAL_COVERT_SPYWARE"
    assert data["sidecars_flagged"] == 1

    # Deception arm/disarm/release-port state persistence.
    dec_dir = tmp_path / "dec_persist"
    rc_d, d_doc = _run_cli_json(capsys, ["deception", "disarm", "--state-dir", str(dec_dir)])
    assert rc_d == 0 and d_doc["armed"] is False
    assert (dec_dir / "deception_honeypots.json").exists()
    rc_r, r_doc = _run_cli_json(capsys, ["deception", "release-port", "--state-dir", str(dec_dir), "--port", "7890"])
    assert rc_r == 0 and r_doc["ok"] is True

    # STIX alias (--format stix) validates cleanly.
    stix_file = tmp_path / "sample.stix.json"
    stix_file.write_text(
        json.dumps(
            {
                "type": "bundle",
                "id": "bundle--11111111-1111-1111-1111-111111111111",
                "spec_version": "2.1",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--11111111-1111-1111-1111-111111111111",
                        "spec_version": "2.1",
                        "pattern_type": "stix",
                        "pattern": "[ipv4-addr:value = '198.51.100.44']",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    rc_stix, stix_doc = _run_cli_json(capsys, ["intel-hub", "validate", "--format", "stix", "--file", str(stix_file)])
    assert rc_stix == 0 and stix_doc["valid"] is True
    assert intel_hub.parse_bundle("stix21", stix_file.read_text(encoding="utf-8")).valid is True


def test_cli_patrol_and_status_autodetect_home_karak_state_dir(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(host_os, "get_host_os_backend", lambda _p=None: host_os.FakeHostOSBackend())
    home_karak = tmp_path / ".karak"
    rc_i, init_d = _run_cli_json(
        capsys, ["init", "--non-interactive", "--no-os-keyring", "--local-first", "--json"]
    )
    assert rc_i == 0 and Path(init_d["state_dir"]) == home_karak.resolve()
    # Without --state-dir or --db, `karak status` & `karak patrol --once` auto-detect ~/.karak!
    rc_s, st = _run_cli_json(capsys, ["status", "--json"])
    assert rc_s == 0 and st["initialized"] is True and Path(st["state_dir"]) == home_karak.resolve()
    rc_p, pat = _run_cli_json(capsys, ["patrol", "--once", "--mode", "deterministic", "--json"])
    assert rc_p == 0 and pat["audit_chain_valid"] is True and pat["idle"] is True
    # Explicit --db :memory: stays in-memory and does not auto-detect ~/.karak.
    rc_m, st_mem = _run_cli_json(capsys, ["status", "--db", ":memory:", "--json"])
    assert rc_m == 0 and "state_dir" not in st_mem
    # Verify device_ports module import is exercised.
    assert device_ports.ObservationTier.TIER_A_UNPRIVILEGED.value == "tier_a_unprivileged"


def test_v5_cli_up_unified_autopatch_3_verifier_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`karak up --target <repo> --auto-patch` runs 7-stage 3-verifier autopatch inside PatrolEngine."""
    state_dir = tmp_path / "karak_up_ap"
    app_dir = tmp_path / "vibe_app"
    app_dir.mkdir(parents=True)
    # Minimal vibe-coded app with an auto-patchable low-impact bug (yaml.load without SafeLoader).
    vuln_file = app_dir / "config_loader.py"
    vuln_file.write_text(
        "import yaml\n\ndef load_cfg(raw: str):\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )

    rc, out = _run_cli_json(
        capsys,
        [
            "up",
            "--state-dir",
            str(state_dir),
            "--local-first",
            "--no-os-keyring",
            "--once",
            "--mode",
            "deterministic",
            "--target",
            str(app_dir),
            "--auto-patch",
            "--json",
        ],
    )
    assert rc == 0
    assert out["initialized"] is True
    pat = out["patrol"]
    assert pat["audit_chain_valid"] is True
    assert pat["model_calls"] == 0
    assert pat["patches_staged"] >= 1
    # Verify the 3-verifier autopatcher replaced unsafe yaml.load -> yaml.safe_load cleanly.
    patched_text = vuln_file.read_text(encoding="utf-8")
    assert "yaml.safe_load" in patched_text


def test_v5_cli_uncensored_local_openai_provider_hydration_and_loopback_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Uncensored local_openai & ollama providers hydrate cleanly and enforce loopback-only SSRF guard."""
    state_dir = tmp_path / "karak_uncensored"
    rc_i, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--local-first", "--no-os-keyring", "--json"],
    )
    assert rc_i == 0

    # Remote non-loopback URL MUST be blocked for local_openai.
    rc_bad, err_bad = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "local_openai",
            "--model",
            "dolphin-llama3",
            "--base-url",
            "https://evil.example/v1/chat/completions",
            "--uncensored",
        ],
    )
    assert rc_bad == 1 and "local_provider_must_use_loopback" in err_bad["error"]

    # Local uncensored OpenAI-compatible server (vLLM / LM Studio / llama.cpp) registers cleanly without API key.
    rc_add, added = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "local_openai",
            "--model",
            "dolphin-llama3:8b",
            "--base-url",
            "http://127.0.0.1:8000/v1/chat/completions",
            "--uncensored",
        ],
    )
    assert rc_add == 0
    assert added["added"] == "local_openai"
    assert added["model"] == "dolphin-llama3:8b"
    assert added["uncensored"] is True
    assert added["local_only"] is True

    rc_list, listed = _run_cli_json(capsys, ["provider", "list", "--state-dir", str(state_dir), "--json"])
    assert rc_list == 0
    assert "local_openai" in listed["configured"]
    lo_detail = [d for d in listed["details"] if d["provider"] == "local_openai"][0]
    assert lo_detail["uncensored"] is True and lo_detail["model"] == "dolphin-llama3:8b"

    rc_test, tested = _run_cli_json(
        capsys, ["provider", "test", "--state-dir", str(state_dir), "--provider", "local_openai", "--json"]
    )
    assert rc_test == 0
    assert tested["model"] == "dolphin-llama3:8b"
    assert tested["base_url"] == "http://127.0.0.1:8000/v1/chat/completions"
    assert tested["uncensored"] is True

    # Hydrate runtime and confirm uncensored local_openai profile is active in local_pool (tools=[] enforced).
    with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
        eng, _sub = cli._hydrate_patrol_runtime(
            db,
            state_dir=state_dir,
            mode="auto",
            server_mode=False,
            auto_contain=False,
            targets=[],
            auto_patch=True,
        )
        assert eng.guard_daemon.auto_patch_enabled is True
        assert eng.mode == patrol.PatrolMode.LOCAL_LLM_FALLBACK
        assert eng.triage_engine.local_pool is not None
        profs = eng.triage_engine.local_pool.profiles
        assert any(p.model == "dolphin-llama3:8b" and p.uncensored is True for p in profs)
        snap = eng.status_snapshot()
        assert snap["auto_patch_enabled"] is True


def test_v5_closed_loop_full_recovery_observation_gap_remote_https_and_turnkey_watchdog(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify full closed loop: remote HTTPS/SSRF block, multi-cycle autopatch->idle recovery, OBSERVATION_GAP resilience & turnkey watchdog."""
    import asyncio
    from karak import self_defense

    state_dir = tmp_path / "karak_loop_e2e"
    app_dir = tmp_path / "vibe_loop_app"
    app_dir.mkdir(parents=True)
    vuln_file = app_dir / "loader.py"
    vuln_file.write_text("import yaml\n\ndef parse(s: str):\n    return yaml.load(s)\n", encoding="utf-8")

    rc_i, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--local-first", "--no-os-keyring", "--json"],
    )
    assert rc_i == 0

    # 1. Remote provider MUST reject plaintext HTTP and IMDS SSRF.
    monkeypatch.setenv("KARAK_TEST_REMOTE_KEY", "test-remote-token-value-12345")
    rc_http, out_http = _run_cli_json(
        capsys,
        [
            "provider", "add", "--state-dir", str(state_dir),
            "--provider", "openai", "--api-key-env", "KARAK_TEST_REMOTE_KEY",
            "--base-url", "http://api.openai.com/v1/chat/completions",
        ],
    )
    assert rc_http == 1 and "remote_provider_requires_https" in out_http["error"]

    rc_imds, out_imds = _run_cli_json(
        capsys,
        [
            "provider", "add", "--state-dir", str(state_dir),
            "--provider", "openai", "--api-key-env", "KARAK_TEST_REMOTE_KEY",
            "--base-url", "https://169.254.169.254/latest/meta-data",
        ],
    )
    assert rc_imds == 1 and "remote_provider_blocked" in out_imds["error"]

    # 2. Multi-cycle closed loop: Cycle 1 patches vibe-app via 3 verifiers -> Cycle 2 recovers cleanly to IDLE (0 tokens).
    with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
        eng, _sub = cli._hydrate_patrol_runtime(
            db,
            state_dir=state_dir,
            mode="deterministic",
            server_mode=False,
            auto_contain=False,
            targets=[app_dir],
            auto_patch=True,
        )
        c1 = eng.run_once(now=1000)
        assert c1.audit_chain_valid is True
        assert c1.model_calls == 0
        assert c1.guard_report is not None and c1.guard_report.patches_staged >= 1
        assert "yaml.safe_load" in vuln_file.read_text(encoding="utf-8")

        # Cycle 2: clean recovery back to 03A IDLE FAST-PATH (0 tokens, 0 holds)!
        c2 = eng.run_once(now=1005)
        assert c2.idle is True
        assert c2.holds_triggered == ()
        assert c2.model_calls == 0
        assert c2.tokens_spent == 0
        assert c2.audit_chain_valid is True

        # 3. Turnkey heartbeat written by PatrolEngine using vault-provisioned HMAC key (no manual env var!).
        hb_path = state_dir / "heartbeat.json"
        assert hb_path.exists()
        v = cli._open_cli_vault(state_dir, use_os_keyring=True)
        hb_box = v.get_secret("patrol.heartbeat_hmac_key")
        assert hb_box is not None
        wd = self_defense.watchdog_check(hb_path, hmac_key=hb_box.reveal().encode("utf-8"), now=1010)
        assert wd.healthy is True

        # 4. Crashing L0 sensor degrades fail-closed to OBSERVATION_GAP and NEVER kills serve() loop!
        def _broken_sensor(_ts: int):
            raise RuntimeError("transient_collector_fault")

        eng.register_sensor("broken_sensor", _broken_sensor, cadence_seconds=1)
        cycles: list[patrol.PatrolCycleReport] = []
        stop_ev = asyncio.Event()

        def _on_cycle(rep: patrol.PatrolCycleReport) -> None:
            cycles.append(rep)
            if len(cycles) >= 2:
                stop_ev.set()

        asyncio.run(eng.serve(stop_ev, interval=0.1, on_cycle=_on_cycle))
        assert len(cycles) == 2
        assert any("HOLD:sensor:broken_sensor" in r.holds_triggered for r in cycles)
        assert any(s.rule_code == "OBSERVATION_GAP" for r in cycles for s in r.signals)
        assert all(r.model_calls == 0 and r.audit_chain_valid for r in cycles)


def test_v5_observation_gap_persists_fail_closed_and_self_heals_cleanly(tmp_path: Path) -> None:
    """Slow-cadence faulted sensor stays fail-closed between ticks, self-heals on backoff, and recovers to IDLE."""
    with closing(ledger.open_db(tmp_path / "gap.sqlite")) as db:
        eng = patrol.PatrolEngine(db, deterministic_only=True, raise_nofile_limit=False)
        state = {"broken": True, "healed_calls": 0}

        def _slow_sensor(_ts: int):
            if state["broken"]:
                raise OSError("stale_kqueue_fd")
            return []

        def _heal(_ts: int) -> None:
            state["healed_calls"] += 1
            state["broken"] = False

        eng.register_sensor("slow_watcher", _slow_sensor, cadence_seconds=300, self_heal=_heal)

        # Tick 1 (ts=1000): sensor faults -> OBSERVATION_GAP + HOLD + 0 LLM calls.
        r1 = eng.run_once(now=1000)
        assert r1.idle is False
        assert r1.model_calls == 0
        assert "HOLD:sensor:slow_watcher" in r1.holds_triggered
        assert "slow_watcher" in eng.status_snapshot()["active_observation_gaps"]

        # Tick 2 (ts=1002, before 5s backoff retry): MUST stay fail-closed (NEVER falsely idle!).
        r2 = eng.run_once(now=1002)
        assert r2.idle is False
        assert r2.model_calls == 0
        assert "HOLD:sensor:slow_watcher" in r2.holds_triggered

        # Tick 3 (ts=1005, backoff reached): auto-runs self_heal -> sensor recovers -> 07 CLEAN RECOVERY -> 03A IDLE!
        r3 = eng.run_once(now=1005)
        assert state["healed_calls"] == 1
        assert r3.idle is True
        assert r3.model_calls == 0
        assert r3.holds_triggered == ()
        assert eng.status_snapshot()["active_observation_gaps"] == []
        row = db.execute(
            "SELECT status, heal_attempts FROM patrol_observation_gaps WHERE sensor_name='slow_watcher'"
        ).fetchone()
        assert row is not None and row[0] == "RECOVERED" and int(row[1]) == 1
        rec_audit = db.execute(
            "SELECT policy_reason FROM ai_audit_log WHERE policy_reason='OBSERVATION_GAP_RECOVERED:slow_watcher'"
        ).fetchone()
        assert rec_audit is not None


def test_v5_cli_openai_compatible_v1_normalization_and_uncensored_hydration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`openai_compatible` normalizes `/v1` -> `/v1/chat/completions`, supports keyless free tier & hydrates uncensored."""
    state_dir = tmp_path / "karak_compat"
    rc_i, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--no-os-keyring", "--json"],
    )
    assert rc_i == 0

    rc_add, added = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "openai_compatible",
            "--base-url",
            "https://api.bypassed.sh/v1",
            "--model",
            "deepseek-v4.1-flash-unlocked-free",
            "--no-api-key",
            "--uncensored",
        ],
    )
    assert rc_add == 0
    assert added["added"] == "openai_compatible"
    assert added["base_url"] == "https://api.bypassed.sh/v1/chat/completions"
    assert added["model"] == "deepseek-v4.1-flash-unlocked-free"
    assert added["uncensored"] is True
    assert added["allow_keyless"] is True

    with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
        eng, _sub = cli._hydrate_patrol_runtime(
            db,
            state_dir=state_dir,
            mode="auto",
            server_mode=False,
            auto_contain=False,
            targets=[],
        )
        assert eng.mode == patrol.PatrolMode.FULL_AUTONOMOUS
        assert eng.triage_engine.cloud_pool is not None
        profs = eng.triage_engine.cloud_pool.profiles
        assert any(p.model == "deepseek-v4.1-flash-unlocked-free" and p.uncensored is True for p in profs)


def test_v5_cli_provider_add_skips_stdin_keyless_local_gemini_braces_and_watch_on_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for #83/#79/#82:
    - `provider add --no-api-key` and `ollama`/`local_openai` NEVER read piped stdin as Bearer token.
    - Keyless `openai_compatible` hydrates into FULL_AUTONOMOUS and sends zero Authorization header.
    - Gemini `{bad}` template and `?key=` query strings return clean JSON errors (no uncaught KeyError).
    - `patrol --watch` passes an `on_error` handler writing sanitized JSON errors to stderr."""
    import io
    import socket
    import sqlite3
    import sys

    import httpx

    state_dir = tmp_path / "karak_stdin_guard"
    rc_i, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--no-os-keyring", "--json"],
    )
    assert rc_i == 0

    # 1. Piped stdin MUST NOT be hijacked when `--no-api-key` is passed on `openai_compatible`.
    monkeypatch.setattr(sys, "stdin", io.StringIO("accidental-piped-stdin-payload\n"))
    rc_ok, added = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "openai_compatible",
            "--base-url",
            "https://api.bypassed.sh/v1",
            "--model",
            "deepseek-v4.1-flash-unlocked-free",
            "--no-api-key",
            "--uncensored",
        ],
    )
    assert rc_ok == 0 and added["allow_keyless"] is True

    # 2. Piped stdin MUST NOT be hijacked for `ollama` or `local_openai` (and bare origin normalizes!).
    monkeypatch.setattr(sys, "stdin", io.StringIO("accidental-piped-stdin-payload\n"))
    rc_ol, _ = _run_cli_json(
        capsys,
        ["provider", "add", "--state-dir", str(state_dir), "--provider", "ollama", "--model", "llama3.2"],
    )
    assert rc_ol == 0

    monkeypatch.setattr(sys, "stdin", io.StringIO("accidental-piped-stdin-payload\n"))
    rc_lo, added_lo = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "local_openai",
            "--base-url",
            "http://127.0.0.1:8000",
            "--model",
            "dolphin-llama3",
        ],
    )
    assert rc_lo == 0
    assert added_lo["base_url"] == "http://127.0.0.1:8000/v1/chat/completions"

    # Verify vault stored placeholders (NOT piped stdin!).
    v = cli._open_cli_vault(state_dir, use_os_keyring=True)
    k_compat = v.get_provider_key("openai_compatible")
    k_ol = v.get_provider_key("ollama")
    k_lo = v.get_provider_key("local_openai")
    assert k_compat is not None and k_compat.reveal() == "keyless-free-tier"
    assert k_ol is not None and k_ol.reveal() == "local-no-key"
    assert k_lo is not None and k_lo.reveal() == "local-no-key"

    # 3. `--no-api-key` on non-`openai_compatible` remote provider rejects cleanly without reading stdin.
    monkeypatch.setattr(sys, "stdin", io.StringIO("accidental-piped-stdin-payload\n"))
    rc_rej, err_rej = _run_cli_json(
        capsys,
        ["provider", "add", "--state-dir", str(state_dir), "--provider", "openai", "--no-api-key"],
    )
    assert rc_rej == 1 and err_rej["error"] == "api_key_required"

    # 4. Gemini `{bad}` template & query-string URLs return structured JSON errors (zero uncaught KeyError).
    monkeypatch.setenv("KARAK_TEST_GEM_KEY", "test-gem-key-value-12345")
    rc_gem, err_gem = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "gemini",
            "--api-key-env",
            "KARAK_TEST_GEM_KEY",
            "--base-url",
            "https://generativelanguage.googleapis.com/v1beta/models/{bad}:generateContent",
        ],
    )
    assert rc_gem == 1 and "invalid_provider_base_url_template" in err_gem["error"]

    rc_q, err_q = _run_cli_json(
        capsys,
        [
            "provider",
            "add",
            "--state-dir",
            str(state_dir),
            "--provider",
            "openai_compatible",
            "--base-url",
            "https://api.example.com/v1?key=leaked",
            "--no-api-key",
        ],
    )
    assert rc_q == 1 and "provider_base_url_query_or_fragment_forbidden" in err_q["error"]

    # 5. Hydrated keyless `openai_compatible` executes L1 triage in FULL_AUTONOMOUS with NO Authorization header!
    seen_hdrs: list[dict[str, str]] = []

    def _mock_compat(req: httpx.Request) -> httpx.Response:
        seen_hdrs.append({k.lower(): val for k, val in req.headers.items()})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "action": "HOLD",
                                    "severity": "HIGH",
                                    "confidence": 0.85,
                                    "rationale": "triage verified",
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
        eng, _ = cli._hydrate_patrol_runtime(
            db,
            state_dir=state_dir,
            mode="auto",
            server_mode=False,
            auto_contain=False,
            targets=[],
        )
        assert eng.mode == patrol.PatrolMode.FULL_AUTONOMOUS
        assert eng.triage_engine.cloud_pool is not None
        # Attach offline transport/resolver to hydrated adapter and confirm keyless triage succeeds.
        compat_prof = eng.triage_engine.cloud_pool.profiles[0]
        bound_adapter = compat_prof.provider_fn.__self__  # type: ignore[attr-defined]
        bound_adapter.transport = httpx.MockTransport(_mock_compat)
        bound_adapter.resolver = lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
        sig = patrol.build_patrol_signal(
            detector="ports",
            rule_code="UNSIGNED_LISTENER",
            severity="HIGH",
            confidence=0.80,
            attribution_verified=False,
            entity_key="exe:test",
            target_id="TCP:8080",
            raw_summary="Unsigned listener on 8080",
            requires_llm_triage=True,
            ts=5000,
        )
        rep = eng.run_once(now=5000, extra_signals=[sig])
        assert rep.mode == patrol.PatrolMode.FULL_AUTONOMOUS
        assert rep.model_calls == 1
        assert len(seen_hdrs) == 1
        assert "authorization" not in seen_hdrs[0]

    # 6. `patrol --watch` wires `on_error` writing sanitized JSON error lines to stderr!
    monkeypatch.setattr(host_os, "get_host_os_backend", lambda _p=None: host_os.FakeHostOSBackend())

    async def _fake_serve(
        self: patrol.PatrolEngine,
        stop_event: Any,
        interval: float = 5.0,
        *,
        on_cycle: Any = None,
        on_error: Any = None,
    ) -> None:
        _ = (self, stop_event, interval, on_cycle)
        assert on_error is not None
        on_error(sqlite3.OperationalError("database is locked secret_value_never_leak"))

    monkeypatch.setattr(patrol.PatrolEngine, "serve", _fake_serve)
    rc_w = cli.main(["patrol", "--watch", "--state-dir", str(state_dir), "--interval", "1.0"])
    captured_io = capsys.readouterr()
    assert rc_w == 0
    err_doc = json.loads(captured_io.err.strip())
    assert err_doc == {"error": "patrol_cycle_error:OperationalError"}
    assert "secret_value_never_leak" not in captured_io.err


def test_v5_cli_baseline_reseal_syncs_guard_baseline_digests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Authorized `karak baseline re-seal` must sync both BaselineSeal and SQLite guard_baseline_digests."""
    state_dir = tmp_path / "karak_reseal_sync"
    rc_init, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--local-first", "--no-os-keyring", "--json"],
    )
    assert rc_init == 0

    # Corrupt one stored digest in guard_baseline_digests to simulate a post-upgrade code change.
    db_file = state_dir / "guard.sqlite"
    with closing(ledger.open_db(db_file)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            guard_loop._init_guard_tables(db)
            db.execute(
                "INSERT OR REPLACE INTO guard_baseline_digests(path, sha256, recorded_at) VALUES(?,?,?)",
                ("cli.py", "0" * 64, 1),
            )

    rc_rs, rs_out = _run_cli_json(capsys, ["baseline", "re-seal", "--state-dir", str(state_dir), "--json"])
    assert rc_rs == 0
    assert rs_out["resealed"] is True
    assert rs_out["guard_digests_synced"] is True

    rc_ver, ver_out = _run_cli_json(capsys, ["baseline", "verify", "--state-dir", str(state_dir), "--json"])
    assert rc_ver == 0
    assert ver_out["valid"] is True

    with closing(ledger.open_db(db_file)) as db:
        row = db.execute("SELECT sha256 FROM guard_baseline_digests WHERE path='cli.py'").fetchone()
        assert row is not None and str(row[0]) != "0" * 64


def test_v5_cli_unified_state_dir_persistence_approvals_and_console(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify persistent --state-dir across v5 CLI subcommands, `karak approvals`, and `karak console`."""
    from karak.site import approvals as site_approvals

    state_dir = tmp_path / "karak_unified_cli"
    rc_init, _ = _run_cli_json(
        capsys,
        ["init", "--state-dir", str(state_dir), "--non-interactive", "--local-first", "--no-os-keyring", "--json"],
    )
    assert rc_init == 0

    # 1. `intel-hub import` persists into state_dir/guard.sqlite and `intel-hub list` reads it back!
    rc_imp, imp_out = _run_cli_json(
        capsys,
        ["intel-hub", "import", "--state-dir", str(state_dir), "--stage-prepackaged", "--json"],
    )
    assert rc_imp == 0
    assert len(imp_out["staged"]) >= 5

    rc_lst, lst_out = _run_cli_json(
        capsys,
        ["intel-hub", "list", "--state-dir", str(state_dir), "--json"],
    )
    assert rc_lst == 0
    assert len(lst_out["bundles"]) >= 5

    # 2. `ports --record-baseline`, `oss status`, `containment list`, and `status` share state_dir/guard.sqlite.
    monkeypatch.setattr(host_os, "get_host_os_backend", lambda _p=None: host_os.FakeHostOSBackend())
    rc_pt, pt_out = _run_cli_json(
        capsys,
        ["ports", "--state-dir", str(state_dir), "--record-baseline", "--json"],
    )
    assert rc_pt == 0
    assert "listeners_count" in pt_out

    rc_oss, oss_out = _run_cli_json(capsys, ["oss", "status", "--state-dir", str(state_dir), "--json"])
    assert rc_oss == 0 and isinstance(oss_out, dict)

    rc_con_ls, con_ls = _run_cli_json(capsys, ["containment", "list", "--state-dir", str(state_dir), "--json"])
    assert rc_con_ls == 0 and con_ls["leases"] == []

    # 3. `karak approvals list / approve / deny` enforces distinct human operator and logs HMAC audit entry.
    now = int(time.time())
    with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
        site_approvals.request(
            db, "k5-cli-approve-1", "device", "contain.ports.demo1", 1, "karak.patrol", now - 5, now + 900
        )
        site_approvals.request(
            db, "k5-cli-deny-2", "device", "contain.ports.demo2", 1, "karak.patrol", now - 5, now + 900
        )

    rc_st, st_out = _run_cli_json(capsys, ["status", "--state-dir", str(state_dir), "--json"])
    assert rc_st == 0
    assert st_out["counts"]["pending_approvals"] == 2
    assert len(st_out["registered_sensors"]) >= 3

    rc_al, al_out = _run_cli_json(capsys, ["approvals", "list", "--state-dir", str(state_dir), "--json"])
    assert rc_al == 0 and al_out["count"] == 2

    # Non-human AI operator MUST be rejected!
    rc_bot, bot_err = _run_cli_json(
        capsys,
        ["approvals", "approve", "k5-cli-approve-1", "--operator", "agent.bot", "--state-dir", str(state_dir)],
    )
    assert rc_bot == 1 and "non_human_operator_forbidden" in bot_err["error"]

    # Human operator approves & denies cleanly.
    rc_ok, ok_out = _run_cli_json(
        capsys,
        ["approvals", "approve", "k5-cli-approve-1", "--operator", "sec.alice", "--state-dir", str(state_dir), "--json"],
    )
    assert rc_ok == 0 and ok_out["decision"] == "APPROVED"

    rc_dn, dn_out = _run_cli_json(
        capsys,
        ["approvals", "deny", "k5-cli-deny-2", "--operator", "sec.alice", "--state-dir", str(state_dir), "--json"],
    )
    assert rc_dn == 0 and dn_out["decision"] == "DENIED"

    rc_al2, al_out2 = _run_cli_json(capsys, ["approvals", "list", "--state-dir", str(state_dir), "--json"])
    assert rc_al2 == 0 and al_out2["count"] == 0

    rc_al_all, al_all = _run_cli_json(
        capsys, ["approvals", "list", "--all", "--state-dir", str(state_dir), "--json"]
    )
    assert rc_al_all == 0 and al_all["count"] == 2

    # 4. `karak console` enforces loopback-only host, non-AI operator, and clean `--check-only` bind.
    rc_pub, pub_err = _run_cli_json(
        capsys,
        ["console", "--host", "0.0.0.0", "--port", "0", "--check-only", "--state-dir", str(state_dir)],
    )
    assert rc_pub == 1 and "console_loopback_only_host_forbidden" in pub_err["error"]

    rc_mapped, mapped_err = _run_cli_json(
        capsys,
        ["console", "--host", "::ffff:127.0.0.1", "--port", "0", "--check-only", "--state-dir", str(state_dir)],
    )
    assert rc_mapped == 1 and "console_loopback_only_host_forbidden" in mapped_err["error"]

    # Explicit unset `--token-env` MUST fail closed (never fall back to printing a generated token).
    monkeypatch.delenv("KARAK_UNSET_CONSOLE_TOK", raising=False)
    rc_unset, unset_err = _run_cli_json(
        capsys,
        [
            "console",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--token-env",
            "KARAK_UNSET_CONSOLE_TOK",
            "--check-only",
            "--state-dir",
            str(state_dir),
        ],
    )
    assert rc_unset == 1 and unset_err["error"] == "console_token_env_not_set"

    # IPv6 loopback `::1` binds cleanly with AF_INET6.
    rc_v6, v6_out = _run_cli_json(
        capsys,
        ["console", "--host", "::1", "--port", "0", "--operator", "sec.alice", "--check-only", "--state-dir", str(state_dir), "--json"],
    )
    assert rc_v6 == 0 and v6_out["url"].startswith("http://[::1]:")

    rc_ai_c, ai_c_err = _run_cli_json(
        capsys,
        ["console", "--host", "127.0.0.1", "--port", "0", "--operator", "ai.bot", "--check-only", "--state-dir", str(state_dir)],
    )
    assert rc_ai_c == 1 and "non_human_operator_forbidden" in ai_c_err["error"]

    rc_c1, c1_out = _run_cli_json(
        capsys,
        ["console", "--host", "127.0.0.1", "--port", "0", "--operator", "sec.alice", "--check-only", "--state-dir", str(state_dir), "--json"],
    )
    assert rc_c1 == 0
    assert c1_out["status"] == "ready"
    assert c1_out["token_source"] == "generated"
    assert len(c1_out["session_token"]) >= 32
    assert c1_out["login_url"].endswith("/login")

    # Env-supplied token MUST NOT be echoed back to stdout.
    monkeypatch.setenv("KARAK_TEST_CONSOLE_TOK", "super-secret-console-token-12345")
    rc_c2, c2_out = _run_cli_json(
        capsys,
        [
            "console",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--operator",
            "sec.alice",
            "--token-env",
            "KARAK_TEST_CONSOLE_TOK",
            "--check-only",
            "--state-dir",
            str(state_dir),
            "--json",
        ],
    )
    assert rc_c2 == 0
    assert c2_out["token_source"] == "env"
    assert "session_token" not in c2_out


