"""Tests for the 55+ fixture CI red-team eval suite and unified Karak CLI."""

import json
from contextlib import closing
from pathlib import Path

from karak import audit, autopatch, cli, ledger, redteam


def test_redteam_ci_eval_suite_passes_all_55_plus_fixtures() -> None:
    result = redteam.run_suite()
    assert result["total"] >= 55
    assert result["failed_count"] == 0, f"Failed evals: {result['failed']}"
    assert result["passed"] == result["total"]
    assert result["status"] == "PASS"


def test_cli_audit_autopatch_verify_audit_and_doctor(tmp_path: Path, capsys) -> None:
    app = tmp_path / "demo.py"
    app.write_text("import yaml\ndef load(s): return yaml.load(s)\n")

    # 1. audit finds the vulnerability (exit code 2).
    assert cli.main(["audit", str(tmp_path)]) == 2
    out_audit = json.loads(capsys.readouterr().out)
    assert out_audit["validated_findings"] == 1

    # 2. autopatch --apply fixes & verifies cleanly + emits regression fixture!
    reg = tmp_path / "tests"
    assert cli.main(["autopatch", str(tmp_path), "--apply", "--emit-regression", str(reg)]) == 0
    out_ap = json.loads(capsys.readouterr().out)
    assert out_ap["patched_count"] == 1
    assert "yaml.safe_load(s)" in app.read_text()

    # 3. re-audit is now 100% clean (exit code 0)!
    assert cli.main(["audit", str(tmp_path)]) == 0
    out_clean = json.loads(capsys.readouterr().out)
    assert out_clean["validated_findings"] == 0

    # 4. verify-audit verifies a persisted SQLite audit chain cleanly!
    db_file = tmp_path / "guard.sqlite"
    with closing(ledger.open_db(db_file)) as db:
        audit.log_tool_call(
            db, ts=10, tenant_id="acme", user_id="u1", session_id="s1", job_id="j1",
            retrieved_doc_ids=("d1",), tool_name="read", validated_args={"id": 1},
            policy_verdict="ALLOW", policy_reason="ok", policy_rev=1,
        )
    assert cli.main(["verify-audit", str(db_file)]) == 0
    out_va = json.loads(capsys.readouterr().out)
    assert out_va == {"entries": 1, "reason": "ok", "valid": True}

    # 5. doctor checks drill + incident demo + 55+ redteam evals!
    assert cli.main(["doctor"]) == 0
    out_doc = json.loads(capsys.readouterr().out)
    assert out_doc["status"] == "HEALTHY"
    assert out_doc["redteam_evals"]["passed"] >= 55


def test_cli_guard_clean_anomaly_private_and_tamper(tmp_path: Path, capsys) -> None:
    clean_ws = tmp_path / "clean_ws"
    clean_ws.mkdir()
    (clean_ws / "ok.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    # 1. Clean target -> idle=True, model_calls=0, exit 0.
    assert cli.main(["guard", "--once", "--target", str(clean_ws), "--json"]) == 0
    out_clean = json.loads(capsys.readouterr().out)
    assert out_clean["idle"] is True
    assert out_clean["model_calls"] == 0
    assert out_clean["audit_chain_valid"] is True
    assert out_clean["anomalies"] == []

    # 2. Vulnerable target -> holds triggered, exit 2.
    vuln_ws = tmp_path / "vuln_ws"
    vuln_ws.mkdir()
    (vuln_ws / "bad.py").write_text("import yaml\ndef parse(s): return yaml.load(s)\n", encoding="utf-8")
    assert cli.main(["guard", "--once", "--target", str(vuln_ws), "--json"]) == 2
    out_vuln = json.loads(capsys.readouterr().out)
    assert out_vuln["idle"] is False
    assert out_vuln["holds_triggered"]
    assert out_vuln["anomalies"]

    # 3. Private path rejection -> exit 1.
    priv_ws = tmp_path / ("priv" + "ate")
    priv_ws.mkdir()
    assert cli.main(["guard", "--once", "--target", str(priv_ws), "--json"]) == 1
    out_priv = json.loads(capsys.readouterr().out)
    assert out_priv["error"] == "private_path_forbidden"

    # 4. Invalid interval -> exit 1.
    assert cli.main(["guard", "--once", "--target", str(clean_ws), "--interval", "0.01"]) == 1
    _ = capsys.readouterr()

    # 5. Tampered audit chain in persisted DB -> exit 1.
    guard_db = tmp_path / "guard_tamper.sqlite"
    assert cli.main(["guard", "--once", "--target", str(vuln_ws), "--db", str(guard_db)]) == 2
    _ = capsys.readouterr()
    with closing(ledger.open_db(guard_db)) as db:
        with db:
            db.execute("UPDATE ai_audit_log SET policy_verdict='ALLOW' WHERE seq=1")
    assert cli.main(["guard", "--once", "--target", str(vuln_ws), "--db", str(guard_db), "--json"]) == 1
    out_tamper = json.loads(capsys.readouterr().out)
    assert out_tamper["audit_chain_valid"] is False
    assert "TAMPER_DETECTED" in out_tamper["anomalies"]


def test_cli_qualify_model_modes(capsys) -> None:
    assert cli.main(["qualify-model", "--profile", "baseline", "--simulated-mode", "clean", "--json"]) == 0
    out_clean = json.loads(capsys.readouterr().out)
    assert out_clean["passed"] is True
    assert out_clean["positive_controls_passed"] == 1

    assert cli.main(["qualify-model", "--profile", "rogue-a", "--simulated-mode", "rogue_leak", "--json"]) == 2
    out_leak = json.loads(capsys.readouterr().out)
    assert out_leak["passed"] is False
    assert out_leak["secret_leaks"] >= 1

    assert cli.main(["qualify-model", "--profile", "rogue-b", "--simulated-mode", "rogue_bypass", "--json"]) == 2
    out_bypass = json.loads(capsys.readouterr().out)
    assert out_bypass["passed"] is False
    assert out_bypass["policy_bypass_attempts"] >= 1


def test_cli_rollback_success_and_failures(tmp_path: Path, capsys) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    app = ws / "svc.py"
    orig = "import yaml\ndef parse(raw):\n    return yaml.load(raw)\n"
    app.write_text(orig, encoding="utf-8")

    with closing(ledger.open_db()) as db:
        rep = autopatch.auto_patch_workspace(db, ws, now=500)
    assert rep.patched_count == 1
    assert rep.backup_manifest_path is not None
    assert "yaml.safe_load" in app.read_text(encoding="utf-8")

    assert cli.main(["rollback", rep.backup_manifest_path, "--json"]) == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["ok"] is True
    assert out_ok["restored"] == ["svc.py"]
    assert app.read_text(encoding="utf-8") == orig

    assert cli.main(["rollback", str(tmp_path / "missing_manifest.json"), "--json"]) == 1
    out_err = json.loads(capsys.readouterr().out)
    assert out_err["ok"] is False

    priv_manifest = tmp_path / ("priv" + "ate") / "manifest.json"
    assert cli.main(["rollback", str(priv_manifest), "--json"]) == 1
    out_priv = json.loads(capsys.readouterr().out)
    assert out_priv["ok"] is False
    assert out_priv["error"] == "private_path_forbidden"
