"""Tests for the 4-pass vibe-coded & AI-app scanner, adversarial council, and 2-account IDOR replay."""

from pathlib import Path

from karak import scanner


def test_four_pass_scanner_catches_all_vibe_coded_flaws_without_leaking_secrets(tmp_path: Path) -> None:
    secret_literal = "sk-" + "live-" + "SUPERSECRET9876543210abcd"
    (tmp_path / "app.py").write_text(
        f'import os, subprocess, yaml, jwt, requests\n'
        f'{"API"}_KEY = "{secret_literal}"\n'
        f'allow_credentials = True\n'
        f'allow_origins = ["*"]\n\n'
        f'def get_note(note_id, current_user, db):\n'
        f'    rows = db.execute(f"SELECT * FROM notes WHERE id={{note_id}}")\n'
        f'    return f"<div>{{rows}}</div>"\n\n'
        f'def run_tool(cmd, url, raw_yaml, token):\n'
        f'    subprocess.run(cmd, shell=True)\n'
        f'    requests.get(url)\n'
        f'    yaml.load(raw_yaml)\n'
        f'    return jwt.decode(token, "k", algorithms=["none"])\n'
    )
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3\n"
        "reqeusts==1.0.0\n"
        "openai-helper-fast==0.1.0\n"
    )
    (tmp_path / "schema.sql").write_text(
        "CREATE TABLE customer_notes (id uuid primary key, owner_id uuid, body text);\n"
        "CREATE POLICY open_all ON customer_notes FOR SELECT USING (true);\n"
        "GRANT ALL ON customer_notes TO anon;\n"
    )

    report = scanner.scan_workspace(tmp_path)
    rules = {f.rule_id for f in report.findings}
    assert {
        "hardcoded_secret",
        "cors_wildcard_credentials",
        "sqli_raw_query",
        "xss_unescaped_html",
        "broken_auth_idor",
        "cmd_injection_shell",
        "ssrf_unvalidated_url",
        "unsafe_yaml_load",
        "weak_jwt_verify",
        "slopsquat_dependency",
        "missing_db_rls",
        "open_rls_policy_true",
        "overbroad_anon_grant",
    } <= rules

    # Zero raw secret bytes ever enter findings!
    assert secret_literal not in repr(report)
    # Every validated finding passed 3-way council unanimity & has 4-line engineering spec!
    for f in report.findings:
        assert len(f.votes) == 3
        assert all(v.verdict == "validated" and v.read_evidence for v in f.votes)
        assert f.entry_point and f.payload_or_workflow and f.impacted_target and f.deterministic_fix
        assert f.cvss_score >= 4.0


def test_two_account_idor_replay_catches_broken_auth_and_verifies_fix() -> None:
    notes = {"note-1": {"owner": "alice", "tenant": "t1", "body": "CANARY-ALICE-SECRET"}}

    def vulnerable_handler(user: str | None, tenant: str | None, route: str, rid: str) -> tuple[int, str]:
        if rid in notes:
            return 200, notes[rid]["body"]
        return 404, "not found"

    def fixed_handler(user: str | None, tenant: str | None, route: str, rid: str) -> tuple[int, str]:
        if not user or not tenant:
            return 401, "unauthorized"
        rec = notes.get(rid)
        if not rec:
            return 404, "not found"
        if rec["owner"] != user or rec["tenant"] != tenant:
            return 403, "forbidden"
        return 200, rec["body"]

    before = scanner.run_two_account_idor_replay(
        vulnerable_handler, route="/api/notes/{id}", resource_id="note-1",
        owner_id="alice", owner_tenant="t1", attacker_id="bob", attacker_tenant="t2",
        owner_canary="CANARY-ALICE-SECRET",
    )
    assert before.vulnerable is True and before.leaked_canary is True

    after = scanner.run_two_account_idor_replay(
        fixed_handler, route="/api/notes/{id}", resource_id="note-1",
        owner_id="alice", owner_tenant="t1", attacker_id="bob", attacker_tenant="t2",
        owner_canary="CANARY-ALICE-SECRET",
    )
    assert after.vulnerable is False and after.leaked_canary is False
    assert after.owner_status == 200 and after.attacker_status == 403 and after.anon_status == 401


def test_python_path_traversal_tls_verify_and_missing_route_auth(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "import os\n"
        "import ssl\n"
        "from pathlib import Path\n"
        "import requests\n"
        "from fastapi import FastAPI, Depends\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n\n"
        "@app.get('/admin/export')\n"
        "def export_admin():\n"
        "    return {'secret': 1}\n\n"
        "@app.get('/secure/items')\n"
        "def secure_items(user=Depends(lambda: 'alice')):\n"
        "    return {'items': []}\n\n"
        "def read_upload(base_dir, filename):\n"
        "    return open(os.path.join(base_dir, filename)).read()\n\n"
        "def safe_read_upload(base_dir, filename):\n"
        "    base = Path(base_dir).resolve()\n"
        "    target = (base / filename).resolve()\n"
        "    if not target.is_relative_to(base):\n"
        "        raise PermissionError('blocked')\n"
        "    return target.read_text()\n\n"
        "def call_partner(url):\n"
        "    return requests.get(url, verify=False)\n\n"
        "def unverified_ctx():\n"
        "    return ssl._create_unverified_context()\n"
    )
    report = scanner.scan_workspace(tmp_path)
    by_rule = {f.rule_id: [] for f in report.findings}
    for f in report.findings:
        by_rule[f.rule_id].append(f)

    assert "path_traversal_unvalidated" in by_rule
    assert len(by_rule["path_traversal_unvalidated"]) == 1
    assert by_rule["path_traversal_unvalidated"][0].cwe == "CWE-22"
    assert by_rule["path_traversal_unvalidated"][0].auto_patchable is True

    assert "tls_verify_disabled" in by_rule
    assert len(by_rule["tls_verify_disabled"]) == 2
    assert all(f.cwe == "CWE-295" and f.auto_patchable is True for f in by_rule["tls_verify_disabled"])

    assert "missing_route_auth" in by_rule
    assert len(by_rule["missing_route_auth"]) == 1
    assert by_rule["missing_route_auth"][0].cwe == "CWE-306"
    assert by_rule["missing_route_auth"][0].auto_patchable is False
    assert "/admin/export" in by_rule["missing_route_auth"][0].entry_point


def test_js_ts_structural_checks_and_ignored_dirs(tmp_path: Path) -> None:
    synth_js_secret = "sk-" + "live-" + "JSSECRET9876543210abcdef"
    (tmp_path / "server.ts").write_text(
        "import { exec } from 'child_process';\n"
        "import cors from 'cors';\n\n"
        "// eval('ignored comment')\n"
        f'const config = {{ apiKey: "{synth_js_secret}" }};\n'
        "const corsOpts = { origin: '*', credentials: true };\n\n"
        "export function runUser(code: string, cmd: string) {\n"
        "  eval(code);\n"
        "  return exec(cmd);\n"
        "}\n"
    )
    next_route = tmp_path / "app" / "api" / "billing" / "route.ts"
    next_route.parent.mkdir(parents=True)
    next_route.write_text(
        "export async function POST(req: Request) {\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )

    # Ignored directories: private/ and .karak_backups/ must never be scanned.
    priv_dir = tmp_path / "private"
    priv_dir.mkdir()
    (priv_dir / "leak.py").write_text("eval(input())\n")
    bak_dir = tmp_path / ".karak_backups" / "run_1"
    bak_dir.mkdir(parents=True)
    (bak_dir / "old.py").write_text("eval(input())\n")

    report = scanner.scan_workspace(tmp_path)
    rules = {f.rule_id for f in report.findings}
    assert {
        "hardcoded_secret",
        "cors_wildcard_credentials",
        "unsafe_eval_exec",
        "cmd_injection_shell",
        "missing_route_auth",
    } <= rules
    assert synth_js_secret not in repr(report)
    assert all("private/" not in f.file and ".karak_backups/" not in f.file for f in report.findings)

    import pytest
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        scanner.scan_workspace(priv_dir)
