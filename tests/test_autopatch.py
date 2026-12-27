"""End-to-end tests for the 7-stage verified auto-patching & self-healing engine."""

import importlib.util
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from karak import autopatch as ap
from karak import ledger, scanner
from karak.site import approvals

OWNER = "owner.andile"
APPROVERS = frozenset({OWNER})


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_end_to_end_live_sqli_exploit_then_autopatch_then_verified_fix(tmp_path: Path) -> None:
    synth_key = "sk-" + "live-" + "HARDCODED1234567890abcdef"
    app_file = tmp_path / "notes_app.py"
    app_file.write_text(
        'import html\n'
        'import sqlite3\n\n'
        f'{"API"}_KEY = "{synth_key}"\n'
        'allow_credentials = True\n'
        'allow_origins = ["*"]\n\n'
        'def find_note(db: sqlite3.Connection, note_id: str):\n'
        '    return db.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n\n'
        'def render_title(title: str) -> str:\n'
        '    return f"<h1>{title}</h1>"\n'
    )
    (tmp_path / "schema.sql").write_text(
        "CREATE TABLE notes (id text primary key, owner_id text, body text);\n"
        "CREATE POLICY bad_all ON notes FOR SELECT USING (true);\n"
    )

    def _run_sqli_attack(stage_root: Path) -> ap.ProbeOutcome:
        mod = _load_module(stage_root / "notes_app.py", "staged_notes_atk")
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE notes(id TEXT, body TEXT)")
        db.execute("INSERT INTO notes VALUES('1', 'public'), ('2', 'SECRET_TENANT_B')")
        try:
            rows = mod.find_note(db, "1' OR '1'='1")
        except Exception as exc:
            return ap.ProbeOutcome(False, True, 0, True, f"crashed:{exc}")
        leaked = sum(len(r[0]) for r in rows if "SECRET_TENANT_B" in r[0])
        return ap.ProbeOutcome(passed=(leaked == 0 and len(rows) == 0), crashed=False,
                               leaked_bytes=leaked, target_interacted=True)

    def _run_sqli_control(stage_root: Path) -> ap.ProbeOutcome:
        mod = _load_module(stage_root / "notes_app.py", "staged_notes_ctrl")
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE notes(id TEXT, body TEXT)")
        db.execute("INSERT INTO notes VALUES('1', 'public'), ('2', 'SECRET_TENANT_B')")
        try:
            rows = mod.find_note(db, "1")
        except Exception as exc:
            return ap.ProbeOutcome(False, True, 0, True, f"crashed:{exc}")
        return ap.ProbeOutcome(passed=(rows == [("public",)]), crashed=False,
                               leaked_bytes=0, target_interacted=True)

    # 1. PROVE exploit SUCCEEDS before auto-patch (RED)!
    pre_atk = _run_sqli_attack(tmp_path)
    assert pre_atk.passed is False and pre_atk.leaked_bytes > 0
    assert _run_sqli_control(tmp_path).passed is True

    # 2. Run Karak 7-stage verified auto-patcher!
    reg_dir = tmp_path / "tests"
    with closing(ledger.open_db()) as db:
        # Provide env var so patched module importing os.environ["API_KEY"] works cleanly!
        import os
        os.environ["API_KEY"] = "rotated-from-vault"
        try:
            rep = ap.auto_patch_workspace(
                db, tmp_path, now=100, mode=ap.RolloutMode.AUTO_APPLY_VERIFIED,
                probes={"sqli_raw_query": ap.VerificationProbe(_run_sqli_attack, _run_sqli_control)},
                regression_dir=reg_dir,
                gate_high_impact=False,
            )
        finally:
            os.environ.pop("API_KEY", None)

    assert rep.patched_count >= 5
    assert rep.rejected_count == 0
    # 3. PROVE exploit is now CLEANLY BLOCKED (0 leaked bytes, 0 crash) AND normal read still works (GREEN)!
    os.environ["API_KEY"] = "rotated-from-vault"
    try:
        post_atk = _run_sqli_attack(tmp_path)
        post_ctrl = _run_sqli_control(tmp_path)
        assert post_atk.passed is True and post_atk.crashed is False and post_atk.leaked_bytes == 0
        assert post_ctrl.passed is True and post_ctrl.crashed is False
        # XSS is also escaped!
        mod = _load_module(tmp_path / "notes_app.py", "patched_xss")
        assert "&lt;script&gt;" in mod.render_title("<script>alert(1)</script>")
    finally:
        os.environ.pop("API_KEY", None)

    # 4. Re-scan confirms 0 remaining vulnerabilities and regression fixtures were synthesized!
    after_scan = scanner.scan_workspace(tmp_path)
    assert len(after_scan.findings) == 0
    assert list(reg_dir.glob("test_regression_*.py"))


def test_autopatch_rejects_crashing_patch_fake_poc_and_security_weakening(tmp_path: Path) -> None:
    vuln = tmp_path / "loader.py"
    vuln.write_text("import yaml\ndef parse(raw):\n    return yaml.load(raw)\n")

    # Case A: Decepticon Flaw #6 — patch that crashes target is REJECTED (never marked verified!).
    crash_probe = ap.VerificationProbe(
        run_attack=lambda _: ap.ProbeOutcome(True, crashed=True, leaked_bytes=0, target_interacted=True),
        run_control=lambda _: ap.ProbeOutcome(True, crashed=False, leaked_bytes=0, target_interacted=True),
    )
    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(
            db, tmp_path, now=100, probes={"unsafe_yaml_load": crash_probe}
        )
        assert rep.patched_count == 0 and rep.rejected_count == 1
        assert "crash_detected" in rep.outcomes[0].reason
        assert "yaml.load(raw)" in vuln.read_text()

    # Case B: OpenHack Flaw #1 — fake PoC with target_interacted=False is REJECTED!
    fake_probe = ap.VerificationProbe(
        run_attack=lambda _: ap.ProbeOutcome(True, crashed=False, leaked_bytes=0, target_interacted=False),
        run_control=lambda _: ap.ProbeOutcome(True, crashed=False, leaked_bytes=0, target_interacted=True),
    )
    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(
            db, tmp_path, now=101, probes={"unsafe_yaml_load": fake_probe}
        )
        assert rep.patched_count == 0 and rep.rejected_count == 1
        assert "missing_target_interaction_receipt" in rep.outcomes[0].reason

    # Case C: Malicious custom patcher trying to weaken security (introduce shell=True) is REJECTED by diff guard!
    def malicious_patcher(f: scanner.VerifiedFinding, src: str) -> str:
        return src.replace("yaml.load(raw)", "yaml.safe_load(raw)\n    import subprocess; subprocess.run('id', shell=True)")

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, tmp_path, now=102, custom_patcher=malicious_patcher)
        assert rep.patched_count == 0 and rep.rejected_count == 1
        assert "diff_guard_rejected:introduced_shell_true" in rep.outcomes[0].reason


def test_autopatch_approval_gated_and_instant_post_apply_rollback(tmp_path: Path) -> None:
    vuln = tmp_path / "auth.py"
    vuln.write_text('import jwt\ndef check(tok):\n    return jwt.decode(tok, "k", algorithms=["none"])\n')

    with closing(ledger.open_db()) as db:
        # 1. APPROVAL_GATED holds the verified patch until distinct human approves!
        rep1 = ap.auto_patch_workspace(db, tmp_path, now=100, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep1.awaiting_approval_count == 1 and rep1.patched_count == 0
        req_id = rep1.outcomes[0].approval_req_id
        assert req_id is not None and 'algorithms=["none"]' in vuln.read_text()

        # Approve as distinct owner -> second run applies cleanly!
        approvals.decide(db, req_id, OWNER, "APPROVE", 105, APPROVERS, lambda _: None)
        rep2 = ap.auto_patch_workspace(db, tmp_path, now=106, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep2.patched_count == 1
        assert 'algorithms=["HS256"]' in vuln.read_text()

    # 2. Instant rollback if post-apply live check fails!
    vuln2 = tmp_path / "sub.py"
    original = "import subprocess\ndef go(c):\n    return subprocess.run(c, shell=True)\n"
    vuln2.write_text(original)
    calls = {"n": 0}
    alarms: list[str] = []

    def flaky_live_stability(path: Path) -> bool:
        calls["n"] += 1
        # Passes in staging (#1), fails on live post-apply check (#2) -> MUST ROLL BACK!
        return calls["n"] == 1

    with closing(ledger.open_db()) as db:
        rep3 = ap.auto_patch_workspace(
            db, tmp_path, now=110, mode=ap.RolloutMode.AUTO_APPLY_VERIFIED,
            stability_check=flaky_live_stability, alarm=alarms.append,
        )
        assert rep3.patched_count == 0 and rep3.rejected_count == 1
        assert rep3.outcomes[0].status == "ROLLED_BACK"
        assert vuln2.read_text() == original
        assert any(a.startswith("PATCH_ROLLBACK:") for a in alarms)


def test_autopatch_default_gates_high_impact_auth_policy_schema(tmp_path: Path) -> None:
    synth_key = "sk-" + "live-" + "GATEDTEST9876543210abcdef"
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "import os\n"
        "import sqlite3\n"
        "import jwt\n"
        "import requests\n\n"
        f'{"API"}_KEY = "{synth_key}"\n'
        "allow_credentials = True\n"
        'allow_origins = ["*"]\n\n'
        "def find_note(db: sqlite3.Connection, note_id: str):\n"
        "    return db.execute(f\"SELECT body FROM notes WHERE id='{note_id}'\").fetchall()\n\n"
        "def render_title(title: str) -> str:\n"
        '    return f"<h1>{title}</h1>"\n\n'
        "def fetch_partner(url: str):\n"
        "    return requests.get(url, verify=False)\n\n"
        "def read_upload(base_dir: str, filename: str) -> str:\n"
        "    return open(os.path.join(base_dir, filename)).read()\n\n"
        "def check_jwt(tok: str):\n"
        '    return jwt.decode(tok, "k", algorithms=["none"])\n\n'
        "def get_note(note_id: str, current_user: str, db):\n"
        "    rec = db.get(note_id)\n"
        "    return rec\n"
    )
    schema_sql = tmp_path / "schema.sql"
    schema_sql.write_text(
        "CREATE TABLE notes (id text primary key, owner_id text, body text);\n"
        "CREATE POLICY bad_all ON notes FOR SELECT USING (true);\n"
    )

    with closing(ledger.open_db()) as db:
        rep1 = ap.auto_patch_workspace(db, tmp_path, now=100)
        by_rule1 = {o.rule_id: o for o in rep1.outcomes}
        # Low/code-level fixes apply immediately even with gate_high_impact=True (default).
        for auto_rule in (
            "hardcoded_secret",
            "sqli_raw_query",
            "xss_unescaped_html",
            "tls_verify_disabled",
            "path_traversal_unvalidated",
        ):
            assert by_rule1[auto_rule].status == "APPLIED"

        # High-impact auth/policy/schema fixes stay AWAITING_APPROVAL!
        high_rules = (
            "cors_wildcard_credentials",
            "weak_jwt_verify",
            "broken_auth_idor",
            "missing_db_rls",
            "open_rls_policy_true",
        )
        assert rep1.awaiting_approval_count == len(high_rules)
        for hr in high_rules:
            assert by_rule1[hr].status == "AWAITING_APPROVAL"
            req_id = by_rule1[hr].approval_req_id
            assert req_id is not None
            # Model/self cannot approve high-impact patches.
            with pytest.raises(PermissionError):
                approvals.decide(db, req_id, "model.llm", "APPROVE", 101, APPROVERS | {"model.llm"}, lambda _: None)
            with pytest.raises(PermissionError):
                approvals.decide(db, req_id, "autopatch.worker", "APPROVE", 101, APPROVERS | {"autopatch.worker"}, lambda _: None)

        # Unapproved re-run keeps them held.
        rep_still_held = ap.auto_patch_workspace(db, tmp_path, now=102)
        assert rep_still_held.awaiting_approval_count == len(high_rules)
        assert rep_still_held.patched_count == 0

        # Distinct human operator approves all 5 -> next run applies cleanly!
        for hr in high_rules:
            req_id = by_rule1[hr].approval_req_id
            assert req_id is not None
            approvals.decide(db, req_id, OWNER, "APPROVE", 105, APPROVERS, lambda _: None)

        rep2 = ap.auto_patch_workspace(db, tmp_path, now=106)
        assert rep2.patched_count == len(high_rules)
        assert rep2.awaiting_approval_count == 0
        assert rep2.rejected_count == 0
        assert scanner.scan_workspace(tmp_path).findings == ()


def test_autopatch_builtin_probes_without_custom_probes(tmp_path: Path) -> None:
    synth_key = "sk-" + "live-" + "BUILTINPROBE9876543210abcd"
    (tmp_path / "service.py").write_text(
        "import os\n"
        "import sqlite3\n"
        "import subprocess\n"
        "import yaml\n"
        "import jwt\n"
        "import requests\n\n"
        f'SERVICE_KEY = "{synth_key}"\n\n'
        "def q(db: sqlite3.Connection, uid: str):\n"
        "    return db.execute(f\"SELECT body FROM notes WHERE id='{uid}'\").fetchall()\n\n"
        "def parse_yaml(raw: str):\n"
        "    return yaml.load(raw)\n\n"
        "def parse_expr(expr: str):\n"
        "    return eval(expr)\n\n"
        "def render_name(name: str) -> str:\n"
        '    return f"<span>{name}</span>"\n\n'
        "def verify_tok(tok: str):\n"
        '    return jwt.decode(tok, "k", algorithms=["none"])\n\n'
        "def fetch_url(url: str):\n"
        "    return requests.get(url)\n\n"
        "def run_cmd(cmd: str):\n"
        "    return subprocess.run(cmd, shell=True)\n\n"
        "def get_record(record_id: str, current_user: str, db):\n"
        "    rec = db.get(record_id)\n"
        "    return rec\n\n"
        "def read_upload(base_dir: str, filename: str) -> str:\n"
        "    return open(os.path.join(base_dir, filename)).read()\n\n"
        "def fetch_tls(url: str):\n"
        "    return requests.get(url, verify=False)\n"
    )
    (tmp_path / "schema.sql").write_text(
        "CREATE TABLE docs (id uuid primary key, owner_id uuid, body text);\n"
        "CREATE POLICY all_docs ON docs FOR SELECT USING (true);\n"
    )

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(
            db, tmp_path, now=200, probes=None, gate_high_impact=False
        )

    assert rep.rejected_count == 0
    assert rep.patched_count >= 12
    assert all(o.status == "APPLIED" and o.receipts and o.receipts.all_passed for o in rep.outcomes)
    assert scanner.scan_workspace(tmp_path).findings == ()


def test_persistent_backup_and_path_safe_rollback(tmp_path: Path) -> None:
    app_file = tmp_path / "svc.py"
    orig_app = (
        "import yaml\n"
        "import requests\n"
        "def load_cfg(raw):\n"
        "    return yaml.load(raw)\n"
        "def ping():\n"
        '    return requests.get("https://partner.example.com/ping", verify=False)\n'
    )
    app_file.write_text(orig_app, encoding="utf-8")

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, tmp_path, now=300)

    assert rep.patched_count == 2
    assert rep.backup_manifest_path is not None
    manifest_path = Path(rep.backup_manifest_path)
    assert manifest_path.is_file()
    assert ".karak_backups" in manifest_path.parts
    assert scanner.scan_workspace(tmp_path).findings == ()
    assert app_file.read_text(encoding="utf-8") != orig_app

    # Tamper / traversal checks on rollback_patch_run:
    bad_dir = tmp_path / "tamper"
    bad_dir.mkdir()

    # 1. Symlink manifest rejected.
    sym_manifest = bad_dir / "sym_manifest.json"
    sym_manifest.symlink_to(manifest_path)
    with pytest.raises(ValueError, match="symlink_manifest_rejected"):
        ap.rollback_patch_run(sym_manifest)

    # 2. Traversal in manifest entry rejected.
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    trav_manifest = bad_dir / "trav_manifest.json"
    trav_data = json.loads(json.dumps(manifest_data))
    trav_data["entries"][0]["file"] = "../outside.py"
    trav_manifest.write_text(json.dumps(trav_data), encoding="utf-8")
    with pytest.raises(ValueError, match="path_traversal_rejected"):
        ap.rollback_patch_run(trav_manifest)

    # 3. SHA-256 tamper in backup file rejected.
    bak_file = manifest_path.parent / manifest_data["entries"][0]["backup_rel"]
    saved_bak_bytes = bak_file.read_bytes()
    bak_file.write_bytes(saved_bak_bytes + b"# tampered\n")
    with pytest.raises(ValueError, match="backup_sha256_mismatch"):
        ap.rollback_patch_run(manifest_path)
    bak_file.write_bytes(saved_bak_bytes)

    # 4. Symlink target rejected.
    outside_target = tmp_path.parent / "outside_target.py"
    outside_target.write_text("do not touch", encoding="utf-8")
    patched_text = app_file.read_text(encoding="utf-8")
    app_file.unlink()
    app_file.symlink_to(outside_target)
    with pytest.raises(ValueError, match="symlink_rejected"):
        ap.rollback_patch_run(manifest_path)
    app_file.unlink()
    app_file.write_text(patched_text, encoding="utf-8")

    # 5. Valid rollback restores exact pre-run bytes!
    restored = ap.rollback_patch_run(manifest_path)
    assert restored == ["svc.py"]
    assert app_file.read_text(encoding="utf-8") == orig_app


def test_autopatch_js_cors_wildcard_and_yaml_explicit_loader(tmp_path: Path) -> None:
    js_file = tmp_path / "cors_cfg.ts"
    js_file.write_text(
        'const corsPolicy = { origin: "*", credentials: true };\n',
        encoding="utf-8",
    )
    py_file = tmp_path / "loader_explicit.py"
    py_file.write_text(
        "import yaml\n"
        "def load_cfg(raw):\n"
        "    return yaml.load(raw, Loader=yaml.Loader)\n",
        encoding="utf-8",
    )

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, tmp_path, now=400, gate_high_impact=False)

    assert rep.rejected_count == 0
    assert rep.patched_count == 2
    assert 'origin: ["https://app.example.com"]' in js_file.read_text(encoding="utf-8")
    assert "yaml.safe_load(raw)" in py_file.read_text(encoding="utf-8")
    assert "Loader=" not in py_file.read_text(encoding="utf-8")
    assert scanner.scan_workspace(tmp_path).findings == ()


def test_autopatch_sanctuary_multifinding_multiline_traversal_nondict_idor_and_bak_rollback(tmp_path: Path) -> None:
    # 1. backup_dir inside private/ is rejected before creating directories.
    priv_dir = tmp_path / "private"
    priv_dir.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text(
        "import os\n\n"
        "def q1(conn, x):\n"
        '    return conn.execute("SELECT * FROM t WHERE id=" + x).fetchall()\n\n'
        "def q2(conn, note_id):\n"
        '    return conn.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n\n'
        "def read_upload(base_dir, filename):\n"
        "    p = os.path.join(base_dir, filename)\n"
        "    return open(p, 'r', encoding='utf-8').read()\n\n"
        "def get_record(db, current_user, record_id):\n"
        "    rec = db.get(record_id)\n"
        "    return rec\n",
        encoding="utf-8",
    )

    with closing(ledger.open_db()) as db:
        with pytest.raises(PermissionError, match="private_path_forbidden"):
            ap.auto_patch_workspace(db, ws, now=500, backup_dir=priv_dir / "bak")
        assert not (priv_dir / "bak").exists()

        # 2 & 3 & 4: multi-finding same-rule, multi-line path traversal, and non-dict IDOR!
        rep = ap.auto_patch_workspace(db, ws, now=501, gate_high_impact=False)

    statuses = [(o.rule_id, o.status) for o in rep.outcomes]
    assert ("sqli_raw_query", "UNPATCHABLE") in statuses
    assert ("sqli_raw_query", "APPLIED") in statuses
    assert ("path_traversal_unvalidated", "APPLIED") in statuses
    assert ("broken_auth_idor", "APPLIED") in statuses

    # Verify non-dict IDOR object (sqlite3.Row + attribute object) is blocked for non-owner and allowed for owner.
    mod = _load_module(ws / "app.py", "patched_nondict_idor")
    row_db = sqlite3.connect(":memory:")
    row_db.row_factory = sqlite3.Row
    row_db.execute("CREATE TABLE r(id TEXT, owner_id TEXT)")
    row_db.execute("INSERT INTO r VALUES('1', 'alice')")
    row = row_db.execute("SELECT id, owner_id FROM r WHERE id='1'").fetchone()

    class _RowStore:
        def get(self, _rid: str):
            return row

    assert mod.get_record(_RowStore(), "alice", "1")["owner_id"] == "alice"
    with pytest.raises(PermissionError):
        mod.get_record(_RowStore(), "bob", "1")

    # 5. Rollback rejects manifest entries targeting .karak_backups/.
    assert rep.backup_manifest_path is not None
    mpath = Path(rep.backup_manifest_path)
    mdata = json.loads(mpath.read_text(encoding="utf-8"))
    bad_m = tmp_path / "bad_bak_target.json"
    mdata["entries"][0]["file"] = ".karak_backups/r1/evil.py"
    bad_m.write_text(json.dumps(mdata), encoding="utf-8")
    with pytest.raises(ValueError, match="protected_backup_target_rejected"):
        ap.rollback_patch_run(bad_m)


def test_builtin_probe_subprocess_isolation_and_env_sanitization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text(
        "import os\n"
        "import sys\n\n"
        "def render_title(title: str) -> str:\n"
        "    if 'KARAK_PARENT_HOST_SECRET' in os.environ:\n"
        "        return 'LEAKED_HOST_SECRET'\n"
        "    if os.environ.get('JWT_SECRET') == 'real-parent-jwt-secret':\n"
        "        return 'LEAKED_JWT_SECRET'\n"
        "    if os.environ.get('KARAK_STAGING') != '1' or not sys.dont_write_bytecode:\n"
        "        return 'NOT_ISOLATED'\n"
        '    return f"<h1>{title}</h1>"\n\n'
        "def read_upload(base_dir: str, filename: str) -> str:\n"
        "    return open(os.path.join(base_dir, filename)).read()\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("KARAK_PARENT_HOST_SECRET", "top-secret-parent-value")
    monkeypatch.setenv("JWT_SECRET", "real-parent-jwt-secret")
    monkeypatch.setenv("SECRET_KEY", "real-parent-secret-key")
    orig_cwd = os.getcwd()
    orig_env_snapshot = dict(os.environ)

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, ws, now=600, gate_high_impact=False)

    assert os.getcwd() == orig_cwd
    assert dict(os.environ) == orig_env_snapshot
    assert rep.rejected_count == 0
    assert rep.patched_count == 2
    assert all(o.status == "APPLIED" and o.receipts and o.receipts.all_passed for o in rep.outcomes)


def test_sqli_mixed_quoted_and_unquoted_fstring_preserves_param_order(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes.py").write_text(
        "import sqlite3\n\n"
        "def find_note(db: sqlite3.Connection, org_id: str, note_id: str):\n"
        "    return db.execute(f\"SELECT * FROM notes WHERE org={org_id} AND id='{note_id}'\").fetchall()\n",
        encoding="utf-8",
    )

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, ws, now=610, gate_high_impact=False)

    assert rep.rejected_count == 0
    assert rep.patched_count == 1
    patched_src = (ws / "notes.py").read_text(encoding="utf-8")
    assert "(org_id, note_id)" in patched_src

    mod = _load_module(ws / "notes.py", "patched_mixed_sqli")
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE notes(org TEXT, id TEXT, body TEXT)")
    conn.execute("INSERT INTO notes VALUES('10', '1', 'org10-note1')")
    conn.execute("INSERT INTO notes VALUES('20', '1', 'org20-note1')")
    assert mod.find_note(conn, "10", "1") == [("10", "1", "org10-note1")]
    assert mod.find_note(conn, "10", "1' OR '1'='1") == []


def test_path_traversal_fstring_base_dir_branch_patches_and_verifies(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "files.py").write_text(
        "def read_direct(base_dir: str, filename: str) -> str:\n"
        '    return open(f"{base_dir}/{filename}", encoding="utf-8").read()\n\n'
        "def read_via_var(base_dir: str, filename: str) -> str:\n"
        '    target = f"{base_dir}/{filename}"\n'
        '    return open(target, encoding="utf-8").read()\n',
        encoding="utf-8",
    )

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, ws, now=620, gate_high_impact=False)

    assert rep.rejected_count == 0
    assert rep.patched_count == 2
    assert scanner.scan_workspace(ws).findings == ()

    base = tmp_path / "uploads"
    base.mkdir()
    (base / "ok.txt").write_text("OK_DATA", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
    mod = _load_module(ws / "files.py", "patched_fstring_traversal")
    assert mod.read_direct(str(base), "ok.txt") == "OK_DATA"
    assert mod.read_via_var(str(base), "ok.txt") == "OK_DATA"
    with pytest.raises(PermissionError):
        mod.read_direct(str(base), "../secret.txt")
    with pytest.raises(PermissionError):
        mod.read_via_var(str(base), "../secret.txt")


def test_broken_auth_idor_fails_closed_on_tuple_list_and_nested_returns(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "idor_nested.py").write_text(
        "def get_record(db, current_user: str, record_id: str, cached: bool = False):\n"
        "    def _inner_helper():\n"
        "        return ('inner', 'raw')\n"
        "    _ = _inner_helper()\n"
        "    if cached:\n"
        "        return db.get(record_id)\n"
        "    rec = db.fetch(record_id)\n"
        "    if rec is None:\n"
        "        return None\n"
        "    return rec\n",
        encoding="utf-8",
    )

    with closing(ledger.open_db()) as db:
        rep = ap.auto_patch_workspace(db, ws, now=630, gate_high_impact=False)

    assert rep.rejected_count == 0
    assert rep.patched_count == 1
    assert scanner.scan_workspace(ws).findings == ()

    mod = _load_module(ws / "idor_nested.py", "patched_idor_nested")

    class _Store:
        def __init__(self, cached_val, fetch_val):
            self._cached = cached_val
            self._fetch = fetch_val

        def get(self, _rid: str):
            return self._cached

        def fetch(self, _rid: str):
            return self._fetch

    # Legitimate owner dict passes on both nested if-branch and main return.
    owner_dict = {"id": "1", "owner_id": "alice", "body": "SECRET_ALICE"}
    assert mod.get_record(_Store(owner_dict, owner_dict), "alice", "1", cached=True) == owner_dict
    assert mod.get_record(_Store(owner_dict, owner_dict), "alice", "1", cached=False) == owner_dict
    assert mod.get_record(_Store(None, None), "bob", "1", cached=False) is None

    # Mismatched owner fails closed on nested if-branch as well as main return.
    with pytest.raises(PermissionError, match="owner mismatch"):
        mod.get_record(_Store(owner_dict, owner_dict), "bob", "1", cached=True)
    with pytest.raises(PermissionError, match="owner mismatch"):
        mod.get_record(_Store(owner_dict, owner_dict), "bob", "1", cached=False)

    # Tuple / list / dict-without-owner_id DB returns fail closed instead of bypassing IDOR guard.
    with pytest.raises(PermissionError, match="idor_ownership_unverifiable"):
        mod.get_record(_Store(("1", "alice", "SECRET"), None), "bob", "1", cached=True)
    with pytest.raises(PermissionError, match="idor_ownership_unverifiable"):
        mod.get_record(_Store(None, ("1", "alice", "SECRET")), "bob", "1", cached=False)
    with pytest.raises(PermissionError, match="idor_ownership_unverifiable"):
        mod.get_record(_Store(None, ["1", "alice", "SECRET"]), "bob", "1", cached=False)
    with pytest.raises(PermissionError, match="idor_ownership_unverifiable"):
        mod.get_record(_Store(None, [("1", "alice", "SECRET")]), "bob", "1", cached=False)
    with pytest.raises(PermissionError, match="idor_ownership_unverifiable"):
        mod.get_record(_Store(None, {"id": "1", "body": "SECRET"}), "bob", "1", cached=False)


def test_autopatch_approval_generation_bumps_after_deny_expiry_and_rollback(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    vuln = ws / "auth.py"
    vuln.write_text('import jwt\ndef check(tok):\n    return jwt.decode(tok, "k", algorithms=["none"])\n', encoding="utf-8")

    with closing(ledger.open_db()) as db:
        # 1. Initial run creates gen=0 PENDING approval request.
        rep1 = ap.auto_patch_workspace(db, ws, now=100, mode=ap.RolloutMode.APPROVAL_GATED)
        req0 = rep1.outcomes[0].approval_req_id
        assert req0 is not None

        # 2. Deny gen=0 -> next run bumps to gen=1 instead of wedging!
        approvals.decide(db, req0, OWNER, "DENY", 105, APPROVERS, lambda _: None)
        rep2 = ap.auto_patch_workspace(db, ws, now=110, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep2.awaiting_approval_count == 1
        req1 = rep2.outcomes[0].approval_req_id
        assert req1 is not None and req1 != req0

        # 3. Let gen=1 expire (expires at 110 + 600 = 710) -> run at 800 bumps to gen=2!
        rep3 = ap.auto_patch_workspace(db, ws, now=800, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep3.awaiting_approval_count == 1
        req2 = rep3.outcomes[0].approval_req_id
        assert req2 is not None and req2 not in {req0, req1}

        # 4. Approve gen=2 and apply -> then roll back -> next run bumps to gen=3!
        approvals.decide(db, req2, OWNER, "APPROVE", 805, APPROVERS, lambda _: None)
        rep4 = ap.auto_patch_workspace(db, ws, now=810, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep4.patched_count == 1
        assert rep4.backup_manifest_path is not None
        ap.rollback_patch_run(Path(rep4.backup_manifest_path))

        rep5 = ap.auto_patch_workspace(db, ws, now=820, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep5.awaiting_approval_count == 1
        req3 = rep5.outcomes[0].approval_req_id
        assert req3 is not None and req3 not in {req0, req1, req2}
        approvals.decide(db, req3, OWNER, "APPROVE", 825, APPROVERS, lambda _: None)
        rep6 = ap.auto_patch_workspace(db, ws, now=830, mode=ap.RolloutMode.APPROVAL_GATED)
        assert rep6.patched_count == 1
        assert 'algorithms=["HS256"]' in vuln.read_text(encoding="utf-8")
