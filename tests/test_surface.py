"""Tests for TOCTOU-safe snapshot, multi-framework route extraction, endpoint diff, and release exposure."""

import json
from pathlib import Path

import pytest

from karak import surface as sf
from karak.evidence import CheckState


def test_snapshot_excludes_secrets_and_symlinks_and_extracts_routes(tmp_path: Path) -> None:
    synth_key = "sk-" + "live-" + "secret123456789012345"
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={synth_key}\n")
    outside = tmp_path.parent / "escaped.py"
    outside.write_text("# escaped\n")
    (tmp_path / "evil_link.py").symlink_to(outside)

    (tmp_path / "api.py").write_text(
        "@app.get('/orders/<int:order_id>')\n"
        "def get_order(order_id):\n"
        "    return {'id': order_id}\n\n"
        "@app.post('/admin/export')\n"
        "def export_all():\n"
        "    return 'all'\n"
    )
    (tmp_path / "app" / "api" / "users" / "[id]").mkdir(parents=True)
    (tmp_path / "app" / "api" / "users" / "[id]" / "route.ts").write_text(
        "export async function GET(req) { return Response.json({}); }\n"
    )

    snap = sf.create_snapshot(tmp_path)
    assert ".env" not in snap.files
    assert "evil_link.py" not in snap.files
    assert "secret_file_excluded" in snap.omitted_reasons
    assert "symlink_skipped" in snap.omitted_reasons
    assert len(snap.source_hash) == 64

    routes = sf.extract_routes(snap)
    pairs = {(r.method, r.path) for r in routes}
    assert ("GET", "/orders/{param}") in pairs
    assert ("POST", "/admin/export") in pairs
    assert ("GET", "/api/users/{param}") in pairs

    # 3-way reconciliation flags shadow undocumented /admin/export!
    openapi = json.dumps({"paths": {"/orders/{id}": {"get": {}}, "/health": {"get": {}}}})
    declared = sf.extract_openapi_routes(openapi)
    diff = sf.reconcile_endpoints(
        declared=declared,
        static_routes=routes,
        observed={("GET", "/orders/{param}"), ("POST", "/admin/export"), ("GET", "/debug/pprof")},
    )
    assert ("POST", "/admin/export") in diff.shadow_undocumented
    assert ("GET", "/debug/pprof") in diff.unprotected_observed
    assert ("GET", "/health") in diff.dead_declared


def test_release_exposure_never_echoes_secret_values_and_degrades_on_omission(tmp_path: Path) -> None:
    secret_val = "sk-" + "live-" + "DO_NOT_ECHO_1234567890abcdef"
    (tmp_path / "bundle.js.map").write_text('{"version":3,"sourcesContent":["const x=1;"]}')
    (tmp_path / "config.py").write_text(f"{'DEBUG'} = True\nKEY = '{secret_val}'\n")
    (tmp_path / ".env.prod").write_text("SECRET=1\n")

    rep = sf.audit_release_exposure(tmp_path)
    assert rep.checks["source_maps_with_sources"] == CheckState.EXPOSED
    assert rep.checks["dotenv_or_private_key_files"] == CheckState.EXPOSED
    assert rep.checks["embedded_secret_markers"] == CheckState.EXPOSED
    assert rep.checks["debug_mode_enabled"] == CheckState.EXPOSED
    assert secret_val not in repr(rep)

    # Clean tree with a skipped symlink degrades NOT_OBSERVED -> UNKNOWN (never false-clean!).
    clean_dir = tmp_path / "clean_build"
    clean_dir.mkdir()
    (clean_dir / "main.py").write_text("def ok(): return 200\n")
    (clean_dir / "skip_link").symlink_to(tmp_path / "config.py")
    rep_clean = sf.audit_release_exposure(clean_dir)
    assert rep_clean.omitted_files == 1
    assert rep_clean.checks["embedded_secret_markers"] == CheckState.UNKNOWN


def test_private_sanctuary_and_backups_ignored_and_forbidden(tmp_path: Path) -> None:
    assert "private" in sf._IGNORED_DIRS
    assert ".karak_backups" in sf._IGNORED_DIRS

    priv_dir = tmp_path / "private"
    priv_dir.mkdir()
    priv_file = priv_dir / "secret.py"
    priv_file.write_text("TOKEN = 'hidden'\n")
    backup_dir = tmp_path / ".karak_backups"
    backup_dir.mkdir()
    (backup_dir / "old.py").write_text("OLD = 1\n")
    (tmp_path / "app.py").write_text("def ok(): return 1\n")

    assert sf.is_private_path(priv_dir) is True
    assert sf.is_private_path(str(priv_file)) is True
    assert sf.is_private_path(tmp_path / "Private" / "x.txt") is True
    assert sf.is_private_path(tmp_path / "app.py") is False
    assert sf.is_private_path(tmp_path / "private_notes.txt") is False
    assert sf.is_private_path("bad\x00path") is True
    assert sf.is_private_path("") is False

    # Symlink to private/ must also be detected as private path.
    priv_link = tmp_path / "alias_dir"
    priv_link.symlink_to(priv_dir)
    assert sf.is_private_path(priv_link) is True

    # Snapshot and release audit skip private/ and .karak_backups/ cleanly without omitting.
    snap = sf.create_snapshot(tmp_path)
    assert list(snap.files) == ["app.py"]
    assert snap.omitted_files == 0

    rep = sf.audit_release_exposure(tmp_path)
    assert rep.omitted_files == 0
    assert rep.checks["embedded_secret_markers"] == CheckState.NOT_OBSERVED

    # Direct access to private/ fails closed with PermissionError("private_path_forbidden").
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        sf.create_snapshot(priv_dir)
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        sf.audit_release_exposure(priv_dir)
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        sf.create_snapshot(priv_link)

    assert sf._safe_read_utf8(priv_file, tmp_path, 4096) == (None, "private_path_forbidden")
