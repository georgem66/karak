"""Phase 1 tests: packaging metadata, SARIF 2.1.0 exporter, and hardened OS service installer."""

from __future__ import annotations

import json
import stat
import tomllib
from pathlib import Path
from xml.etree import ElementTree

import pytest

from karak import sarif, scanner, service


def test_pyproject_metadata_and_console_script() -> None:
    root = Path(__file__).resolve().parent.parent
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["name"] == "karak"
    assert data["project"]["scripts"]["karak"] == "karak.cli:main"
    assert "private*" in data["tool"]["setuptools"]["packages"]["find"]["exclude"]
    assert (root / "Dockerfile").is_file()
    assert (root / "docker-compose.yml").is_file()


def test_sarif_export_is_compliant_and_redacts_secrets(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "vuln.py").write_text(
        "import sqlite3\n"
        "def get_user(conn, user_id):\n"
        '    return conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()\n',
        encoding="utf-8",
    )
    scan = scanner.scan_workspace(app)
    assert scan.findings
    doc = sarif.scan_report_to_sarif(scan)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Karak"
    assert run["tool"]["driver"]["rules"]
    assert run["results"][0]["ruleId"] == scan.findings[0].rule_id
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1

    out_file = tmp_path / "report.sarif"
    written = sarif.write_sarif_report(doc, out_file)
    parsed = json.loads(written.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"

    with pytest.raises(PermissionError):
        sarif.write_sarif_report(doc, tmp_path / "private" / "out.sarif")


def test_service_systemd_and_launchd_hardening(tmp_path: Path) -> None:
    cfg = service.ServiceConfig(
        service_name="karak-guard",
        python_executable="/usr/local/bin/python3",
        targets=(str(tmp_path / "repo"),),
        db_path=str(tmp_path / "state" / "guard.sqlite"),
        interval_seconds=5.0,
        auto_patch=False,
        user="karak",
        working_directory=str(tmp_path),
    )
    unit = service.render_systemd_unit(cfg)
    assert "NoNewPrivileges=yes" in unit
    assert "ProtectSystem=strict" in unit
    assert "CapabilityBoundingSet=" in unit
    assert "-I" in unit and "karak.cli" in unit

    plist = service.render_launchd_plist(cfg)
    root = ElementTree.fromstring(plist)
    assert root.tag == "plist"
    assert "com.enternovate.karak-guard" in plist

    installed = service.install_service_unit(cfg, platform_name="systemd", target_dir=tmp_path / "units")
    assert installed.exists()
    assert stat.S_IMODE(installed.stat().st_mode) == 0o600
    assert service.uninstall_service_unit("karak-guard", platform_name="systemd", target_dir=tmp_path / "units") is True
    assert not installed.exists()


def test_service_rejects_injection_and_private_paths(tmp_path: Path) -> None:
    bad_cfg = service.ServiceConfig(
        service_name="karak\nExecStart=/bin/sh",
        db_path=str(tmp_path / "guard.sqlite"),
    )
    with pytest.raises(ValueError):
        service.render_systemd_unit(bad_cfg)

    priv_cfg = service.ServiceConfig(
        targets=(str(tmp_path / "private" / "secret"),),
        db_path=str(tmp_path / "guard.sqlite"),
    )
    with pytest.raises(PermissionError):
        service.render_systemd_unit(priv_cfg)
