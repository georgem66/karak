"""Deterministic SARIF 2.1.0 exporter for Karak security audits.

Compatible with GitHub Code Scanning, GitLab Security Dashboard, and IDE SARIF viewers.
All text fields are redacted against secret/PII/private-path leaks before serialization.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from karak import rag_guard, scanner, surface

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
KARAK_TOOL_NAME = "Karak"
KARAK_TOOL_VERSION = "5.0.0"
KARAK_INFO_URI = "https://github.com/georgem66/karak"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _clean_text(value: str) -> str:
    return rag_guard.sanitize_for_model_context(value or "")


def _normalize_uri(file_path: str) -> str:
    cleaned = file_path.replace("\\", "/").lstrip("/")
    if surface.is_private_path(cleaned):
        return "[REDACTED_PATH]"
    return cleaned or "unknown"


def scan_report_to_sarif(
    report: scanner.ScanReport,
    *,
    extra_findings: tuple[scanner.VerifiedFinding, ...] = (),
    tool_version: str = KARAK_TOOL_VERSION,
) -> dict[str, Any]:
    """Convert a Karak ScanReport (and optional extra findings) to SARIF 2.1.0 JSON."""
    all_findings = tuple(report.findings) + tuple(extra_findings)
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in all_findings:
        sev = finding.severity.lower()
        level = _SEVERITY_TO_LEVEL.get(sev, "warning")
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {
                    "text": _clean_text(f"{finding.rule_id} ({finding.cwe})")
                },
                "fullDescription": {
                    "text": _clean_text(finding.deterministic_fix)
                },
                "help": {
                    "text": _clean_text(
                        f"Deterministic fix: {finding.deterministic_fix}"
                    )
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", finding.cwe, f"severity:{sev}"],
                    "precision": "high",
                    "security-severity": f"{max(0.0, min(10.0, float(finding.cvss_score))):.1f}",
                },
            }

        uri = _normalize_uri(finding.file)
        line_no = max(1, int(finding.line))
        msg_text = _clean_text(
            f"[{finding.cwe}] {finding.rule_id} at {uri}:{line_no} — "
            f"Entry: {finding.entry_point}. Impact: {finding.impacted_target}. "
            f"Fix: {finding.deterministic_fix}"
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": line_no,
                                "snippet": {"text": _clean_text(finding.evidence_snippet)},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "karakFindingId": finding.finding_id,
                    "karakEvidenceId": finding.evidence_id,
                },
                "properties": {
                    "cwe": finding.cwe,
                    "severity": sev,
                    "cvss_score": float(finding.cvss_score),
                    "auto_patchable": bool(finding.auto_patchable),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": KARAK_TOOL_NAME,
                        "version": tool_version,
                        "informationUri": KARAK_INFO_URI,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
                "properties": {
                    "source_hash": report.source_hash,
                    "routes_discovered": int(report.routes_count),
                    "omitted_files": int(report.omitted_files),
                    "uncertain_findings": len(report.uncertain),
                    "rejected_findings": len(report.rejected),
                },
            }
        ],
    }


def write_sarif_report(sarif_doc: dict[str, Any], out_path: Path | str) -> Path:
    """Atomically write a SARIF 2.1.0 document, rejecting symlinks and private paths."""
    if surface.is_private_path(out_path):
        raise PermissionError("private_path_forbidden")
    raw = Path(out_path)
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    for ancestor in raw.parents:
        if ancestor.is_symlink():
            # Allow standard macOS system symlinks (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc)
            if str(ancestor) not in {"/var", "/tmp", "/etc"}:
                raise PermissionError("symlink_parent_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    if dest.exists() and dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(sarif_doc, sort_keys=True, indent=2) + "\n").encode("utf-8")
    tmp = dest.parent / f".karak_sarif_{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(str(tmp), flags, 0o644)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short_write")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp, dest)
    return dest
