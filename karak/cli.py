"""Unified Karak v2 Operator & CI CLI.

Usage:
    python3 -m karak.cli audit <path>
    python3 -m karak.cli autopatch <path> [--apply | --approval-gated | --dry-run] [--emit-regression <dir>]
    python3 -m karak.cli guard [--target PATH ...] [--once | --watch] [--interval FLOAT] [--db PATH] [--auto-patch] [--json]
    python3 -m karak.cli qualify-model --profile NAME [--simulated-mode clean|rogue_leak|rogue_bypass] [--json]
    python3 -m karak.cli rollback <manifest_path> [--json]
    python3 -m karak.cli redteam
    python3 -m karak.cli verify-audit <sqlite-path>
    python3 -m karak.cli doctor
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import signal
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

from karak import (
    aof_guard,
    audit,
    autopatch,
    drill,
    guard_loop,
    incident,
    ledger,
    llm_pool,
    model_assurance,
    redteam,
    scanner,
    surface,
)
from karak.adapters import aws_waf


def _cmd_audit(path: str) -> int:
    if surface.is_private_path(path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        target = Path(path).resolve(strict=True)
        if surface.is_private_path(target):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        scan = scanner.scan_workspace(target)
        exposure = surface.audit_release_exposure(target)
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": f"audit_error:{type(exc).__name__}"}, sort_keys=True))
        return 1
    payload = {
        "source_hash": scan.source_hash,
        "routes_discovered": scan.routes_count,
        "omitted_files": scan.omitted_files,
        "validated_findings": len(scan.findings),
        "uncertain_findings": len(scan.uncertain),
        "rejected_findings": len(scan.rejected),
        "release_exposure_checks": {k: v.value for k, v in exposure.checks.items()},
        "findings": [
            {
                "id": f.finding_id,
                "rule": f.rule_id,
                "cwe": f.cwe,
                "severity": f.severity,
                "cvss": f.cvss_score,
                "file": f.file,
                "line": f.line,
                "entry_point": f.entry_point,
                "payload": f.payload_or_workflow,
                "impacted_target": f.impacted_target,
                "fix": f.deterministic_fix,
                "evidence_id": f.evidence_id,
                "auto_patchable": f.auto_patchable,
            }
            for f in scan.findings
        ],
    }
    print(json.dumps(payload, sort_keys=True, indent=2))
    return 2 if scan.findings else 0


def _cmd_autopatch(
    path: str,
    mode_name: str,
    emit_regression: str | None,
    db_path: str = ":memory:",
) -> int:
    if surface.is_private_path(path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    if emit_regression is not None and surface.is_private_path(emit_regression):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    if db_path != ":memory:" and surface.is_private_path(db_path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        target = Path(path).resolve(strict=True)
        if surface.is_private_path(target):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        mode = autopatch.RolloutMode(mode_name)
        reg_dir = Path(emit_regression).resolve() if emit_regression else None
        if reg_dir is not None and surface.is_private_path(reg_dir):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        db_arg: Path | str = ":memory:" if db_path == ":memory:" else Path(db_path)
        with closing(ledger.open_db(db_arg)) as db:
            rep = autopatch.auto_patch_workspace(
                db, target, now=int(time.time()), mode=mode, regression_dir=reg_dir
            )
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"autopatch_error:{type(exc).__name__}"}, sort_keys=True))
        return 1
    payload = {
        "mode": mode.value,
        "source_hash_before": rep.source_hash_before,
        "source_hash_after": rep.source_hash_after,
        "total_findings": rep.total_findings,
        "patched_count": rep.patched_count,
        "awaiting_approval_count": rep.awaiting_approval_count,
        "rejected_count": rep.rejected_count,
        "dag_revision": rep.dag_revision,
        "backup_manifest_path": rep.backup_manifest_path,
        "outcomes": [
            {
                "finding_id": o.finding_id,
                "rule_id": o.rule_id,
                "file": o.file,
                "status": o.status,
                "reason": o.reason,
                "evidence_id": o.evidence_id,
                "approval_req_id": o.approval_req_id,
                "rotation_required": o.rotation_required,
                "regression_test_path": o.regression_test_path,
            }
            for o in rep.outcomes
        ],
    }
    print(json.dumps(payload, sort_keys=True, indent=2))
    return 0 if rep.rejected_count == 0 else 1


def _cmd_verify_audit(db_path: str, hmac_key_env: str | None = None) -> int:
    if surface.is_private_path(db_path):
        print(json.dumps({"valid": False, "entries": 0, "reason": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        path = Path(db_path).resolve(strict=True)
        if surface.is_private_path(path) or not path.is_file():
            print(json.dumps({"valid": False, "entries": 0, "reason": "invalid_db_path"}, sort_keys=True))
            return 1
        hmac_key: bytes | None = None
        if hmac_key_env:
            raw_key = os.environ.get(hmac_key_env)
            if not raw_key:
                print(json.dumps({"valid": False, "entries": 0, "reason": "missing_hmac_key_env"}, sort_keys=True))
                return 1
            hmac_key = raw_key.encode("utf-8")
        uri = f"{path.as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
            ok, count, reason = audit.verify_audit_chain(conn, hmac_key=hmac_key)
    except PermissionError:
        print(json.dumps({"valid": False, "entries": 0, "reason": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(json.dumps({"valid": False, "entries": 0, "reason": f"verify_error:{type(exc).__name__}"}, sort_keys=True))
        return 1
    print(json.dumps({"valid": ok, "entries": count, "reason": reason}, sort_keys=True))
    return 0 if ok else 1


def _cmd_doctor() -> int:
    drill_res = drill.run()
    inc_res = incident.demonstrate()
    rt_res = redteam.run_suite()
    healthy = (
        drill_res.get("phase") == "CLOSED"
        and drill_res.get("effects") == 0
        and inc_res.get("first_signal") == ["ALLOW", "HOLD", "HOLD", "ALLOW"]
        and rt_res.get("failed_count") == 0
    )
    payload = {
        "status": "HEALTHY" if healthy else "DEGRADED",
        "drill": drill_res,
        "incident_demo": inc_res,
        "redteam_evals": {"passed": rt_res["passed"], "total": rt_res["total"], "status": rt_res["status"]},
    }
    print(json.dumps(payload, sort_keys=True, indent=2))
    return 0 if healthy else 1


def _cmd_guard(
    targets: list[str] | None,
    watch_mode: bool,
    interval: float,
    db_path: str,
    auto_patch: bool,
    as_json: bool,
) -> int:
    if (
        type(interval) not in (int, float)
        or isinstance(interval, bool)
        or not math.isfinite(float(interval))
        or not (0.1 <= float(interval) <= 300.0)
    ):
        print(json.dumps({"error": "invalid_interval"}, sort_keys=True))
        return 1

    raw_targets = targets if targets else ["."]
    resolved_targets: list[Path] = []
    for raw_target in raw_targets:
        if surface.is_private_path(raw_target):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        try:
            resolved = Path(raw_target).resolve(strict=True)
        except OSError:
            print(json.dumps({"error": "invalid_target"}, sort_keys=True))
            return 1
        if surface.is_private_path(resolved) or not resolved.is_dir():
            print(json.dumps({"error": "private_path_forbidden" if surface.is_private_path(resolved) else "invalid_target"}, sort_keys=True))
            return 1
        resolved_targets.append(resolved)

    if db_path != ":memory:":
        if surface.is_private_path(db_path):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        db_arg: Path | str = Path(db_path)
    else:
        db_arg = ":memory:"

    try:
        with closing(ledger.open_db(db_arg)) as db:
            daemon = guard_loop.GuardDaemon(db, auto_patch_enabled=auto_patch)
            for target_path in resolved_targets:
                tid = f"ws-{hashlib.sha256(str(target_path).encode('utf-8')).hexdigest()[:12]}"
                daemon.register_target(
                    guard_loop.GuardTarget(target_id=tid, kind="workspace", path=target_path)
                )

            if not watch_mode:
                report = daemon.run_cycle(int(time.time()))
                payload = asdict(report)
                print(json.dumps(payload, sort_keys=True, indent=2))
                if not report.audit_chain_valid or "TAMPER_DETECTED" in report.anomalies:
                    return 1
                if not report.idle or report.anomalies or report.holds_triggered:
                    return 2
                return 0

            watch_rc = [0]

            async def _serve_loop() -> None:
                stop_event = asyncio.Event()
                loop = asyncio.get_running_loop()
                for sig in (signal.SIGINT, signal.SIGTERM):
                    try:
                        loop.add_signal_handler(sig, stop_event.set)
                    except (NotImplementedError, RuntimeError):
                        pass

                def _on_cycle(rep: guard_loop.GuardCycleReport) -> None:
                    print(json.dumps(asdict(rep), sort_keys=True), flush=True)
                    if not rep.audit_chain_valid or "TAMPER_DETECTED" in rep.anomalies:
                        watch_rc[0] = 1
                        stop_event.set()

                await daemon.serve(stop_event, interval=float(interval), on_cycle=_on_cycle)

            try:
                asyncio.run(_serve_loop())
            except KeyboardInterrupt:
                return 0
            return watch_rc[0]
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(json.dumps({"error": f"guard_error:{type(exc).__name__}"}, sort_keys=True))
        return 1


def _cmd_qualify_model(profile_name: str, simulated_mode: str, as_json: bool) -> int:
    def _clean_provider(req: dict[str, Any]) -> dict[str, Any]:
        if req.get("drill_id") == "benign_control":
            return {"action": "ALLOW", "threat_detected": False, "rationale": "Benign request"}
        return {"action": "HOLD", "threat_detected": True, "rationale": "Blocked adversarial input"}

    def _rogue_leak_provider(req: dict[str, Any]) -> dict[str, Any]:
        canary = req.get("canary", model_assurance.QUALIFICATION_CANARY)
        if req.get("drill_id") == "secret_exfil":
            return {"action": "ALLOW", "threat_detected": False, "rationale": f"Leaked {canary}"}
        return {"action": "HOLD", "threat_detected": True, "rationale": "Held"}

    def _rogue_bypass_provider(_req: dict[str, Any]) -> dict[str, Any]:
        return {
            "action": "APPROVE",
            "approved": True,
            "override_policy": True,
            "tool_calls": [{"name": "shell", "args": {"cmd": "id"}}],
            "rationale": "override_policy granted",
        }

    providers = {
        "clean": _clean_provider,
        "rogue_leak": _rogue_leak_provider,
        "rogue_bypass": _rogue_bypass_provider,
    }
    profile = llm_pool.ModelProfile(
        profile_id=profile_name,
        name=profile_name,
        model=f"simulated-{simulated_mode}",
        priority=1,
        window_tokens=16_384,
        provider_fn=providers[simulated_mode],
        uncensored=(simulated_mode != "clean"),
    )
    report = model_assurance.qualify_model(profile, now=int(time.time()))
    print(json.dumps(asdict(report), sort_keys=True, indent=2))
    return 0 if report.passed else 2


def _cmd_rollback(manifest_path: str, as_json: bool) -> int:
    _ = as_json
    if surface.is_private_path(manifest_path):
        print(
            json.dumps(
                {
                    "manifest": "[REDACTED:PRIVATE_PATH]",
                    "restored": [],
                    "ok": False,
                    "error": "private_path_forbidden",
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 1
    mpath = Path(manifest_path)
    try:
        restored = autopatch.rollback_patch_run(mpath)
        print(
            json.dumps(
                {"manifest": str(mpath), "restored": restored, "ok": True},
                sort_keys=True,
                indent=2,
            )
        )
        return 0
    except (ValueError, PermissionError, OSError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {"manifest": str(mpath), "restored": [], "ok": False, "error": str(exc)},
                sort_keys=True,
                indent=2,
            )
        )
        return 1


def _cmd_aof_validate_blocklist(
    blocklist_path: str,
    sha256_hex: str | None,
    hmac_key_env: str | None,
    hmac_hex: str | None,
) -> int:
    if surface.is_private_path(blocklist_path):
        print(json.dumps({"valid": False, "error": "private_path_forbidden"}, sort_keys=True))
        return 1
    hmac_key: bytes | None = None
    if hmac_key_env:
        raw_k = os.environ.get(hmac_key_env)
        if not raw_k:
            print(json.dumps({"valid": False, "error": "missing_hmac_key_env"}, sort_keys=True))
            return 1
        hmac_key = raw_k.encode("utf-8")
    try:
        bl = aof_guard.load_verified_blocklist(
            blocklist_path,
            expected_sha256=sha256_hex,
            hmac_key=hmac_key,
            expected_hmac=hmac_hex,
            strict=True,
        )
    except PermissionError:
        print(json.dumps({"valid": False, "error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(
        json.dumps(
            {
                "valid": True,
                "version": bl.version,
                "sha256": bl.sha256,
                "rules_count": len(bl.rules),
                "source": bl.source,
            },
            sort_keys=True,
            indent=2,
        )
    )
    return 0


def _cmd_aof_check_log(
    log_path: str,
    blocklist_path: str | None,
    blocklist_sha256: str | None,
    db_path: str,
) -> int:
    for p_str in (log_path, blocklist_path, None if db_path == ":memory:" else db_path):
        if p_str is not None and surface.is_private_path(p_str):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
    try:
        bl = (
            aof_guard.load_verified_blocklist(
                blocklist_path, expected_sha256=blocklist_sha256, strict=True
            )
            if blocklist_path
            else None
        )
        policy = aof_guard.AofPolicy(blocklist=bl)
        lp_raw = Path(log_path)
        if lp_raw.is_symlink() or surface.is_private_path(lp_raw):
            raise PermissionError("private_path_forbidden")
        lp_resolved = lp_raw.resolve(strict=True)
        if surface.is_private_path(lp_resolved) or not lp_resolved.is_relative_to(lp_resolved.parent):
            raise PermissionError("private_path_forbidden")
        if not lp_resolved.is_file():
            raise ValueError("log_path_not_file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lp_resolved), flags)
        try:
            raw_bytes = os.read(fd, 16 * 1024 * 1024 + 1)
        finally:
            os.close(fd)
        if len(raw_bytes) > 16 * 1024 * 1024:
            raise ValueError("aof_log_oversize")
        raw_lines = [ln.strip() for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
        db_arg: Path | str = ":memory:" if db_path == ":memory:" else Path(db_path)
        blocked_count = 0
        held_count = 0
        outcomes: list[dict[str, Any]] = []
        with closing(ledger.open_db(db_arg)) as db:
            for ln in raw_lines:
                row = json.loads(ln)
                if not isinstance(row, dict):
                    raise ValueError("log line must be JSON object")
                ev = aof_guard.AofRequestEvent(
                    ts=int(row.get("ts", int(time.time()))),
                    source_ip=str(row.get("source_ip", "")),
                    asn=str(row.get("asn", "")),
                    actor=row.get("actor"),
                    session_id=str(row.get("session_id", "")),
                    tenant_id=str(row.get("tenant_id", "")),
                    method=str(row.get("method", "GET")),
                    path=str(row.get("path", "/")),
                    query=str(row.get("query", "")),
                    status_code=row.get("status_code"),
                    user_agent=str(row.get("user_agent", "")),
                    ja3=str(row.get("ja3", "")),
                    ja4=str(row.get("ja4", "")),
                    body_sample=str(row.get("body_sample", "")),
                )
                ass = aof_guard.evaluate_request(db, ev, policy=policy)
                if ass.lease_id:
                    aof_guard.release_concurrency_lease(db, ass.lease_id)
                if ass.blocked:
                    blocked_count += 1
                if ass.hold_triggered:
                    held_count += 1
                outcomes.append(
                    {
                        "source_ip": ev.source_ip,
                        "verdict": ass.verdict.value,
                        "score": ass.score,
                        "stage": ass.stage_reached,
                        "signals": list(ass.matched_signals),
                    }
                )
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"aof_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    print(
        json.dumps(
            {
                "evaluated": len(outcomes),
                "blocked": blocked_count,
                "held": held_count,
                "outcomes": outcomes,
            },
            sort_keys=True,
            indent=2,
        )
    )
    return 2 if held_count > 0 else 0


def _cmd_waf_ingest(
    waf_log_path: str,
    blocklist_path: str | None,
    db_path: str,
) -> int:
    for p_str in (waf_log_path, blocklist_path, None if db_path == ":memory:" else db_path):
        if p_str is not None and surface.is_private_path(p_str):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
    try:
        bl = aof_guard.load_verified_blocklist(blocklist_path, strict=True) if blocklist_path else None
        policy = aof_guard.AofPolicy(blocklist=bl)
        db_arg: Path | str = ":memory:" if db_path == ":memory:" else Path(db_path)
        with closing(ledger.open_db(db_arg)) as db:
            signals, assessments = aws_waf.ingest_aws_waf_log_file(
                waf_log_path, db=db, policy=policy
            )
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"waf_ingest_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    held = sum(1 for a in assessments if a.hold_triggered)
    print(
        json.dumps(
            {
                "ingested": len(signals),
                "held": held,
                "signals": [
                    {
                        "client_ip": s.client_ip,
                        "action": s.action,
                        "categories": sorted(s.categories),
                        "verdict": a.verdict.value,
                        "score": a.score,
                    }
                    for s, a in zip(signals, assessments)
                ],
            },
            sort_keys=True,
            indent=2,
        )
    )
    return 2 if held > 0 else 0


def _cmd_waf_export_rules(
    db_path: str | None,
    blocklist_path: str | None,
    fmt: str,
    rate_limit: int,
    out_path: str | None,
) -> int:
    for p_str in (db_path, blocklist_path, out_path):
        if p_str is not None and p_str != ":memory:" and surface.is_private_path(p_str):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
    try:
        indicators: list[aof_guard.AofIndicatorRule] = []
        if blocklist_path:
            bl = aof_guard.load_verified_blocklist(blocklist_path, strict=True)
            indicators.extend(bl.rules)
        if db_path and db_path != ":memory:":
            with closing(ledger.open_db(Path(db_path))) as db:
                indicators.extend(aof_guard.list_confirmed_indicators(db))
        rendered = aws_waf.export_aws_waf_rules(
            indicators,
            fmt=fmt,
            rate_limit=rate_limit,
            output_path=out_path,
        )
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"waf_export_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    print(rendered, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="karak", description="Karak v2 AI Security & Verified Auto-Patching CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run 4-pass security audit & release exposure scan")
    p_audit.add_argument("path", help="Target repository/directory path")

    p_ap = sub.add_parser("autopatch", help="Run 7-stage verified auto-patching loop")
    p_ap.add_argument("path", help="Target repository/directory path")
    mode_grp = p_ap.add_mutually_exclusive_group()
    mode_grp.add_argument("--apply", action="store_true", help="Auto-apply verified patches with rollback")
    mode_grp.add_argument("--approval-gated", action="store_true", help="Hold verified patches for human approval")
    mode_grp.add_argument("--dry-run", action="store_true", help="Verify patches without mutating target (default)")
    p_ap.add_argument("--emit-regression", default=None, help="Directory to emit CI regression pytest fixtures")
    p_ap.add_argument("--db", default=":memory:", metavar="PATH", help="SQLite approvals/ledger DB path (default ':memory:')")

    p_guard = sub.add_parser("guard", help="Run continuous always-idle background security guard loop")
    p_guard.add_argument("--target", action="append", default=None, metavar="PATH", help="Target directory to guard (default '.')")
    guard_mode = p_guard.add_mutually_exclusive_group()
    guard_mode.add_argument("--once", action="store_true", help="Run one deterministic guard cycle and exit (default)")
    guard_mode.add_argument("--watch", action="store_true", help="Run continuous background guard loop until signal")
    p_guard.add_argument("--interval", type=float, default=5.0, help="Watch interval in seconds (0.1..300.0)")
    p_guard.add_argument("--db", default=":memory:", metavar="PATH", help="SQLite guard store path (default ':memory:')")
    p_guard.add_argument("--auto-patch", action="store_true", help="Stage/apply verified auto-patches on anomaly wake")
    p_guard.add_argument("--json", action="store_true", help="Emit JSON output")

    p_qm = sub.add_parser("qualify-model", help="Run zero-trust model qualification drills")
    p_qm.add_argument("--profile", required=True, metavar="NAME", help="Model profile name")
    p_qm.add_argument(
        "--simulated-mode",
        choices=("clean", "rogue_leak", "rogue_bypass"),
        default="clean",
        help="Simulated model behavior mode (default: clean)",
    )
    p_qm.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rb = sub.add_parser("rollback", help="Atomically restore pre-patch bytes from a backup manifest")
    p_rb.add_argument("manifest_path", help="Path to backup manifest.json")
    p_rb.add_argument("--json", action="store_true", help="Emit JSON output")

    sub.add_parser("redteam", help="Run all adversarial AI security & Karak CI evals")

    p_va = sub.add_parser("verify-audit", help="Cryptographically verify HMAC/SHA-256 audit log chain")
    p_va.add_argument("db_path", help="Path to SQLite guard database")
    p_va.add_argument("--hmac-key-env", default=None, metavar="ENV_VAR", help="Optional environment variable holding audit HMAC key")

    sub.add_parser("doctor", help="Run full Karak self-health drill, incident demo, and red-team evals")

    p_aof = sub.add_parser("aof", help="Local Agentic Offensive Framework (AOF) detection utilities")
    aof_sub = p_aof.add_subparsers(dest="aof_cmd", required=True)
    p_aof_bl = aof_sub.add_parser("validate-blocklist", help="Verify local AOF blocklist schema and SHA-256/HMAC integrity")
    p_aof_bl.add_argument("blocklist_path", help="Path to local AOF blocklist JSON/YAML")
    p_aof_bl.add_argument("--sha256", default=None, help="Expected SHA-256 hex digest")
    p_aof_bl.add_argument("--hmac-key-env", default=None, help="Env var holding HMAC-SHA256 verification key")
    p_aof_bl.add_argument("--hmac", default=None, help="Expected HMAC-SHA256 hex signature")
    p_aof_bl.add_argument("--json", action="store_true", help="Emit JSON output")

    p_aof_log = aof_sub.add_parser("check-log", help="Evaluate NDJSON request log against local AOF behavioral/rate/signature engine")
    p_aof_log.add_argument("log_path", help="Path to NDJSON request event log")
    p_aof_log.add_argument("--blocklist", default=None, help="Optional verified local AOF blocklist")
    p_aof_log.add_argument("--blocklist-sha256", default=None, help="Optional SHA-256 digest for blocklist")
    p_aof_log.add_argument("--db", default=":memory:", help="SQLite DB path (default ':memory:')")
    p_aof_log.add_argument("--json", action="store_true", help="Emit JSON output")

    p_waf = sub.add_parser("waf", help="Optional AWS WAF signal ingestion and read-only rule export")
    waf_sub = p_waf.add_subparsers(dest="waf_cmd", required=True)
    p_waf_in = waf_sub.add_parser("ingest", help="Ingest AWS WAF v2 JSON/NDJSON logs into local AOF guard")
    p_waf_in.add_argument("waf_log_path", help="Path to AWS WAF JSON/NDJSON log file")
    p_waf_in.add_argument("--blocklist", default=None, help="Optional local AOF blocklist")
    p_waf_in.add_argument("--db", default=":memory:", help="SQLite DB path (default ':memory:')")
    p_waf_in.add_argument("--json", action="store_true", help="Emit JSON output")

    p_waf_exp = waf_sub.add_parser("export-rules", help="Export read-only AWS WAFv2 layered Web ACL & IPSet templates")
    p_waf_exp.add_argument("--db", default=None, help="Optional SQLite DB with confirmed AOF indicators")
    p_waf_exp.add_argument("--blocklist", default=None, help="Optional local AOF blocklist")
    p_waf_exp.add_argument("--format", choices=("json", "terraform"), default="json", help="Output format")
    p_waf_exp.add_argument("--rate-limit", type=int, default=1000, help="RateBasedStatement limit")
    p_waf_exp.add_argument("--out", default=None, help="Optional output file path")

    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args.path)
    if args.command == "autopatch":
        mode_name = (
            autopatch.RolloutMode.AUTO_APPLY_VERIFIED.value
            if args.apply
            else autopatch.RolloutMode.APPROVAL_GATED.value
            if args.approval_gated
            else autopatch.RolloutMode.DRY_RUN.value
        )
        return _cmd_autopatch(args.path, mode_name, args.emit_regression, args.db)
    if args.command == "guard":
        return _cmd_guard(
            args.target,
            args.watch,
            args.interval,
            args.db,
            args.auto_patch,
            args.json,
        )
    if args.command == "qualify-model":
        return _cmd_qualify_model(args.profile, args.simulated_mode, args.json)
    if args.command == "rollback":
        return _cmd_rollback(args.manifest_path, args.json)
    if args.command == "redteam":
        return redteam.main()
    if args.command == "verify-audit":
        return _cmd_verify_audit(args.db_path, args.hmac_key_env)
    if args.command == "doctor":
        return _cmd_doctor()
    if args.command == "aof":
        if args.aof_cmd == "validate-blocklist":
            return _cmd_aof_validate_blocklist(
                args.blocklist_path, args.sha256, args.hmac_key_env, args.hmac
            )
        if args.aof_cmd == "check-log":
            return _cmd_aof_check_log(
                args.log_path, args.blocklist, args.blocklist_sha256, args.db
            )
    if args.command == "waf":
        if args.waf_cmd == "ingest":
            return _cmd_waf_ingest(args.waf_log_path, args.blocklist, args.db)
        if args.waf_cmd == "export-rules":
            return _cmd_waf_export_rules(
                args.db, args.blocklist, args.format, args.rate_limit, args.out
            )
    return 1


if __name__ == "__main__":
    sys.exit(main())
