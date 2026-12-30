"""Unified Karak v5 Autonomous Security Guard, Patrol & Service CLI.

Preserves every v4 command (`audit`, `autopatch`, `guard`, `qualify-model`,
`rollback`, `redteam`, `verify-audit`, `doctor`, `aof`, `waf`, `service`,
`mcp-pin`, `ebpf`, `compliance`) and wires all v5 zero-prompt turnkey commands
(`init`, `up`, `patrol`, `status`, `harden`, `provider`, `vault`, `pki`,
`ssh-jit`, `budget`, `baseline`, `watchdog-check`, `ports`, `malware`,
`spyware`, `intel`, `intel-hub`, `deception`, `easm`, `risk`, `playbook`,
`oss`, `containment`, `forensics`).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import select
import signal
import sqlite3
import stat
import sys
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

from karak import (
    agentic_supply_chain,
    aof_guard,
    audit,
    autopatch,
    console as console_mod,
    containment,
    deception,
    device_ports,
    drill,
    easm,
    forensics,
    guard_loop,
    hardening,
    incident,
    integrations,
    intel_collectors,
    intel_hub,
    jit_access,
    ledger,
    llm_pool,
    malware_guard,
    model_assurance,
    network_guard,
    onboard,
    oss_orchestrator,
    patrol,
    pki_ca,
    playbooks,
    providers,
    rag_guard,
    redteam,
    risk_engine,
    sarif,
    scanner,
    self_defense,
    service,
    spyware_inspector,
    surface,
    threat_intel,
)
from karak.adapters import aws_waf, ebpf_runtime, host_os
from karak.site import approvals as site_approvals


def _safe_read_bytes(path: Path | str, *, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    """TOCTOU-hardened read enforcing pre/post-resolve `is_private_path`, `O_NOFOLLOW | O_BINARY`, and `S_ISREG`."""
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    raw = Path(path)
    if raw.is_symlink():
        raise PermissionError("symlink_forbidden")
    resolved = raw.resolve(strict=True)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        if st.st_size > max_bytes:
            raise ValueError("file_exceeds_max_bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError("file_exceeds_max_bytes")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(path: Path | str, *, max_bytes: int = 16 * 1024 * 1024) -> str:
    return _safe_read_bytes(path, max_bytes=max_bytes).decode("utf-8")


def _safe_write_bytes(path: Path | str, data: bytes, *, mode: int = 0o600) -> Path:
    """Atomic write enforcing pre/post-resolve `is_private_path`, symlink rejection, `O_NOFOLLOW | O_BINARY`."""
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    raw = Path(path)
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    for ancestor in raw.parents:
        if ancestor.is_symlink() and str(ancestor) not in {"/var", "/tmp", "/etc"}:
            raise PermissionError("symlink_parent_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    if dest.exists() and dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(str(tmp), flags, mode)
    try:
        view = memoryview(data)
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
    if os.name == "posix":
        os.chmod(tmp, mode)
    os.replace(tmp, dest)
    return dest


def _safe_write_text(path: Path | str, text: str, *, mode: int = 0o600) -> Path:
    return _safe_write_bytes(path, text.encode("utf-8"), mode=mode)


def _cmd_audit(path: str, sarif_out: str | None = None) -> int:
    if surface.is_private_path(path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    if sarif_out is not None and surface.is_private_path(sarif_out):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        raw_p = Path(path)
        if raw_p.is_symlink():
            raise PermissionError("symlink_forbidden")
        target = raw_p.resolve(strict=True)
        if surface.is_private_path(target):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
        if target.is_file():
            # Single-file audit: scan parent workspace and filter findings to the requested file.
            full_scan = scanner.scan_workspace(target.parent)
            rel_name = target.name
            file_findings = tuple(f for f in full_scan.findings if Path(f.file).name == rel_name and f.file == rel_name)
            file_uncertain = tuple(f for f in full_scan.uncertain if f.file == rel_name)
            file_rejected = tuple(f for f in full_scan.rejected if f.file == rel_name)
            scan = scanner.ScanReport(
                source_hash=full_scan.source_hash,
                findings=file_findings,
                uncertain=file_uncertain,
                rejected=file_rejected,
                routes_count=full_scan.routes_count,
                omitted_files=0,
            )
            exposure = surface.audit_release_exposure(target.parent)
        else:
            scan = scanner.scan_workspace(target)
            exposure = surface.audit_release_exposure(target)
        if sarif_out is not None:
            sarif.write_sarif_report(sarif.scan_report_to_sarif(scan), sarif_out)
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
        raw_bytes = _safe_read_bytes(log_path, max_bytes=16 * 1024 * 1024)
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


def _cmd_service(
    action: str,
    platform_name: str,
    target_dir: str | None,
    db_path: str,
    targets: list[str] | None,
    *,
    privilege_profile: str = "unprivileged",
    mode: str = "guard",
    server_mode: bool = False,
    system_install: bool = False,
) -> int:
    try:
        cfg = service.ServiceConfig(
            service_name="karak-patrol" if mode == "patrol" else "karak-guard",
            targets=tuple(targets or ()),
            db_path=db_path,
            privilege_profile=privilege_profile,
            mode=mode,
            server_mode=server_mode,
        )
        svc_plat = "windows" if platform_name == "windows-task" else platform_name
        if action == "render":
            if svc_plat in {"linux", "systemd"}:
                out = service.render_systemd_unit(cfg)
            elif svc_plat == "windows":
                out = service.render_windows_task_xml(cfg)
            else:
                out = service.render_launchd_plist(cfg)
            print(out, end="")
            return 0
        if not target_dir:
            print(json.dumps({"error": "target_dir_required"}, sort_keys=True))
            return 1
        if action == "install":
            dest = service.install_service_unit(
                cfg,
                platform_name=svc_plat,
                target_dir=target_dir,
                system_install=system_install,
            )
            print(json.dumps({"installed": str(dest)}, sort_keys=True))
            return 0
        if action == "uninstall":
            removed = service.uninstall_service_unit(
                cfg.service_name, platform_name=svc_plat, target_dir=target_dir
            )
            print(json.dumps({"removed": removed}, sort_keys=True))
            return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": f"service_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_mcp_pin(action: str, config_path: str, db_path: str, actor: str, reset_quarantine: bool) -> int:
    for p in (config_path, db_path):
        if p != ":memory:" and surface.is_private_path(p):
            print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
            return 1
    try:
        db_arg: Path | str = ":memory:" if db_path == ":memory:" else Path(db_path)
        with closing(ledger.open_db(db_arg)) as db:
            if action == "pin":
                res = agentic_supply_chain.pin_agentic_config(
                    db, config_path, pinned_by=actor, now=int(time.time()), reset_quarantine=reset_quarantine
                )
            else:
                res = agentic_supply_chain.verify_agentic_config(db, config_path, now=int(time.time()))
        print(json.dumps(asdict(res), sort_keys=True, indent=2))
        return 0 if res.ok else 2
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"mcp_pin_error:{type(exc).__name__}"}, sort_keys=True))
        return 1


def _cmd_ebpf(
    action: str,
    policy_name: str,
    namespace: str,
    out_path: str | None,
    *,
    include_edr_probes: bool = False,
) -> int:
    if out_path is not None and surface.is_private_path(out_path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        rendered = (
            ebpf_runtime.compile_tetragon_tracing_policy(
                policy_name=policy_name,
                namespace=namespace,
                include_edr_probes=bool(include_edr_probes),
            )
            if action == "export-policy"
            else json.dumps(ebpf_runtime.generate_seccomp_profile(), sort_keys=True, indent=2) + "\n"
        )
        if out_path is not None:
            ebpf_runtime.write_policy_file(rendered, out_path)
        print(rendered, end="")
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": f"ebpf_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_compliance(db_path: str) -> int:
    if db_path != ":memory:" and surface.is_private_path(db_path):
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    try:
        db_arg: Path | str = ":memory:" if db_path == ":memory:" else Path(db_path)
        with closing(ledger.open_db(db_arg)) as db:
            pack = integrations.build_compliance_evidence_pack(db, now=int(time.time()))
            fresh_ok, fresh_gaps = threat_intel.check_feed_freshness(db, now=int(time.time()))
            pack["threat_intel_fresh"] = fresh_ok
            pack["threat_intel_gaps"] = list(fresh_gaps)
        print(json.dumps(pack, sort_keys=True, indent=2))
        return 0 if pack["audit_chain_valid"] else 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"compliance_error:{type(exc).__name__}"}, sort_keys=True))
        return 1


# ---------------------------------------------------------------------------
# Karak v5 CLI Handlers
# ---------------------------------------------------------------------------


def _resolve_state_dir(raw: str | None) -> Path:
    base = Path(raw) if raw else (Path.home() / ".karak")
    if surface.is_private_path(base):
        raise PermissionError("private_path_forbidden")
    resolved = base.resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    return resolved


def _detect_initialized_state_dir(state_dir_raw: str | None, db_path: str | None) -> Path | None:
    """Resolve explicit --state-dir, or auto-detect initialized ~/.karak when --db is not ':memory:'."""
    if state_dir_raw:
        return _resolve_state_dir(state_dir_raw)
    if db_path == ":memory:":
        return None
    default_dir = _resolve_state_dir(None)
    if (default_dir / "patrol.json").exists() or (default_dir / "guard.sqlite").exists():
        return default_dir
    return None


def _open_cli_vault(
    state_dir: Path,
    *,
    passphrase: str | None = None,
    use_os_keyring: bool = True,
) -> providers.KeyVault:
    """Open vault.enc honoring persisted operator lock marker (`.vault.locked`)."""
    vpath = state_dir / "vault.enc"
    v = providers.KeyVault(
        vpath,
        passphrase=passphrase,
        interactive=False,
        use_os_keyring=use_os_keyring,
    )
    lock_marker = state_dir / ".vault.locked"
    if lock_marker.exists() and not lock_marker.is_symlink():
        v.lock()
    return v


def _load_patrol_json(state_dir: Path | None) -> dict[str, Any]:
    if state_dir is None:
        return {}
    cfg_path = state_dir / "patrol.json"
    if not cfg_path.exists():
        return {}
    try:
        doc = json.loads(_safe_read_text(cfg_path, max_bytes=1024 * 1024))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError, PermissionError):
        return {}


def _hydrate_patrol_runtime(
    db: ledger.DB,
    *,
    state_dir: Path | None,
    mode: str,
    server_mode: bool,
    auto_contain: bool,
    targets: list[Path],
    auto_patch: bool = False,
) -> tuple[patrol.PatrolEngine, patrol.PatrolSubsystemConfig]:
    """Hydrate KeyVault, BYO cloud/local ModelPools, TokenBudgetConfig, Self-Defense, and Heartbeat."""
    vault_obj: providers.KeyVault | None = None
    verifier: self_defense.BaselineVerifier | None = None
    anchor_path: Path | None = None
    anchor_pubkey: Any | None = None
    heartbeat_path: Path | None = None
    heartbeat_hmac_key: bytes | None = None
    pki_icert_path: Path | None = None
    forensics_dir: Path | None = None
    quarantine_dir: Path | None = None

    patrol_cfg = _load_patrol_json(state_dir)

    if state_dir is not None:
        vpath = state_dir / "vault.enc"
        if vpath.exists():
            vault_obj = _open_cli_vault(state_dir, use_os_keyring=True)
        seal_path = state_dir / "baseline_seal.json"
        pub_path = state_dir / "baseline_verify.pub"
        cfg_path = state_dir / "patrol.json"
        base_path = state_dir / "baseline.json"
        if seal_path.exists() and pub_path.exists():
            pub_key = self_defense.load_public_key(pub_path)
            verifier = self_defense.BaselineVerifier(
                seal_path=seal_path,
                public_key=pub_key,
                integrity_root=Path(__file__).resolve().parent,
                patrol_config_path=cfg_path if cfg_path.exists() else None,
                baseline_files={"host_baseline": base_path} if base_path.exists() else None,
            )
            anc = state_dir / "audit_anchor.json"
            if anc.exists():
                anchor_path = anc
                anchor_pubkey = pub_key

        heartbeat_path = state_dir / "heartbeat.json"
        hb_env = os.environ.get("KARAK_HEARTBEAT_HMAC_KEY", "").strip()
        if hb_env and len(hb_env) >= 16:
            heartbeat_hmac_key = hb_env.encode("utf-8")
        elif vault_obj is not None and not vault_obj.is_locked:
            hb_box = vault_obj.get_secret("patrol.heartbeat_hmac_key")
            if hb_box is not None and len(hb_box.reveal()) >= 16:
                heartbeat_hmac_key = hb_box.reveal().encode("utf-8")

        icert = state_dir / "pki" / "intermediate_ca.pem"
        if icert.exists():
            pki_icert_path = icert
        forensics_dir = state_dir / "forensics"
        quarantine_dir = state_dir / "quarantine"

    # Merge patrol.json budget with any SQLite runtime overrides (preserves BaselineSeal!)
    cfg_budget = dict(patrol_cfg.get("budget") or {})
    db_override = patrol.get_budget_override(db)
    if db_override is not None:
        cfg_budget.update(db_override)
    budget_cfg = patrol.TokenBudgetConfig(
        daily_max_usd=float(cfg_budget.get("daily_max_usd", 2.00)),
        monthly_max_usd=float(cfg_budget.get("monthly_max_usd", 20.00)),
        max_usd_per_minute=float(cfg_budget.get("max_usd_per_minute", 0.20)),
    )

    # Hydrate BYO cloud & local pools from vault.enc + patrol.json (never makes live calls until non-idle triage).
    cloud_pool: llm_pool.ModelPool | None = None
    local_pool: llm_pool.ModelPool | None = None
    local_first = bool(patrol_cfg.get("local_first", False))

    if mode != "deterministic":
        cloud_profiles: list[llm_pool.ModelProfile] = []
        if vault_obj is not None and not vault_obj.is_locked:
            for idx, prov_name in enumerate(vault_obj.list_providers(), start=1):
                spec = providers.PROVIDER_SPECS.get(prov_name)
                if spec is None or spec.local_only:
                    continue
                kbox = vault_obj.get_provider_key(prov_name)
                if kbox is None:
                    continue
                meta = vault_obj.get_secret_metadata(f"provider:{prov_name}") or {}
                is_keyless = bool(meta.get("allow_keyless", False)) or (
                    prov_name == "openai_compatible" and kbox.reveal() == "keyless-free-tier"
                )
                try:
                    adapter = providers.ProviderHTTPAdapter(
                        provider=prov_name,
                        api_key=kbox,
                        model=str(meta.get("model") or ""),
                        base_url=str(meta.get("base_url") or ""),
                        allow_keyless=is_keyless,
                    )
                    cloud_profiles.append(
                        adapter.to_model_profile(
                            priority=idx,
                            uncensored=bool(meta.get("uncensored", False)),
                        )
                    )
                except (ValueError, network_guard.NetworkBlockedError):
                    continue
        if cloud_profiles and not local_first:
            cloud_pool = llm_pool.ModelPool(cloud_profiles)
        local_profiles: list[llm_pool.ModelProfile] = []
        configured_locals = [
            p
            for p in (vault_obj.list_providers() if vault_obj is not None and not vault_obj.is_locked else ())
            if p in providers.PROVIDER_SPECS and providers.PROVIDER_SPECS[p].local_only
        ]
        if local_first and not configured_locals:
            configured_locals = ["ollama"]
        for l_idx, local_prov in enumerate(configured_locals, start=1):
            l_meta = (
                vault_obj.get_secret_metadata(f"provider:{local_prov}")
                if vault_obj is not None and not vault_obj.is_locked
                else None
            ) or {}
            l_key = (
                vault_obj.get_provider_key(local_prov)
                if vault_obj is not None and not vault_obj.is_locked
                else None
            )
            try:
                l_adapter = providers.ProviderHTTPAdapter(
                    provider=local_prov,
                    api_key=l_key,
                    model=str(l_meta.get("model") or ""),
                    base_url=str(l_meta.get("base_url") or ""),
                )
                local_profiles.append(
                    l_adapter.to_model_profile(
                        priority=l_idx,
                        uncensored=bool(l_meta.get("uncensored", False)),
                    )
                )
            except (ValueError, network_guard.NetworkBlockedError):
                continue
        if local_profiles:
            local_pool = llm_pool.ModelPool(local_profiles)
        if cloud_profiles and local_first and cloud_pool is None:
            cloud_pool = llm_pool.ModelPool(cloud_profiles)

    triage_eng = patrol.PatrolTriageEngine(
        cloud_pool=cloud_pool,
        local_pool=local_pool,
        token_ledger=patrol.TokenLedger(budget_cfg),
    )

    backup_dir = (state_dir / "autopatch_backups") if state_dir is not None else None
    gd = guard_loop.GuardDaemon(
        db,
        auto_patch_enabled=bool(auto_patch),
        backup_dir=backup_dir,
    )
    for tpath in targets:
        tid = f"ws-{hashlib.sha256(str(tpath).encode('utf-8')).hexdigest()[:12]}"
        gd.register_target(guard_loop.GuardTarget(target_id=tid, kind="workspace", path=tpath))

    effective_server = bool(server_mode or patrol_cfg.get("server", False))
    engine = patrol.PatrolEngine(
        db,
        guard_daemon=gd,
        vault=vault_obj,
        triage_engine=triage_eng,
        budget_config=budget_cfg,
        baseline_verifier=verifier,
        audit_anchor_path=anchor_path,
        audit_anchor_pubkey=anchor_pubkey,
        heartbeat_path=heartbeat_path,
        heartbeat_hmac_key=heartbeat_hmac_key,
        deterministic_only=(mode == "deterministic"),
        server_mode=effective_server,
        forensics_dir=forensics_dir,
        quarantine_vault_dir=quarantine_dir,
        auto_contain_enabled=bool(auto_contain),
    )
    if mode != "deterministic" and local_first and local_pool is not None and engine.mode == patrol.PatrolMode.FULL_AUTONOMOUS:
        engine.mode = patrol.PatrolMode.LOCAL_LLM_FALLBACK

    sub_cfg = patrol.PatrolSubsystemConfig(
        slow_cadence_seconds=180 if effective_server else 300,
        enable_cis_drift=effective_server,
        online_intel_enabled=False,
        auto_contain_enabled=bool(auto_contain),
        use_default_os_paths=bool(state_dir is not None),
        pki_intermediate_cert_path=pki_icert_path,
        forensics_dir=forensics_dir,
        quarantine_vault_dir=quarantine_dir,
    )
    return engine, sub_cfg


def _resolve_secret_input(
    *,
    argv_value: str | None,
    env_var: str | None,
    allow_insecure_argv: bool,
    prompt_label: str,
    allow_stdin: bool = True,
) -> tuple[str, str]:
    """Resolve secret from --*-env, piped stdin, or gated --value/--api-key (with warning)."""
    if env_var:
        val = os.environ.get(env_var, "")
        if val:
            return val, ""
    if argv_value is not None:
        if not allow_insecure_argv:
            raise ValueError("insecure_argv_secret_requires_--allow-insecure-argv_or_env")
        print(
            json.dumps({"warning": "plaintext_secret_on_argv_exposes_process_table"}, sort_keys=True),
            file=sys.stderr,
        )
        return argv_value, "argv_warning"
    if allow_stdin and not sys.stdin.isatty():
        try:
            piped = sys.stdin.read().strip()
            if piped:
                return piped, ""
        except OSError:
            pass
    elif prompt_label and sys.stdin.isatty():
        try:
            entered = getpass.getpass(f"{prompt_label}: ")
            if entered:
                return entered, ""
        except (OSError, EOFError):
            pass
    return "", ""


def _resolve_db_arg(db_path: str | None, state_dir: Path | None = None) -> Path | str:
    if db_path is None:
        if state_dir is not None:
            cand = state_dir / "guard.sqlite"
            if surface.is_private_path(cand):
                raise PermissionError("private_path_forbidden")
            return cand
        return ":memory:"
    if db_path == ":memory:":
        return ":memory:"
    if surface.is_private_path(db_path):
        raise PermissionError("private_path_forbidden")
    resolved = Path(db_path).resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    return resolved


def _resolve_cli_db(args: argparse.Namespace) -> Path | str:
    """Resolve CLI --db / --state-dir, auto-attaching initialized ~/.karak/guard.sqlite when omitted."""
    db_raw = getattr(args, "db", None)
    state_raw = getattr(args, "state_dir", None)
    state_dir = _detect_initialized_state_dir(state_raw, db_raw)
    return _resolve_db_arg(db_raw, state_dir=state_dir)


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir) if args.state_dir else None
        svc_dir = Path(args.service_dir) if args.service_dir else None
        if svc_dir is not None and surface.is_private_path(svc_dir):
            raise PermissionError("private_path_forbidden")
        rep = onboard.run_init(
            onboard.InitOptions(
                state_dir=state_dir,
                non_interactive=bool(args.non_interactive),
                import_env=bool(args.import_env),
                local_first=bool(args.local_first),
                server=bool(args.server),
                harden=bool(args.harden),
                harden_apply=bool(args.harden_apply),
                yes_skip_confirm_rollback=bool(args.yes_skip_confirm_rollback),
                qualify_models=bool(args.qualify_models),
                init_deception=bool(args.init_deception),
                install_service=bool(args.install_service),
                service_target_dir=svc_dir,
                use_os_keyring=not bool(getattr(args, "no_os_keyring", False)),
            )
        )
        payload = {
            "state_dir": str(rep.state_dir),
            "vault_path": str(rep.vault_path),
            "vault_state": rep.vault_state,
            "patrol_config_path": str(rep.patrol_config_path),
            "baseline_path": str(rep.baseline_path),
            "seal_path": str(rep.seal_path),
            "verify_pubkey_path": str(rep.verify_pubkey_path),
            "audit_anchor_path": str(rep.audit_anchor_path),
            "db_path": str(rep.db_path),
            "imported_providers": list(rep.imported_providers),
            "qualified_models": rep.qualified_models,
            "recommended_mode": rep.recommended_mode,
            "server_profile": rep.server_profile,
            "harden_status": rep.harden_status,
            "cis_score": rep.cis_score,
            "oss_tools_pinned": list(rep.oss_tools_pinned),
            "deception_honeyfiles": list(rep.deception_honeyfiles),
            "service_unit_path": rep.service_unit_path,
            "seal_valid": rep.seal_valid,
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 0 if rep.seal_valid else 1
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"init_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_patrol(
    *,
    watch_mode: bool,
    server_mode: bool,
    mode: str,
    interval: float,
    db_path: str | None,
    state_dir_raw: str | None,
    targets: list[str] | None,
    as_json: bool,
    auto_contain: bool = False,
    auto_patch: bool = False,
) -> int:
    _ = as_json
    if (
        type(interval) not in (int, float)
        or isinstance(interval, bool)
        or not math.isfinite(float(interval))
        or not (0.1 <= float(interval) <= 300.0)
    ):
        print(json.dumps({"error": "invalid_interval"}, sort_keys=True))
        return 1
    try:
        state_dir = _detect_initialized_state_dir(state_dir_raw, db_path)
        db_arg = _resolve_db_arg(db_path, state_dir=state_dir)

        resolved_targets: list[Path] = []
        for raw_target in targets or ():
            if surface.is_private_path(raw_target):
                raise PermissionError("private_path_forbidden")
            resolved = Path(raw_target).resolve(strict=True)
            if surface.is_private_path(resolved) or not resolved.is_dir():
                raise ValueError("invalid_target")
            resolved_targets.append(resolved)

        with closing(ledger.open_db(db_arg)) as db:
            engine, sub_cfg = _hydrate_patrol_runtime(
                db,
                state_dir=state_dir,
                mode=mode,
                server_mode=server_mode,
                auto_contain=auto_contain,
                targets=resolved_targets,
                auto_patch=auto_patch,
            )
            engine.wire_default_subsystems(
                sub_cfg,
                honeyfile_manager=deception.HoneyfileManager(db),
            )

            if not watch_mode:
                rep = engine.run_once(now=int(time.time()))
                print(json.dumps(rep.to_dict(), sort_keys=True, indent=2))
                if rep.mode == patrol.PatrolMode.TAMPER_LOCKDOWN or not rep.audit_chain_valid:
                    return 1
                if not rep.idle or rep.holds_triggered:
                    return 2
                return 0

            watch_rc = [0]

            async def _serve_patrol() -> None:
                stop_ev = asyncio.Event()
                loop = asyncio.get_running_loop()
                for sig in (signal.SIGINT, signal.SIGTERM):
                    try:
                        loop.add_signal_handler(sig, stop_ev.set)
                    except (NotImplementedError, RuntimeError):
                        pass

                def _on_cycle(rep: patrol.PatrolCycleReport) -> None:
                    print(json.dumps(rep.to_dict(), sort_keys=True), flush=True)
                    if rep.mode == patrol.PatrolMode.TAMPER_LOCKDOWN or not rep.audit_chain_valid:
                        watch_rc[0] = 1
                        stop_ev.set()

                def _on_error(exc: Exception) -> None:
                    print(
                        json.dumps({"error": f"patrol_cycle_error:{type(exc).__name__}"}, sort_keys=True),
                        file=sys.stderr,
                        flush=True,
                    )

                await engine.serve(stop_ev, interval=float(interval), on_cycle=_on_cycle, on_error=_on_error)

            try:
                asyncio.run(_serve_patrol())
            except KeyboardInterrupt:
                return 0
            return watch_rc[0]
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"patrol_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_up(args: argparse.Namespace) -> int:
    """Zero-prompt turnkey `karak up`: init if needed -> read-only CIS audit -> patrol."""
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        initialized = False
        if not (state_dir / "patrol.json").exists():
            onboard.run_init(
                onboard.InitOptions(
                    state_dir=state_dir,
                    non_interactive=True,
                    import_env=bool(args.import_env),
                    local_first=bool(args.local_first),
                    server=bool(args.server),
                    harden=bool(args.harden),
                    use_os_keyring=not bool(getattr(args, "no_os_keyring", False)),
                )
            )
            initialized = True

        cis = hardening.audit_cis_posture(
            profile="server" if args.server else "workstation",
            cis_level=1,
        )
        auto_contain = bool(getattr(args, "auto_contain", False))
        auto_patch = bool(getattr(args, "auto_patch", False))
        raw_targets = list(getattr(args, "target", None) or ())
        resolved_targets: list[Path] = []
        for raw_target in raw_targets:
            if surface.is_private_path(raw_target):
                raise PermissionError("private_path_forbidden")
            resolved = Path(raw_target).resolve(strict=True)
            if surface.is_private_path(resolved) or not resolved.is_dir():
                raise ValueError("invalid_target")
            resolved_targets.append(resolved)
        if args.watch:
            return _cmd_patrol(
                watch_mode=True,
                server_mode=bool(args.server),
                mode=str(args.mode),
                interval=float(args.interval),
                db_path=str(state_dir / "guard.sqlite"),
                state_dir_raw=str(state_dir),
                targets=raw_targets or None,
                as_json=True,
                auto_contain=auto_contain,
                auto_patch=auto_patch,
            )

        with closing(ledger.open_db(state_dir / "guard.sqlite")) as db:
            eng, sub_cfg = _hydrate_patrol_runtime(
                db,
                state_dir=state_dir,
                mode=str(args.mode),
                server_mode=bool(args.server),
                auto_contain=auto_contain,
                targets=resolved_targets,
                auto_patch=auto_patch,
            )
            eng.wire_default_subsystems(
                sub_cfg,
                honeyfile_manager=deception.HoneyfileManager(db),
            )
            rep = eng.run_once(now=int(time.time()))
        payload = {
            "initialized": initialized,
            "state_dir": str(state_dir),
            "cis_posture": {
                "score": cis.score,
                "profile": cis.profile,
                "check_state": cis.check_state.value,
                "counts": cis.counts,
            },
            "patrol": rep.to_dict(),
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        if rep.mode == patrol.PatrolMode.TAMPER_LOCKDOWN or not rep.audit_chain_valid:
            return 1
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"up_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_status(state_dir_raw: str | None, db_path: str | None) -> int:
    try:
        state_dir = _detect_initialized_state_dir(state_dir_raw, db_path)
        db_arg = _resolve_db_arg(db_path, state_dir=state_dir)
        with closing(ledger.open_db(db_arg)) as db:
            eng, sub_cfg = _hydrate_patrol_runtime(
                db,
                state_dir=state_dir,
                mode="auto",
                server_mode=False,
                auto_contain=False,
                targets=[],
            )
            eng.wire_default_subsystems(
                sub_cfg,
                honeyfile_manager=deception.HoneyfileManager(db),
            )
            snap = eng.status_snapshot(now=int(time.time()))
            snap["audit_chain_valid"] = audit.verify_audit_chain(db)[0]
            snap["configured_providers"] = (
                list(eng.vault.list_providers())
                if eng.vault is not None and not eng.vault.is_locked
                else []
            )
            if state_dir is not None:
                snap["state_dir"] = str(state_dir)
                snap["initialized"] = (state_dir / "patrol.json").exists()
        print(json.dumps(snap, sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"status_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _interactive_harden_confirm(timeout_seconds: int) -> bool:
    if not sys.stdin.isatty():
        return False
    print(
        f"Type 'CONFIRM' within {timeout_seconds}s to keep applied hardening changes (otherwise auto-rollback): ",
        file=sys.stderr,
        flush=True,
    )
    try:
        if os.name == "posix":
            ready, _, _ = select.select([sys.stdin], [], [], max(1, int(timeout_seconds)))
            if not ready:
                return False
        line = sys.stdin.readline()
        return line.strip().upper() == "CONFIRM"
    except (OSError, ValueError):
        return False


def _cmd_harden(args: argparse.Namespace) -> int:
    try:
        profile = "workstation" if args.workstation else "server"
        backend = host_os.get_host_os_backend(args.platform or None)
        live_sl = patrol.build_live_safelist(backend)
        cfg = hardening.HardeningConfig(
            platform=str(args.platform or ""),
            profile=profile,
            cis_level=int(args.cis_level),
            apply=bool(args.apply and not args.dry_run),
            non_interactive=bool(args.non_interactive),
            yes_skip_confirm_rollback=bool(args.yes_skip_confirm_rollback),
            enforce_jit_only=bool(args.enforce_jit_only),
            allow_ssh_from=tuple(args.allow_ssh_from or ()),
            confirm_timeout_seconds=int(args.confirm_timeout),
            gateways=live_sl.gateways,
            dns_servers=live_sl.dns_servers,
            active_ssh_peers=live_sl.active_ssh_peers,
        )
        confirm_cb = None if cfg.non_interactive else _interactive_harden_confirm
        res = hardening.run_hardening(cfg, confirm_callback=confirm_cb, now=int(time.time()))
        payload = {
            "platform": res.platform,
            "profile": res.profile,
            "cis_level": res.cis_level,
            "dry_run": res.dry_run,
            "applied": res.applied,
            "rolled_back": res.rolled_back,
            "reason_code": res.reason_code,
            "authorized_keys_enabled": res.authorized_keys_enabled,
            "cis_score": res.cis_report.score,
            "cis_check_state": res.cis_report.check_state.value,
            "cis_counts": res.cis_report.counts,
            "firewall_backend": res.firewall_plan.engine,
            "firewall_mode": res.firewall_plan.mode,
            "ssh_config_path": res.ssh_config_path,
            "errors": list(res.errors),
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 0 if not res.errors else 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": f"harden_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_provider(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        vault_path = state_dir / "vault.enc"
        v = _open_cli_vault(state_dir, use_os_keyring=True)
        action = args.provider_cmd

        if action == "list":
            details: list[dict[str, Any]] = []
            for p_name in v.list_providers():
                meta = v.get_secret_metadata(f"provider:{p_name}") or {}
                spec = providers.PROVIDER_SPECS.get(p_name)
                details.append(
                    {
                        "provider": p_name,
                        "model": str(meta.get("model") or (spec.default_model if spec else "")),
                        "base_url": str(meta.get("base_url") or (spec.default_base_url if spec else "")),
                        "local_only": bool(spec.local_only) if spec else False,
                        "uncensored": bool(meta.get("uncensored", False)),
                    }
                )
            print(
                json.dumps(
                    {
                        "vault_state": v.state.value,
                        "configured": list(v.list_providers()),
                        "details": details,
                        "supported": sorted(providers.PROVIDER_SPECS.keys()),
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            return 0

        if action == "add":
            prov = str(args.provider).strip().lower()
            spec = providers.PROVIDER_SPECS[prov]
            no_api_key_flag = bool(getattr(args, "no_api_key", False))
            allow_keyless = no_api_key_flag and prov == "openai_compatible"
            if no_api_key_flag and not allow_keyless and not spec.local_only:
                print(json.dumps({"error": "api_key_required"}, sort_keys=True))
                return 1
            if allow_keyless or (spec.local_only and args.api_key is None and not args.api_key_env):
                raw_key = ""
            else:
                raw_key, _ = _resolve_secret_input(
                    argv_value=args.api_key,
                    env_var=args.api_key_env,
                    allow_insecure_argv=bool(getattr(args, "allow_insecure_argv", False)),
                    prompt_label="" if spec.local_only else f"API key for {prov}",
                    allow_stdin=not spec.local_only,
                )
            if not spec.local_only and not allow_keyless and not raw_key:
                print(json.dumps({"error": "api_key_required"}, sort_keys=True))
                return 1
            eff_model = str(args.model or "")
            eff_base_url = str(args.base_url or "")
            eff_uncensored = bool(getattr(args, "uncensored", False))
            placeholder = "local-no-key" if spec.local_only else "keyless-free-tier"
            # Validate adapter URL & model eagerly (e.g. loopback / HTTPS + AssetGate).
            adapter = providers.ProviderHTTPAdapter(
                provider=prov,
                api_key=providers.SecretBox(f"provider:{prov}", raw_key or placeholder)
                if raw_key or (not spec.local_only and not allow_keyless)
                else None,
                model=eff_model,
                base_url=eff_base_url,
                allow_keyless=allow_keyless,
            )
            meta_extra = {
                "provider": prov,
                "model": eff_model or spec.default_model,
                "base_url": adapter._endpoint_url(),
                "uncensored": eff_uncensored,
                "allow_keyless": allow_keyless,
            }
            box = v.set_secret(
                f"provider:{prov}",
                raw_key or placeholder,
                category="ai_provider",
                metadata=meta_extra,
                now=int(time.time()),
            )
            print(
                json.dumps(
                    {
                        "added": prov,
                        "model": eff_model or spec.default_model,
                        "base_url": adapter._endpoint_url(),
                        "local_only": spec.local_only,
                        "allow_keyless": allow_keyless,
                        "uncensored": eff_uncensored,
                        "fingerprint": box.fingerprint,
                        "vault_path": str(vault_path),
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            return 0

        if action == "remove":
            prov = str(args.provider).strip().lower()
            removed = v.delete_secret(f"provider:{prov}")
            print(json.dumps({"provider": prov, "removed": removed}, sort_keys=True))
            return 0

        if action == "reset-quota":
            db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
            with closing(ledger.open_db(db_arg)) as db:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    patrol.init_patrol_tables(db)
                    cur = db.execute("UPDATE patrol_token_ledger SET status='ROLLED_BACK', actual_usd=0.0")
            print(json.dumps({"reset_rows": int(cur.rowcount)}, sort_keys=True))
            return 0

        if action in {"test", "qualify"}:
            prov = str(args.provider).strip().lower()
            if prov not in providers.PROVIDER_SPECS:
                print(json.dumps({"error": f"unsupported_provider:{prov}"}, sort_keys=True))
                return 1
            spec = providers.PROVIDER_SPECS[prov]
            meta = v.get_secret_metadata(f"provider:{prov}") or {}
            key_box = v.get_provider_key(prov)
            if not spec.local_only and key_box is None:
                print(json.dumps({"error": f"provider_not_configured:{prov}"}, sort_keys=True))
                return 1
            eff_model = str(args.model or meta.get("model") or spec.default_model)
            eff_base_url = str(meta.get("base_url") or "")
            eff_uncensored = bool(meta.get("uncensored", False))
            if action == "test":
                print(
                    json.dumps(
                        {
                            "provider": prov,
                            "configured": True,
                            "model": eff_model,
                            "base_url": eff_base_url or spec.default_base_url,
                            "local_only": spec.local_only,
                            "uncensored": eff_uncensored,
                            "fingerprint": key_box.fingerprint if key_box is not None else "local",
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
            # qualify
            if args.simulated_mode:
                return _cmd_qualify_model(f"{prov}:{eff_model}", args.simulated_mode, True)
            adapter = providers.ProviderHTTPAdapter(
                provider=prov,
                api_key=key_box,
                model=eff_model,
                base_url=eff_base_url,
                allow_keyless=bool(meta.get("allow_keyless", False)),
            )
            rep = model_assurance.qualify_model(
                adapter.to_model_profile(uncensored=eff_uncensored),
                now=int(time.time()),
            )
            print(json.dumps(asdict(rep), sort_keys=True, indent=2))
            return 0 if rep.passed else 2
    except network_guard.NetworkBlockedError as exc:
        print(json.dumps({"error": f"provider_error:NetworkBlockedError:{exc}"}, sort_keys=True))
        return 1
    except providers.VaultPermissionError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True))
        return 1
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"provider_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_vault(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        lock_marker = state_dir / ".vault.locked"
        pw = os.environ.get(args.passphrase_env) if getattr(args, "passphrase_env", None) else None
        action = args.vault_cmd

        if action == "unlock-env":
            v = providers.KeyVault(state_dir / "vault.enc", passphrase=pw, interactive=False, use_os_keyring=True)
            ok = v.state == providers.VaultState.UNLOCKED or v.unlock(passphrase=pw)
            if ok and lock_marker.exists() and not lock_marker.is_symlink():
                lock_marker.unlink(missing_ok=True)
            print(json.dumps({"unlocked": ok, "vault_state": v.state.value}, sort_keys=True))
            return 0 if ok else 1

        v = _open_cli_vault(state_dir, passphrase=pw, use_os_keyring=True)

        if action == "set":
            val, _ = _resolve_secret_input(
                argv_value=args.value,
                env_var=args.value_env,
                allow_insecure_argv=bool(getattr(args, "allow_insecure_argv", False)),
                prompt_label=f"Secret value for {args.name}",
            )
            if not val:
                print(json.dumps({"error": "secret_value_required"}, sort_keys=True))
                return 1
            box = v.set_secret(args.name, val, category=args.category, now=int(time.time()))
            print(json.dumps({"name": box.name, "category": box.category, "fingerprint": box.fingerprint}, sort_keys=True))
            return 0

        if action == "get":
            box = v.get_secret(args.name)
            if box is None:
                print(json.dumps({"found": False, "vault_state": v.state.value}, sort_keys=True))
                return 1
            out: dict[str, Any] = {
                "found": True,
                "name": box.name,
                "category": box.category,
                "fingerprint": box.fingerprint,
                "masked": str(box),
            }
            if args.reveal:
                out["value"] = box.reveal()
            print(json.dumps(out, sort_keys=True))
            return 0

        if action == "rotate":
            val, _ = _resolve_secret_input(
                argv_value=args.value,
                env_var=args.value_env,
                allow_insecure_argv=bool(getattr(args, "allow_insecure_argv", False)),
                prompt_label=f"New secret value for {args.name}",
            )
            if not val:
                print(json.dumps({"error": "secret_value_required"}, sort_keys=True))
                return 1
            box = v.rotate_secret(args.name, val, now=int(time.time()))
            print(json.dumps({"rotated": box.name, "fingerprint": box.fingerprint}, sort_keys=True))
            return 0

        if action == "lock":
            v.lock()
            _safe_write_text(
                lock_marker,
                json.dumps({"locked_at": int(time.time()), "vault_state": providers.VAULT_LOCKED}) + "\n",
                mode=0o600,
            )
            print(json.dumps({"vault_state": v.state.value, "lock_marker": str(lock_marker)}, sort_keys=True))
            return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, providers.VaultError) as exc:
        print(json.dumps({"error": f"vault_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_pki(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
        pki_dir = state_dir / "pki"
        operator_dir = state_dir / "operator_keys"
        v = _open_cli_vault(state_dir, use_os_keyring=True)
        action = args.pki_cmd
        now = int(time.time())

        with closing(ledger.open_db(db_arg)) as db:
            if action == "init":
                root_pw_raw = (
                    os.environ.get(args.root_passphrase_env, "").strip()
                    if getattr(args, "root_passphrase_env", None)
                    else ""
                )
                root_pw = root_pw_raw.encode("utf-8") if root_pw_raw else None
                bundle = pki_ca.create_ca_hierarchy(
                    db,
                    organization=args.org,
                    root_key_passphrase=root_pw,
                    now=now,
                )
                pki_dir.mkdir(parents=True, exist_ok=True)
                operator_dir.mkdir(parents=True, exist_ok=True)
                if os.name == "posix":
                    try:
                        os.chmod(operator_dir, 0o700)
                    except OSError:
                        pass
                pki_ca.write_pem_atomic(pki_dir / "root_ca.pem", bundle.root_cert.cert_pem, mode=0o644)
                pki_ca.write_pem_atomic(pki_dir / "intermediate_ca.pem", bundle.intermediate_cert.cert_pem, mode=0o644)
                # Offline Root CA private key is written ONLY to operator_keys/pki_root_ca.key (0600), NEVER vault.enc!
                root_key_path = pki_ca.write_pem_atomic(
                    operator_dir / "pki_root_ca.key",
                    bundle.root_cert.private_key_pem,
                    mode=0o600,
                )
                if not v.is_locked:
                    v.set_secret(
                        "pki.intermediate_key_pem",
                        bundle.intermediate_cert.private_key_pem.decode("utf-8"),
                        category="pki",
                        now=now,
                    )
                print(
                    json.dumps(
                        {
                            "root_cert_id": bundle.root_cert.cert_id,
                            "intermediate_cert_id": bundle.intermediate_cert.cert_id,
                            "pki_dir": str(pki_dir),
                            "root_key_path": str(root_key_path),
                            "vault_state": v.state.value,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "issue":
                icert_path = pki_dir / "intermediate_ca.pem"
                ikey_box = v.get_secret("pki.intermediate_key_pem")
                if not icert_path.exists() or ikey_box is None:
                    print(json.dumps({"error": "pki_ca_not_initialized_or_vault_locked", "vault_state": v.state.value}, sort_keys=True))
                    return 1
                leaf = pki_ca.issue_mtls_leaf_certificate(
                    db,
                    issuer_cert_pem=_safe_read_bytes(icert_path, max_bytes=256 * 1024),
                    issuer_key_pem=ikey_box.reveal().encode("utf-8"),
                    common_name=args.cn,
                    dns_sans=tuple(args.dns_san or ()),
                    ip_sans=tuple(args.ip_san or ()),
                    ttl_seconds=int(args.ttl),
                    now=now,
                )
                safe_cn = re.sub(r"[^a-zA-Z0-9._-]", "_", args.cn)[:64]
                cert_out = pki_ca.write_pem_atomic(pki_dir / f"leaf_{safe_cn}.pem", leaf.cert_pem, mode=0o644)
                key_out = pki_ca.write_pem_atomic(pki_dir / f"leaf_{safe_cn}.key", leaf.private_key_pem, mode=0o600)
                print(
                    json.dumps(
                        {
                            "cert_id": leaf.cert_id,
                            "common_name": leaf.common_name,
                            "serial_hex": leaf.serial_hex,
                            "not_after": leaf.not_after,
                            "cert_path": str(cert_out),
                            "key_path": str(key_out),
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "renew":
                icert_path = pki_dir / "intermediate_ca.pem"
                icert_pem = _safe_read_bytes(icert_path, max_bytes=256 * 1024) if icert_path.exists() else None
                ikey_box = v.get_secret("pki.intermediate_key_pem")
                res = pki_ca.check_and_renew_due_certificates(
                    db,
                    now=now,
                    issuer_cert_pem=icert_pem,
                    issuer_key_loader=(lambda: ikey_box.reveal().encode("utf-8")) if ikey_box is not None else None,
                    vault=v,
                    vault_state=v.state.value,
                )
                print(
                    json.dumps(
                        {
                            "vault_state": v.state.value,
                            "results": [
                                {
                                    "cert_id": r.cert_id,
                                    "status": r.status,
                                    "reason_code": r.reason_code,
                                    "check_state": r.check_state.value,
                                }
                                for r in res
                            ],
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "status":
                has_tbl = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pki_certificates'").fetchone()
                rows = (
                    db.execute("SELECT cert_id, common_name, role, status, not_after FROM pki_certificates ORDER BY not_after DESC").fetchall()
                    if has_tbl
                    else []
                )
                print(
                    json.dumps(
                        {
                            "vault_state": v.state.value,
                            "certificates": [dict(r) for r in rows],
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"pki_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_ssh_jit(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
        v = _open_cli_vault(state_dir, use_os_keyring=True)
        action = args.ssh_jit_cmd
        now = int(time.time())

        with closing(ledger.open_db(db_arg)) as db:
            if action == "issue":
                if v.is_locked:
                    print(json.dumps({"error": providers.VAULT_LOCKED}, sort_keys=True))
                    return 1
                ca_box = v.get_secret("ssh_ca.private_key_pem")
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

                if ca_box is None:
                    ca_priv_pem, ca_pub_line = jit_access.generate_ssh_ed25519_keypair(comment="karak-ssh-ca")
                    v.set_secret("ssh_ca.private_key_pem", ca_priv_pem.decode("utf-8"), category="ssh_ca", now=now)
                    _safe_write_text(state_dir / "ssh_ca.pub", ca_pub_line + "\n", mode=0o644)
                    loaded = serialization.load_pem_private_key(ca_priv_pem, password=None)
                else:
                    loaded = serialization.load_pem_private_key(ca_box.reveal().encode("utf-8"), password=None)
                if not isinstance(loaded, Ed25519PrivateKey):
                    raise ValueError("invalid_ssh_ca_key")
                ca_priv = loaded

                pubkey_line = args.pubkey
                if not pubkey_line:
                    _, pubkey_line = jit_access.generate_ssh_ed25519_keypair(comment=f"ephemeral-{args.principal}")
                with jit_access.SshCaSigner(ca_priv) as signer:
                    cert = signer.sign_certificate(
                        db,
                        subject_public_key_openssh=pubkey_line,
                        principals=(args.principal,),
                        cert_type=args.cert_type,
                        session_id=str(args.session_id or ""),
                        ttl_seconds=int(args.ttl),
                        now=now,
                    )
                print(
                    json.dumps(
                        {
                            "lease_id": cert.lease_id,
                            "serial": cert.serial,
                            "principals": list(cert.principals),
                            "valid_after": cert.valid_after,
                            "valid_before": cert.valid_before,
                            "cert_line": cert.cert_line,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "revoke":
                serials = jit_access.revoke_ssh_jit_leases(
                    db,
                    lease_id=str(args.lease_id or ""),
                    principal=str(args.principal or ""),
                    session_id=str(args.session_id or ""),
                    now=now,
                )
                print(json.dumps({"revoked_serials": list(serials)}, sort_keys=True))
                return 0

            if action == "status":
                has_tbl = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ssh_jit_leases'").fetchone()
                rows = (
                    db.execute("SELECT lease_id, serial, cert_type, principals_json, status, expires_at FROM ssh_jit_leases ORDER BY expires_at DESC").fetchall()
                    if has_tbl
                    else []
                )
                print(json.dumps({"ssh_jit_leases": [dict(r) for r in rows]}, sort_keys=True, indent=2))
                return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"ssh_jit_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_budget(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
        now = int(time.time())

        cfg_doc = _load_patrol_json(state_dir)
        budget_doc: dict[str, Any] = dict(
            cfg_doc.get("budget") or {"daily_max_usd": 2.00, "monthly_max_usd": 20.00, "max_usd_per_minute": 0.20}
        )
        state_dir.mkdir(parents=True, exist_ok=True)
        with closing(ledger.open_db(db_arg)) as db:
            existing_ov = patrol.get_budget_override(db)
            if existing_ov is not None:
                budget_doc.update(existing_ov)

            # Store runtime budget overrides in SQLite so sealed patrol.json stays untouched (BaselineSeal intact!).
            if args.budget_cmd == "set":
                if args.daily_max_usd is not None:
                    budget_doc["daily_max_usd"] = max(0.0, float(args.daily_max_usd))
                if args.monthly_max_usd is not None:
                    budget_doc["monthly_max_usd"] = max(0.0, float(args.monthly_max_usd))
                budget_doc = patrol.set_budget_override(
                    db,
                    daily_max_usd=float(budget_doc.get("daily_max_usd", 2.0)),
                    monthly_max_usd=float(budget_doc.get("monthly_max_usd", 20.0)),
                    max_usd_per_minute=float(budget_doc.get("max_usd_per_minute", 0.20)),
                    now=now,
                )
            elif args.budget_cmd == "topup":
                amt = max(0.0, float(args.amount))
                new_daily = round(float(budget_doc.get("daily_max_usd", 2.0)) + amt, 4)
                new_monthly = round(float(budget_doc.get("monthly_max_usd", 20.0)) + amt, 4)
                budget_doc = patrol.set_budget_override(
                    db,
                    daily_max_usd=new_daily,
                    monthly_max_usd=new_monthly,
                    max_usd_per_minute=float(budget_doc.get("max_usd_per_minute", 0.20)),
                    now=now,
                )

            bcfg = patrol.TokenBudgetConfig(
                daily_max_usd=float(budget_doc.get("daily_max_usd", 2.0)),
                monthly_max_usd=float(budget_doc.get("monthly_max_usd", 20.0)),
                max_usd_per_minute=float(budget_doc.get("max_usd_per_minute", 0.20)),
            )
            snap = patrol.TokenLedger(bcfg).usage_summary(db, now=now)
        print(json.dumps({"limits": budget_doc, "usage": asdict(snap)}, sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"budget_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_baseline(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        seal_path = state_dir / "baseline_seal.json"
        pub_path = state_dir / "baseline_verify.pub"
        priv_path = state_dir / "operator_keys" / "baseline_sign.key"
        cfg_path = state_dir / "patrol.json"
        base_path = state_dir / "baseline.json"
        integrity_root = (
            Path(args.integrity_root).resolve(strict=True)
            if args.integrity_root
            else Path(__file__).resolve().parent
        )
        if surface.is_private_path(integrity_root):
            raise PermissionError("private_path_forbidden")

        if args.baseline_cmd == "show":
            seal = self_defense.BaselineSeal.load(seal_path)
            print(
                json.dumps(
                    {
                        "version": seal.version,
                        "sealed_at": seal.sealed_at,
                        "files_count": len(seal.code_manifest),
                        "patrol_config_sha256": seal.patrol_config_sha256,
                        "baselines_sha256": seal.baselines_sha256,
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            return 0

        if args.baseline_cmd == "verify":
            pub = self_defense.load_public_key(pub_path)
            verifier = self_defense.BaselineVerifier(
                seal_path=seal_path,
                public_key=pub,
                integrity_root=integrity_root,
                patrol_config_path=cfg_path if cfg_path.exists() else None,
                baseline_files={"host_baseline": base_path} if base_path.exists() else None,
            )
            res = verifier.verify()
            print(json.dumps(asdict(res), sort_keys=True, indent=2))
            return 0 if res.valid else 2

        if args.baseline_cmd == "re-seal":
            now_ts = int(time.time())
            priv = self_defense.load_private_key(priv_path)
            seal = self_defense.BaselineSeal.create(
                integrity_root=integrity_root,
                private_key=priv,
                patrol_config_path=cfg_path if cfg_path.exists() else None,
                baseline_files={"host_baseline": base_path} if base_path.exists() else None,
                now=now_ts,
            )
            seal.save(seal_path)
            db_file = state_dir / "guard.sqlite"
            db_synced = False
            if db_file.exists() and not db_file.is_symlink():
                digests = guard_loop._collect_integrity_files(integrity_root)
                with closing(ledger.open_db(db_file)) as db:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        guard_loop._init_guard_tables(db)
                        db.execute("DELETE FROM guard_baseline_digests")
                        db.executemany(
                            "INSERT INTO guard_baseline_digests(path, sha256, recorded_at) VALUES(?,?,?)",
                            [(rel, digest, now_ts) for rel, digest in sorted(digests.items())],
                        )
                db_synced = True
            print(
                json.dumps(
                    {
                        "resealed": True,
                        "sealed_at": seal.sealed_at,
                        "files_count": len(seal.code_manifest),
                        "guard_digests_synced": db_synced,
                    },
                    sort_keys=True,
                )
            )
            return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, FileNotFoundError) as exc:
        print(json.dumps({"error": f"baseline_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_watchdog_check(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        hb_path = Path(args.heartbeat) if args.heartbeat else (state_dir / "heartbeat.json")
        if surface.is_private_path(hb_path):
            raise PermissionError("private_path_forbidden")
        raw_key = os.environ.get(args.hmac_key_env, "") if args.hmac_key_env else ""
        if not raw_key:
            vpath = state_dir / "vault.enc"
            if vpath.exists():
                try:
                    v = _open_cli_vault(state_dir, use_os_keyring=True)
                    if not v.is_locked:
                        hb_box = v.get_secret("patrol.heartbeat_hmac_key")
                        if hb_box is not None:
                            raw_key = hb_box.reveal()
                except (OSError, ValueError, providers.VaultError):
                    pass
        if not raw_key:
            print(json.dumps({"healthy": False, "status": "MISSING_HMAC_KEY_ENV"}, sort_keys=True))
            return 1
        rep = self_defense.watchdog_check(
            hb_path,
            hmac_key=raw_key.encode("utf-8"),
            max_age_seconds=int(args.max_age),
            now=int(time.time()),
        )
        print(json.dumps(asdict(rep), sort_keys=True, indent=2))
        return 0 if rep.healthy else 2
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": f"watchdog_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_ports(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        with closing(ledger.open_db(db_arg)) as db:
            watcher = device_ports.DevicePortWatcher(db)
            rep = watcher.scan_cycle(now=now)
            recorded = 0
            if args.record_baseline and rep.listeners:
                recorded = watcher.record_baseline(rep.listeners, approved_by="operator", now=now)
        payload = {
            "ts": rep.ts,
            "check_state": rep.check_state.value,
            "observation_tier": rep.observation_tier.value,
            "listeners_count": len(rep.listeners),
            "outbound_count": len(rep.outbound_events),
            "baseline_recorded": recorded,
            "limitations": list(rep.limitations),
            "alerts": [
                {
                    "rule_code": a.rule_code,
                    "severity": a.severity,
                    "confidence": a.confidence,
                    "entity_key": a.entity_key,
                    "target_id": a.target_id,
                    "safe_summary": a.safe_summary,
                }
                for a in rep.alerts
            ],
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"ports_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_malware(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        with closing(ledger.open_db(db_arg)) as db:
            if args.scan:
                if surface.is_private_path(args.scan):
                    raise PermissionError("private_path_forbidden")
                target = Path(args.scan).resolve(strict=True)
                if surface.is_private_path(target):
                    raise PermissionError("private_path_forbidden")
                bscan = malware_guard.BinaryArtifactScanner(db)
                if target.is_file():
                    rep = bscan.scan_file(target, now=now)
                    payload: dict[str, Any] = {
                        "path": rag_guard.sanitize_for_model_context(rep.path),
                        "sha256": rep.sha256,
                        "file_format": rep.file_format,
                        "tier1_hash_match": rep.tier1_hash_match,
                        "risk_score": rep.risk_score,
                        "severity": rep.severity,
                        "coverage_state": rep.coverage_state.value,
                    }
                    print(json.dumps(payload, sort_keys=True, indent=2))
                    return 2 if rep.severity in {"HIGH", "CRITICAL"} else 0
                pmon = malware_guard.PersistenceMonitor(db)
                entries, omitted = pmon.scan_filesystem_paths((target,), kind="scan")
                prep = pmon.evaluate_entries(entries, now=now, omitted_files=omitted)
                print(
                    json.dumps(
                        {
                            "entries_scanned": len(entries),
                            "omitted_files": prep.omitted_files,
                            "check_state": prep.check_state.value,
                            "alerts": [
                                {"rule_code": a.rule_code, "severity": a.severity, "summary": a.safe_summary}
                                for a in prep.alerts
                            ],
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 2 if prep.alerts else 0
            pmon = malware_guard.PersistenceMonitor(db)
            btm = pmon.collect_btm_entries()
            print(json.dumps({"btm_entries": len(btm), "ts": now}, sort_keys=True, indent=2))
            return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"malware_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_spyware(args: argparse.Namespace) -> int:
    try:
        if surface.is_private_path(args.path):
            raise PermissionError("private_path_forbidden")
        db_arg = _resolve_cli_db(args)
        with closing(ledger.open_db(db_arg)) as db:
            rep = spyware_inspector.inspect_app_bundle(
                args.path,
                app_id=str(args.app_id or ""),
                db=db,
                now=int(time.time()),
            )
        payload = {
            "app_id": rep.app_id,
            "bundle_manifest_sha256": rep.bundle_manifest_sha256,
            "risk_score": rep.risk_score,
            "risk_tier": rep.risk_tier,
            "zero_disk_ram_override": rep.zero_disk_ram_override,
            "coverage_state": rep.coverage_state.value,
            "omitted_files": rep.omitted_files,
            "sidecars_flagged": sum(1 for s in rep.sidecars if s.opaque_ciphertext_flag),
            "clusters": [{"cluster": h.cluster_id, "points": h.points} for h in rep.cluster_hits],
            "evidence_id": rep.evidence_id,
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 2 if rep.risk_tier.upper().startswith(("HIGH", "CRITICAL")) else 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"spyware_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_intel(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        action = args.intel_cmd
        with closing(ledger.open_db(db_arg)) as db:
            if action == "sync":
                res = intel_collectors.sync_tier1_feeds(db, now=now)
                print(
                    json.dumps(
                        {
                            k: {
                                "ok": v.ok,
                                "item_count": v.item_count,
                                "check_state": v.check_state.value,
                                "reason": v.reason,
                                "error": v.error,
                            }
                            for k, v in res.items()
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
            if action == "radar":
                if args.feed_url:
                    cres, items = intel_collectors.collect_rss_feed(db, feed_url=args.feed_url, now=now)
                    print(
                        json.dumps(
                            {"collector": asdict(cres), "ingested": len(items)},
                            sort_keys=True,
                            indent=2,
                            default=str,
                        )
                    )
                    return 0
                has_tbl = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='intel_osint_iocs'").fetchone()
                rows = (
                    db.execute("SELECT candidate_id, kind, value, trust_score, status FROM intel_osint_iocs ORDER BY rowid DESC LIMIT 50").fetchall()
                    if has_tbl
                    else []
                )
                print(json.dumps({"osint_iocs": [dict(r) for r in rows]}, sort_keys=True, indent=2))
                return 0
            if action == "ingest-post":
                ing = intel_collectors.ingest_post(
                    db,
                    source_kind=args.source_kind,
                    source_url=args.source_url,
                    author=args.author,
                    raw_text=args.text,
                    now=now,
                )
                print(json.dumps(asdict(ing), sort_keys=True, indent=2, default=str))
                return 0
            if action == "triage":
                has_tbl = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='intel_osint_candidates'").fetchone()
                rows = (
                    db.execute("SELECT candidate_id, source_kind, status, injection_detected, ingested_at FROM intel_osint_candidates ORDER BY ingested_at DESC LIMIT 50").fetchall()
                    if has_tbl
                    else []
                )
                print(json.dumps({"candidates": [dict(r) for r in rows]}, sort_keys=True, indent=2))
                return 0
            if action == "promote":
                ok, reason = threat_intel.promote_osint_candidate(
                    db,
                    args.candidate_id,
                    approver=args.approver,
                    approvers=frozenset({args.approver}),
                    now=now,
                )
                print(json.dumps({"promoted": ok, "reason": reason}, sort_keys=True))
                return 0 if ok else 1
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"intel_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_intel_hub(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        action = args.hub_cmd

        if action == "validate":
            raw = _safe_read_text(args.file, max_bytes=4 * 1024 * 1024)
            fmt_norm = "stix21" if args.format == "stix" else args.format
            parsed = intel_hub.parse_bundle(fmt_norm, raw)
            print(
                json.dumps(
                    {
                        "format": args.format,
                        "valid": parsed.valid,
                        "indicators_count": len(parsed.extracted_ips) + len(parsed.extracted_domains) + len(parsed.extracted_hashes),
                        "rule_count": parsed.rule_count,
                        "attack_techniques": list(parsed.attack_techniques),
                        "check_state": parsed.check_state.value,
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            return 0

        with closing(ledger.open_db(db_arg)) as db:
            if action == "import":
                if args.stage_prepackaged:
                    staged = intel_hub.stage_prepackaged_bundles(db, staged_by=args.actor, now=now)
                    print(
                        json.dumps(
                            {"staged": [b.bundle_id for b in staged]},
                            sort_keys=True,
                            indent=2,
                        )
                    )
                    return 0
                if not args.file or not args.format:
                    print(json.dumps({"error": "file_and_format_required"}, sort_keys=True))
                    return 1
                raw = _safe_read_text(args.file, max_bytes=4 * 1024 * 1024)
                fmt_norm = "stix21" if args.format == "stix" else args.format
                b = intel_hub.stage_bundle(
                    db,
                    name=args.name or Path(args.file).stem,
                    format_kind=fmt_norm,
                    raw_content=raw,
                    staged_by=args.actor,
                    now=now,
                )
                print(
                    json.dumps(
                        {
                            "bundle_id": b.bundle_id,
                            "status": b.status,
                            "content_sha256": b.content_sha256,
                            "check_state": b.check_state.value,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "approve":
                b = intel_hub.approve_bundle(
                    db,
                    args.bundle_id,
                    approver=args.approver,
                    approvers=frozenset({args.approver}),
                    now=now,
                )
                print(
                    json.dumps(
                        {
                            "bundle_id": b.bundle_id,
                            "status": b.status,
                            "approver_1": b.approver_1,
                            "approver_2": b.approver_2,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "list":
                bundles = intel_hub.list_bundles(db, status=args.status)
                print(
                    json.dumps(
                        {
                            "bundles": [
                                {
                                    "bundle_id": b.bundle_id,
                                    "name": b.name,
                                    "format_kind": b.format_kind,
                                    "status": b.status,
                                    "approver_1": b.approver_1,
                                    "approver_2": b.approver_2,
                                    "attack_techniques": list(b.attack_techniques),
                                }
                                for b in bundles
                            ]
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0

            if action == "export-navigator":
                layer = intel_hub.export_hub_navigator_layer(db, active_only=not args.include_staged)
                rendered = json.dumps(layer, sort_keys=True, indent=2) + "\n"
                if args.out:
                    _safe_write_text(args.out, rendered, mode=0o644)
                print(rendered, end="")
                return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, LookupError) as exc:
        print(json.dumps({"error": f"intel_hub_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_deception(args: argparse.Namespace) -> int:
    try:
        state_dir = _resolve_state_dir(args.state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
        now = int(time.time())
        action = args.dec_cmd
        with closing(ledger.open_db(db_arg)) as db:
            hm = deception.HoneyfileManager(db)
            if action == "init":
                base = Path(args.base_dir) if args.base_dir else (state_dir / "decoys")
                if surface.is_private_path(base):
                    raise PermissionError("private_path_forbidden")
                recs = hm.deploy_default_decoys(base, now=now)
                atime = hm.run_atime_self_test(base)
                print(
                    json.dumps(
                        {
                            "deployed": [{"id": r.honeyfile_id, "path": r.path, "kind": r.kind} for r in recs],
                            "atime_self_test": {"supported": atime.atime_supported, "check_state": atime.check_state.value},
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
            deception_state_path = state_dir / "deception_honeypots.json"
            if action == "arm":
                hp = deception.LocalhostHoneypotManager(db)
                bindings = hp.arm()
                out = [asdict(b) for b in bindings]
                hp.disarm()
                state_doc = {
                    "armed": True,
                    "updated_at": now,
                    "ports": [b["port"] for b in out if b.get("bound")],
                    "bindings": out,
                }
                _safe_write_text(deception_state_path, json.dumps(state_doc, sort_keys=True, indent=2) + "\n", mode=0o600)
                print(json.dumps({"armed": True, "armed_probe": out, "state_path": str(deception_state_path)}, sort_keys=True, indent=2))
                return 0
            if action == "status":
                files = hm.list_honeyfiles()
                hp_state: dict[str, Any] = {"armed": False, "ports": []}
                if deception_state_path.exists():
                    try:
                        hp_state = json.loads(_safe_read_text(deception_state_path, max_bytes=256 * 1024))
                    except (OSError, ValueError):
                        hp_state = {"armed": False, "ports": []}
                print(
                    json.dumps(
                        {
                            "honeyfiles": [{"id": r.honeyfile_id, "path": r.path, "kind": r.kind} for r in files],
                            "honeypots": hp_state,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
            if action in {"disarm", "release-port"}:
                hp_state: dict[str, Any] = {"armed": False, "updated_at": now, "ports": [], "released_ports": []}
                if deception_state_path.exists():
                    try:
                        loaded = json.loads(_safe_read_text(deception_state_path, max_bytes=256 * 1024))
                        if isinstance(loaded, dict):
                            hp_state.update(loaded)
                    except (OSError, ValueError):
                        pass
                raw_ports = hp_state.get("ports", [])
                raw_released = hp_state.get("released_ports", [])
                ports_list = [int(p) for p in raw_ports if isinstance(p, int)] if isinstance(raw_ports, list) else []
                released = [int(p) for p in raw_released if isinstance(p, int)] if isinstance(raw_released, list) else []
                if action == "disarm":
                    hp_state["armed"] = False
                    hp_state["ports"] = []
                else:
                    if args.port > 0:
                        ports_list = [p for p in ports_list if p != int(args.port)]
                        if int(args.port) not in released:
                            released.append(int(args.port))
                    hp_state["ports"] = ports_list
                    hp_state["released_ports"] = released
                    if not ports_list:
                        hp_state["armed"] = False
                hp_state["updated_at"] = now
                _safe_write_text(deception_state_path, json.dumps(hp_state, sort_keys=True, indent=2) + "\n", mode=0o600)
                print(
                    json.dumps(
                        {"action": action, "port": args.port, "armed": hp_state["armed"], "ports": hp_state["ports"], "ok": True},
                        sort_keys=True,
                    )
                )
                return 0
            if action == "allow":
                hm.allow(subject_kind=args.subject_kind, value=args.value, reason=args.reason, now=now)
                print(json.dumps({"allowed": True, "subject_kind": args.subject_kind, "value": args.value}, sort_keys=True))
                return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"deception_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_easm(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        with closing(ledger.open_db(db_arg)) as db:
            rep = easm.scan_ct_logs(
                db,
                args.domain,
                now=int(time.time()),
                known_hosts=tuple(args.known_host or ()),
            )
        payload = {
            "domain": rep.domain,
            "check_state": rep.check_state.value,
            "assets_count": len(rep.assets),
            "shadow_subdomains": list(rep.shadow_subdomains),
            "cert_drifts": list(rep.cert_drifts),
            "expired_certs": list(rep.expired_certs),
            "wildcards": list(rep.wildcards),
            "error": rep.error,
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"easm_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_risk(args: argparse.Namespace) -> int:
    try:
        target_id = "karak-host"
        vulns: list[risk_engine.VulnerabilityInput] = []
        if args.target:
            if surface.is_private_path(args.target):
                raise PermissionError("private_path_forbidden")
            tpath = Path(args.target).resolve(strict=True)
            if surface.is_private_path(tpath):
                raise PermissionError("private_path_forbidden")
            target_id = tpath.name or "workspace"
            if tpath.is_dir():
                scan = scanner.scan_workspace(tpath)
                for f in scan.findings[:20]:
                    vulns.append(
                        risk_engine.VulnerabilityInput(
                            vuln_id=f.finding_id,
                            asset_criticality=7.0,
                            in_cisa_kev=False,
                            epss_score=0.25,
                        )
                    )
        assessment = risk_engine.assess_risk(
            target_id=target_id,
            vulnerabilities=vulns or None,
            seed=int(args.seed),
            iterations=int(args.iterations),
        )
        print(json.dumps(risk_engine.risk_assessment_to_dict(assessment), sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": f"risk_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_playbook(args: argparse.Namespace) -> int:
    try:
        if args.pb_cmd == "list":
            specs = playbooks.list_playbooks()
            print(
                json.dumps(
                    {
                        "playbooks": [
                            {
                                "playbook_id": s.playbook_id,
                                "category": s.category,
                                "title": s.title,
                                "mitre_attack": list(s.mitre_attack),
                                "mitre_d3fend": list(s.mitre_d3fend),
                            }
                            for s in specs
                        ]
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            return 0
        if args.pb_cmd == "run":
            res = playbooks.run_playbook(args.playbook_id, seed=int(args.seed))
            payload = {
                "playbook_id": res.playbook_id,
                "status": res.status,
                "steps_executed": [asdict(s) for s in res.steps_executed],
                "mitre_attack": list(res.mitre_attack),
                "mitre_d3fend": list(res.mitre_d3fend),
                "mitre_atlas": list(res.mitre_atlas),
                "mitre_f3": list(res.mitre_f3),
                "nist_csf2": list(res.nist_csf2),
                "nist_ai_rmf": list(res.nist_ai_rmf),
                "evidence_ids": list(res.evidence_ids),
                "llm_tokens_used": res.llm_tokens_used,
                "summary": res.summary,
                "recommendations": list(res.recommendations),
            }
            print(json.dumps(payload, sort_keys=True, indent=2))
            return 0
    except (ValueError, KeyError, LookupError) as exc:
        print(json.dumps({"error": f"playbook_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_oss(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        with closing(ledger.open_db(db_arg)) as db:
            if args.oss_cmd == "pin" and args.tool:
                cap = oss_orchestrator.detect_and_pin_tool(db, args.tool, auto_pin=True, now=now)
                caps = {cap.tool_name: cap}
            else:
                caps = oss_orchestrator.discover_oss_capabilities(
                    db, auto_pin=(args.oss_cmd == "pin"), now=now
                )
        payload = {
            name: {
                "binary_path": cap.binary_path,
                "sha256": cap.sha256,
                "status": cap.status,
                "check_state": cap.check_state.value,
                "fallback_reason": cap.fallback_reason,
            }
            for name, cap in sorted(caps.items())
        }
        print(json.dumps(payload, sort_keys=True, indent=2))
        return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"oss_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_containment(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        with closing(ledger.open_db(db_arg)) as db:
            if args.contain_cmd == "list":
                leases = containment.list_containment_leases(db, active_only=bool(args.active_only))
                print(json.dumps({"leases": list(leases)}, sort_keys=True, indent=2))
                return 0
            if args.contain_cmd == "rollback":
                out = containment.rollback_containment(
                    db,
                    args.lease_id,
                    reason=str(args.reason or "operator_rollback"),
                    os_backend=host_os.get_host_os_backend(),
                    now=now,
                )
                print(json.dumps(asdict(out), sort_keys=True, indent=2))
                return 0 if out.rolled_back else 1
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, LookupError) as exc:
        print(json.dumps({"error": f"containment_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


_NON_HUMAN_OPERATOR_PREFIXES = (
    site_approvals.BLOCKED_ROLES | frozenset({"llm", "bot", "ai", "karak", "system", "auto", "daemon"})
)


def _validate_human_operator(operator: str) -> str:
    op = str(operator or "").strip()
    if not op or not site_approvals.NAME_RE.fullmatch(op):
        raise ValueError("invalid_operator_id")
    prefix = re.split(r"[._:/@-]", op.lower(), maxsplit=1)[0]
    if prefix in _NON_HUMAN_OPERATOR_PREFIXES:
        raise PermissionError(f"non_human_operator_forbidden:{op}")
    return op


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower()
    if h == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(h)
        if getattr(addr, "ipv4_mapped", None) is not None:
            return False
        return bool(addr.is_loopback)
    except ValueError:
        return False


def _cmd_approvals(args: argparse.Namespace) -> int:
    try:
        db_arg = _resolve_cli_db(args)
        now = int(time.time())
        action = args.approvals_cmd
        with closing(ledger.open_db(db_arg)) as db:
            site_approvals._init(db)
            if action == "list":
                if args.all:
                    rows = db.execute(
                        "SELECT req_id, site, action, revision, requester, requested_at, expires, "
                        "decision, approver, decided_at, consumed_at "
                        "FROM approvals ORDER BY requested_at DESC LIMIT 200"
                    ).fetchall()
                else:
                    rows = db.execute(
                        "SELECT req_id, site, action, revision, requester, requested_at, expires, "
                        "decision, approver, decided_at, consumed_at "
                        "FROM approvals WHERE decision IS NULL AND consumed_at IS NULL AND expires > ? "
                        "ORDER BY requested_at DESC LIMIT 200",
                        (now,),
                    ).fetchall()
                items: list[dict[str, Any]] = []
                for r in rows:
                    req_id = str(r[0])
                    st = site_approvals.status(db, req_id, now)
                    if not args.all and st != "PENDING":
                        continue
                    items.append(
                        {
                            "req_id": req_id,
                            "site": str(r[1]),
                            "action": str(r[2]),
                            "revision": int(r[3]),
                            "requester": str(r[4]),
                            "requested_at": int(r[5]),
                            "expires": int(r[6]),
                            "status": st,
                            "decision": str(r[7]) if r[7] is not None else None,
                            "approver": str(r[8]) if r[8] is not None else None,
                            "decided_at": int(r[9]) if r[9] is not None else None,
                            "consumed_at": int(r[10]) if r[10] is not None else None,
                        }
                    )
                print(json.dumps({"count": len(items), "approvals": items}, sort_keys=True, indent=2))
                return 0

            if action in {"approve", "deny"}:
                operator = _validate_human_operator(args.operator)
                decision_code = "APPROVE" if action == "approve" else "DENY"
                alarms: list[str] = []
                verdict = site_approvals.decide(
                    db,
                    str(args.req_id).strip(),
                    operator,
                    decision_code,
                    now,
                    frozenset({operator}),
                    alarms.append,
                )
                audit.log_tool_call(
                    db,
                    ts=now,
                    tenant_id="cli",
                    user_id=operator,
                    session_id="cli-approvals",
                    job_id=f"approval:{str(args.req_id).strip()}",
                    retrieved_doc_ids=(),
                    tool_name="approval_decision",
                    validated_args={"req_id": str(args.req_id).strip(), "decision": verdict},
                    policy_verdict="ALLOW",
                    policy_reason="human_cli_approval",
                    policy_rev=1,
                )
                print(
                    json.dumps(
                        {
                            "req_id": str(args.req_id).strip(),
                            "decision": verdict,
                            "operator": operator,
                            "alarms": alarms,
                        },
                        sort_keys=True,
                        indent=2,
                    )
                )
                return 0
    except PermissionError as exc:
        print(json.dumps({"error": str(exc) or "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"approvals_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def _cmd_console(args: argparse.Namespace) -> int:
    try:
        host = str(args.host or "127.0.0.1").strip()
        if not _is_loopback_host(host):
            print(json.dumps({"error": f"console_loopback_only_host_forbidden:{host}"}, sort_keys=True))
            return 1
        port = int(args.port)
        if not (0 <= port <= 65535):
            print(json.dumps({"error": "invalid_console_port"}, sort_keys=True))
            return 1
        operator = _validate_human_operator(args.operator)
        state_dir = _detect_initialized_state_dir(args.state_dir, args.db)
        db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
        patrol_cfg = _load_patrol_json(state_dir)
        cfg_budget = dict(patrol_cfg.get("budget") or {})
        daily_max = float(cfg_budget.get("daily_max_usd", 2.0))
        monthly_max = float(cfg_budget.get("monthly_max_usd", 20.0))

        tok_env = str(getattr(args, "token_env", "") or "").strip()
        from_env = False
        if tok_env:
            session_token = os.environ.get(tok_env, "").strip()
            if not session_token:
                print(json.dumps({"error": "console_token_env_not_set"}, sort_keys=True))
                return 1
            from_env = True
        else:
            session_token = secrets.token_urlsafe(32)
        if len(session_token) < 16:
            print(json.dumps({"error": "console_token_too_short_min_16"}, sort_keys=True))
            return 1

        with closing(ledger.open_db(db_arg)) as db:
            patrol.init_patrol_tables(db)
            ov = patrol.get_budget_override(db)
            if ov is not None:
                ov_daily, ov_monthly = ov
                if ov_daily is not None:
                    daily_max = float(ov_daily)
                if ov_monthly is not None:
                    monthly_max = float(ov_monthly)
            patrol_mode = "DETERMINISTIC_SENTINEL_MODE"
            if state_dir is not None:
                try:
                    eng, _ = _hydrate_patrol_runtime(
                        db,
                        state_dir=state_dir,
                        mode="auto",
                        server_mode=False,
                        auto_contain=False,
                        targets=[],
                    )
                    patrol_mode = eng.mode.value
                except (ValueError, OSError, sqlite3.Error, providers.VaultError):
                    pass

            con = console_mod.CommandConsole(
                db,
                operator_tokens={session_token: operator},
                approvers=frozenset({operator}),
                state_dir=state_dir,
                patrol_mode=patrol_mode,
                daily_budget_usd=daily_max,
                monthly_budget_usd=monthly_max,
                db_path=(db_arg if isinstance(db_arg, Path) else None),
            )
            srv = console_mod.create_console_http_server(con, host=host, port=port)
            try:
                bound_host, bound_port = srv.server_address[:2]
                url_host = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
                payload: dict[str, Any] = {
                    "status": "listening" if not args.check_only else "ready",
                    "url": f"http://{url_host}:{bound_port}/",
                    "login_url": f"http://{url_host}:{bound_port}/login",
                    "host": str(bound_host),
                    "port": int(bound_port),
                    "operator": operator,
                    "token_source": "env" if from_env else "generated",
                    "patrol_mode": patrol_mode,
                    "state_dir": str(state_dir) if state_dir is not None else None,
                }
                if not from_env:
                    payload["session_token"] = session_token
                print(json.dumps(payload, sort_keys=True, indent=2), flush=True)
                if args.check_only:
                    return 0
                srv.serve_forever(poll_interval=0.5)
            except KeyboardInterrupt:
                return 0
            finally:
                srv.server_close()
        return 0
    except PermissionError as exc:
        print(json.dumps({"error": str(exc) or "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(json.dumps({"error": f"console_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1


def _cmd_forensics(args: argparse.Namespace) -> int:
    try:
        action = args.for_cmd
        now = int(time.time())
        if action == "verify":
            if surface.is_private_path(args.dossier_dir):
                raise PermissionError("private_path_forbidden")
            pub_key = None
            if args.pubkey:
                if surface.is_private_path(args.pubkey):
                    raise PermissionError("private_path_forbidden")
                pub_key = self_defense.load_public_key(args.pubkey)
            ok, reasons = forensics.verify_forensic_dossier(args.dossier_dir, public_key=pub_key)
            print(json.dumps({"valid": ok, "reasons": list(reasons)}, sort_keys=True, indent=2))
            return 0 if ok else 2

        if action == "collect":
            state_dir = _resolve_state_dir(args.state_dir)
            safe_inc = re.sub(r"[^a-zA-Z0-9._-]", "_", args.incident)[:64] or "incident"
            out_dir = Path(args.out) if args.out else (state_dir / "forensics" / safe_inc)
            if surface.is_private_path(out_dir):
                raise PermissionError("private_path_forbidden")
            volatile = None
            if args.pid is not None:
                backend = host_os.get_host_os_backend()
                pinfo = backend.get_process_info(int(args.pid))
                cs_summary = ""
                if pinfo.exe_path and not surface.is_private_path(pinfo.exe_path):
                    cs = backend.verify_codesign(pinfo.exe_path)
                    cs_summary = f"signed={cs.signed} valid={cs.valid_signature} team={cs.team_id} id={cs.signing_id}"
                proc_sockets: list[dict[str, Any]] = []
                try:
                    coll = backend.collect_sockets_and_processes()
                    for s in coll.sockets:
                        if s.pid == int(args.pid):
                            proc_sockets.append({
                                "protocol": s.protocol,
                                "local_ip": s.local_ip,
                                "local_port": s.local_port,
                                "remote_ip": s.remote_ip,
                                "remote_port": s.remote_port,
                                "state": s.state,
                            })
                except Exception:  # noqa: BLE001
                    pass
                volatile = forensics.capture_volatile_metadata(
                    platform_name=backend.platform_name,
                    pid=int(args.pid),
                    proc_start_ns=pinfo.proc_start_ns,
                    ppid=pinfo.ppid,
                    exe_path=pinfo.exe_path,
                    codesign_summary=cs_summary,
                    sockets=proc_sockets,
                    env_keys=tuple(sorted(k for k, _ in pinfo.env_items)),
                    os_permitted_metadata={
                        "comm": pinfo.comm,
                        "uid": pinfo.uid,
                        "check_state": pinfo.check_state.value,
                        "limitation_code": pinfo.limitation_code,
                    },
                )
            signing_key = None
            op_key_path = state_dir / "operator_keys" / "baseline_sign.key"
            if op_key_path.exists() and not op_key_path.is_symlink():
                try:
                    signing_key = self_defense.load_private_key(op_key_path)
                except (OSError, ValueError, PermissionError):
                    signing_key = None
            dossier = forensics.collect_forensic_dossier(
                incident_id=args.incident,
                out_dir=out_dir,
                target_ip=str(args.ip or ""),
                volatile=volatile,
                signing_key=signing_key,
                now=now,
            )
            dispatched: list[dict[str, Any]] = []
            if args.dispatch_abuse:
                db_arg = _resolve_db_arg(args.db, state_dir=state_dir)
                vpath = state_dir / "vault.enc"
                vault_obj = _open_cli_vault(state_dir, use_os_keyring=True) if vpath.exists() else None
                vstate = vault_obj.state.value if vault_obj is not None else providers.VAULT_LOCKED
                with closing(ledger.open_db(db_arg)) as db:
                    recs = forensics.dispatch_due_abuse_reports(db, now=now, vault=vault_obj, vault_state=vstate)
                    dispatched = [{"report_id": r.report_id, "status": r.status} for r in recs]
            payload = {
                "incident_id": dossier.incident_id,
                "out_dir": str(dossier.out_dir),
                "dossier_sha256": dossier.dossier_sha256,
                "artifact_hashes": dossier.artifact_hashes,
                "check_states": {k: v.value for k, v in dossier.check_states.items()},
                "limitations": list(dossier.limitations),
                "dispatched_abuse_reports": dispatched,
            }
            print(json.dumps(payload, sort_keys=True, indent=2))
            return 0
    except PermissionError:
        print(json.dumps({"error": "private_path_forbidden"}, sort_keys=True))
        return 1
    except (ValueError, OSError, sqlite3.Error, providers.VaultError) as exc:
        print(json.dumps({"error": f"forensics_error:{type(exc).__name__}:{exc}"}, sort_keys=True))
        return 1
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="karak",
        description="Karak v5.0.0 Autonomous Zero-Prompt Cross-OS Security Guard, Patrol & Service CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run 5-pass security audit & release exposure scan")
    p_audit.add_argument("path", help="Target repository/directory path")
    p_audit.add_argument("--sarif", default=None, metavar="OUT_PATH", help="Optional SARIF 2.1.0 report output path")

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

    p_svc = sub.add_parser("service", help="Render or install hardened systemd/launchd/Windows Task Scheduler units")
    p_svc.add_argument("action", choices=("render", "install", "uninstall"))
    p_svc.add_argument("--platform", choices=("systemd", "launchd", "windows-task"), default="systemd")
    p_svc.add_argument("--privilege-profile", choices=("unprivileged", "system_enforcer"), default="unprivileged")
    p_svc.add_argument("--mode", choices=("guard", "patrol"), default="guard")
    p_svc.add_argument("--server", action="store_true", help="Enable server-tier flags in patrol service")
    p_svc.add_argument("--system", action="store_true", help="Enforce system-wide install preflight check")
    p_svc.add_argument("--target-dir", default=None, help="Destination unit directory for install/uninstall")
    p_svc.add_argument("--db", default="/var/lib/karak/guard.sqlite", help="Guard SQLite DB path")
    p_svc.add_argument("--target", action="append", default=None, help="Guarded workspace path")

    p_mp = sub.add_parser("mcp-pin", help="Pin or verify MCP/agent config files against MCPoison mutations")
    p_mp.add_argument("action", choices=("pin", "verify"))
    p_mp.add_argument("config_path", help="Path to .mcp.json or agent config")
    p_mp.add_argument("--db", default=":memory:", help="SQLite pin DB path")
    p_mp.add_argument("--actor", default="owner.operator", help="Human operator pinning the config")
    p_mp.add_argument("--reset-quarantine", action="store_true", help="Explicitly clear quarantine on re-pin")

    p_ebpf = sub.add_parser("ebpf", help="Export Cilium Tetragon TracingPolicy YAML or seccomp-bpf sandbox profile")
    p_ebpf.add_argument("action", choices=("export-policy", "export-seccomp"))
    p_ebpf.add_argument("--policy-name", default="karak-ai-agent-zero-trust")
    p_ebpf.add_argument("--namespace", default="ai-agents")
    p_ebpf.add_argument("--include-edr-probes", action="store_true", help="Include host EDR socket & persistence kprobes")
    p_ebpf.add_argument("--out", default=None, help="Optional output file path")

    p_comp = sub.add_parser("compliance", help="Generate SHA-256 sealed OWASP ASI / NIST / SOC2 / EU AI Act evidence pack")
    p_comp.add_argument("--db", default=":memory:", help="SQLite guard DB path")

    # --- Karak v5 Subcommands ---
    p_init = sub.add_parser("init", help="Zero-prompt turnkey Karak v5 onboarding (vault, baseline, Ed25519 seal)")
    p_init.add_argument("--state-dir", default=None, help="State directory (default ~/.karak)")
    p_init.add_argument("--non-interactive", action="store_true", help="Never prompt on TTY")
    p_init.add_argument("--import-env", action="store_true", help="Import BYO AI API keys from environment variables")
    p_init.add_argument("--local-first", action="store_true", help="Prefer free local Ollama before cloud providers")
    p_init.add_argument("--server", action="store_true", help="Configure server-tier defaults")
    p_init.add_argument("--harden", action="store_true", help="Run CIS hardening audit during init")
    p_init.add_argument("--harden-apply", action="store_true", help="Apply hardening changes (requires explicit confirm flag)")
    p_init.add_argument("--yes-skip-confirm-rollback", action="store_true", help="Skip interactive confirm timer on non-interactive apply")
    p_init.add_argument("--init-deception", action="store_true", help="Deploy opt-in inert honeyfile decoys")
    p_init.add_argument("--qualify-models", action="store_true", help="Run qualify_model() against configured providers")
    p_init.add_argument("--install-service", action="store_true", help="Install OS daemon manifest")
    p_init.add_argument("--service-dir", default=None, help="Optional directory for installed service manifest")
    p_init.add_argument("--no-os-keyring", action="store_true", help="Skip OS keychain / secret service and use 0600 keyfile")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    p_up = sub.add_parser("up", help="Zero-prompt turnkey alias: init if needed + read-only harden audit + patrol")
    p_up.add_argument("--state-dir", default=None, help="State directory (default ~/.karak)")
    up_mode = p_up.add_mutually_exclusive_group()
    up_mode.add_argument("--once", action="store_true", help="Run one patrol cycle and exit (default)")
    up_mode.add_argument("--watch", action="store_true", help="Run continuous patrol loop")
    p_up.add_argument("--server", action="store_true", help="Enable server-tier profile")
    p_up.add_argument("--mode", choices=("auto", "deterministic"), default="auto")
    p_up.add_argument("--interval", type=float, default=5.0)
    p_up.add_argument("--local-first", action="store_true")
    p_up.add_argument("--import-env", action="store_true")
    p_up.add_argument("--harden", action="store_true")
    p_up.add_argument("--target", action="append", default=None, help="Optional guarded workspace target (vibe-coded app/repo)")
    p_up.add_argument("--auto-patch", action="store_true", help="Enable 3-verifier verified auto-patching (integrity, prevention, stability) on --target repos")
    p_up.add_argument("--auto-contain", action="store_true", help="Enable autonomous containment for verified >=0.95 signals")
    p_up.add_argument("--no-os-keyring", action="store_true", help="Skip OS keychain / secret service")
    p_up.add_argument("--json", action="store_true")

    p_patrol = sub.add_parser("patrol", help="Run autonomous zero-prompt multi-cadence security patrol")
    patrol_run = p_patrol.add_mutually_exclusive_group()
    patrol_run.add_argument("--once", action="store_true", help="Run one cycle and exit (default)")
    patrol_run.add_argument("--watch", action="store_true", help="Run continuous patrol loop")
    p_patrol.add_argument("--server", action="store_true", help="Enable server-tier defaults")
    p_patrol.add_argument("--mode", choices=("auto", "deterministic"), default="auto")
    p_patrol.add_argument("--interval", type=float, default=5.0)
    p_patrol.add_argument("--db", default=None, help="SQLite DB path (default <state-dir>/guard.sqlite or ':memory:')")
    p_patrol.add_argument("--state-dir", default=None, help="Optional initialized Karak state directory (auto-detects ~/.karak)")
    p_patrol.add_argument("--target", action="append", default=None, help="Optional guarded workspace target")
    p_patrol.add_argument("--auto-patch", action="store_true", help="Enable 3-verifier verified auto-patching (integrity, prevention, stability) on --target repos")
    p_patrol.add_argument("--auto-contain", action="store_true", help="Enable autonomous containment for verified >=0.95 signals")
    p_patrol.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="Show Karak autonomous patrol mode, budget, and subsystem posture")
    p_status.add_argument("--state-dir", default=None)
    p_status.add_argument("--db", default=None)
    p_status.add_argument("--json", action="store_true")

    p_harden = sub.add_parser("harden", help="Cross-OS CIS L1/L2 posture audit & firewall/SSH hardening")
    h_prof = p_harden.add_mutually_exclusive_group()
    h_prof.add_argument("--server", action="store_true")
    h_prof.add_argument("--workstation", action="store_true")
    h_act = p_harden.add_mutually_exclusive_group()
    h_act.add_argument("--apply", action="store_true")
    h_act.add_argument("--dry-run", action="store_true")
    p_harden.add_argument("--cis-level", type=int, choices=(1, 2), default=1)
    p_harden.add_argument("--enforce-jit-only", action="store_true")
    p_harden.add_argument("--allow-ssh-from", action="append", default=None, metavar="CIDR")
    p_harden.add_argument("--confirm-timeout", type=int, default=90)
    p_harden.add_argument("--yes-skip-confirm-rollback", action="store_true")
    p_harden.add_argument("--non-interactive", action="store_true")
    p_harden.add_argument("--platform", choices=("linux", "darwin", "windows"), default=None)
    p_harden.add_argument("--json", action="store_true")

    p_prov = sub.add_parser("provider", help="Manage BYO AI providers in unified AEAD vault.enc")
    prov_sub = p_prov.add_subparsers(dest="provider_cmd", required=True)
    for pname in ("list", "add", "test", "qualify", "reset-quota", "remove"):
        sp = prov_sub.add_parser(pname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if pname in {"add", "test", "qualify", "remove"}:
            sp.add_argument("--provider", required=True, choices=tuple(sorted(providers.PROVIDER_SPECS.keys())))
        if pname == "add":
            sp.add_argument("--api-key", default=None, help="Insecure plaintext API key (requires --allow-insecure-argv; prefer --api-key-env)")
            sp.add_argument("--api-key-env", default=None)
            sp.add_argument("--allow-insecure-argv", action="store_true", help="Explicitly allow plaintext --api-key on argv")
            sp.add_argument("--model", default="")
            sp.add_argument("--base-url", default="")
            sp.add_argument("--no-api-key", action="store_true", help="Allow keyless free-tier openai_compatible HTTPS endpoint")
            sp.add_argument("--uncensored", action="store_true", help="Mark model profile as uncensored (strict Zero-Authority Enclave)")
        if pname in {"test", "qualify"}:
            sp.add_argument("--model", default="")
        if pname == "qualify":
            sp.add_argument("--simulated-mode", choices=("clean", "rogue_leak", "rogue_bypass"), default=None)

    p_vault = sub.add_parser("vault", help="Manage secrets inside unified AEAD AES-256-GCM vault.enc")
    v_sub = p_vault.add_subparsers(dest="vault_cmd", required=True)
    for vname in ("set", "get", "rotate", "lock", "unlock-env"):
        sp = v_sub.add_parser(vname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--passphrase-env", default=None)
        sp.add_argument("--json", action="store_true")
        if vname in {"set", "get", "rotate"}:
            sp.add_argument("--name", required=True)
        if vname in {"set", "rotate"}:
            sp.add_argument("--value", default=None, help="Insecure plaintext value (requires --allow-insecure-argv; prefer --value-env)")
            sp.add_argument("--value-env", default=None)
            sp.add_argument("--allow-insecure-argv", action="store_true", help="Explicitly allow plaintext --value on argv")
        if vname == "set":
            sp.add_argument("--category", default="app")
        if vname == "get":
            sp.add_argument("--reveal", action="store_true")

    p_pki = sub.add_parser("pki", help="Manage Karak private X.509 Root/Intermediate CA & short-lived mTLS certs")
    pki_sub = p_pki.add_subparsers(dest="pki_cmd", required=True)
    for pkname in ("init", "issue", "renew", "status"):
        sp = pki_sub.add_parser(pkname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if pkname == "init":
            sp.add_argument("--org", default="Karak Zero-Trust PKI")
            sp.add_argument("--root-passphrase-env", default=None, help="Optional env var passphrase encrypting offline Root CA key")
        if pkname == "issue":
            sp.add_argument("--cn", required=True)
            sp.add_argument("--dns-san", action="append", default=None)
            sp.add_argument("--ip-san", action="append", default=None)
            sp.add_argument("--ttl", type=int, default=86400)

    p_ssh = sub.add_parser("ssh-jit", help="Issue, revoke, and inspect ephemeral OpenSSH CA certificates")
    ssh_sub = p_ssh.add_subparsers(dest="ssh_jit_cmd", required=True)
    for sname in ("issue", "revoke", "status"):
        sp = ssh_sub.add_parser(sname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if sname == "issue":
            sp.add_argument("--principal", required=True)
            sp.add_argument("--pubkey", default=None)
            sp.add_argument("--session-id", default="")
            sp.add_argument("--ttl", type=int, default=900)
            sp.add_argument("--cert-type", choices=("user", "host"), default="user")
        if sname == "revoke":
            sp.add_argument("--lease-id", default="")
            sp.add_argument("--principal", default="")
            sp.add_argument("--session-id", default="")

    p_bud = sub.add_parser("budget", help="Inspect or configure autonomous patrol USD token budgets")
    bud_sub = p_bud.add_subparsers(dest="budget_cmd", required=True)
    for bname in ("show", "set", "topup"):
        sp = bud_sub.add_parser(bname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if bname == "set":
            sp.add_argument("--daily-max-usd", type=float, default=None)
            sp.add_argument("--monthly-max-usd", type=float, default=None)
        if bname == "topup":
            sp.add_argument("--amount", type=float, required=True)

    p_base = sub.add_parser("baseline", help="Show, verify, or re-seal asymmetric Ed25519 BaselineSeal")
    base_sub = p_base.add_subparsers(dest="baseline_cmd", required=True)
    for bname in ("show", "verify", "re-seal"):
        sp = base_sub.add_parser(bname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--integrity-root", default=None)
        sp.add_argument("--json", action="store_true")

    p_wd = sub.add_parser("watchdog-check", help="Verify HMAC heartbeat.json and cross-OS daemon liveness")
    p_wd.add_argument("--state-dir", default=None)
    p_wd.add_argument("--heartbeat", default=None)
    p_wd.add_argument("--hmac-key-env", default="KARAK_HEARTBEAT_HMAC_KEY")
    p_wd.add_argument("--max-age", type=int, default=35)
    p_wd.add_argument("--json", action="store_true")

    p_ports = sub.add_parser("ports", help="Inspect host listening/outbound sockets and process attribution")
    p_ports.add_argument("--state-dir", default=None)
    p_ports.add_argument("--db", default=None)
    p_ports.add_argument("--record-baseline", action="store_true")
    p_ports.add_argument("--json", action="store_true")

    p_mal = sub.add_parser("malware", help="Run cross-OS persistence FIM or pure-Python Mach-O/ELF/PE binary scan")
    p_mal.add_argument("--scan", default=None, metavar="PATH")
    p_mal.add_argument("--state-dir", default=None)
    p_mal.add_argument("--db", default=None)
    p_mal.add_argument("--json", action="store_true")

    p_spy = sub.add_parser("spyware", help="Inspect desktop app bundles for covert sidecars (Umber Finch v1/v2)")
    spy_sub = p_spy.add_subparsers(dest="spy_cmd", required=True)
    p_spy_scan = spy_sub.add_parser("scan")
    p_spy_scan.add_argument("path", help="App bundle or directory path")
    p_spy_scan.add_argument("--app-id", default="")
    p_spy_scan.add_argument("--state-dir", default=None)
    p_spy_scan.add_argument("--db", default=None)
    p_spy_scan.add_argument("--json", action="store_true")

    p_int = sub.add_parser("intel", help="Live Tier-1 threat intel sync & Tier-2 quarantined OSINT radar")
    int_sub = p_int.add_subparsers(dest="intel_cmd", required=True)
    for iname in ("sync", "radar", "ingest-post", "triage", "promote"):
        sp = int_sub.add_parser(iname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if iname == "radar":
            sp.add_argument("--feed-url", default=None)
        if iname == "ingest-post":
            sp.add_argument("--source-kind", default="cli")
            sp.add_argument("--source-url", default="https://example.com/post")
            sp.add_argument("--author", default="analyst")
            sp.add_argument("--text", required=True)
        if iname == "promote":
            sp.add_argument("--candidate-id", required=True)
            sp.add_argument("--approver", required=True)

    p_hub = sub.add_parser("intel-hub", help="2-person approved Threat Intel Hub (STIX/MISP/Sigma/YARA/Suricata)")
    hub_sub = p_hub.add_subparsers(dest="hub_cmd", required=True)
    for hname in ("import", "validate", "approve", "list", "export-navigator"):
        sp = hub_sub.add_parser(hname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if hname in {"import", "validate"}:
            sp.add_argument("--format", choices=("stix", "misp", "sigma", "yara", "suricata"), default=None)
            sp.add_argument("--file", default=None)
        if hname == "import":
            sp.add_argument("--name", default="")
            sp.add_argument("--actor", default="owner.operator")
            sp.add_argument("--stage-prepackaged", action="store_true")
        if hname == "approve":
            sp.add_argument("--bundle-id", required=True)
            sp.add_argument("--approver", required=True)
        if hname == "list":
            sp.add_argument("--status", default=None)
        if hname == "export-navigator":
            sp.add_argument("--out", default=None)
            sp.add_argument("--include-staged", action="store_true")

    p_dec = sub.add_parser("deception", help="Manage inert honeyfiles and 127.0.0.1 localhost honeypots")
    dec_sub = p_dec.add_subparsers(dest="dec_cmd", required=True)
    for dname in ("init", "arm", "status", "disarm", "release-port", "allow"):
        sp = dec_sub.add_parser(dname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")
        if dname == "init":
            sp.add_argument("--base-dir", default=None)
        if dname in {"disarm", "release-port"}:
            sp.add_argument("--port", type=int, default=0)
        if dname == "allow":
            sp.add_argument("--subject-kind", required=True, choices=("comm", "exe_sha256", "exe_path", "signing_id"))
            sp.add_argument("--value", required=True)
            sp.add_argument("--reason", default="operator_allow")

    p_easm = sub.add_parser("easm", help="Pure-Python CT-log External Attack Surface Management")
    easm_sub = p_easm.add_subparsers(dest="easm_cmd", required=True)
    p_easm_scan = easm_sub.add_parser("scan")
    p_easm_scan.add_argument("--domain", required=True)
    p_easm_scan.add_argument("--known-host", action="append", default=None)
    p_easm_scan.add_argument("--state-dir", default=None)
    p_easm_scan.add_argument("--db", default=None)
    p_easm_scan.add_argument("--json", action="store_true")

    p_risk = sub.add_parser("risk", help="Quantitative FAIR Monte Carlo + CVSS 3.1 + CTEM + CSF 2.0/D3FEND risk")
    risk_sub = p_risk.add_subparsers(dest="risk_cmd", required=True)
    p_risk_a = risk_sub.add_parser("assess")
    p_risk_a.add_argument("--target", default=None)
    p_risk_a.add_argument("--seed", type=int, default=42)
    p_risk_a.add_argument("--iterations", type=int, default=2000)
    p_risk_a.add_argument("--json", action="store_true")

    p_pb = sub.add_parser("playbook", help="Deterministic DFIR/Hunting/Forensics/Risk playbooks (0 LLM tokens)")
    pb_sub = p_pb.add_subparsers(dest="pb_cmd", required=True)
    p_pb_list = pb_sub.add_parser("list")
    p_pb_list.add_argument("--json", action="store_true")
    p_pb_run = pb_sub.add_parser("run")
    p_pb_run.add_argument("playbook_id")
    p_pb_run.add_argument("--seed", type=int, default=42)
    p_pb_run.add_argument("--json", action="store_true")

    p_oss = sub.add_parser("oss", help="Auto-detect and TOFU-pin optional OSS security tools")
    oss_sub = p_oss.add_subparsers(dest="oss_cmd", required=True)
    for oname in ("status", "pin"):
        sp = oss_sub.add_parser(oname)
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--tool", default=None)
        sp.add_argument("--json", action="store_true")

    p_con = sub.add_parser("containment", help="List or roll back active 1-hour atomic containment leases")
    con_sub = p_con.add_subparsers(dest="contain_cmd", required=True)
    p_con_list = con_sub.add_parser("list")
    p_con_list.add_argument("--state-dir", default=None)
    p_con_list.add_argument("--db", default=None)
    p_con_list.add_argument("--active-only", action="store_true")
    p_con_list.add_argument("--json", action="store_true")
    p_con_rb = con_sub.add_parser("rollback")
    p_con_rb.add_argument("lease_id")
    p_con_rb.add_argument("--state-dir", default=None)
    p_con_rb.add_argument("--db", default=None)
    p_con_rb.add_argument("--reason", default="operator_rollback")
    p_con_rb.add_argument("--json", action="store_true")

    p_for = sub.add_parser("forensics", help="Collect & verify SHA-256/RFC 3161 sealed forensic custody dossiers")
    for_sub = p_for.add_subparsers(dest="for_cmd", required=True)
    p_for_c = for_sub.add_parser("collect")
    p_for_c.add_argument("--incident", required=True)
    p_for_c.add_argument("--ip", default="")
    p_for_c.add_argument("--pid", type=int, default=None)
    p_for_c.add_argument("--out", default=None)
    p_for_c.add_argument("--state-dir", default=None)
    p_for_c.add_argument("--db", default=None)
    p_for_c.add_argument("--dispatch-abuse", action="store_true")
    p_for_c.add_argument("--json", action="store_true")
    p_for_v = for_sub.add_parser("verify")
    p_for_v.add_argument("dossier_dir")
    p_for_v.add_argument("--pubkey", default=None)
    p_for_v.add_argument("--json", action="store_true")

    p_app = sub.add_parser("approvals", help="List, approve, or deny pending human approval requests")
    app_sub = p_app.add_subparsers(dest="approvals_cmd", required=True)
    p_app_list = app_sub.add_parser("list")
    p_app_list.add_argument("--state-dir", default=None)
    p_app_list.add_argument("--db", default=None)
    p_app_list.add_argument("--all", action="store_true", help="Include approved, denied, expired, and consumed rows")
    p_app_list.add_argument("--json", action="store_true")
    for aname in ("approve", "deny"):
        sp = app_sub.add_parser(aname)
        sp.add_argument("req_id", help="Approval request ID (e.g. k5-...)")
        sp.add_argument("--operator", required=True, help="Distinct human operator identity (e.g. sec.alice)")
        sp.add_argument("--state-dir", default=None)
        sp.add_argument("--db", default=None)
        sp.add_argument("--json", action="store_true")

    p_con_ui = sub.add_parser("console", help="Start the local-only zero-JS Karak Web Command Console")
    p_con_ui.add_argument("--state-dir", default=None)
    p_con_ui.add_argument("--db", default=None)
    p_con_ui.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1 or ::1 only)")
    p_con_ui.add_argument("--port", type=int, default=8787)
    p_con_ui.add_argument("--operator", default="owner.operator", help="Human operator identity")
    p_con_ui.add_argument("--token-env", default="", help="Optional env var holding >=16 char operator session token")
    p_con_ui.add_argument("--check-only", action="store_true", help="Bind, print startup metadata, and exit cleanly")
    p_con_ui.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args.path, args.sarif)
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
    if args.command == "service":
        return _cmd_service(
            args.action,
            args.platform,
            args.target_dir,
            args.db,
            args.target,
            privilege_profile=args.privilege_profile,
            mode=args.mode,
            server_mode=bool(args.server),
            system_install=bool(args.system),
        )
    if args.command == "mcp-pin":
        return _cmd_mcp_pin(args.action, args.config_path, args.db, args.actor, args.reset_quarantine)
    if args.command == "ebpf":
        return _cmd_ebpf(
            args.action,
            args.policy_name,
            args.namespace,
            args.out,
            include_edr_probes=bool(args.include_edr_probes),
        )
    if args.command == "compliance":
        return _cmd_compliance(args.db)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "up":
        return _cmd_up(args)
    if args.command == "patrol":
        return _cmd_patrol(
            watch_mode=bool(args.watch),
            server_mode=bool(args.server),
            mode=str(args.mode),
            interval=float(args.interval),
            db_path=args.db,
            state_dir_raw=args.state_dir,
            targets=args.target,
            as_json=bool(args.json),
            auto_contain=bool(args.auto_contain),
            auto_patch=bool(args.auto_patch),
        )
    if args.command == "status":
        return _cmd_status(args.state_dir, args.db)
    if args.command == "harden":
        return _cmd_harden(args)
    if args.command == "provider":
        return _cmd_provider(args)
    if args.command == "vault":
        return _cmd_vault(args)
    if args.command == "pki":
        return _cmd_pki(args)
    if args.command == "ssh-jit":
        return _cmd_ssh_jit(args)
    if args.command == "budget":
        return _cmd_budget(args)
    if args.command == "baseline":
        return _cmd_baseline(args)
    if args.command == "watchdog-check":
        return _cmd_watchdog_check(args)
    if args.command == "ports":
        return _cmd_ports(args)
    if args.command == "malware":
        return _cmd_malware(args)
    if args.command == "spyware":
        return _cmd_spyware(args)
    if args.command == "intel":
        return _cmd_intel(args)
    if args.command == "intel-hub":
        return _cmd_intel_hub(args)
    if args.command == "deception":
        return _cmd_deception(args)
    if args.command == "easm":
        return _cmd_easm(args)
    if args.command == "risk":
        return _cmd_risk(args)
    if args.command == "playbook":
        return _cmd_playbook(args)
    if args.command == "oss":
        return _cmd_oss(args)
    if args.command == "containment":
        return _cmd_containment(args)
    if args.command == "forensics":
        return _cmd_forensics(args)
    if args.command == "approvals":
        return _cmd_approvals(args)
    if args.command == "console":
        return _cmd_console(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
