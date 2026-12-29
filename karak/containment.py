"""Confidence-Gated Autonomous Containment & Scoped 1-Hour Atomic Rollback (Phase V5-5).

Security & Reliability Invariants:
- Confidence Gate:
  * `confidence >= 0.95` AND `attribution_verified == True` -> `AUTO_EXECUTED`
  * `0.70 <= confidence < 0.95` (or `>= 0.95` without verified attribution) ->
    canonical `HOLD_APPROVAL` via `patrol.request_containment_approval()`
  * `confidence < 0.70` -> `OBSERVE`
- Scoped Revocation Invariant (inside `BEGIN IMMEDIATE`):
  * Revokes sessions, `jit_access` leases, SSH JIT leases, and vault secrets strictly
    for attributed `(principal, session_id)` or explicit incident-bound secret names.
  * Unauthenticated 404 floods (`HARD_SWARM_CONTAIN`) apply perimeter IP block + audit
    seal ONLY without wiping unrelated global operator/workload leases.
- Hard-Stops:
  * Dynamic safe-list IP hard-stop (`REFUSED_SAFELIST`)
  * Protected PID / OS-signed process hard-stop + `(pid, proc_start_ns)` PID-reuse safety
  * Blast-radius circuit breaker (`REFUSED_BLAST_RADIUS` -> routes to approval `HOLD`)
  * Atomic `0700` / NTFS-ACL quarantine vault (rejects `private/` and symlinks)
  * Pre-written atomic rollback (`rollback_containment`) + `3600s` unattended TTL +
    post-apply gateway/DNS/loopback self-check.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import active_defense, jit_access, ledger, patrol, surface
from karak.adapters import host_os

CONTAINMENT_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS containment_leases(
 lease_id TEXT PRIMARY KEY,
 signal_id TEXT NOT NULL,
 rule_code TEXT NOT NULL,
 action_kind TEXT NOT NULL CHECK(action_kind IN (
   'perimeter_block','perimeter_redirect','process_freeze',
   'file_quarantine','scoped_1h_contain'
 )),
 target_ref TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN (
   'AUTO_EXECUTED','HOLD_APPROVAL','OBSERVE','REFUSED_SAFELIST',
   'REFUSED_BLAST_RADIUS','ROLLED_BACK','EXPIRED'
 )),
 confidence REAL NOT NULL,
 attribution_verified INTEGER NOT NULL CHECK(attribution_verified IN (0, 1)),
 scoped_principal TEXT NOT NULL DEFAULT '',
 scoped_session_id TEXT NOT NULL DEFAULT '',
 revoked_jit_ids_json TEXT NOT NULL DEFAULT '[]',
 revoked_ssh_serials_json TEXT NOT NULL DEFAULT '[]',
 rotated_secrets_json TEXT NOT NULL DEFAULT '[]',
 rollback_spec_json TEXT NOT NULL DEFAULT '{}',
 approval_req_id TEXT NOT NULL DEFAULT '',
 approval_action TEXT NOT NULL DEFAULT '',
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 rolled_back_at INTEGER,
 rollback_reason TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('ACTIVE','HOLD','OBSERVED','REFUSED','ROLLED_BACK','EXPIRED'))
)""",
    """CREATE INDEX IF NOT EXISTS idx_containment_status_exp ON containment_leases(status, expires_at)""",
    """CREATE INDEX IF NOT EXISTS idx_containment_issued ON containment_leases(issued_at, status)""",
)

AUTO_EXEC_CONFIDENCE_THRESHOLD = 0.95
HOLD_CONFIDENCE_THRESHOLD = 0.70
DEFAULT_CONTAINMENT_TTL_SECONDS = 3600
MAX_CONTAINMENT_TTL_SECONDS = 3600
DEFAULT_BLAST_RADIUS_LIMIT = 20
DEFAULT_BLAST_RADIUS_WINDOW_SECONDS = 300

VALID_ACTION_KINDS = frozenset({
    "perimeter_block",
    "perimeter_redirect",
    "process_freeze",
    "file_quarantine",
    "scoped_1h_contain",
})


def init_containment_tables(db: sqlite3.Connection) -> None:
    for stmt in CONTAINMENT_SCHEMA:
        db.execute(stmt)


@dataclass(frozen=True)
class ContainmentRequest:
    signal: patrol.PatrolSignal
    action_kind: str
    target_ref: str
    platform_name: str = ""
    ttl_seconds: int = DEFAULT_CONTAINMENT_TTL_SECONDS
    # Optional target-specific parameters
    target_ip: str = ""
    target_port: int = 0
    decoy_port: int = 0
    pid: int | None = None
    proc_start_ns: int | None = None
    exe_path: str = ""
    comm: str = ""
    is_os_protected: bool = False
    is_signed_os_binary: bool = False
    quarantine_source_path: str = ""
    quarantine_vault_dir: str = ""
    # Strictly scoped revocation selectors (empty -> ZERO global revocation!)
    scoped_principal: str = ""
    scoped_session_id: str = ""
    incident_secret_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContainmentOutcome:
    lease_id: str
    signal_id: str
    action_kind: str
    decision: str
    status: str
    target_ref: str
    reason_code: str
    approval_req_id: str = ""
    approval_action: str = ""
    revoked_jit_ids: tuple[str, ...] = ()
    revoked_ssh_serials: tuple[int, ...] = ()
    rotated_secrets: tuple[str, ...] = ()
    rollback_spec: dict[str, Any] | None = None
    expires_at: int = 0
    rolled_back: bool = False


@dataclass(frozen=True)
class RollbackOutcome:
    lease_id: str
    rolled_back: bool
    status: str
    reason: str
    cancelled_abuse_reports: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


type SelfCheckFn = Callable[[active_defense.DynamicSafeList], tuple[bool, tuple[str, ...]]]
type CancelAbuseHook = Callable[[sqlite3.Connection, str, int], tuple[str, ...]]


def _sha256_file(path: Path) -> str:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink():
        raise PermissionError("symlink_quarantine_forbidden")
    resolved = raw.resolve(strict=True)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    h = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("quarantine_target_not_regular_file")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short_write")
        written += n


def _safe_copy_fsync_replace(src: Path, dst: Path, *, mode: int = 0o600) -> None:
    """Symlink-safe, umask-safe cross-volume move fallback (O_NOFOLLOW + O_BINARY + write-FD fsync)."""
    if surface.is_private_path(src) or surface.is_private_path(dst):
        raise PermissionError("private_path_forbidden")
    if src.is_symlink() or dst.is_symlink():
        raise PermissionError("symlink_quarantine_forbidden")
    src_resolved = src.resolve(strict=True)
    dst_parent = dst.parent.resolve(strict=False)
    if surface.is_private_path(src_resolved) or surface.is_private_path(dst_parent):
        raise PermissionError("private_path_forbidden")

    r_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    w_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    tmp = dst.parent / f".qtmp_{secrets.token_hex(8)}"
    rfd = os.open(str(src_resolved), r_flags)
    wfd = -1
    try:
        rst = os.fstat(rfd)
        if not stat.S_ISREG(rst.st_mode):
            raise ValueError("quarantine_source_not_regular_file")
        wfd = os.open(str(tmp), w_flags, mode & 0o777)
        while True:
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            _write_all(wfd, chunk)
        os.fsync(wfd)
    except Exception:
        if wfd >= 0:
            os.close(wfd)
        tmp.unlink(missing_ok=True)
        raise
    finally:
        os.close(rfd)
    os.close(wfd)
    os.replace(tmp, dst)
    src.unlink()


def _check_not_private_or_symlink(path: Path | str) -> Path:
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    p = Path(path)
    if p.is_symlink() or p.parent.is_symlink():
        raise PermissionError("symlink_quarantine_forbidden")
    resolved = p.resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    return p


def quarantine_file_atomic(
    source_path: Path | str,
    vault_dir: Path | str,
    *,
    lease_id: str,
    os_backend: host_os.HostOSBackend | None = None,
) -> dict[str, Any]:
    """Atomically move a suspect artifact into a `0700` / NTFS-ACL quarantine vault with SHA-256 receipt."""
    src = _check_not_private_or_symlink(source_path)
    vdir = _check_not_private_or_symlink(vault_dir)
    if not src.is_file():
        raise FileNotFoundError(f"quarantine_source_missing:{src}")

    if os_backend is not None:
        sec = os_backend.check_file_security(src)
        if sec.is_symlink_or_reparse or sec.reparse_point:
            raise PermissionError("reparse_or_symlink_quarantine_forbidden")

    vdir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(vdir, 0o700)
    elif os_backend is not None:
        os_backend.enforce_private_acl(vdir)

    orig_mode = src.stat().st_mode & 0o777
    file_sha = _sha256_file(src)
    q_name = f"{lease_id}_{file_sha[:16]}.quarantined"
    q_path = vdir / q_name
    if q_path.exists() or q_path.is_symlink():
        raise FileExistsError("quarantine_target_collision")

    # Atomic replace when on same filesystem; symlink-safe & write-FD fsync fallback across volumes.
    try:
        os.replace(src, q_path)
    except OSError:
        _safe_copy_fsync_replace(src, q_path, mode=0o600)

    if os.name == "posix":
        os.chmod(q_path, 0o600)
    elif os_backend is not None:
        os_backend.enforce_private_acl(q_path)

    meta = {
        "lease_id": lease_id,
        "original_path": str(src),
        "quarantine_path": str(q_path),
        "sha256": file_sha,
        "original_mode": orig_mode,
    }
    meta_path = vdir / f"{lease_id}.meta.json"
    tmp_meta = vdir / f".qmeta_{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    payload = json.dumps(meta, sort_keys=True, indent=2).encode("utf-8")
    fd = os.open(str(tmp_meta), flags, 0o600)
    try:
        _write_all(fd, payload)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_meta.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_meta, meta_path)
    return meta


def restore_quarantined_file(spec: dict[str, Any]) -> tuple[bool, str]:
    """Restore an atomically quarantined artifact to its original path after verifying SHA-256."""
    q_path_raw = str(spec.get("quarantine_path", ""))
    orig_raw = str(spec.get("original_path", ""))
    expected_sha = str(spec.get("sha256", ""))
    orig_mode = int(spec.get("original_mode", 0o600)) & 0o777
    if not q_path_raw or not orig_raw:
        return False, "incomplete_quarantine_spec"
    q_path = _check_not_private_or_symlink(q_path_raw)
    orig = _check_not_private_or_symlink(orig_raw)
    if not q_path.is_file():
        return False, "quarantined_artifact_missing"
    actual_sha = _sha256_file(q_path)
    if expected_sha and actual_sha != expected_sha:
        return False, "quarantined_artifact_sha256_mismatch"
    orig.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(q_path, orig)
    except OSError:
        _safe_copy_fsync_replace(q_path, orig, mode=orig_mode)
    if os.name == "posix":
        os.chmod(orig, orig_mode)
    return True, "restored"


def _default_connectivity_self_check(safelist: active_defense.DynamicSafeList) -> tuple[bool, tuple[str, ...]]:
    errs: list[str] = []
    if "127.0.0.0/8" not in safelist.loopback:
        errs.append("loopback_missing")
    return not errs, tuple(errs)


def _execute_scoped_revocations(
    db: sqlite3.Connection,
    req: ContainmentRequest,
    *,
    vault: Any,
    now: int,
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[str, ...]]:
    """Enforce the Scoped Revocation Invariant.

    - Unauthenticated 404 floods (`HARD_SWARM_CONTAIN`) or empty `(principal, session_id)`
      revoke ZERO global leases/secrets!
    - Attributed `(principal, session_id)` revokes ONLY that principal+session's JIT & SSH leases.
    - Explicit `incident_secret_names` rotates ONLY those incident-bound secrets (skipping if vault locked).
    """
    if req.signal.rule_code == "HARD_SWARM_CONTAIN":
        return (), (), ()

    revoked_jit: tuple[str, ...] = ()
    revoked_ssh: tuple[int, ...] = ()
    rotated_secrets: list[str] = []

    principal = req.scoped_principal.strip()
    session_id = req.scoped_session_id.strip()
    if principal and session_id:
        jit_access.init_jit_tables(db)
        j_rows = db.execute(
            "SELECT lease_id FROM jit_leases WHERE principal=? AND session_id=? AND status='ACTIVE'",
            (principal, session_id),
        ).fetchall()
        if j_rows:
            db.execute(
                "UPDATE jit_leases SET status='REVOKED', revoked_at=?, revoke_reason=? "
                "WHERE principal=? AND session_id=? AND status='ACTIVE'",
                (now, f"containment:{req.signal.rule_code}", principal, session_id),
            )
            revoked_jit = tuple(str(r[0]) for r in j_rows)

        # Match ALL principals on multi-principal SSH certs (primary, principals_json, and normalized table).
        cand_rows = db.execute(
            "SELECT lease_id, serial, principal, principals_json FROM ssh_jit_leases "
            "WHERE session_id=? AND status='ACTIVE'",
            (session_id,),
        ).fetchall()
        matched_ids: list[str] = []
        matched_serials: list[int] = []
        for r in cand_rows:
            lid = str(r[0])
            ser = int(r[1])
            prim = str(r[2])
            try:
                plist = json.loads(str(r[3]))
            except (ValueError, TypeError):
                plist = []
            in_list = isinstance(plist, list) and principal in plist
            in_norm = (
                db.execute(
                    "SELECT 1 FROM ssh_jit_lease_principals WHERE lease_id=? AND principal=?",
                    (lid, principal),
                ).fetchone()
                is not None
            )
            if prim == principal or in_list or in_norm:
                matched_ids.append(lid)
                matched_serials.append(ser)
        for lid in matched_ids:
            db.execute(
                "UPDATE ssh_jit_leases SET status='REVOKED', revoked_at=? "
                "WHERE lease_id=? AND status='ACTIVE'",
                (now, lid),
            )
        revoked_ssh = tuple(matched_serials)

    if req.incident_secret_names and vault is not None:
        is_locked = bool(getattr(vault, "is_locked", False))
        rotate_fn = getattr(vault, "rotate_secret", None)
        if not is_locked and callable(rotate_fn):
            for secret_name in req.incident_secret_names:
                clean_name = str(secret_name).strip()
                if clean_name:
                    rotate_fn(clean_name, secrets.token_urlsafe(32))
                    rotated_secrets.append(clean_name)

    return revoked_jit, revoked_ssh, tuple(rotated_secrets)


def evaluate_and_contain(
    db: ledger.DB,
    req: ContainmentRequest,
    *,
    safelist: active_defense.DynamicSafeList | None = None,
    os_backend: host_os.HostOSBackend | None = None,
    command_runner: active_defense.CommandRunner | None = None,
    vault: Any = None,
    self_check_fn: SelfCheckFn | None = None,
    blast_radius_limit: int = DEFAULT_BLAST_RADIUS_LIMIT,
    blast_radius_window_seconds: int = DEFAULT_BLAST_RADIUS_WINDOW_SECONDS,
    now: int | None = None,
) -> ContainmentOutcome:
    """Evaluate a `PatrolSignal` under confidence, attribution, safelist, blast-radius, and scoped-revocation gates."""
    if req.action_kind not in VALID_ACTION_KINDS:
        raise ValueError(f"invalid_containment_action_kind:{req.action_kind}")
    ttl = max(60, min(MAX_CONTAINMENT_TTL_SECONDS, int(req.ttl_seconds)))
    now_ts = int(time.time()) if now is None else int(now)
    expires_at = now_ts + ttl
    lease_id = f"cnt_{secrets.token_hex(12)}"
    sl = safelist or active_defense.resolve_dynamic_safelist()
    conf = float(req.signal.confidence)
    attr_verified = bool(req.signal.attribution_verified)

    # 1. Confidence < 0.70 -> OBSERVE only (no mutation, no approval spam)
    if conf < HOLD_CONFIDENCE_THRESHOLD:
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_containment_tables(db)
            db.execute(
                "INSERT INTO containment_leases("
                "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                "confidence, attribution_verified, issued_at, expires_at, status"
                ") VALUES(?,?,?,?,?,'OBSERVE',?,?,?,?,'OBSERVED')",
                (
                    lease_id,
                    req.signal.signal_id,
                    req.signal.rule_code,
                    req.action_kind,
                    req.target_ref,
                    conf,
                    int(attr_verified),
                    now_ts,
                    expires_at,
                ),
            )
        return ContainmentOutcome(
            lease_id=lease_id,
            signal_id=req.signal.signal_id,
            action_kind=req.action_kind,
            decision="OBSERVE",
            status="OBSERVED",
            target_ref=req.target_ref,
            reason_code="CONFIDENCE_BELOW_HOLD_THRESHOLD",
            expires_at=expires_at,
        )

    # 2. 0.70 <= confidence < 0.95 OR unverified attribution -> canonical HOLD via patrol.request_containment_approval()
    if conf < AUTO_EXEC_CONFIDENCE_THRESHOLD or not attr_verified:
        req_id, action_str = patrol.request_containment_approval(
            db,
            kind=req.action_kind,
            target_ref=req.target_ref,
            now=now_ts,
            ttl_seconds=min(ttl, 900),
        )
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_containment_tables(db)
            db.execute(
                "INSERT INTO containment_leases("
                "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                "confidence, attribution_verified, approval_req_id, approval_action, "
                "issued_at, expires_at, status"
                ") VALUES(?,?,?,?,?,'HOLD_APPROVAL',?,?,?,?,?,?,'HOLD')",
                (
                    lease_id,
                    req.signal.signal_id,
                    req.signal.rule_code,
                    req.action_kind,
                    req.target_ref,
                    conf,
                    int(attr_verified),
                    req_id,
                    action_str,
                    now_ts,
                    expires_at,
                ),
            )
        reason = "UNVERIFIED_ATTRIBUTION_HOLD" if not attr_verified else "CONFIDENCE_IN_HOLD_BAND"
        return ContainmentOutcome(
            lease_id=lease_id,
            signal_id=req.signal.signal_id,
            action_kind=req.action_kind,
            decision="HOLD_APPROVAL",
            status="HOLD",
            target_ref=req.target_ref,
            reason_code=reason,
            approval_req_id=req_id,
            approval_action=action_str,
            expires_at=expires_at,
        )

    # 3. Hard-Stop Checks (Empty IP Rejection, Safe-List IPs & Protected PIDs/Signed OS Binaries)
    if req.action_kind in {"perimeter_block", "perimeter_redirect"} and not req.target_ip.strip():
        raise ValueError(f"{req.action_kind}_requires_non_empty_target_ip")

    if req.action_kind in {"perimeter_block", "perimeter_redirect", "scoped_1h_contain"} and req.target_ip.strip():
        safe_ip, safe_reason = active_defense.is_ip_safelisted(req.target_ip, sl)
        if safe_ip:
            with db:
                db.execute("BEGIN IMMEDIATE")
                init_containment_tables(db)
                db.execute(
                    "INSERT INTO containment_leases("
                    "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                    "confidence, attribution_verified, rollback_reason, issued_at, expires_at, status"
                    ") VALUES(?,?,?,?,?,'REFUSED_SAFELIST',?,?,?,?,?,'REFUSED')",
                    (
                        lease_id,
                        req.signal.signal_id,
                        req.signal.rule_code,
                        req.action_kind,
                        req.target_ref,
                        conf,
                        1,
                        safe_reason,
                        now_ts,
                        expires_at,
                    ),
                )
            return ContainmentOutcome(
                lease_id=lease_id,
                signal_id=req.signal.signal_id,
                action_kind=req.action_kind,
                decision="REFUSED_SAFELIST",
                status="REFUSED",
                target_ref=req.target_ref,
                reason_code=f"SAFELIST_HARD_STOP:{safe_reason}",
                expires_at=expires_at,
            )

    if req.action_kind == "process_freeze":
        if req.pid is None:
            raise ValueError("process_freeze_requires_pid")
        prot, prot_reason = active_defense.is_pid_protected(
            req.pid,
            exe_path=req.exe_path,
            comm=req.comm,
            is_os_protected=req.is_os_protected or req.is_signed_os_binary,
            safelist=sl,
        )
        if prot:
            with db:
                db.execute("BEGIN IMMEDIATE")
                init_containment_tables(db)
                db.execute(
                    "INSERT INTO containment_leases("
                    "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                    "confidence, attribution_verified, rollback_reason, issued_at, expires_at, status"
                    ") VALUES(?,?,?,?,?,'REFUSED_SAFELIST',?,?,?,?,?,'REFUSED')",
                    (
                        lease_id,
                        req.signal.signal_id,
                        req.signal.rule_code,
                        req.action_kind,
                        req.target_ref,
                        conf,
                        1,
                        prot_reason,
                        now_ts,
                        expires_at,
                    ),
                )
            return ContainmentOutcome(
                lease_id=lease_id,
                signal_id=req.signal.signal_id,
                action_kind=req.action_kind,
                decision="REFUSED_SAFELIST",
                status="REFUSED",
                target_ref=req.target_ref,
                reason_code=f"PROTECTED_PROCESS_HARD_STOP:{prot_reason}",
                expires_at=expires_at,
            )

    # 4. Atomic Blast-Radius Circuit Breaker & Lease Slot Reservation BEFORE OS Side Effects
    with db:
        db.execute("BEGIN IMMEDIATE")
        init_containment_tables(db)
        recent_count = int(
            db.execute(
                "SELECT COUNT(*) FROM containment_leases WHERE decision='AUTO_EXECUTED' AND issued_at>=?",
                (now_ts - int(blast_radius_window_seconds),),
            ).fetchone()[0]
        )
        blast_tripped = recent_count >= int(blast_radius_limit)
        if not blast_tripped:
            # Reserve slot immediately inside BEGIN IMMEDIATE to prevent concurrent race bypass!
            db.execute(
                "INSERT INTO containment_leases("
                "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                "confidence, attribution_verified, scoped_principal, scoped_session_id, "
                "issued_at, expires_at, status"
                ") VALUES(?,?,?,?,?,'AUTO_EXECUTED',?,?,?,?,?,?,'ACTIVE')",
                (
                    lease_id,
                    req.signal.signal_id,
                    req.signal.rule_code,
                    req.action_kind,
                    req.target_ref,
                    conf,
                    1,
                    req.scoped_principal.strip(),
                    req.scoped_session_id.strip(),
                    now_ts,
                    expires_at,
                ),
            )

    if blast_tripped:
        req_id, action_str = patrol.request_containment_approval(
            db,
            kind=req.action_kind,
            target_ref=req.target_ref,
            now=now_ts,
            ttl_seconds=900,
        )
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_containment_tables(db)
            db.execute(
                "INSERT INTO containment_leases("
                "lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
                "confidence, attribution_verified, approval_req_id, approval_action, "
                "issued_at, expires_at, status"
                ") VALUES(?,?,?,?,?,'REFUSED_BLAST_RADIUS',?,?,?,?,?,?,'HOLD')",
                (
                    lease_id,
                    req.signal.signal_id,
                    req.signal.rule_code,
                    req.action_kind,
                    req.target_ref,
                    conf,
                    1,
                    req_id,
                    action_str,
                    now_ts,
                    expires_at,
                ),
            )
        return ContainmentOutcome(
            lease_id=lease_id,
            signal_id=req.signal.signal_id,
            action_kind=req.action_kind,
            decision="REFUSED_BLAST_RADIUS",
            status="HOLD",
            target_ref=req.target_ref,
            reason_code="BLAST_RADIUS_CIRCUIT_BREAKER_TRIPPED",
            approval_req_id=req_id,
            approval_action=action_str,
            expires_at=expires_at,
        )

    # 5. Execute reversible OS side effect and capture pre-written rollback_spec
    rollback_spec: dict[str, Any] = {"action_kind": req.action_kind, "platform": req.platform_name}
    perimeter_action: active_defense.PerimeterDefenseAction | None = None
    eff_backend = os_backend

    def _release_reserved_lease(new_decision: str, new_status: str, rsn: str) -> None:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE containment_leases SET decision=?, status=?, rollback_reason=? WHERE lease_id=?",
                (new_decision, new_status, rsn, lease_id),
            )

    def _undo_live_os_action() -> None:
        if perimeter_action is not None:
            active_defense.rollback_perimeter_action(perimeter_action, runner=command_runner)
        if "process" in rollback_spec and eff_backend is not None:
            eff_backend.resume_process(
                int(rollback_spec["process"]["pid"]),
                expected_start_ns=rollback_spec["process"].get("proc_start_ns"),
            )
        if "quarantine" in rollback_spec:
            restore_quarantined_file(rollback_spec["quarantine"])

    try:
        if req.action_kind in {"perimeter_block", "scoped_1h_contain"} and req.target_ip.strip():
            perimeter_action = active_defense.build_perimeter_block_action(
                req.target_ip,
                platform_name=req.platform_name or None,
                ttl_seconds=ttl,
                safelist=sl,
            )
            ok_fw, fw_errs = active_defense.apply_perimeter_action(perimeter_action, runner=command_runner)
            if not ok_fw:
                raise RuntimeError(f"perimeter_block_failed:{','.join(fw_errs)}")
            rollback_spec["perimeter"] = {
                "platform": perimeter_action.platform,
                "engine": perimeter_action.engine,
                "action_kind": perimeter_action.action_kind,
                "mode": perimeter_action.mode,
                "target_ip": perimeter_action.target_ip,
                "rule_comment": perimeter_action.rule_comment,
                "anchor_file_path": perimeter_action.anchor_file_path,
                "rollback_commands": [list(c) for c in perimeter_action.rollback_commands],
            }
        elif req.action_kind == "perimeter_redirect":
            perimeter_action = active_defense.build_perimeter_redirect_action(
                req.target_ip,
                target_port=req.target_port,
                decoy_port=req.decoy_port,
                platform_name=req.platform_name or None,
                ttl_seconds=ttl,
                safelist=sl,
            )
            ok_fw, fw_errs = active_defense.apply_perimeter_action(perimeter_action, runner=command_runner)
            if not ok_fw:
                raise RuntimeError(f"perimeter_redirect_failed:{','.join(fw_errs)}")
            rollback_spec["perimeter"] = {
                "platform": perimeter_action.platform,
                "engine": perimeter_action.engine,
                "action_kind": perimeter_action.action_kind,
                "mode": perimeter_action.mode,
                "target_ip": perimeter_action.target_ip,
                "rule_comment": perimeter_action.rule_comment,
                "anchor_file_path": perimeter_action.anchor_file_path,
                "rollback_commands": [list(c) for c in perimeter_action.rollback_commands],
                "check_state": perimeter_action.check_state.value,
                "limitation_code": perimeter_action.limitation_code,
            }
        elif req.action_kind == "process_freeze":
            assert req.pid is not None
            if eff_backend is None:
                eff_backend = host_os.get_host_os_backend()
            ok_susp, susp_reason = eff_backend.suspend_process(req.pid, expected_start_ns=req.proc_start_ns)
            if not ok_susp:
                _release_reserved_lease("REFUSED_SAFELIST", "REFUSED", f"PROCESS_FREEZE_ABORTED:{susp_reason}")
                return ContainmentOutcome(
                    lease_id=lease_id,
                    signal_id=req.signal.signal_id,
                    action_kind=req.action_kind,
                    decision="REFUSED_SAFELIST",
                    status="REFUSED",
                    target_ref=req.target_ref,
                    reason_code=f"PROCESS_FREEZE_ABORTED:{susp_reason}",
                    expires_at=expires_at,
                )
            rollback_spec["process"] = {"pid": req.pid, "proc_start_ns": req.proc_start_ns}
        elif req.action_kind == "file_quarantine":
            if not req.quarantine_source_path or not req.quarantine_vault_dir:
                raise ValueError("file_quarantine_requires_source_and_vault_dir")
            q_meta = quarantine_file_atomic(
                req.quarantine_source_path,
                req.quarantine_vault_dir,
                lease_id=lease_id,
                os_backend=eff_backend,
            )
            rollback_spec["quarantine"] = q_meta
    except Exception as exc:
        _release_reserved_lease("ROLLED_BACK", "ROLLED_BACK", f"execution_failed:{exc}")
        raise

    # 6. Atomic BEGIN IMMEDIATE: finalize lease rollback_spec + strictly scoped revocations.
    # If DB write fails, undo live OS side effects so nothing is orphaned!
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_containment_tables(db)
            revoked_jit, revoked_ssh, rotated_secrets = _execute_scoped_revocations(
                db,
                req,
                vault=vault,
                now=now_ts,
            )
            db.execute(
                "UPDATE containment_leases SET "
                "revoked_jit_ids_json=?, revoked_ssh_serials_json=?, rotated_secrets_json=?, "
                "rollback_spec_json=? WHERE lease_id=?",
                (
                    json.dumps(list(revoked_jit), separators=(",", ":")),
                    json.dumps(list(revoked_ssh), separators=(",", ":")),
                    json.dumps(list(rotated_secrets), separators=(",", ":")),
                    json.dumps(rollback_spec, sort_keys=True, separators=(",", ":")),
                    lease_id,
                ),
            )
    except Exception:
        _undo_live_os_action()
        raise

    # 7. Post-apply gateway/DNS/loopback self-check -> auto-rollback if connectivity breaks!
    checker = self_check_fn or _default_connectivity_self_check
    self_ok, self_errs = checker(sl)
    if not self_ok:
        rollback_containment(
            db,
            lease_id,
            reason=f"POST_APPLY_SELF_CHECK_FAILED:{','.join(self_errs)}",
            os_backend=os_backend,
            command_runner=command_runner,
            now=now_ts,
        )
        return ContainmentOutcome(
            lease_id=lease_id,
            signal_id=req.signal.signal_id,
            action_kind=req.action_kind,
            decision="ROLLED_BACK",
            status="ROLLED_BACK",
            target_ref=req.target_ref,
            reason_code=f"POST_APPLY_SELF_CHECK_FAILED:{','.join(self_errs)}",
            revoked_jit_ids=revoked_jit,
            revoked_ssh_serials=revoked_ssh,
            rotated_secrets=rotated_secrets,
            rollback_spec=rollback_spec,
            expires_at=expires_at,
            rolled_back=True,
        )

    return ContainmentOutcome(
        lease_id=lease_id,
        signal_id=req.signal.signal_id,
        action_kind=req.action_kind,
        decision="AUTO_EXECUTED",
        status="ACTIVE",
        target_ref=req.target_ref,
        reason_code="AUTO_CONTAINED",
        revoked_jit_ids=revoked_jit,
        revoked_ssh_serials=revoked_ssh,
        rotated_secrets=rotated_secrets,
        rollback_spec=rollback_spec,
        expires_at=expires_at,
        rolled_back=False,
    )


def rollback_containment(
    db: sqlite3.Connection,
    lease_id: str,
    *,
    reason: str = "operator_rollback",
    os_backend: host_os.HostOSBackend | None = None,
    command_runner: active_defense.CommandRunner | None = None,
    cancel_abuse_hook: CancelAbuseHook | None = None,
    mark_status: str = "ROLLED_BACK",
    now: int | None = None,
) -> RollbackOutcome:
    """Atomically execute pre-written rollback actions and cancel any staged abuse reports."""
    init_containment_tables(db)
    row = db.execute(
        "SELECT lease_id, status, rollback_spec_json FROM containment_leases WHERE lease_id=?",
        (lease_id,),
    ).fetchone()
    if row is None:
        raise LookupError(f"unknown_containment_lease:{lease_id}")
    if str(row[1]) in {"ROLLED_BACK", "EXPIRED"}:
        return RollbackOutcome(
            lease_id=lease_id,
            rolled_back=False,
            status=str(row[1]),
            reason="already_rolled_back_or_expired",
        )

    spec = json.loads(str(row[2])) if row[2] else {}
    errors: list[str] = []
    now_ts = int(time.time()) if now is None else int(now)

    # 1. Reverse perimeter block/redirect (per-lease deletion, never global chain flush)
    perim = spec.get("perimeter")
    if isinstance(perim, dict):
        rb_cmds = tuple(tuple(str(x) for x in c) for c in perim.get("rollback_commands", []))
        if perim.get("action_kind") == "redirect" and perim.get("rule_comment"):
            rebuilt = active_defense.PerimeterDefenseAction(
                platform=str(perim.get("platform", "linux")),
                engine=str(perim.get("engine", "nftables")),
                action_kind="redirect",
                mode=str(perim.get("mode", "ENFORCE")),
                target_ip=str(perim.get("target_ip", "")),
                ttl_seconds=3600,
                apply_commands=(),
                rollback_commands=rb_cmds,
                rule_text="",
                check_state=active_defense.CheckState.NOT_OBSERVED,
                rule_comment=str(perim.get("rule_comment", "")),
                anchor_file_path=str(perim.get("anchor_file_path", "")),
            )
            ok_rb, rb_errs = active_defense.rollback_perimeter_action(rebuilt, runner=command_runner)
            if not ok_rb:
                errors.extend(rb_errs)
        else:
            runner = command_runner or active_defense.default_command_runner
            for cmd in rb_cmds:
                res = runner(cmd)
                if res.returncode != 0:
                    errors.append(res.stderr.strip() or f"perimeter_rollback_rc:{res.returncode}")

    # 2. Resume suspended process (defaulting to host_os.get_host_os_backend() so frozen PIDs ALWAYS resume!)
    proc_spec = spec.get("process")
    if isinstance(proc_spec, dict):
        eff_backend = os_backend if os_backend is not None else host_os.get_host_os_backend()
        ok_res, res_msg = eff_backend.resume_process(
            int(proc_spec["pid"]),
            expected_start_ns=proc_spec.get("proc_start_ns"),
        )
        if not ok_res:
            errors.append(f"process_resume_failed:{res_msg}")

    # 3. Restore quarantined file
    q_spec = spec.get("quarantine")
    if isinstance(q_spec, dict):
        ok_q, q_msg = restore_quarantined_file(q_spec)
        if not ok_q:
            errors.append(f"quarantine_restore_failed:{q_msg}")

    # 4. Cancel any staged outbound abuse reports tied to this containment lease
    cancelled_reports: tuple[str, ...] = ()
    if cancel_abuse_hook is not None:
        cancelled_reports = cancel_abuse_hook(db, lease_id, now_ts)
    else:
        # Built-in fallback if forensics_abuse_reports table exists in the same DB.
        tbl = db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='forensics_abuse_reports'"
        ).fetchone()
        if tbl is not None:
            with db:
                rows = db.execute(
                    "SELECT report_id FROM forensics_abuse_reports "
                    "WHERE lease_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                    (lease_id,),
                ).fetchall()
                if rows:
                    db.execute(
                        "UPDATE forensics_abuse_reports SET status='CANCELLED', cancelled_at=?, "
                        "reason_code='CANCELLED_BY_CONTAINMENT_ROLLBACK' "
                        "WHERE lease_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                        (now_ts, lease_id),
                    )
                    cancelled_reports = tuple(str(r[0]) for r in rows)

    final_status = "EXPIRED" if mark_status == "EXPIRED" else "ROLLED_BACK"
    with db:
        db.execute(
            "UPDATE containment_leases SET status=?, rolled_back_at=?, rollback_reason=? "
            "WHERE lease_id=?",
            (final_status, now_ts, reason, lease_id),
        )

    return RollbackOutcome(
        lease_id=lease_id,
        rolled_back=True,
        status=final_status,
        reason=reason,
        cancelled_abuse_reports=cancelled_reports,
        errors=tuple(errors),
    )


def sweep_expired_containments(
    db: sqlite3.Connection,
    *,
    now: int | None = None,
    os_backend: host_os.HostOSBackend | None = None,
    command_runner: active_defense.CommandRunner | None = None,
) -> tuple[RollbackOutcome, ...]:
    """Automatically roll back and expire unattended containment leases past their 3600s TTL."""
    init_containment_tables(db)
    now_ts = int(time.time()) if now is None else int(now)
    rows = db.execute(
        "SELECT lease_id FROM containment_leases WHERE status='ACTIVE' AND expires_at<=? ORDER BY expires_at ASC",
        (now_ts,),
    ).fetchall()
    outcomes: list[RollbackOutcome] = []
    for row in rows:
        outcomes.append(
            rollback_containment(
                db,
                str(row[0]),
                reason="TTL_EXPIRED",
                os_backend=os_backend,
                command_runner=command_runner,
                mark_status="EXPIRED",
                now=now_ts,
            )
        )
    return tuple(outcomes)


def list_containment_leases(
    db: sqlite3.Connection,
    *,
    active_only: bool = False,
) -> tuple[dict[str, Any], ...]:
    init_containment_tables(db)
    if active_only:
        rows = db.execute(
            "SELECT lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
            "confidence, status, issued_at, expires_at FROM containment_leases "
            "WHERE status='ACTIVE' ORDER BY issued_at DESC"
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT lease_id, signal_id, rule_code, action_kind, target_ref, decision, "
            "confidence, status, issued_at, expires_at FROM containment_leases "
            "ORDER BY issued_at DESC"
        ).fetchall()
    return tuple(
        {
            "lease_id": str(r[0]),
            "signal_id": str(r[1]),
            "rule_code": str(r[2]),
            "action_kind": str(r[3]),
            "target_ref": str(r[4]),
            "decision": str(r[5]),
            "confidence": float(r[6]),
            "status": str(r[7]),
            "issued_at": int(r[8]),
            "expires_at": int(r[9]),
        }
        for r in rows
    )
