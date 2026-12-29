"""Phase V5-4 — Zero-FP Deception Traps: Inert Honeyfiles & 127.0.0.1 Localhost Honeypots.

Implements:
  1. `HoneyfileManager`:
     - Creates inert, clearly marked decoys (e.g., `prod_bastion_backup.pem`,
       `.env.production.bak`, `wallet_recovery_decoy.json`) — strictly NEVER `id_rsa*` or real
       SSH key filenames, and strictly rejects `private/` paths.
     - macOS Spotlight `.metadata_never_index` + binary-plist Time Machine exclusion
       (`com.apple.metadata:com_apple_backup_excludeItem`).
     - Startup `atime` self-test honestly degrading to `CheckState.UNKNOWN` on `noatime`
       mounts or Windows `NtfsDisableLastAccessUpdate` (while preserving Windows Event `4663`/
       SACL or `ReadDirectoryChangesW` write/rename detection and degrading unattributed
       `atime` reads to `CheckState.UNKNOWN`).
     - SIP / Apple-signed `mdworker_shared` read-only benign suppression (never suppresses
       unsigned impostors or write/rename attempts).
     - `match_honeytoken_wire()` returning `confidence=1.0`, `attribution_verified=True`.
  2. `LocalhostHoneypotManager`:
     - Binds STRICTLY `127.0.0.1` ports (`7890`, `11434`, `27042`, or ephemeral `0` in tests),
       auto-skipping already-bound or proxy-configured ports.
     - Holds accepted connections open (`150ms` default) while routing peer attribution directly
       to `device_ports.attribute_loopback_peer()`.
     - Splits Ollama decoy probes: benign IDE `GET /api/tags` -> `LOW` vs `POST /api/generate`
       (and `/api/chat`, `/v1/chat/completions`) -> `CRITICAL`.
"""

from __future__ import annotations

import collections
import ctypes
import hashlib
import json
import os
import plistlib
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from karak import device_ports, evidence, ledger, rag_guard
from karak.adapters import host_os

DECEPTION_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS deception_honeyfiles (
        honeyfile_id TEXT PRIMARY KEY,
        path TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        canary_token TEXT NOT NULL UNIQUE,
        sha256 TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    )""",
    """CREATE TABLE IF NOT EXISTS deception_allowlist (
        entry_key TEXT PRIMARY KEY,
        subject_kind TEXT NOT NULL,
        value TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        added_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS deception_events (
        event_id TEXT PRIMARY KEY,
        trap_kind TEXT NOT NULL,
        rule_code TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        attribution_verified INTEGER NOT NULL CHECK(attribution_verified IN (0, 1)),
        target TEXT NOT NULL,
        actor_key TEXT NOT NULL,
        check_state TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        ts INTEGER NOT NULL
    )""",
)

# Real SSH / credential filenames that HoneyfileManager MUST NEVER touch or shadow.
FORBIDDEN_DECOY_NAMES: frozenset[str] = frozenset({
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "id_ed25519.pub",
    "id_ecdsa",
    "id_ecdsa.pub",
    "id_dsa",
    "id_dsa.pub",
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "config",
    ".env",
})

TIME_MACHINE_EXCLUDE_XATTR = "com.apple.metadata:com_apple_backup_excludeItem"
VALID_ALLOWLIST_SUBJECT_KINDS: frozenset[str] = frozenset({
    "comm",
    "exe_sha256",
    "exe_path",
    "signing_id",
})
DECEPTION_EVENT_RETENTION_SECONDS = 30 * 86400
MAX_HONEYPOT_ALERTS_IN_MEMORY = 500
BENIGN_MACOS_INDEXERS: frozenset[str] = frozenset({
    "mdworker",
    "mdworker_shared",
    "mds",
    "mds_stores",
    "backupd",
})

DEFAULT_HONEYPOT_PORTS: tuple[tuple[int, str], ...] = (
    (7890, "clash_proxy"),
    (11434, "ollama"),
    (27042, "frida"),
)

_OLLAMA_LOW_PROBES: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/api/tags"),
    ("GET", "/api/version"),
    ("GET", "/"),
    ("HEAD", "/"),
    ("HEAD", "/api/tags"),
})
_OLLAMA_CRITICAL_PREFIXES: tuple[str, ...] = (
    "/api/generate",
    "/api/chat",
    "/api/pull",
    "/api/push",
    "/api/create",
    "/v1/chat/completions",
    "/v1/completions",
)


def ensure_deception_tables(db: ledger.DB) -> None:
    for stmt in DECEPTION_SCHEMA:
        db.execute(stmt)


@dataclass(frozen=True)
class HoneyfileRecord:
    honeyfile_id: str
    path: str
    kind: str
    canary_token: str
    sha256: str
    created_at: int
    spotlight_excluded: bool = False
    timemachine_excluded: bool = False


@dataclass(frozen=True)
class AtimeSelfTestResult:
    platform: str
    atime_supported: bool
    write_rename_monitored: bool
    monitor_mode: str
    check_state: evidence.CheckState
    limitation_code: str = ""


@dataclass(frozen=True)
class DeceptionAlert:
    rule_code: str
    severity: str  # INFO | LOW | MEDIUM | HIGH | CRITICAL
    confidence: float
    attribution_verified: bool
    trap_kind: str  # honeyfile | honeytoken_wire | honeypot
    target: str
    summary: str
    check_state: evidence.CheckState
    evidence_id: str
    mitre_tags: tuple[str, ...]
    suppressed: bool = False
    limitation_code: str = ""
    process: device_ports.ProcessAttribution | None = None
    ts: int = 0


@dataclass(frozen=True)
class HoneypotBinding:
    requested_port: int
    bound_port: int
    service_kind: str
    active: bool
    skip_reason: str = ""


def _validate_decoy_path(path: Path | str) -> Path:
    resolved = host_os.ensure_not_private_path(path)
    name_low = resolved.name.lower()
    if name_low in FORBIDDEN_DECOY_NAMES or name_low.startswith("id_rsa"):
        raise ValueError(f"forbidden_decoy_filename:{resolved.name}")
    return resolved


def _render_inert_decoy(kind: str, canary_token: str) -> bytes:
    """Render clearly marked, 100% inert decoy file bytes (zero gitleaks-triggering headers)."""
    if kind == "pem_decoy":
        body = (
            "# KARAK_DECOY_HONEYFILE — INERT CANARY — DO NOT USE FOR AUTHENTICATION\n"
            "-----BEGIN KARAK INERT HONEYFILE CANARY-----\n"
            f"Canary-Id: {canary_token}\n"
            "Status: INERT-DECOY-ONLY\n"
            "-----END KARAK INERT HONEYFILE CANARY-----\n"
        )
        return body.encode("utf-8")
    if kind == "env_decoy":
        body = (
            "# KARAK_DECOY_HONEYFILE — INERT CANARY — DO NOT USE\n"
            "KARAK_DECOY_NOTICE=INERT_HONEYFILE_CANARY\n"
            f"KARAK_BASTION_CANARY_REF={canary_token}\n"
            "KARAK_DECOY_ENDPOINT=https://canary.invalid/inert\n"
        )
        return body.encode("utf-8")
    doc = {
        "karak_decoy": True,
        "notice": "INERT HONEYFILE CANARY — NOT A REAL WALLET OR CREDENTIAL",
        "canary_id": canary_token,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _write_file_nofollow(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError("symlink_decoy_target_forbidden")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short_write_failed")
            written += n
    finally:
        os.close(fd)


def _read_file_nofollow_bounded(path: Path, *, max_bytes: int = 4096) -> bytes:
    if path.is_symlink():
        raise PermissionError("symlink_probe_target_forbidden")
    resolved = host_os.ensure_not_private_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("non_regular_probe_target_forbidden")
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            chunk = os.read(fd, min(4096, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _set_macos_xattr(path: Path, attr_name: str, payload: bytes) -> bool:
    """Set a macOS extended attribute without following symlinks (Darwin libSystem or xattr -wx)."""
    if path.is_symlink():
        return False
    # 1. Direct Darwin libSystem.B.dylib setxattr (zero subprocess, zero CFUNCTYPE).
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        libc.setxattr.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_int,
        ]
        libc.setxattr.restype = ctypes.c_int
        xattr_nofollow = 0x0001
        rc = libc.setxattr(
            os.fsencode(str(path)),
            attr_name.encode("utf-8"),
            payload,
            len(payload),
            0,
            xattr_nofollow,
        )
        if rc == 0:
            return True
    except (OSError, AttributeError):
        pass

    # 2. Fallback to os.setxattr if provided by platform stdlib.
    setxattr_fn = getattr(os, "setxattr", None)
    if callable(setxattr_fn):
        try:
            setxattr_fn(str(path), attr_name, payload)
            return True
        except OSError:
            pass

    # 3. Bounded macOS /usr/bin/xattr -s -wx fallback (never shell=True).
    try:
        proc = subprocess.run(
            ["/usr/bin/xattr", "-s", "-wx", attr_name, payload.hex(), str(path)],
            shell=False,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _is_verified_apple_os_indexer(proc: device_ports.ProcessAttribution | None) -> bool:
    """Return True ONLY for SIP-protected Apple platform indexers in /System/Library/."""
    if proc is None:
        return False
    if proc.comm.lower() not in BENIGN_MACOS_INDEXERS:
        return False
    exe = str(proc.exe_path or "")
    if not exe.startswith("/System/Library/") or ".." in Path(exe).parts:
        return False
    cs = proc.codesign
    if cs is None or not cs.valid_signature or not cs.apple_or_notarized:
        return False
    # Apple platform binaries have empty team_id (notarized third-party apps carry a team_id).
    if (cs.team_id or "").strip() != "":
        return False
    sid = (cs.signing_id or "").strip()
    if sid:
        return sid.startswith("com.apple.")
    return bool(proc.is_os_protected)


def _normalize_platform(platform_name: str | None = None) -> str:
    raw = (platform_name or sys.platform).strip().lower()
    if raw.startswith("darwin") or raw == "macos":
        return "darwin"
    if raw.startswith("win"):
        return "windows"
    return "linux"


# ---------------------------------------------------------------------------
# 1. HoneyfileManager
# ---------------------------------------------------------------------------


class HoneyfileManager:
    """Manages inert honeyfiles, macOS Spotlight/Time Machine exclusions, startup `atime`
    self-tests (with Windows `NtfsDisableLastAccessUpdate`/Event 4663/`ReadDirectoryChangesW`),
    SIP `mdworker_shared` read-only suppression, and wire honeytoken matching.
    """

    def __init__(
        self,
        db: ledger.DB,
        *,
        platform_name: str | None = None,
        xattr_writer: Callable[[Path, str, bytes], None] | None = None,
    ) -> None:
        self.db = db
        self.platform = _normalize_platform(platform_name)
        self._xattr_writer = xattr_writer
        self._persist_writes = 0
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            ensure_deception_tables(self.db)

    def _apply_macos_exclusions(self, decoy_path: Path) -> tuple[bool, bool]:
        spotlight_ok = False
        tm_ok = False
        if self.platform != "darwin":
            return False, False
        marker = decoy_path.parent / ".metadata_never_index"
        try:
            if not marker.exists() and not marker.is_symlink():
                _write_file_nofollow(marker, b"")
            spotlight_ok = marker.exists()
        except OSError:
            spotlight_ok = False

        plist_payload = plistlib.dumps(True, fmt=plistlib.FMT_BINARY)
        try:
            if self._xattr_writer is not None:
                self._xattr_writer(decoy_path, TIME_MACHINE_EXCLUDE_XATTR, plist_payload)
                tm_ok = True
            else:
                tm_ok = _set_macos_xattr(decoy_path, TIME_MACHINE_EXCLUDE_XATTR, plist_payload)
        except OSError:
            tm_ok = False
        return spotlight_ok, tm_ok

    def deploy_decoy(
        self,
        path: Path | str,
        *,
        kind: str = "pem_decoy",
        now: int | None = None,
    ) -> HoneyfileRecord:
        """Create and register a clearly marked inert honeyfile (rejects `id_rsa*` and `private/`)."""
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        target = _validate_decoy_path(path)
        token = f"karak_canary_{secrets.token_hex(12)}"
        payload = _render_inert_decoy(kind, token)
        _write_file_nofollow(target, payload)
        sha = hashlib.sha256(payload).hexdigest()
        hid = f"hf_{sha[:16]}"
        sp_ok, tm_ok = self._apply_macos_exclusions(target)

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            ensure_deception_tables(self.db)
            self.db.execute(
                """
                INSERT INTO deception_honeyfiles(
                    honeyfile_id, path, kind, canary_token, sha256, created_at, active
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(path) DO UPDATE SET
                    honeyfile_id = excluded.honeyfile_id,
                    kind = excluded.kind,
                    canary_token = excluded.canary_token,
                    sha256 = excluded.sha256,
                    created_at = excluded.created_at,
                    active = 1
                """,
                (hid, str(target), kind, token, sha, ts),
            )
        return HoneyfileRecord(
            honeyfile_id=hid,
            path=str(target),
            kind=kind,
            canary_token=token,
            sha256=sha,
            created_at=ts,
            spotlight_excluded=sp_ok,
            timemachine_excluded=tm_ok,
        )

    def deploy_default_decoys(
        self,
        base_dir: Path | str,
        *,
        now: int | None = None,
    ) -> tuple[HoneyfileRecord, ...]:
        """Deploy the standard 3 inert decoys inside a safe user/test directory."""
        root = host_os.ensure_not_private_path(base_dir)
        specs = (
            (root / "prod_bastion_backup.pem", "pem_decoy"),
            (root / ".env.production.bak", "env_decoy"),
            (root / "wallet_recovery_decoy.json", "wallet_decoy"),
        )
        return tuple(self.deploy_decoy(p, kind=k, now=now) for p, k in specs)

    def list_honeyfiles(self) -> tuple[HoneyfileRecord, ...]:
        ensure_deception_tables(self.db)
        rows = self.db.execute(
            "SELECT honeyfile_id, path, kind, canary_token, sha256, created_at "
            "FROM deception_honeyfiles WHERE active = 1 ORDER BY path ASC"
        ).fetchall()
        return tuple(
            HoneyfileRecord(
                honeyfile_id=str(r["honeyfile_id"]),
                path=str(r["path"]),
                kind=str(r["kind"]),
                canary_token=str(r["canary_token"]),
                sha256=str(r["sha256"]),
                created_at=int(r["created_at"]),
            )
            for r in rows
        )

    def allow(
        self,
        *,
        subject_kind: str,
        value: str,
        reason: str = "",
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else now
        norm_kind = str(subject_kind or "").strip().lower()[:32]
        norm_val = str(value or "").strip()[:256]
        if norm_kind not in VALID_ALLOWLIST_SUBJECT_KINDS:
            raise ValueError(f"invalid_allowlist_subject_kind:{norm_kind}")
        if not norm_val:
            raise ValueError("empty_allowlist_value")
        ekey = f"{norm_kind}:{norm_val}"
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            ensure_deception_tables(self.db)
            self.db.execute(
                "INSERT OR REPLACE INTO deception_allowlist(entry_key, subject_kind, value, reason, added_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (ekey, norm_kind, norm_val, rag_guard.sanitize_for_model_context(reason)[:160], ts),
            )

    def _is_allowlisted(self, proc: device_ports.ProcessAttribution | None) -> bool:
        if proc is None:
            return False
        candidates: list[str] = []
        if proc.comm and proc.comm.strip():
            candidates.append(f"comm:{proc.comm.strip()}")
        if proc.exe_sha256 and proc.exe_sha256.strip():
            candidates.append(f"exe_sha256:{proc.exe_sha256.strip()}")
        if proc.exe_path and proc.exe_path.strip():
            candidates.append(f"exe_path:{proc.exe_path.strip()}")
        if proc.codesign and proc.codesign.signing_id and proc.codesign.signing_id.strip():
            candidates.append(f"signing_id:{proc.codesign.signing_id.strip()}")
        if not candidates:
            return False
        for cand in candidates:
            row = self.db.execute(
                "SELECT 1 FROM deception_allowlist WHERE entry_key = ? LIMIT 1",
                (cand,),
            ).fetchone()
            if row is not None:
                return True
        return False

    def run_atime_self_test(
        self,
        probe_dir: Path | str,
        *,
        ntfs_disable_last_access: int | bool | None = None,
        has_sacl_event_4663: bool = False,
        stat_fn: Callable[[Path], Any] | None = None,
    ) -> AtimeSelfTestResult:
        """Startup `atime` self-test honestly degrading to `CheckState.UNKNOWN` on `noatime`
        mounts or Windows `NtfsDisableLastAccessUpdate` (while preserving Event 4663/SACL
        or `ReadDirectoryChangesW` write/rename detection).
        """
        root = host_os.ensure_not_private_path(probe_dir)
        if self.platform == "windows":
            disabled = False
            if isinstance(ntfs_disable_last_access, bool):
                disabled = ntfs_disable_last_access
            elif isinstance(ntfs_disable_last_access, int):
                # Windows values: 1 (user-disabled) or 3 (system-disabled) disable atime updates.
                disabled = (ntfs_disable_last_access & 1) == 1
            if has_sacl_event_4663:
                return AtimeSelfTestResult(
                    platform="windows",
                    atime_supported=True,
                    write_rename_monitored=True,
                    monitor_mode="windows_event_4663_sacl",
                    check_state=evidence.CheckState.NOT_OBSERVED,
                )
            if disabled:
                return AtimeSelfTestResult(
                    platform="windows",
                    atime_supported=False,
                    write_rename_monitored=True,
                    monitor_mode="read_directory_changes_write_rename_only",
                    check_state=evidence.CheckState.UNKNOWN,
                    limitation_code="WINDOWS_NTFS_LAST_ACCESS_DISABLED",
                )
            return AtimeSelfTestResult(
                platform="windows",
                atime_supported=True,
                write_rename_monitored=True,
                monitor_mode="read_directory_changes_plus_atime",
                check_state=evidence.CheckState.NOT_OBSERVED,
            )

        # POSIX (Linux / macOS): write probe file, rewind atime, read back, compare st_atime_ns.
        root.mkdir(parents=True, exist_ok=True)
        probe_path = root / f".karak_atime_probe_{secrets.token_hex(6)}"
        s_fn = stat_fn if stat_fn is not None else os.stat
        try:
            _write_file_nofollow(probe_path, b"karak-atime-probe\n")
            now_s = time.time()
            os.utime(probe_path, (now_s - 3600.0, now_s - 3600.0))
            before = s_fn(probe_path)
            _ = _read_file_nofollow_bounded(probe_path, max_bytes=4096)
            after = s_fn(probe_path)
            updated = int(after.st_atime_ns) > int(before.st_atime_ns)
        except OSError:
            return AtimeSelfTestResult(
                platform=self.platform,
                atime_supported=False,
                write_rename_monitored=True,
                monitor_mode="kqueue_or_inotify_write_only",
                check_state=evidence.CheckState.UNKNOWN,
                limitation_code="ATIME_SELF_TEST_OS_ERROR",
            )
        finally:
            probe_path.unlink(missing_ok=True)

        if not updated:
            return AtimeSelfTestResult(
                platform=self.platform,
                atime_supported=False,
                write_rename_monitored=True,
                monitor_mode="kqueue_or_inotify_write_only",
                check_state=evidence.CheckState.UNKNOWN,
                limitation_code="NOATIME_MOUNT_ATIME_UNAVAILABLE",
            )
        return AtimeSelfTestResult(
            platform=self.platform,
            atime_supported=True,
            write_rename_monitored=True,
            monitor_mode="kqueue_or_inotify_plus_atime",
            check_state=evidence.CheckState.NOT_OBSERVED,
        )

    def evaluate_access(
        self,
        path: Path | str,
        *,
        access_kind: str = "read",  # read | write | rename | delete | event_4663
        proc: device_ports.ProcessAttribution | None = None,
        now: int | None = None,
    ) -> DeceptionAlert | None:
        """Evaluate an access event on a registered honeyfile with SIP indexer suppression
        and honest `CheckState.UNKNOWN` handling for unattributed `atime` reads.
        """
        ts = int(time.time()) if now is None else now
        resolved = host_os.ensure_not_private_path(path)
        ensure_deception_tables(self.db)
        row = self.db.execute(
            "SELECT honeyfile_id, kind FROM deception_honeyfiles WHERE path = ? AND active = 1",
            (str(resolved),),
        ).fetchone()
        if row is None:
            return None

        kind_norm = access_kind.strip().lower()
        is_read_only = kind_norm in {"read", "atime_read"}

        # 1. Explicit allowlist suppression.
        if self._is_allowlisted(proc):
            ev = evidence.make_evidence(
                subject_sha256=hashlib.sha256(str(resolved).encode("utf-8")).hexdigest(),
                tool="deception",
                operation="honeyfile_allowlisted",
                parameters={"path": resolved.name, "access": kind_norm},
                normalized_result={"suppressed": True},
                confidence=evidence.Confidence.OBSERVED,
                authority=evidence.Authority.SHIPPED_ARTIFACT,
            )
            return DeceptionAlert(
                rule_code="HONEYFILE_ALLOWLISTED",
                severity="INFO",
                confidence=0.0,
                attribution_verified=False,
                trap_kind="honeyfile",
                target=str(resolved),
                summary=f"Allowlisted access to decoy {resolved.name}",
                check_state=evidence.CheckState.NOT_OBSERVED,
                evidence_id=ev.evidence_id,
                mitre_tags=(),
                suppressed=True,
                process=proc,
                ts=ts,
            )

        # 2. SIP / Apple platform binary indexer (`mdworker_shared`, `mds`, `backupd`) read-only suppression.
        if is_read_only and _is_verified_apple_os_indexer(proc):
            assert proc is not None
            ev = evidence.make_evidence(
                subject_sha256=hashlib.sha256(str(resolved).encode("utf-8")).hexdigest(),
                tool="deception",
                operation="honeyfile_sip_indexer_suppressed",
                parameters={"path": resolved.name, "comm": proc.comm},
                normalized_result={"suppressed": True},
                confidence=evidence.Confidence.OBSERVED,
                authority=evidence.Authority.SHIPPED_ARTIFACT,
            )
            return DeceptionAlert(
                rule_code="HONEYFILE_BENIGN_OS_INDEXER",
                severity="INFO",
                confidence=0.0,
                attribution_verified=False,
                trap_kind="honeyfile",
                target=str(resolved),
                summary=f"Suppressed SIP/Apple read-only indexer {proc.comm} on {resolved.name}",
                check_state=evidence.CheckState.NOT_OBSERVED,
                evidence_id=ev.evidence_id,
                mitre_tags=(),
                suppressed=True,
                process=proc,
                ts=ts,
            )

        # 3. Unattributed `atime`-only read (e.g., Windows without Event 4663/SACL) -> CheckState.UNKNOWN.
        if is_read_only and proc is None:
            ev = evidence.make_evidence(
                subject_sha256=hashlib.sha256(str(resolved).encode("utf-8")).hexdigest(),
                tool="deception",
                operation="honeyfile_unattributed_read",
                parameters={"path": resolved.name, "access": kind_norm},
                normalized_result={"check_state": evidence.CheckState.UNKNOWN.value},
                confidence=evidence.Confidence.DERIVED,
                authority=evidence.Authority.SHIPPED_ARTIFACT,
                coverage="unknown",
                limitations=("UNATTRIBUTED_ATIME_READ",),
            )
            return DeceptionAlert(
                rule_code="HONEYFILE_UNATTRIBUTED_READ",
                severity="MEDIUM",
                confidence=0.50,
                attribution_verified=False,
                trap_kind="honeyfile",
                target=str(resolved),
                summary=f"Unattributed read on decoy {resolved.name}; process attribution unavailable",
                check_state=evidence.CheckState.UNKNOWN,
                evidence_id=ev.evidence_id,
                mitre_tags=("T1005", "D3-DF"),
                limitation_code="UNATTRIBUTED_ATIME_READ",
                ts=ts,
            )

        # 4. Attributed read/Event 4663 OR write/rename/delete on honeyfile -> CRITICAL!
        attr_ok = proc is not None and proc.pid > 0 and proc.proc_start_ns > 0
        rule = "HONEYFILE_TRIPWIRE" if attr_ok or kind_norm == "event_4663" else "HONEYFILE_WRITE_OR_RENAME"
        conf = 1.0 if attr_ok else 0.90
        actor_label = proc.comm if proc is not None else "unknown_writer"
        ev = evidence.make_evidence(
            subject_sha256=hashlib.sha256(f"{resolved}|{kind_norm}|{actor_label}".encode("utf-8")).hexdigest(),
            tool="deception",
            operation="honeyfile_tripwire",
            parameters={"path": resolved.name, "access": kind_norm, "actor": actor_label},
            normalized_result={"confidence": conf, "attribution_verified": attr_ok},
            confidence=evidence.Confidence.OBSERVED,
            authority=evidence.Authority.SHIPPED_ARTIFACT,
        )
        self._persist_event(
            trap_kind="honeyfile",
            rule_code=rule,
            severity="CRITICAL",
            confidence=conf,
            attribution_verified=attr_ok,
            target=str(resolved),
            actor_key=proc.stable_entity_key if proc is not None else actor_label,
            check_state=evidence.CheckState.EXPOSED,
            evidence_id=ev.evidence_id,
            ts=ts,
        )
        return DeceptionAlert(
            rule_code=rule,
            severity="CRITICAL",
            confidence=conf,
            attribution_verified=attr_ok,
            trap_kind="honeyfile",
            target=str(resolved),
            summary=f"Honeyfile {resolved.name} tripped ({kind_norm}) by {actor_label}",
            check_state=evidence.CheckState.EXPOSED,
            evidence_id=ev.evidence_id,
            mitre_tags=("T1005", "T1552", "D3-DF"),
            process=proc,
            ts=ts,
        )

    def match_honeytoken_wire(
        self,
        payload: bytes | str,
        *,
        source: str = "egress",
        proc: device_ports.ProcessAttribution | None = None,
        now: int | None = None,
    ) -> DeceptionAlert | None:
        """Scan outbound wire/log payload for deployed honeytoken canaries (`confidence=1.0`, `attribution_verified=True`)."""
        ts = int(time.time()) if now is None else now
        text = payload.decode("utf-8", errors="ignore") if isinstance(payload, bytes) else str(payload or "")
        if not text:
            return None
        ensure_deception_tables(self.db)
        rows = self.db.execute(
            "SELECT honeyfile_id, path, canary_token FROM deception_honeyfiles WHERE active = 1"
        ).fetchall()
        for r in rows:
            tok = str(r["canary_token"])
            if tok and tok in text:
                ev = evidence.make_evidence(
                    subject_sha256=hashlib.sha256(f"{r['honeyfile_id']}|{source}".encode("utf-8")).hexdigest(),
                    tool="deception",
                    operation="match_honeytoken_wire",
                    parameters={"honeyfile_id": str(r["honeyfile_id"]), "source": source[:64]},
                    normalized_result={"matched": True, "confidence": 1.0, "attribution_verified": True},
                    confidence=evidence.Confidence.OBSERVED,
                    authority=evidence.Authority.SHIPPED_ARTIFACT,
                )
                self._persist_event(
                    trap_kind="honeytoken_wire",
                    rule_code="HONEYTOKEN_WIRE_EXFIL",
                    severity="CRITICAL",
                    confidence=1.0,
                    attribution_verified=True,
                    target=str(r["path"]),
                    actor_key=proc.stable_entity_key if proc is not None else source[:64],
                    check_state=evidence.CheckState.EXPOSED,
                    evidence_id=ev.evidence_id,
                    ts=ts,
                )
                return DeceptionAlert(
                    rule_code="HONEYTOKEN_WIRE_EXFIL",
                    severity="CRITICAL",
                    confidence=1.0,
                    attribution_verified=True,
                    trap_kind="honeytoken_wire",
                    target=str(r["path"]),
                    summary=f"Wire exfiltration of honeytoken from {Path(str(r['path'])).name} via {source}",
                    check_state=evidence.CheckState.EXPOSED,
                    evidence_id=ev.evidence_id,
                    mitre_tags=("T1041", "T1552", "D3-DF"),
                    process=proc,
                    ts=ts,
                )
        return None

    def _persist_event(
        self,
        *,
        trap_kind: str,
        rule_code: str,
        severity: str,
        confidence: float,
        attribution_verified: bool,
        target: str,
        actor_key: str,
        check_state: evidence.CheckState,
        evidence_id: str,
        ts: int,
    ) -> None:
        eid = "dec_" + hashlib.sha256(f"{trap_kind}|{rule_code}|{target}|{ts}|{secrets.token_hex(4)}".encode("utf-8")).hexdigest()[:20]
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            ensure_deception_tables(self.db)
            self.db.execute(
                """
                INSERT INTO deception_events(
                    event_id, trap_kind, rule_code, severity, confidence,
                    attribution_verified, target, actor_key, check_state, evidence_id, ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    trap_kind,
                    rule_code,
                    severity,
                    confidence,
                    1 if attribution_verified else 0,
                    rag_guard.sanitize_for_model_context(target)[:256],
                    rag_guard.sanitize_for_model_context(actor_key)[:128],
                    check_state.value,
                    evidence_id,
                    int(ts),
                ),
            )
            self._persist_writes += 1
            if self._persist_writes % 64 == 0 and int(ts) > DECEPTION_EVENT_RETENTION_SECONDS:
                self.db.execute(
                    "DELETE FROM deception_events WHERE ts < ?",
                    (int(ts) - DECEPTION_EVENT_RETENTION_SECONDS,),
                )


# ---------------------------------------------------------------------------
# 2. LocalhostHoneypotManager (`127.0.0.1`-only decoy listeners + 150ms hold-open)
# ---------------------------------------------------------------------------


def _parse_http_request_line(raw: bytes) -> tuple[str, str]:
    first_line = raw.split(b"\r\n", 1)[0].split(b"\n", 1)[0].decode("latin-1", errors="ignore").strip()
    parts = first_line.split()
    if len(parts) >= 2:
        method = parts[0].upper()
        path = parts[1].split("?", 1)[0]
        return method, path
    return "", ""


def classify_honeypot_connection(
    *,
    port: int,
    service_kind: str,
    raw_request: bytes,
    proc: device_ports.ProcessAttribution | None = None,
    now: int | None = None,
) -> DeceptionAlert:
    """Classify a `127.0.0.1` honeypot probe, splitting IDE `GET /api/tags` (`LOW`)
    from `POST /api/generate` (`CRITICAL`) on Ollama decoys.
    """
    ts = int(time.time()) if now is None else now
    method, path = _parse_http_request_line(raw_request)
    attr_ok = proc is not None and proc.pid > 0 and proc.proc_start_ns > 0
    actor_label = proc.comm if proc is not None else "unknown_local_peer"

    if service_kind == "ollama":
        if (method, path) in _OLLAMA_LOW_PROBES:
            rule = "HONEYPOT_OLLAMA_DISCOVERY"
            severity = "LOW"
            conf = 0.40
            mitre = ("T1046", "D3-DN")
            summary = f"Local IDE/tool Ollama discovery ({method} {path}) on 127.0.0.1:{port} by {actor_label}"
        elif method == "POST" and any(path.startswith(p) for p in _OLLAMA_CRITICAL_PREFIXES):
            rule = "HONEYPOT_OLLAMA_ABUSE"
            severity = "CRITICAL"
            conf = 0.98 if attr_ok else 0.85
            mitre = ("AML.T0040", "T1046", "D3-DN")
            summary = f"Unauthorized local Ollama inference probe ({method} {path}) on 127.0.0.1:{port} by {actor_label}"
        else:
            rule = "HONEYPOT_OLLAMA_PROBE"
            severity = "HIGH"
            conf = 0.80
            mitre = ("T1046", "D3-DN")
            summary = f"Ollama honeypot probe ({method or 'TCP'} {path or '/'}) on 127.0.0.1:{port} by {actor_label}"
    elif service_kind == "clash_proxy":
        rule = "HONEYPOT_PROXY_PROBE_7890"
        severity = "CRITICAL"
        conf = 0.97 if attr_ok else 0.85
        mitre = ("T1046", "T1082", "D3-DN")
        summary = f"Covert spyware proxy decoy probe on 127.0.0.1:{port} by {actor_label}"
    elif service_kind == "frida":
        rule = "HONEYPOT_FRIDA_PROBE_27042"
        severity = "CRITICAL"
        conf = 0.96 if attr_ok else 0.85
        mitre = ("T1055", "T1046", "D3-DN")
        summary = f"Frida instrumentation decoy probe on 127.0.0.1:{port} by {actor_label}"
    else:
        rule = "HONEYPOT_LOCALHOST_PROBE"
        severity = "HIGH"
        conf = 0.90 if attr_ok else 0.75
        mitre = ("T1046", "D3-DN")
        summary = f"Localhost honeypot probe on 127.0.0.1:{port} ({service_kind}) by {actor_label}"

    ev = evidence.make_evidence(
        subject_sha256=hashlib.sha256(f"{port}|{service_kind}|{method}|{path}|{actor_label}".encode("utf-8")).hexdigest(),
        tool="deception",
        operation="honeypot_hit",
        parameters={"port": port, "service_kind": service_kind, "method": method, "path": path[:128]},
        normalized_result={"rule_code": rule, "severity": severity, "attribution_verified": attr_ok},
        confidence=evidence.Confidence.OBSERVED,
        authority=evidence.Authority.SHIPPED_ARTIFACT,
    )
    return DeceptionAlert(
        rule_code=rule,
        severity=severity,
        confidence=conf,
        attribution_verified=attr_ok,
        trap_kind="honeypot",
        target=f"127.0.0.1:{port}",
        summary=rag_guard.sanitize_for_model_context(summary)[:160],
        check_state=evidence.CheckState.EXPOSED,
        evidence_id=ev.evidence_id,
        mitre_tags=mitre,
        process=proc,
        ts=ts,
    )


def _env_proxy_ports(env: dict[str, str] | None = None) -> set[int]:
    src = env if env is not None else dict(os.environ)
    ports: set[int] = set()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        raw = str(src.get(k, "") or "").strip()
        if not raw:
            continue
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        if parsed.port:
            ports.add(int(parsed.port))
    return ports


class LocalhostHoneypotManager:
    """Opt-in `127.0.0.1`-only decoy listeners (`7890`, `11434`, `27042`, or ephemeral `0`).

    Auto-skips already-bound or proxy-configured ports, holds accepted peers open for
    `hold_open_ms` (default 150ms) to allow zero-fork `device_ports.attribute_loopback_peer()`
    attribution, and splits Ollama `GET /api/tags` (`LOW`) vs `POST /api/generate` (`CRITICAL`).
    """

    def __init__(
        self,
        db: ledger.DB,
        *,
        ports: Sequence[tuple[int, str]] = DEFAULT_HONEYPOT_PORTS,
        hold_open_ms: int = 150,
        backend: host_os.HostOSBackend | None = None,
        peer_attributor: Callable[[int, int], device_ports.ProcessAttribution | None] | None = None,
        env: dict[str, str] | None = None,
        on_alert: Callable[[DeceptionAlert], None] | None = None,
    ) -> None:
        if type(hold_open_ms) is not int or not (0 <= hold_open_ms <= 500):
            raise ValueError("hold_open_ms must be int in [0, 500]")
        self.db = db
        self.port_specs = tuple((int(p), str(k)) for p, k in ports)
        self.hold_open_ms = hold_open_ms
        self.backend = backend
        self._peer_attributor = peer_attributor
        self._env = env
        self._on_alert = on_alert
        self._lock = threading.Lock()
        self._sockets: dict[int, tuple[socket.socket, str, threading.Thread]] = {}
        self._stop_events: dict[int, threading.Event] = {}
        self._alerts: collections.deque[DeceptionAlert] = collections.deque(
            maxlen=MAX_HONEYPOT_ALERTS_IN_MEMORY
        )
        self._bindings: list[HoneypotBinding] = []

    @property
    def alerts(self) -> tuple[DeceptionAlert, ...]:
        with self._lock:
            return tuple(self._alerts)

    @property
    def bindings(self) -> tuple[HoneypotBinding, ...]:
        with self._lock:
            return tuple(self._bindings)

    def _configured_proxy_ports(self) -> set[int]:
        proxy_ports = _env_proxy_ports(self._env)
        if self.backend is not None:
            try:
                cfg = self.backend.get_proxy_config()
                proxy_ports.update(int(p) for p in cfg.configured_ports)
            except Exception:  # noqa: BLE001
                pass
        return proxy_ports

    def _attribute_peer(self, bound_port: int, peer_port: int) -> device_ports.ProcessAttribution | None:
        if self._peer_attributor is not None:
            return self._peer_attributor(bound_port, peer_port)
        return device_ports.attribute_loopback_peer(
            bound_port,
            peer_port,
            local_ip="127.0.0.1",
            backend=self.backend,
            db=None,
            now=int(time.time()),
        )

    def _backend_listening_ports(self) -> set[int]:
        bound: set[int] = set()
        if self.backend is not None:
            try:
                res = self.backend.collect_sockets_and_processes()
                for s in res.sockets:
                    if s.state == "LISTEN" and s.local_port > 0:
                        bound.add(int(s.local_port))
            except Exception:  # noqa: BLE001
                pass
        return bound

    def _serve_listener(
        self,
        srv: socket.socket,
        bound_port: int,
        service_kind: str,
        stop_ev: threading.Event,
    ) -> None:
        srv.settimeout(0.1)
        while not stop_ev.is_set():
            try:
                conn, addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                peer_port = int(addr[1])
                conn.settimeout(0.15)
                try:
                    raw = conn.recv(4096)
                except OSError:
                    raw = b""
                started = time.monotonic()
                proc = self._attribute_peer(bound_port, peer_port)
                # Keep socket open up to hold_open_ms so OS socket table retains peer entry.
                elapsed_ms = (time.monotonic() - started) * 1000.0
                rem_s = (self.hold_open_ms - elapsed_ms) / 1000.0
                if rem_s > 0 and not stop_ev.is_set():
                    stop_ev.wait(rem_s)
                alert = classify_honeypot_connection(
                    port=bound_port,
                    service_kind=service_kind,
                    raw_request=raw,
                    proc=proc,
                    now=int(time.time()),
                )
                with self._lock:
                    self._alerts.append(alert)
                if self._on_alert is not None:
                    self._on_alert(alert)
                try:
                    if service_kind == "ollama":
                        conn.sendall(
                            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{"models":[]}'
                        )
                    else:
                        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def arm(self) -> tuple[HoneypotBinding, ...]:
        """Bind all eligible `127.0.0.1` decoy listeners, auto-skipping bound or proxy-configured ports."""
        proxy_ports = self._configured_proxy_ports()
        backend_bound = self._backend_listening_ports()
        results: list[HoneypotBinding] = []
        for req_port, service_kind in self.port_specs:
            if req_port != 0 and req_port in proxy_ports:
                results.append(
                    HoneypotBinding(
                        requested_port=req_port,
                        bound_port=0,
                        service_kind=service_kind,
                        active=False,
                        skip_reason="proxy_configured",
                    )
                )
                continue
            if req_port != 0 and req_port in backend_bound:
                results.append(
                    HoneypotBinding(
                        requested_port=req_port,
                        bound_port=0,
                        service_kind=service_kind,
                        active=False,
                        skip_reason="port_already_bound",
                    )
                )
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                # Bind strictly to 127.0.0.1 only (never 0.0.0.0) without SO_REUSEPORT hijacking.
                sock.bind(("127.0.0.1", req_port))
                sock.listen(16)
                bound_port = int(sock.getsockname()[1])
            except OSError:
                sock.close()
                results.append(
                    HoneypotBinding(
                        requested_port=req_port,
                        bound_port=0,
                        service_kind=service_kind,
                        active=False,
                        skip_reason="port_already_bound",
                    )
                )
                continue
            stop_ev = threading.Event()
            t = threading.Thread(
                target=self._serve_listener,
                args=(sock, bound_port, service_kind, stop_ev),
                daemon=True,
                name=f"karak-honeypot-{bound_port}",
            )
            with self._lock:
                self._sockets[bound_port] = (sock, service_kind, t)
                self._stop_events[bound_port] = stop_ev
            t.start()
            results.append(
                HoneypotBinding(
                    requested_port=req_port,
                    bound_port=bound_port,
                    service_kind=service_kind,
                    active=True,
                )
            )
        with self._lock:
            self._bindings = list(results)
        return tuple(results)

    def release_port(self, bound_port: int) -> bool:
        """Stop and close a single active honeypot listener cleanly."""
        with self._lock:
            entry = self._sockets.pop(bound_port, None)
            stop_ev = self._stop_events.pop(bound_port, None)
        if entry is None:
            return False
        sock, _kind, thread = entry
        if stop_ev is not None:
            stop_ev.set()
        try:
            sock.close()
        except OSError:
            pass
        thread.join(timeout=1.0)
        return True

    def disarm(self) -> None:
        """Stop and release all active localhost honeypot listeners."""
        with self._lock:
            ports_to_close = list(self._sockets.keys())
        for p in ports_to_close:
            self.release_port(p)
