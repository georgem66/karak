"""Asymmetric Ed25519 Self-Defense, Detached AuditAnchor, Cross-OS Watchdog & ExternalCanary.

Protects Karak's code, patrol config, baselines, and SQLite audit chain against local
tampering, DB rollback/wipe, and SIGSTOP/debugger suspension:
- BaselineSeal: asymmetric Ed25519 seal where the operator signs offline during
  `karak init` / `karak baseline re-seal` and the daemon holds ONLY `baseline_verify.pub`.
- AuditAnchor: detached Ed25519-signed `(max_seq, tip_hash)` stored outside `guard.sqlite`;
  DB rollback, tail truncation, or wipe trips `AUDIT_DB_ROLLBACK_OR_WIPE` -> `TAMPER_LOCKDOWN`.
- watchdog_check: verifies HMAC-signed `heartbeat.json` (<=35s) AND OS process liveness
  (POSIX `ps -o state= -p <pid>` != `T`/`Z`; Windows direct `WinDLL("ntdll")`
  `NtQuerySystemInformation(SystemProcessInformation)` inspecting `WaitReason == 5`
  Suspended, zero `CFUNCTYPE`/`WINFUNCTYPE`, fully injectable for offline CI).
- ExternalCanary: emits PII-free pulses every >=60s and `/fail` on `TAMPER_LOCKDOWN`,
  degrading cleanly offline to `CANARY_UNREACHABLE` without false lockdowns.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from karak import audit, network_guard, rag_guard, surface

SEAL_VERSION = 1
AUDIT_ANCHOR_VERSION = 1
DEFAULT_HEARTBEAT_MAX_AGE_SECONDS = 35
DEFAULT_CANARY_PULSE_INTERVAL_SECONDS = 60

_UNEXPECTED_INTEGRITY_EXTS = frozenset({".so", ".pyd", ".pth", ".dylib", ".dll"})
_WIN_SYSTEM_PROCESS_INFORMATION = 5
_WIN_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_WIN_WAIT_REASON_SUSPENDED = 5


def _assert_safe_path(path: Path | str) -> Path:
    p = Path(path)
    if surface.is_private_path(p):
        raise PermissionError("private_path_forbidden")
    resolved = p.resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    return p


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> Path:
    _assert_safe_path(dest)
    if dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    parent = dest.parent
    _assert_safe_path(parent)
    if parent.is_symlink():
        raise PermissionError("symlink_parent_forbidden")
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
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


def _safe_read_bytes(path: Path, *, max_bytes: int = 2 * 1024 * 1024) -> bytes:
    _assert_safe_path(path)
    if path.is_symlink():
        raise PermissionError("symlink_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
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


def _sha256_file(path: Path) -> str:
    _assert_safe_path(path)
    if path.is_symlink():
        raise PermissionError("symlink_forbidden")
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _collect_code_manifest(integrity_root: Path) -> tuple[dict[str, str], tuple[str, ...]]:
    _assert_safe_path(integrity_root)
    resolved_root = integrity_root.resolve(strict=True)
    _assert_safe_path(resolved_root)
    manifest: dict[str, str] = {}
    unexpected: list[str] = []
    for item in sorted(resolved_root.rglob("*")):
        if surface.is_private_path(item):
            continue
        rel = item.relative_to(resolved_root).as_posix()
        if "__pycache__" in item.parts:
            if item.is_symlink():
                unexpected.append(f"symlink:{rel}")
                continue
            if item.is_file():
                if item.suffix.lower() in _UNEXPECTED_INTEGRITY_EXTS:
                    unexpected.append(f"native_ext:{rel}")
                elif item.suffix.lower() == ".pyc":
                    # Check whether a matching .py source exists for this cached bytecode file.
                    stem_mod = item.name.split(".", 1)[0]
                    py_sibling = item.parent.parent / f"{stem_mod}.py"
                    if not py_sibling.is_file():
                        unexpected.append(f"orphan_pyc:{rel}")
            continue
        if item.is_symlink():
            unexpected.append(f"symlink:{rel}")
            continue
        if item.is_file():
            low_suf = item.suffix.lower()
            if low_suf in _UNEXPECTED_INTEGRITY_EXTS:
                unexpected.append(f"native_ext:{rel}")
            elif low_suf == ".pyc":
                # Stray .pyc outside __pycache__ can shadow .py imports when running without -B.
                unexpected.append(f"unexpected_pyc:{rel}")
            elif item.suffix == ".py":
                manifest[rel] = _sha256_file(item)
    return manifest, tuple(unexpected)


def generate_signing_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def save_public_key(public_key: Ed25519PublicKey, path: Path | str) -> Path:
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("expected Ed25519PublicKey")
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _atomic_write_bytes(Path(path), pem, mode=0o644)


def load_public_key(path: Path | str) -> Ed25519PublicKey:
    raw = _safe_read_bytes(Path(path), max_bytes=16384)
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("expected Ed25519PublicKey")
    return key


def save_private_key(private_key: Ed25519PrivateKey, path: Path | str) -> Path:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("expected Ed25519PrivateKey")
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return _atomic_write_bytes(Path(path), pem, mode=0o600)


def load_private_key(path: Path | str) -> Ed25519PrivateKey:
    raw = _safe_read_bytes(Path(path), max_bytes=16384)
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("expected Ed25519PrivateKey")
    return key


@dataclass(frozen=True)
class SealVerificationResult:
    valid: bool
    reasons: tuple[str, ...]
    tampered_files: tuple[str, ...]


@dataclass(frozen=True)
class BaselineSeal:
    """Asymmetric Ed25519 seal covering karak code, patrol.json, and initial host baselines."""

    version: int
    sealed_at: int
    code_manifest: dict[str, str]
    patrol_config_sha256: str
    baselines_sha256: dict[str, str]
    signature_b64: str

    def _canonical_body_bytes(self) -> bytes:
        body = {
            "version": self.version,
            "sealed_at": self.sealed_at,
            "code_manifest": self.code_manifest,
            "patrol_config_sha256": self.patrol_config_sha256,
            "baselines_sha256": self.baselines_sha256,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

    @classmethod
    def create(
        cls,
        *,
        integrity_root: Path | str,
        private_key: Ed25519PrivateKey,
        patrol_config_path: Path | str | None = None,
        baseline_files: Mapping[str, Path | str] | None = None,
        now: int | None = None,
    ) -> BaselineSeal:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be Ed25519PrivateKey")
        ts = int(time.time()) if now is None else int(now)
        manifest, unexpected = _collect_code_manifest(Path(integrity_root))
        if unexpected:
            raise ValueError(f"unexpected_integrity_artifacts:{','.join(unexpected)}")
        if not manifest:
            raise ValueError("empty_code_manifest")

        patrol_sha = ""
        if patrol_config_path is not None:
            patrol_sha = _sha256_file(Path(patrol_config_path))

        baselines_sha: dict[str, str] = {}
        for label, fpath in sorted((baseline_files or {}).items()):
            baselines_sha[str(label)] = _sha256_file(Path(fpath))

        draft = cls(
            version=SEAL_VERSION,
            sealed_at=ts,
            code_manifest=dict(sorted(manifest.items())),
            patrol_config_sha256=patrol_sha,
            baselines_sha256=baselines_sha,
            signature_b64="",
        )
        sig = private_key.sign(draft._canonical_body_bytes())
        return cls(
            version=draft.version,
            sealed_at=draft.sealed_at,
            code_manifest=draft.code_manifest,
            patrol_config_sha256=draft.patrol_config_sha256,
            baselines_sha256=draft.baselines_sha256,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )

    def save(self, path: Path | str) -> Path:
        data = {
            "version": self.version,
            "sealed_at": self.sealed_at,
            "code_manifest": self.code_manifest,
            "patrol_config_sha256": self.patrol_config_sha256,
            "baselines_sha256": self.baselines_sha256,
            "signature_b64": self.signature_b64,
        }
        raw = (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
        return _atomic_write_bytes(Path(path), raw, mode=0o600)

    @classmethod
    def load(cls, path: Path | str) -> BaselineSeal:
        raw = _safe_read_bytes(Path(path))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or int(data.get("version", 0)) != SEAL_VERSION:
            raise ValueError("invalid_baseline_seal_version")
        return cls(
            version=int(data["version"]),
            sealed_at=int(data["sealed_at"]),
            code_manifest={str(k): str(v) for k, v in dict(data["code_manifest"]).items()},
            patrol_config_sha256=str(data.get("patrol_config_sha256", "")),
            baselines_sha256={str(k): str(v) for k, v in dict(data.get("baselines_sha256", {})).items()},
            signature_b64=str(data["signature_b64"]),
        )

    def verify(
        self,
        *,
        public_key: Ed25519PublicKey,
        integrity_root: Path | str,
        patrol_config_path: Path | str | None = None,
        baseline_files: Mapping[str, Path | str] | None = None,
    ) -> SealVerificationResult:
        """Verify Ed25519 seal using ONLY the verify public key (daemon never holds privkey)."""
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("daemon verifier requires Ed25519PublicKey only")
        reasons: list[str] = []
        tampered: list[str] = []

        try:
            sig = base64.b64decode(self.signature_b64.encode("ascii"), validate=True)
            public_key.verify(sig, self._canonical_body_bytes())
        except (InvalidSignature, ValueError):
            return SealVerificationResult(False, ("BASELINE_SEAL_SIGNATURE_INVALID",), ())

        try:
            actual_manifest, unexpected = _collect_code_manifest(Path(integrity_root))
        except (OSError, PermissionError) as exc:
            return SealVerificationResult(False, (f"BASELINE_CODE_SCAN_ERROR:{type(exc).__name__}",), ())

        for art in unexpected:
            reasons.append(f"unexpected_artifact:{art}")
            tampered.append(art)

        for rel, expected_sha in sorted(self.code_manifest.items()):
            if rel not in actual_manifest:
                reasons.append(f"code_missing:{rel}")
                tampered.append(rel)
            elif not hmac.compare_digest(actual_manifest[rel], expected_sha):
                reasons.append(f"code_modified:{rel}")
                tampered.append(rel)
        for rel in sorted(actual_manifest):
            if rel not in self.code_manifest:
                reasons.append(f"code_unexpected:{rel}")
                tampered.append(rel)

        if self.patrol_config_sha256:
            if patrol_config_path is None:
                reasons.append("patrol_config_missing")
                tampered.append("patrol.json")
            else:
                p_cfg = Path(patrol_config_path)
                if surface.is_private_path(p_cfg):
                    reasons.append("patrol_config_private_forbidden")
                    tampered.append("patrol.json")
                elif not p_cfg.exists():
                    reasons.append("patrol_config_missing")
                    tampered.append("patrol.json")
                else:
                    try:
                        actual_patrol_sha = _sha256_file(p_cfg)
                        if not hmac.compare_digest(actual_patrol_sha, self.patrol_config_sha256):
                            reasons.append("patrol_config_modified")
                            tampered.append("patrol.json")
                    except (OSError, PermissionError):
                        reasons.append("patrol_config_unreadable")
                        tampered.append("patrol.json")

        provided_baselines = baseline_files or {}
        for label, expected_sha in sorted(self.baselines_sha256.items()):
            target = provided_baselines.get(label)
            if target is None:
                reasons.append(f"baseline_missing:{label}")
                tampered.append(label)
                continue
            t_path = Path(target)
            if surface.is_private_path(t_path):
                reasons.append(f"baseline_private_forbidden:{label}")
                tampered.append(label)
                continue
            if not t_path.exists():
                reasons.append(f"baseline_missing:{label}")
                tampered.append(label)
                continue
            try:
                actual_sha = _sha256_file(t_path)
                if not hmac.compare_digest(actual_sha, expected_sha):
                    reasons.append(f"baseline_modified:{label}")
                    tampered.append(label)
            except (OSError, PermissionError):
                reasons.append(f"baseline_unreadable:{label}")
                tampered.append(label)

        return SealVerificationResult(
            valid=(len(reasons) == 0),
            reasons=tuple(reasons),
            tampered_files=tuple(dict.fromkeys(tampered)),
        )


class BaselineVerifier:
    """Daemon-side verify-only wrapper that strictly holds Ed25519PublicKey and NEVER a private key."""

    def __init__(
        self,
        *,
        seal_path: Path | str,
        public_key: Ed25519PublicKey,
        integrity_root: Path | str,
        patrol_config_path: Path | str | None = None,
        baseline_files: Mapping[str, Path | str] | None = None,
    ) -> None:
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("BaselineVerifier accepts Ed25519PublicKey only")
        self.seal_path = Path(seal_path)
        self.public_key = public_key
        self.integrity_root = Path(integrity_root)
        self.patrol_config_path = Path(patrol_config_path) if patrol_config_path is not None else None
        self.baseline_files = {k: Path(v) for k, v in (baseline_files or {}).items()}

    def verify(self) -> SealVerificationResult:
        if surface.is_private_path(self.seal_path):
            return SealVerificationResult(False, ("BASELINE_SEAL_PRIVATE_FORBIDDEN",), ())
        if not self.seal_path.exists():
            return SealVerificationResult(False, ("BASELINE_SEAL_MISSING",), ())
        try:
            seal = BaselineSeal.load(self.seal_path)
        except Exception as exc:
            return SealVerificationResult(False, (f"BASELINE_SEAL_CORRUPT:{type(exc).__name__}",), ())
        return seal.verify(
            public_key=self.public_key,
            integrity_root=self.integrity_root,
            patrol_config_path=self.patrol_config_path,
            baseline_files=self.baseline_files,
        )


@dataclass(frozen=True)
class AuditAnchorRecord:
    version: int
    max_seq: int
    tip_hash: str
    updated_at: int
    signature_b64: str

    def _canonical_body_bytes(self) -> bytes:
        body = {
            "version": self.version,
            "max_seq": self.max_seq,
            "tip_hash": self.tip_hash,
            "updated_at": self.updated_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class AuditAnchorResult:
    valid: bool
    reason: str
    expected_seq: int
    actual_seq: int
    tamper_lockdown: bool


class AuditAnchor:
    """Detached Ed25519-signed (max_seq, tip_hash) anchor detecting DB rollback or wipe."""

    @staticmethod
    def _read_db_tip(db: sqlite3.Connection) -> tuple[int, str]:
        has_table = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_audit_log'"
        ).fetchone()
        if not has_table:
            return 0, audit.GENESIS_HASH
        row = db.execute("SELECT seq, entry_hash FROM ai_audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            return 0, audit.GENESIS_HASH
        return int(row[0]), str(row[1])

    @staticmethod
    def load(anchor_path: Path | str) -> AuditAnchorRecord:
        raw = _safe_read_bytes(Path(anchor_path), max_bytes=65536)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or int(data.get("version", 0)) != AUDIT_ANCHOR_VERSION:
            raise ValueError("invalid_audit_anchor_version")
        return AuditAnchorRecord(
            version=int(data["version"]),
            max_seq=int(data["max_seq"]),
            tip_hash=str(data["tip_hash"]),
            updated_at=int(data["updated_at"]),
            signature_b64=str(data["signature_b64"]),
        )

    @classmethod
    def update(
        cls,
        db: sqlite3.Connection,
        anchor_path: Path | str,
        *,
        private_key: Ed25519PrivateKey,
        now: int | None = None,
        audit_hmac_key: bytes | None = None,
    ) -> AuditAnchorRecord:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be Ed25519PrivateKey")
        ts = int(time.time()) if now is None else int(now)
        chain_ok, _, chain_reason = audit.verify_audit_chain(db, hmac_key=audit_hmac_key)
        if not chain_ok:
            raise RuntimeError(f"cannot_anchor_corrupt_audit_chain:{chain_reason}")

        dest = Path(anchor_path)
        _assert_safe_path(dest)
        live_seq, live_hash = cls._read_db_tip(db)
        if dest.exists():
            prev = cls.verify(
                db,
                dest,
                public_key=private_key.public_key(),
                audit_hmac_key=audit_hmac_key,
            )
            if not prev.valid:
                raise RuntimeError(f"cannot_advance_tampered_anchor:{prev.reason}")

        draft = AuditAnchorRecord(
            version=AUDIT_ANCHOR_VERSION,
            max_seq=live_seq,
            tip_hash=live_hash,
            updated_at=ts,
            signature_b64="",
        )
        sig = private_key.sign(draft._canonical_body_bytes())
        rec = AuditAnchorRecord(
            version=draft.version,
            max_seq=draft.max_seq,
            tip_hash=draft.tip_hash,
            updated_at=draft.updated_at,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
        raw = (
            json.dumps(
                {
                    "version": rec.version,
                    "max_seq": rec.max_seq,
                    "tip_hash": rec.tip_hash,
                    "updated_at": rec.updated_at,
                    "signature_b64": rec.signature_b64,
                },
                sort_keys=True,
                indent=2,
                ensure_ascii=True,
            )
            + "\n"
        ).encode("utf-8")
        _atomic_write_bytes(dest, raw, mode=0o600)
        return rec

    @classmethod
    def verify(
        cls,
        db: sqlite3.Connection,
        anchor_path: Path | str,
        *,
        public_key: Ed25519PublicKey,
        audit_hmac_key: bytes | None = None,
    ) -> AuditAnchorResult:
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("public_key must be Ed25519PublicKey")
        path = Path(anchor_path)
        if surface.is_private_path(path):
            return AuditAnchorResult(False, "AUDIT_ANCHOR_PRIVATE_FORBIDDEN", 0, 0, True)
        if not path.exists():
            return AuditAnchorResult(False, "AUDIT_ANCHOR_MISSING", 0, 0, True)
        try:
            rec = cls.load(path)
        except Exception:
            return AuditAnchorResult(False, "AUDIT_ANCHOR_CORRUPT", 0, 0, True)

        try:
            sig = base64.b64decode(rec.signature_b64.encode("ascii"), validate=True)
            public_key.verify(sig, rec._canonical_body_bytes())
        except (InvalidSignature, ValueError):
            return AuditAnchorResult(False, "AUDIT_ANCHOR_SIGNATURE_INVALID", rec.max_seq, 0, True)

        try:
            chain_ok, _, chain_reason = audit.verify_audit_chain(db, hmac_key=audit_hmac_key)
            live_seq, _ = cls._read_db_tip(db)
        except sqlite3.Error:
            return AuditAnchorResult(False, "AUDIT_DB_UNREADABLE", rec.max_seq, 0, True)

        if not chain_ok:
            return AuditAnchorResult(False, f"AUDIT_CHAIN_TAMPERED:{chain_reason}", rec.max_seq, live_seq, True)

        if live_seq < rec.max_seq:
            return AuditAnchorResult(False, "AUDIT_DB_ROLLBACK_OR_WIPE", rec.max_seq, live_seq, True)

        if rec.max_seq > 0:
            row = db.execute("SELECT entry_hash FROM ai_audit_log WHERE seq=?", (rec.max_seq,)).fetchone()
            if row is None or not hmac.compare_digest(str(row[0]), rec.tip_hash):
                return AuditAnchorResult(False, "AUDIT_DB_ROLLBACK_OR_WIPE", rec.max_seq, live_seq, True)

        return AuditAnchorResult(True, "ok", rec.max_seq, live_seq, False)


@dataclass(frozen=True)
class HeartbeatPayload:
    pid: int
    ts: int
    mode: str
    seq: int
    hmac_hex: str


@dataclass(frozen=True)
class WindowsProcessState:
    exists: bool
    suspended: bool
    wait_reasons: tuple[int, ...] = ()
    error: str = ""


@dataclass(frozen=True)
class WatchdogReport:
    healthy: bool
    status: str
    pid: int | None
    age_seconds: int | None
    mode: str
    details: str


def _heartbeat_mac(hmac_key: bytes, *, pid: int, ts: int, mode: str, seq: int) -> str:
    body = json.dumps(
        {"pid": int(pid), "ts": int(ts), "mode": str(mode), "seq": int(seq)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hmac.new(hmac_key, body, hashlib.sha256).hexdigest()


def write_heartbeat(
    path: Path | str,
    *,
    pid: int,
    mode: str,
    hmac_key: bytes,
    now: int | None = None,
    seq: int = 0,
) -> HeartbeatPayload:
    if not hmac_key or len(hmac_key) < 16:
        raise ValueError("weak heartbeat hmac_key")
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid pid")
    ts = int(time.time()) if now is None else int(now)
    mac = _heartbeat_mac(hmac_key, pid=pid, ts=ts, mode=mode, seq=seq)
    payload = HeartbeatPayload(pid=pid, ts=ts, mode=mode, seq=seq, hmac_hex=mac)
    raw = (
        json.dumps(
            {"pid": pid, "ts": ts, "mode": mode, "seq": seq, "hmac": mac},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        + "\n"
    ).encode("utf-8")
    _atomic_write_bytes(Path(path), raw, mode=0o600)
    return payload


def _default_posix_ps_state(pid: int) -> str:
    proc = subprocess.run(
        ["ps", "-o", "state=", "-p", str(pid)],
        capture_output=True,
        text=True,
        timeout=2.0,
        check=False,
        shell=False,
    )
    if proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()


def _default_windows_process_state(pid: int) -> WindowsProcessState:
    """Inspect Windows process existence and thread WaitReason==5 (Suspended) via direct
    WinDLL NtQuerySystemInformation(SystemProcessInformation) with ZERO CFUNCTYPE/WINFUNCTYPE.
    """
    if sys.platform != "win32":
        return WindowsProcessState(exists=False, suspended=False, error="not_windows")

    ntdll = ctypes.WinDLL("ntdll")
    nt_query = ntdll.NtQuerySystemInformation
    nt_query.argtypes = [
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    nt_query.restype = ctypes.c_uint32

    buf_size = 256 * 1024
    ret_len = ctypes.c_uint32(0)
    buf = ctypes.create_string_buffer(buf_size)
    for _ in range(6):
        status = int(
            nt_query(
                _WIN_SYSTEM_PROCESS_INFORMATION,
                ctypes.byref(buf),
                buf_size,
                ctypes.byref(ret_len),
            )
        )
        if status == 0:
            break
        if status == _WIN_STATUS_INFO_LENGTH_MISMATCH:
            buf_size = max(buf_size * 2, int(ret_len.value) + 65536)
            buf = ctypes.create_string_buffer(buf_size)
            continue
        return WindowsProcessState(exists=False, suspended=False, error=f"ntstatus:{status:#x}")
    else:
        return WindowsProcessState(exists=False, suspended=False, error="buffer_growth_exceeded")

    raw = buf.raw[: int(ret_len.value) or buf_size]
    ptr_size = ctypes.sizeof(ctypes.c_void_p)
    # 64-bit Windows SYSTEM_PROCESS_INFORMATION & SYSTEM_THREAD_INFORMATION layout offsets:
    # NextEntryOffset (0, uint32), NumberOfThreads (4, uint32), UniqueProcessId (80 on x64 / 68 on x86),
    # Thread array starts at offset 256 on x64 (184 on x86); each thread struct is 80 bytes on x64 (64 on x86),
    # ThreadState at +68 (x64) / +52 (x86), WaitReason at +72 (x64) / +56 (x86).
    if ptr_size == 8:
        pid_off, proc_hdr_size, thr_size, state_off = 80, 256, 80, 68
        pid_fmt = "<Q"
    else:
        pid_off, proc_hdr_size, thr_size, state_off = 68, 184, 64, 52
        pid_fmt = "<I"

    import struct

    offset = 0
    while offset + proc_hdr_size <= len(raw):
        next_entry, num_threads = struct.unpack_from("<II", raw, offset)
        proc_pid = struct.unpack_from(pid_fmt, raw, offset + pid_off)[0]
        if int(proc_pid) == pid:
            reasons: list[int] = []
            thr_off = offset + proc_hdr_size
            for _ in range(int(num_threads)):
                if thr_off + thr_size > len(raw):
                    break
                t_state, wait_reason = struct.unpack_from("<II", raw, thr_off + state_off)
                if t_state == 5:  # Waiting
                    reasons.append(int(wait_reason))
                else:
                    reasons.append(-1)
                thr_off += thr_size
            all_suspended = bool(reasons) and all(r == _WIN_WAIT_REASON_SUSPENDED for r in reasons)
            return WindowsProcessState(exists=True, suspended=all_suspended, wait_reasons=tuple(reasons))
        if next_entry == 0:
            break
        offset += next_entry

    return WindowsProcessState(exists=False, suspended=False)


def watchdog_check(
    heartbeat_path: Path | str,
    *,
    hmac_key: bytes,
    max_age_seconds: int = DEFAULT_HEARTBEAT_MAX_AGE_SECONDS,
    now: int | None = None,
    platform_name: str | None = None,
    posix_ps_runner: Callable[[int], str] | None = None,
    windows_process_checker: Callable[[int], WindowsProcessState] | None = None,
) -> WatchdogReport:
    """Verify HMAC-signed heartbeat.json (<=35s) and cross-OS daemon liveness/unfrozen state."""
    if not hmac_key or len(hmac_key) < 16:
        raise ValueError("weak heartbeat hmac_key")
    if type(max_age_seconds) is not int or max_age_seconds <= 0:
        raise ValueError("invalid max_age_seconds")
    ts_now = int(time.time()) if now is None else int(now)

    path = Path(heartbeat_path)
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    if not path.exists():
        return WatchdogReport(False, "HEARTBEAT_MISSING", None, None, "", "heartbeat_file_missing")
    try:
        raw = _safe_read_bytes(path, max_bytes=16384)
        data = json.loads(raw.decode("utf-8"))
        pid = int(data["pid"])
        hb_ts = int(data["ts"])
        mode = str(data["mode"])
        seq = int(data.get("seq", 0))
        sig = str(data["hmac"])
    except Exception as exc:
        return WatchdogReport(False, "HEARTBEAT_CORRUPT", None, None, "", f"parse_error:{type(exc).__name__}")

    expected_mac = _heartbeat_mac(hmac_key, pid=pid, ts=hb_ts, mode=mode, seq=seq)
    if not hmac.compare_digest(expected_mac, sig):
        return WatchdogReport(False, "HEARTBEAT_HMAC_INVALID", pid, None, mode, "tampered_heartbeat")

    age = ts_now - hb_ts
    if age < -5 or age > max_age_seconds:
        return WatchdogReport(False, "HEARTBEAT_STALE", pid, age, mode, f"age={age}s>max={max_age_seconds}s")

    plat = (platform_name or sys.platform).lower()
    if plat.startswith("win") or windows_process_checker is not None:
        checker = windows_process_checker if windows_process_checker is not None else _default_windows_process_state
        wstate = checker(pid)
        if not wstate.exists:
            return WatchdogReport(False, "PROCESS_NOT_RUNNING", pid, age, mode, wstate.error or "exited")
        if wstate.suspended or (
            bool(wstate.wait_reasons) and all(r == _WIN_WAIT_REASON_SUSPENDED for r in wstate.wait_reasons)
        ):
            return WatchdogReport(
                False,
                "PROCESS_SUSPENDED_OR_FROZEN",
                pid,
                age,
                mode,
                f"wait_reasons={wstate.wait_reasons}",
            )
        return WatchdogReport(True, "OK", pid, age, mode, "windows_process_alive")

    ps_runner = posix_ps_runner if posix_ps_runner is not None else _default_posix_ps_state
    try:
        state_str = (ps_runner(pid) or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return WatchdogReport(False, "PROCESS_CHECK_ERROR", pid, age, mode, f"ps_error:{type(exc).__name__}")
    if not state_str:
        return WatchdogReport(False, "PROCESS_NOT_RUNNING", pid, age, mode, "ps_empty")
    lead = state_str[0]
    if lead in {"T", "t"}:
        return WatchdogReport(False, "PROCESS_SUSPENDED_OR_FROZEN", pid, age, mode, f"ps_state={state_str}")
    if lead == "Z":
        return WatchdogReport(False, "PROCESS_ZOMBIE", pid, age, mode, f"ps_state={state_str}")
    return WatchdogReport(True, "OK", pid, age, mode, f"ps_state={state_str}")


@dataclass(frozen=True)
class CanaryResult:
    sent: bool
    status: str  # OK | SKIPPED_INTERVAL | CANARY_UNREACHABLE
    http_status: int | None = None
    error: str = ""


class ExternalCanary:
    """Optional PII-free external liveness canary degrading cleanly offline to CANARY_UNREACHABLE."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        pulse_interval_seconds: int = DEFAULT_CANARY_PULSE_INTERVAL_SECONDS,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str, int], list[Any]] | None = None,
        gate: network_guard.AssetGate | None = None,
    ) -> None:
        if type(endpoint_url) is not str or not endpoint_url.strip():
            raise ValueError("endpoint_url must be non-empty")
        self.endpoint_url = endpoint_url.strip().rstrip("/")
        self.pulse_interval_seconds = max(1, int(pulse_interval_seconds))
        self.timeout_seconds = float(timeout_seconds)
        self._transport = transport
        self._resolver = resolver
        self._gate = gate
        self._last_pulse_ts: int | None = None

    def _post(self, url: str, payload: dict[str, Any]) -> CanaryResult:
        try:
            with network_guard.SafeHttpClient(
                gate=self._gate,
                max_bytes=16 * 1024,
                max_redirects=0,
                timeout_seconds=self.timeout_seconds,
                transport=self._transport,
                resolver=self._resolver,
            ) as client:
                resp = client.post(url, json_body=payload, timeout_seconds=self.timeout_seconds)
            if 200 <= resp.status_code < 300:
                return CanaryResult(True, "OK", http_status=resp.status_code)
            return CanaryResult(False, "CANARY_UNREACHABLE", http_status=resp.status_code, error=f"http_{resp.status_code}")
        except (
            network_guard.NetworkBlockedError,
            network_guard.ResponseTooLargeError,
            network_guard.DecompressionBombError,
            httpx.HTTPError,
            OSError,
            TimeoutError,
        ) as exc:
            return CanaryResult(False, "CANARY_UNREACHABLE", error=f"{type(exc).__name__}")

    def send_pulse(
        self,
        *,
        now: int,
        mode: str,
        status: str = "ok",
        force: bool = False,
    ) -> CanaryResult:
        if not force and self._last_pulse_ts is not None and (now - self._last_pulse_ts) < self.pulse_interval_seconds:
            return CanaryResult(False, "SKIPPED_INTERVAL")
        # Strictly PII-free payload: zero hostnames, paths, usernames, or secrets.
        clean_mode = rag_guard.sanitize_for_model_context(str(mode))[:64]
        clean_status = rag_guard.sanitize_for_model_context(str(status))[:64]
        res = self._post(
            self.endpoint_url,
            {"event": "pulse", "mode": clean_mode, "status": clean_status, "ts": int(now)},
        )
        if res.sent:
            self._last_pulse_ts = int(now)
        return res

    def send_fail(self, *, now: int, reason: str) -> CanaryResult:
        clean_reason = rag_guard.sanitize_for_model_context(str(reason))[:128]
        return self._post(
            f"{self.endpoint_url}/fail",
            {"event": "tamper_lockdown", "reason": clean_reason, "ts": int(now)},
        )
