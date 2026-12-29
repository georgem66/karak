"""Just-In-Time (JIT) ephemeral credentials and pure-Python OpenSSH User/Host CA.

Features:
- Ephemeral DB, Cloud STS/OIDC, and GitHub leases stored in `jit_leases`
  (default <= 900s, hard cap 3600s) with strictly scoped revocation by
  `(principal, session_id)` that leaves unrelated active leases untouched.
- Pure-Python OpenSSH `ssh-ed25519-cert-v01@openssh.com` User/Host CA certificate
  signer (`<= 15m`) stored in `ssh_jit_leases`, plus binary OpenSSH KRL revocation.
- Strict separation between daemon-safe `SshCaVerifier` (public key only) and
  on-demand `SshCaSigner` so the SSH CA signing key is NEVER resident in background
  patrol daemons.
- Cross-OS SSH JIT config emitters for Linux (PAM + AuthorizedPrincipalsCommand),
  macOS (`/etc/ssh/sshd_config.d/05-karak.conf` preceding `100-macos.conf`), and
  Windows Win32-OpenSSH (`AuthorizedPrincipalsCommand` + `Match Group administrators`
  -> `administrators_authorized_keys`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

JIT_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS jit_leases(
 lease_id TEXT PRIMARY KEY,
 target_kind TEXT NOT NULL CHECK(target_kind IN ('db','cloud_sts','cloud_oidc','github')),
 principal TEXT NOT NULL,
 session_id TEXT NOT NULL DEFAULT '',
 scope_hash TEXT NOT NULL,
 scope_json TEXT NOT NULL DEFAULT '{}',
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 revoked_at INTEGER,
 revoke_reason TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('ACTIVE','EXPIRED','REVOKED'))
)""",
    """CREATE INDEX IF NOT EXISTS idx_jit_principal_session ON jit_leases(principal, session_id, status)""",
    """CREATE TABLE IF NOT EXISTS ssh_jit_leases(
 lease_id TEXT PRIMARY KEY,
 serial INTEGER NOT NULL UNIQUE,
 cert_type TEXT NOT NULL CHECK(cert_type IN ('user','host')),
 principal TEXT NOT NULL,
 principals_json TEXT NOT NULL,
 session_id TEXT NOT NULL DEFAULT '',
 key_id TEXT NOT NULL,
 subject_pub_fp TEXT NOT NULL,
 ca_pub_fp TEXT NOT NULL,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 revoked_at INTEGER,
 status TEXT NOT NULL CHECK(status IN ('ACTIVE','EXPIRED','REVOKED'))
)""",
    """CREATE INDEX IF NOT EXISTS idx_ssh_jit_principal_session ON ssh_jit_leases(principal, session_id, status)""",
    """CREATE TABLE IF NOT EXISTS ssh_jit_lease_principals(
 lease_id TEXT NOT NULL,
 principal TEXT NOT NULL,
 PRIMARY KEY(lease_id, principal)
)""",
    """CREATE INDEX IF NOT EXISTS idx_ssh_jit_lp_principal ON ssh_jit_lease_principals(principal, lease_id)""",
)

VALID_JIT_TARGET_KINDS = frozenset({"db", "cloud_sts", "cloud_oidc", "github"})
MIN_JIT_TTL_SECONDS = 30
DEFAULT_JIT_TTL_SECONDS = 900
MAX_JIT_TTL_SECONDS = 3600

MIN_SSH_CERT_TTL_SECONDS = 60
DEFAULT_SSH_CERT_TTL_SECONDS = 900
MAX_SSH_CERT_TTL_SECONDS = 900

SSH_CERT_TYPE_USER = 1
SSH_CERT_TYPE_HOST = 2
SSH_ED25519_CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com"
SSH_ED25519_KEY_TYPE = "ssh-ed25519"

KRL_MAGIC = b"KRL\n"
KRL_FORMAT_VERSION = 1
KRL_SECTION_CERTIFICATES = 1
KRL_SECTION_CERT_SERIAL_LIST = 0x20

_PRINCIPAL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:@/-]{0,127}$")
_SAFE_PATH_RE = re.compile(r"^[^\x00-\x1f\x7f]+$")


def init_jit_tables(db: sqlite3.Connection) -> None:
    for stmt in JIT_SCHEMA:
        db.execute(stmt)


def _validate_principal(principal: str) -> str:
    clean = principal.strip()
    if not clean or not _PRINCIPAL_RE.match(clean):
        raise ValueError(f"invalid_principal:{principal}")
    return clean


def _validate_session_id(session_id: str) -> str:
    clean = session_id.strip()
    if any(ch in clean for ch in ("\x00", "\n", "\r")) or len(clean) > 128:
        raise ValueError("invalid_session_id")
    return clean


def _scope_hash(scope: Mapping[str, Any]) -> tuple[str, str]:
    canonical = json.dumps(dict(scope), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest, canonical


# --- Ephemeral DB / Cloud STS-OIDC / GitHub JIT Leases ---
@dataclass(frozen=True)
class JitLease:
    lease_id: str
    target_kind: str
    principal: str
    session_id: str
    scope_hash: str
    issued_at: int
    expires_at: int
    revoked_at: int | None
    status: str
    ephemeral_token: str = ""
    metadata: dict[str, Any] | None = None


@dataclass(frozen=True)
class RevocationReport:
    revoked_lease_ids: tuple[str, ...]
    principal: str
    session_id: str
    revoked_at: int
    reason: str


def issue_jit_lease(
    db: sqlite3.Connection,
    *,
    target_kind: str,
    principal: str,
    scope: Mapping[str, Any],
    session_id: str = "",
    ttl_seconds: int = DEFAULT_JIT_TTL_SECONDS,
    now: int | None = None,
    broker: Callable[[str, str, Mapping[str, Any], int], dict[str, Any]] | None = None,
    signing_secret: bytes | None = None,
) -> JitLease:
    """Issue a short-lived ephemeral JIT lease (default <=900s, hard cap 3600s)."""
    kind = target_kind.strip().lower()
    if kind not in VALID_JIT_TARGET_KINDS:
        raise ValueError(f"unsupported_jit_target_kind:{target_kind}")
    clean_principal = _validate_principal(principal)
    clean_session = _validate_session_id(session_id)
    ttl = int(ttl_seconds)
    if ttl < MIN_JIT_TTL_SECONDS or ttl > MAX_JIT_TTL_SECONDS:
        raise ValueError(f"invalid_jit_ttl:{ttl}")

    now_ts = int(time.time()) if now is None else int(now)
    expires_at = now_ts + ttl
    s_hash, s_json = _scope_hash(scope)
    lease_id = f"jit_{kind}_{secrets.token_hex(12)}"

    meta: dict[str, Any]
    if broker is not None:
        meta = dict(broker(kind, clean_principal, scope, ttl))
    else:
        meta = {"target_kind": kind, "scope_hash": s_hash, "ttl_seconds": ttl}

    key = signing_secret if signing_secret is not None else secrets.token_bytes(32)
    claim = f"{lease_id}|{kind}|{clean_principal}|{clean_session}|{s_hash}|{now_ts}|{expires_at}"
    sig = hmac.new(key, claim.encode("utf-8"), hashlib.sha256).hexdigest()
    token = f"kjit1.{lease_id}.{sig[:32]}"

    with db:
        init_jit_tables(db)
        db.execute(
            "INSERT INTO jit_leases("
            "lease_id, target_kind, principal, session_id, scope_hash, scope_json, "
            "issued_at, expires_at, revoked_at, revoke_reason, status"
            ") VALUES(?,?,?,?,?,?,?,?,NULL,'','ACTIVE')",
            (
                lease_id,
                kind,
                clean_principal,
                clean_session,
                s_hash,
                s_json,
                now_ts,
                expires_at,
            ),
        )

    return JitLease(
        lease_id=lease_id,
        target_kind=kind,
        principal=clean_principal,
        session_id=clean_session,
        scope_hash=s_hash,
        issued_at=now_ts,
        expires_at=expires_at,
        revoked_at=None,
        status="ACTIVE",
        ephemeral_token=token,
        metadata=meta,
    )


def revoke_jit_leases(
    db: sqlite3.Connection,
    *,
    principal: str = "",
    session_id: str = "",
    lease_id: str = "",
    reason: str = "scoped_revocation",
    now: int | None = None,
) -> RevocationReport:
    """Strictly scoped revocation by `lease_id` OR `(principal, session_id)`.

    Never performs an unscoped global wipe; unrelated active leases for other
    principals or other sessions remain intact.
    """
    now_ts = int(time.time()) if now is None else int(now)
    clean_lease = lease_id.strip()
    clean_principal = _validate_principal(principal) if principal.strip() else ""
    clean_session = _validate_session_id(session_id) if session_id.strip() else ""

    if not clean_lease and not (clean_principal and clean_session):
        raise ValueError("scoped_revocation_requires_lease_id_or_principal_and_session_id")

    with db:
        init_jit_tables(db)
        if clean_lease:
            rows = db.execute(
                "SELECT lease_id FROM jit_leases WHERE lease_id=? AND status='ACTIVE'",
                (clean_lease,),
            ).fetchall()
            db.execute(
                "UPDATE jit_leases SET status='REVOKED', revoked_at=?, revoke_reason=? "
                "WHERE lease_id=? AND status='ACTIVE'",
                (now_ts, reason, clean_lease),
            )
        else:
            rows = db.execute(
                "SELECT lease_id FROM jit_leases "
                "WHERE principal=? AND session_id=? AND status='ACTIVE'",
                (clean_principal, clean_session),
            ).fetchall()
            db.execute(
                "UPDATE jit_leases SET status='REVOKED', revoked_at=?, revoke_reason=? "
                "WHERE principal=? AND session_id=? AND status='ACTIVE'",
                (now_ts, reason, clean_principal, clean_session),
            )

    revoked_ids = tuple(str(r[0]) for r in rows)
    return RevocationReport(
        revoked_lease_ids=revoked_ids,
        principal=clean_principal,
        session_id=clean_session,
        revoked_at=now_ts,
        reason=reason,
    )


def sweep_expired_jit_leases(db: sqlite3.Connection, *, now: int | None = None) -> int:
    """Mark expired ACTIVE JIT and SSH JIT leases as EXPIRED."""
    now_ts = int(time.time()) if now is None else int(now)
    with db:
        init_jit_tables(db)
        c1 = db.execute(
            "UPDATE jit_leases SET status='EXPIRED' WHERE status='ACTIVE' AND expires_at<=?",
            (now_ts,),
        ).rowcount
        c2 = db.execute(
            "UPDATE ssh_jit_leases SET status='EXPIRED' WHERE status='ACTIVE' AND expires_at<=?",
            (now_ts,),
        ).rowcount
    return int(c1) + int(c2)


def get_jit_lease(db: sqlite3.Connection, lease_id: str) -> JitLease | None:
    init_jit_tables(db)
    row = db.execute(
        "SELECT lease_id, target_kind, principal, session_id, scope_hash, "
        "issued_at, expires_at, revoked_at, status FROM jit_leases WHERE lease_id=?",
        (lease_id,),
    ).fetchone()
    if row is None:
        return None
    return JitLease(
        lease_id=str(row[0]),
        target_kind=str(row[1]),
        principal=str(row[2]),
        session_id=str(row[3]),
        scope_hash=str(row[4]),
        issued_at=int(row[5]),
        expires_at=int(row[6]),
        revoked_at=None if row[7] is None else int(row[7]),
        status=str(row[8]),
    )


def is_jit_lease_active(db: sqlite3.Connection, lease_id: str, *, now: int | None = None) -> bool:
    lease = get_jit_lease(db, lease_id)
    if lease is None or lease.status != "ACTIVE":
        return False
    now_ts = int(time.time()) if now is None else int(now)
    return lease.issued_at <= now_ts < lease.expires_at


# --- OpenSSH Wire Format Helpers (PROTOCOL.certkeys & PROTOCOL.krl) ---
def _ssh_pack_bytes(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _ssh_pack_str(text: str) -> bytes:
    return _ssh_pack_bytes(text.encode("utf-8"))


def _ssh_pack_u32(val: int) -> bytes:
    return struct.pack(">I", val)


def _ssh_pack_u64(val: int) -> bytes:
    return struct.pack(">Q", val)


def _ssh_unpack_bytes(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("ssh_wire_truncated_length")
    length = struct.unpack(">I", buf[offset : offset + 4])[0]
    offset += 4
    if offset + length > len(buf):
        raise ValueError("ssh_wire_truncated_payload")
    return buf[offset : offset + length], offset + length


def _ssh_unpack_u32(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(buf):
        raise ValueError("ssh_wire_truncated_u32")
    return struct.unpack(">I", buf[offset : offset + 4])[0], offset + 4


def _ssh_unpack_u64(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 8 > len(buf):
        raise ValueError("ssh_wire_truncated_u64")
    return struct.unpack(">Q", buf[offset : offset + 8])[0], offset + 8


def _ssh_pack_options(options: Mapping[str, str]) -> bytes:
    parts: list[bytes] = []
    for key in sorted(options):
        val = options[key]
        parts.append(_ssh_pack_str(key))
        packed_val = _ssh_pack_str(val) if val else b""
        parts.append(_ssh_pack_bytes(packed_val))
    return b"".join(parts)


def _ssh_unpack_options(blob: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    off = 0
    while off < len(blob):
        k_bytes, off = _ssh_unpack_bytes(blob, off)
        v_outer, off = _ssh_unpack_bytes(blob, off)
        val = ""
        if v_outer:
            v_inner, inner_off = _ssh_unpack_bytes(v_outer, 0)
            if inner_off != len(v_outer):
                raise ValueError("ssh_option_trailing_bytes")
            val = v_inner.decode("utf-8")
        out[k_bytes.decode("utf-8")] = val
    return out


def encode_ed25519_openssh_pubkey(pub: ed25519.Ed25519PublicKey, comment: str = "") -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    blob = _ssh_pack_str(SSH_ED25519_KEY_TYPE) + _ssh_pack_bytes(raw)
    b64 = base64.b64encode(blob).decode("ascii")
    return f"{SSH_ED25519_KEY_TYPE} {b64}" + (f" {comment}" if comment else "")


def decode_ed25519_openssh_pubkey(openssh_line: str) -> tuple[ed25519.Ed25519PublicKey, bytes, bytes]:
    parts = openssh_line.strip().split()
    if len(parts) < 2 or parts[0] != SSH_ED25519_KEY_TYPE:
        raise ValueError("invalid_openssh_ed25519_pubkey")
    blob = base64.b64decode(parts[1], validate=True)
    ktype, off = _ssh_unpack_bytes(blob, 0)
    raw, off = _ssh_unpack_bytes(blob, off)
    if ktype.decode("utf-8") != SSH_ED25519_KEY_TYPE or len(raw) != 32 or off != len(blob):
        raise ValueError("malformed_openssh_ed25519_blob")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw), raw, blob


def ssh_pubkey_fingerprint_sha256(openssh_line: str) -> str:
    _, _, blob = decode_ed25519_openssh_pubkey(openssh_line)
    b64 = base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
    return f"SHA256:{b64}"


def generate_ssh_ed25519_keypair(comment: str = "") -> tuple[bytes, str]:
    """Generate an Ed25519 keypair returning `(pkcs8_private_pem, openssh_public_line)`."""
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_line = encode_ed25519_openssh_pubkey(priv.public_key(), comment=comment)
    return priv_pem, pub_line


@dataclass(frozen=True)
class SshJitCertificate:
    lease_id: str
    serial: int
    cert_type: str  # "user" | "host"
    principals: tuple[str, ...]
    key_id: str
    valid_after: int
    valid_before: int
    critical_options: dict[str, str]
    extensions: dict[str, str]
    subject_pub_fp: str
    ca_pub_fp: str
    cert_line: str


@dataclass(frozen=True)
class ParsedSshCertificate:
    cert_type: str
    serial: int
    key_id: str
    principals: tuple[str, ...]
    valid_after: int
    valid_before: int
    critical_options: dict[str, str]
    extensions: dict[str, str]
    subject_pub_raw: bytes
    ca_pub_blob: bytes
    signature_valid: bool


class SshCaSigner:
    """On-demand offline OpenSSH User/Host CA signer (NEVER resident in patrol daemon).

    Supports context-manager lifecycle to zero/drop private key references right after signing.
    """

    def __init__(self, ca_private_key: ed25519.Ed25519PrivateKey) -> None:
        self._signer: ed25519.Ed25519PrivateKey | None = ca_private_key
        self.ca_public_key_openssh = encode_ed25519_openssh_pubkey(
            ca_private_key.public_key(),
            comment="karak-ssh-ca",
        )
        self.ca_pub_fp = ssh_pubkey_fingerprint_sha256(self.ca_public_key_openssh)

    @classmethod
    def from_private_pem(cls, pem_bytes: bytes, *, passphrase: bytes | None = None) -> SshCaSigner:
        key = serialization.load_pem_private_key(pem_bytes, password=passphrase)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("ssh_ca_requires_ed25519_private_key")
        return cls(key)

    def __enter__(self) -> SshCaSigner:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self._signer = None

    def sign_certificate(
        self,
        db: sqlite3.Connection,
        *,
        subject_public_key_openssh: str,
        principals: Sequence[str],
        cert_type: str = "user",
        session_id: str = "",
        ttl_seconds: int = DEFAULT_SSH_CERT_TTL_SECONDS,
        critical_options: Mapping[str, str] | None = None,
        extensions: Mapping[str, str] | None = None,
        now: int | None = None,
    ) -> SshJitCertificate:
        """Sign an OpenSSH `ssh-ed25519-cert-v01@openssh.com` certificate (TTL <= 15m)."""
        if self._signer is None:
            raise RuntimeError("ssh_ca_signer_closed")
        ctype = cert_type.strip().lower()
        if ctype not in {"user", "host"}:
            raise ValueError(f"invalid_ssh_cert_type:{cert_type}")
        ttl = int(ttl_seconds)
        if ttl < MIN_SSH_CERT_TTL_SECONDS or ttl > MAX_SSH_CERT_TTL_SECONDS:
            raise ValueError(f"invalid_ssh_cert_ttl:{ttl}")

        clean_principals = tuple(_validate_principal(p) for p in principals)
        if not clean_principals:
            raise ValueError("ssh_cert_principals_required")
        clean_session = _validate_session_id(session_id)

        _, subj_raw, _ = decode_ed25519_openssh_pubkey(subject_public_key_openssh)
        subj_fp = ssh_pubkey_fingerprint_sha256(subject_public_key_openssh)
        _, _, ca_blob = decode_ed25519_openssh_pubkey(self.ca_public_key_openssh)

        now_ts = int(time.time()) if now is None else int(now)
        valid_after = now_ts
        valid_before = now_ts + ttl
        serial = secrets.randbits(63) or 1
        lease_id = f"sshjit_{secrets.token_hex(12)}"
        key_id = f"karak-jit:{clean_principals[0]}:{lease_id}"

        crit_opts = dict(critical_options or {})
        if extensions is None:
            exts = {"permit-pty": ""} if ctype == "user" else {}
        else:
            exts = dict(extensions)

        nonce = secrets.token_bytes(32)
        principals_blob = b"".join(_ssh_pack_str(p) for p in clean_principals)
        type_num = SSH_CERT_TYPE_USER if ctype == "user" else SSH_CERT_TYPE_HOST

        body = b"".join(
            [
                _ssh_pack_str(SSH_ED25519_CERT_TYPE),
                _ssh_pack_bytes(nonce),
                _ssh_pack_bytes(subj_raw),
                _ssh_pack_u64(serial),
                _ssh_pack_u32(type_num),
                _ssh_pack_str(key_id),
                _ssh_pack_bytes(principals_blob),
                _ssh_pack_u64(valid_after),
                _ssh_pack_u64(valid_before),
                _ssh_pack_bytes(_ssh_pack_options(crit_opts)),
                _ssh_pack_bytes(_ssh_pack_options(exts)),
                _ssh_pack_bytes(b""),  # reserved
                _ssh_pack_bytes(ca_blob),
            ]
        )
        raw_sig = self._signer.sign(body)
        sig_blob = _ssh_pack_str(SSH_ED25519_KEY_TYPE) + _ssh_pack_bytes(raw_sig)
        full_blob = body + _ssh_pack_bytes(sig_blob)
        cert_line = f"{SSH_ED25519_CERT_TYPE} {base64.b64encode(full_blob).decode('ascii')} {key_id}"

        with db:
            init_jit_tables(db)
            db.execute(
                "INSERT INTO ssh_jit_leases("
                "lease_id, serial, cert_type, principal, principals_json, session_id, "
                "key_id, subject_pub_fp, ca_pub_fp, issued_at, expires_at, revoked_at, status"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,'ACTIVE')",
                (
                    lease_id,
                    serial,
                    ctype,
                    clean_principals[0],
                    json.dumps(list(clean_principals), separators=(",", ":")),
                    clean_session,
                    key_id,
                    subj_fp,
                    self.ca_pub_fp,
                    valid_after,
                    valid_before,
                ),
            )
            db.executemany(
                "INSERT OR IGNORE INTO ssh_jit_lease_principals(lease_id, principal) VALUES(?,?)",
                [(lease_id, p) for p in clean_principals],
            )

        return SshJitCertificate(
            lease_id=lease_id,
            serial=serial,
            cert_type=ctype,
            principals=clean_principals,
            key_id=key_id,
            valid_after=valid_after,
            valid_before=valid_before,
            critical_options=crit_opts,
            extensions=exts,
            subject_pub_fp=subj_fp,
            ca_pub_fp=self.ca_pub_fp,
            cert_line=cert_line,
        )


def revoke_ssh_jit_leases(
    db: sqlite3.Connection,
    *,
    lease_id: str = "",
    serial: int | None = None,
    principal: str = "",
    session_id: str = "",
    now: int | None = None,
) -> tuple[int, ...]:
    """Revoke SSH JIT leases strictly by `lease_id`, `serial`, or `(principal, session_id)`."""
    now_ts = int(time.time()) if now is None else int(now)
    clean_lease = lease_id.strip()
    clean_principal = _validate_principal(principal) if principal.strip() else ""
    clean_session = _validate_session_id(session_id) if session_id.strip() else ""

    if not clean_lease and serial is None and not (clean_principal and clean_session):
        raise ValueError("ssh_revocation_requires_scoped_selector")

    with db:
        init_jit_tables(db)
        if clean_lease:
            rows = db.execute(
                "SELECT serial FROM ssh_jit_leases WHERE lease_id=? AND status='ACTIVE'",
                (clean_lease,),
            ).fetchall()
            db.execute(
                "UPDATE ssh_jit_leases SET status='REVOKED', revoked_at=? WHERE lease_id=? AND status='ACTIVE'",
                (now_ts, clean_lease),
            )
        elif serial is not None:
            rows = db.execute(
                "SELECT serial FROM ssh_jit_leases WHERE serial=? AND status='ACTIVE'",
                (int(serial),),
            ).fetchall()
            db.execute(
                "UPDATE ssh_jit_leases SET status='REVOKED', revoked_at=? WHERE serial=? AND status='ACTIVE'",
                (now_ts, int(serial)),
            )
        else:
            cand_rows = db.execute(
                "SELECT lease_id, serial, principal, principals_json FROM ssh_jit_leases "
                "WHERE session_id=? AND status='ACTIVE'",
                (clean_session,),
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
                in_list = isinstance(plist, list) and clean_principal in plist
                in_norm = (
                    db.execute(
                        "SELECT 1 FROM ssh_jit_lease_principals WHERE lease_id=? AND principal=?",
                        (lid, clean_principal),
                    ).fetchone()
                    is not None
                )
                if prim == clean_principal or in_list or in_norm:
                    matched_ids.append(lid)
                    matched_serials.append(ser)
            rows = [(s,) for s in matched_serials]
            for lid in matched_ids:
                db.execute(
                    "UPDATE ssh_jit_leases SET status='REVOKED', revoked_at=? "
                    "WHERE lease_id=? AND status='ACTIVE'",
                    (now_ts, lid),
                )
    return tuple(int(r[0]) for r in rows)


def build_openssh_krl(
    db: sqlite3.Connection,
    ca_public_key_openssh: str,
    *,
    krl_version: int = 1,
    now: int | None = None,
    comment: str = "karak-jit-krl",
) -> tuple[bytes, str]:
    """Build a binary OpenSSH KRL (`KRL\\n`) plus human-readable spec from revoked `ssh_jit_leases`."""
    init_jit_tables(db)
    _, _, ca_blob = decode_ed25519_openssh_pubkey(ca_public_key_openssh)
    ca_fp = ssh_pubkey_fingerprint_sha256(ca_public_key_openssh)
    rows = db.execute(
        "SELECT serial, key_id FROM ssh_jit_leases WHERE status='REVOKED' AND ca_pub_fp=? ORDER BY serial ASC",
        (ca_fp,),
    ).fetchall()
    revoked_serials = [int(r[0]) for r in rows]
    spec_lines = [f"# {comment}"]
    for r in rows:
        spec_lines.append(f"serial: {int(r[0])} # {r[1]}")

    now_ts = int(time.time()) if now is None else int(now)
    header = b"".join(
        [
            KRL_MAGIC,
            _ssh_pack_u32(KRL_FORMAT_VERSION),
            _ssh_pack_u64(int(krl_version)),
            _ssh_pack_u64(now_ts),
            _ssh_pack_u64(0),  # flags
            _ssh_pack_bytes(b""),  # reserved
            _ssh_pack_str(comment),
        ]
    )
    sections = b""
    if revoked_serials:
        serial_data = b"".join(_ssh_pack_u64(s) for s in revoked_serials)
        cert_section_body = (
            _ssh_pack_bytes(ca_blob)
            + _ssh_pack_bytes(b"")  # reserved
            + bytes([KRL_SECTION_CERT_SERIAL_LIST])
            + _ssh_pack_bytes(serial_data)
        )
        sections = bytes([KRL_SECTION_CERTIFICATES]) + _ssh_pack_bytes(cert_section_body)

    return header + sections, "\n".join(spec_lines) + "\n"


def parse_krl_revoked_serials(krl_bytes: bytes) -> set[int]:
    """Parse revoked certificate serial numbers from a binary OpenSSH KRL."""
    if not krl_bytes.startswith(KRL_MAGIC):
        raise ValueError("invalid_krl_magic")
    off = len(KRL_MAGIC)
    fmt_ver, off = _ssh_unpack_u32(krl_bytes, off)
    if fmt_ver != KRL_FORMAT_VERSION:
        raise ValueError(f"unsupported_krl_version:{fmt_ver}")
    _, off = _ssh_unpack_u64(krl_bytes, off)  # krl_version
    _, off = _ssh_unpack_u64(krl_bytes, off)  # generated_date
    _, off = _ssh_unpack_u64(krl_bytes, off)  # flags
    _, off = _ssh_unpack_bytes(krl_bytes, off)  # reserved
    _, off = _ssh_unpack_bytes(krl_bytes, off)  # comment

    revoked: set[int] = set()
    while off < len(krl_bytes):
        sec_type = krl_bytes[off]
        off += 1
        sec_body, off = _ssh_unpack_bytes(krl_bytes, off)
        if sec_type != KRL_SECTION_CERTIFICATES:
            continue
        sub_off = 0
        _, sub_off = _ssh_unpack_bytes(sec_body, sub_off)  # ca key
        _, sub_off = _ssh_unpack_bytes(sec_body, sub_off)  # reserved
        while sub_off < len(sec_body):
            sub_type = sec_body[sub_off]
            sub_off += 1
            sub_data, sub_off = _ssh_unpack_bytes(sec_body, sub_off)
            if sub_type == KRL_SECTION_CERT_SERIAL_LIST:
                s_off = 0
                while s_off < len(sub_data):
                    serial, s_off = _ssh_unpack_u64(sub_data, s_off)
                    revoked.add(serial)
    return revoked


def parse_and_verify_ssh_cert(
    cert_line: str,
    ca_public_key_openssh: str,
    *,
    now: int | None = None,
    expected_principal: str | None = None,
    expected_type: str | None = None,
    krl_bytes: bytes | None = None,
    source_ip: str | None = None,
    command: str | None = None,
    allowed_critical_options: frozenset[str] = frozenset({"source-address", "force-command"}),
) -> tuple[bool, ParsedSshCertificate, tuple[str, ...]]:
    """Decode and cryptographically verify an `ssh-ed25519-cert-v01@openssh.com` certificate.

    Fails closed on trailing signature bytes and on any unrecognized or unsatisfied
    OpenSSH critical options (per `PROTOCOL.certkeys`).
    """
    parts = cert_line.strip().split()
    if len(parts) < 2 or parts[0] != SSH_ED25519_CERT_TYPE:
        raise ValueError("invalid_ssh_cert_header")
    blob = base64.b64decode(parts[1], validate=True)

    off = 0
    ctype_bytes, off = _ssh_unpack_bytes(blob, off)
    if ctype_bytes.decode("utf-8") != SSH_ED25519_CERT_TYPE:
        raise ValueError("ssh_cert_type_mismatch")
    _, off = _ssh_unpack_bytes(blob, off)  # nonce
    subj_pub_raw, off = _ssh_unpack_bytes(blob, off)
    serial, off = _ssh_unpack_u64(blob, off)
    cert_type_num, off = _ssh_unpack_u32(blob, off)
    key_id_bytes, off = _ssh_unpack_bytes(blob, off)
    principals_blob, off = _ssh_unpack_bytes(blob, off)
    valid_after, off = _ssh_unpack_u64(blob, off)
    valid_before, off = _ssh_unpack_u64(blob, off)
    crit_blob, off = _ssh_unpack_bytes(blob, off)
    ext_blob, off = _ssh_unpack_bytes(blob, off)
    _, off = _ssh_unpack_bytes(blob, off)  # reserved
    cert_ca_blob, off = _ssh_unpack_bytes(blob, off)
    signed_body = blob[:off]
    sig_outer, off = _ssh_unpack_bytes(blob, off)
    if off != len(blob):
        raise ValueError("ssh_cert_trailing_bytes")

    # Decode principals
    principals: list[str] = []
    p_off = 0
    while p_off < len(principals_blob):
        p_raw, p_off = _ssh_unpack_bytes(principals_blob, p_off)
        principals.append(p_raw.decode("utf-8"))

    # Decode signature (strict trailing-byte check)
    s_off = 0
    sig_algo_b, s_off = _ssh_unpack_bytes(sig_outer, s_off)
    sig_raw, s_off = _ssh_unpack_bytes(sig_outer, s_off)

    ca_pub_obj, _, expected_ca_blob = decode_ed25519_openssh_pubkey(ca_public_key_openssh)
    errors: list[str] = []
    sig_valid = False
    if s_off != len(sig_outer):
        errors.append("signature_trailing_bytes")
    elif cert_ca_blob != expected_ca_blob:
        errors.append("ca_public_key_mismatch")
    elif sig_algo_b.decode("utf-8") != SSH_ED25519_KEY_TYPE:
        errors.append("unexpected_signature_algorithm")
    else:
        try:
            ca_pub_obj.verify(sig_raw, signed_body)
            sig_valid = True
        except InvalidSignature:
            errors.append("invalid_ed25519_signature")

    cert_type_str = "user" if cert_type_num == SSH_CERT_TYPE_USER else (
        "host" if cert_type_num == SSH_CERT_TYPE_HOST else "unknown"
    )
    if expected_type is not None and cert_type_str != expected_type:
        errors.append("unexpected_cert_type")

    now_ts = int(time.time()) if now is None else int(now)
    if now_ts < valid_after or now_ts >= valid_before:
        errors.append("certificate_expired_or_not_yet_valid")

    if expected_principal is not None and expected_principal not in principals:
        errors.append("principal_not_authorized")

    crit_opts = _ssh_unpack_options(crit_blob)
    for opt_name, opt_val in crit_opts.items():
        if opt_name not in allowed_critical_options:
            errors.append(f"unrecognized_critical_option:{opt_name}")
            continue
        if opt_name == "source-address":
            if not source_ip:
                errors.append("unsatisfied_critical_option:source-address")
                continue
            try:
                src_addr = ipaddress.ip_address(source_ip.strip())
                cidrs = [ipaddress.ip_network(c.strip(), strict=False) for c in opt_val.split(",") if c.strip()]
                if not cidrs or not any(src_addr.version == net.version and src_addr in net for net in cidrs):
                    errors.append("critical_option_source_address_mismatch")
            except ValueError:
                errors.append("critical_option_source_address_invalid")
        elif opt_name == "force-command":
            if command is None or command != opt_val:
                errors.append("unsatisfied_critical_option:force-command")

    if krl_bytes is not None:
        revoked_serials = parse_krl_revoked_serials(krl_bytes)
        if serial in revoked_serials:
            errors.append("certificate_revoked_in_krl")

    parsed = ParsedSshCertificate(
        cert_type=cert_type_str,
        serial=serial,
        key_id=key_id_bytes.decode("utf-8"),
        principals=tuple(principals),
        valid_after=valid_after,
        valid_before=valid_before,
        critical_options=crit_opts,
        extensions=_ssh_unpack_options(ext_blob),
        subject_pub_raw=subj_pub_raw,
        ca_pub_blob=cert_ca_blob,
        signature_valid=sig_valid,
    )
    return not errors, parsed, tuple(errors)


class SshCaVerifier:
    """Daemon-safe verify-only OpenSSH CA verifier. Holds ONLY public key (NEVER private signing key)."""

    __slots__ = ("_ca_public_key_openssh", "_ca_pub_fp")

    def __init__(self, ca_public_key_openssh: str) -> None:
        decode_ed25519_openssh_pubkey(ca_public_key_openssh)
        self._ca_public_key_openssh = ca_public_key_openssh
        self._ca_pub_fp = ssh_pubkey_fingerprint_sha256(ca_public_key_openssh)

    @property
    def ca_public_key_openssh(self) -> str:
        return self._ca_public_key_openssh

    @property
    def ca_pub_fp(self) -> str:
        return self._ca_pub_fp

    def verify_cert(
        self,
        cert_line: str,
        *,
        db: sqlite3.Connection | None = None,
        now: int | None = None,
        expected_principal: str | None = None,
        expected_type: str = "user",
        krl_bytes: bytes | None = None,
    ) -> tuple[bool, ParsedSshCertificate, tuple[str, ...]]:
        effective_krl = krl_bytes
        if effective_krl is None and db is not None:
            effective_krl, _ = build_openssh_krl(db, self._ca_public_key_openssh, now=now)
        return parse_and_verify_ssh_cert(
            cert_line,
            self._ca_public_key_openssh,
            now=now,
            expected_principal=expected_principal,
            expected_type=expected_type,
            krl_bytes=effective_krl,
        )


# --- Cross-OS SSH JIT Config Emitters ---
def _clean_cfg_path(val: str, name: str) -> str:
    if not val or not _SAFE_PATH_RE.match(val):
        raise ValueError(f"invalid_config_path:{name}")
    return val


def render_linux_ssh_jit_config(
    *,
    trusted_user_ca_keys_path: str = "/etc/ssh/karak_user_ca.pub",
    revoked_keys_path: str = "/etc/ssh/karak_revoked_keys.krl",
    principals_command: str = "/usr/local/bin/karak-principals %u %k",
    principals_command_user: str = "nobody",
    enforce_jit_only: bool = False,
) -> dict[str, str]:
    """Emit Linux sshd_config.d/05-karak.conf + PAM session hook snippet."""
    ca_path = _clean_cfg_path(trusted_user_ca_keys_path, "trusted_user_ca_keys_path")
    krl_path = _clean_cfg_path(revoked_keys_path, "revoked_keys_path")
    cmd = _clean_cfg_path(principals_command, "principals_command")
    cmd_user = _validate_principal(principals_command_user)
    auth_keys_line = "AuthorizedKeysFile none" if enforce_jit_only else "AuthorizedKeysFile .ssh/authorized_keys"

    sshd_conf = "\n".join(
        [
            "# Managed by Karak JIT SSH CA (Linux)",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PermitRootLogin no",
            "UsePAM yes",
            f"TrustedUserCAKeys {ca_path}",
            f"RevokedKeys {krl_path}",
            f"AuthorizedPrincipalsCommand {cmd}",
            f"AuthorizedPrincipalsCommandUser {cmd_user}",
            auth_keys_line,
            "",
        ]
    )
    pam_conf = "\n".join(
        [
            "# Managed by Karak JIT SSH PAM Guard (/etc/pam.d/karak-sshd)",
            "account required pam_nologin.so",
            "session optional pam_exec.so seteuid /usr/local/bin/karak-pam-audit",
            "",
        ]
    )
    return {
        "/etc/ssh/sshd_config.d/05-karak.conf": sshd_conf,
        "/etc/pam.d/karak-sshd": pam_conf,
    }


def render_macos_ssh_jit_config(
    *,
    trusted_user_ca_keys_path: str = "/etc/ssh/karak_user_ca.pub",
    revoked_keys_path: str = "/etc/ssh/karak_revoked_keys.krl",
    principals_command: str = "/usr/local/bin/karak-principals %u %k",
    principals_command_user: str = "nobody",
    enforce_jit_only: bool = False,
) -> dict[str, str]:
    """Emit macOS `/etc/ssh/sshd_config.d/05-karak.conf` taking precedence before `100-macos.conf`."""
    ca_path = _clean_cfg_path(trusted_user_ca_keys_path, "trusted_user_ca_keys_path")
    krl_path = _clean_cfg_path(revoked_keys_path, "revoked_keys_path")
    cmd = _clean_cfg_path(principals_command, "principals_command")
    cmd_user = _validate_principal(principals_command_user)
    auth_keys_line = "AuthorizedKeysFile none" if enforce_jit_only else "AuthorizedKeysFile .ssh/authorized_keys"

    sshd_conf = "\n".join(
        [
            "# Managed by Karak JIT SSH CA (macOS — sorts before 100-macos.conf)",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PermitRootLogin no",
            f"TrustedUserCAKeys {ca_path}",
            f"RevokedKeys {krl_path}",
            f"AuthorizedPrincipalsCommand {cmd}",
            f"AuthorizedPrincipalsCommandUser {cmd_user}",
            auth_keys_line,
            "",
        ]
    )
    return {"/etc/ssh/sshd_config.d/05-karak.conf": sshd_conf}


def resolve_windows_programdata(programdata: str | None = None) -> str:
    raw = (programdata if programdata is not None else os.environ.get("PROGRAMDATA", "C:/ProgramData")).strip()
    if not raw:
        raw = "C:/ProgramData"
    return raw.replace("\\", "/").rstrip("/")


def render_windows_ssh_jit_config(
    *,
    trusted_user_ca_keys_path: str = "",
    revoked_keys_path: str = "",
    principals_command: str = "",
    programdata: str | None = None,
    enforce_jit_only: bool = False,
) -> dict[str, str]:
    """Emit Windows Win32-OpenSSH config (no PAM) preserving `Match Group administrators` semantics.

    Resolves concrete `PROGRAMDATA` paths for `TrustedUserCAKeys`/`RevokedKeys` (since Win32-OpenSSH
    only expands `__PROGRAMDATA__` in `AuthorizedKeysFile`).
    """
    progdata = resolve_windows_programdata(programdata)
    raw_ca = trusted_user_ca_keys_path or f"{progdata}/ssh/karak_user_ca.pub"
    raw_krl = revoked_keys_path or f"{progdata}/ssh/karak_revoked_keys.krl"
    if raw_ca.startswith("__PROGRAMDATA__"):
        raw_ca = progdata + raw_ca[len("__PROGRAMDATA__") :]
    if raw_krl.startswith("__PROGRAMDATA__"):
        raw_krl = progdata + raw_krl[len("__PROGRAMDATA__") :]
    raw_cmd = principals_command or rf"{progdata.replace('/', '\\')}\Karak\karak-principals.exe %u %k"

    ca_path = _clean_cfg_path(raw_ca, "trusted_user_ca_keys_path")
    krl_path = _clean_cfg_path(raw_krl, "revoked_keys_path")
    cmd = _clean_cfg_path(raw_cmd, "principals_command")

    global_auth = "AuthorizedKeysFile none" if enforce_jit_only else "AuthorizedKeysFile .ssh/authorized_keys"
    admin_auth = (
        "    AuthorizedKeysFile none"
        if enforce_jit_only
        else "    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys"
    )

    sshd_conf = "\n".join(
        [
            "# Managed by Karak JIT SSH CA (Windows Win32-OpenSSH — no PAM)",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            f"TrustedUserCAKeys {ca_path}",
            f"RevokedKeys {krl_path}",
            f"AuthorizedPrincipalsCommand {cmd}",
            global_auth,
            "",
            "Match Group administrators",
            admin_auth,
            "",
        ]
    )
    return {r"C:\ProgramData\ssh\sshd_config.d\05-karak.conf": sshd_conf}
