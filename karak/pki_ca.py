"""Private X.509 PKI CA (Offline Root + Name-Constrained Intermediate + Short-Lived mTLS)
and pure-Python RFC 8555 ACME HTTP-01 / DNS-01 client.

All cryptographic operations use pure `cryptography.x509` with ECDSA P-256 and Ed25519 keys.
Auto-renewal triggers when remaining TTL <= 30% and degrades cleanly to
`PKI_RENEWAL_DEFERRED_VAULT_LOCKED` (CheckState.UNKNOWN) under headless `VAULT_LOCKED` boots.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from karak import network_guard, providers, surface
from karak.evidence import CheckState

PKI_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS pki_certificates(
 cert_id TEXT PRIMARY KEY,
 serial_hex TEXT NOT NULL UNIQUE,
 common_name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('root_ca','intermediate_ca','leaf_mtls','acme_leaf')),
 key_algorithm TEXT NOT NULL,
 sans_json TEXT NOT NULL,
 sha256_fingerprint TEXT NOT NULL,
 not_before INTEGER NOT NULL,
 not_after INTEGER NOT NULL,
 revoked_at INTEGER,
 revoke_reason TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('ACTIVE','RENEWED','REVOKED','EXPIRED','RENEWAL_DEFERRED')),
 issuer_cert_id TEXT NOT NULL DEFAULT '',
 cert_pem TEXT NOT NULL,
 created_at INTEGER NOT NULL
)""",
)

MIN_LEAF_TTL_SECONDS = 60
DEFAULT_LEAF_TTL_SECONDS = 24 * 3600
MAX_LEAF_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_RENEWAL_RATIO = 0.30
VAULT_LOCKED_CODE = "PKI_RENEWAL_DEFERRED_VAULT_LOCKED"

type PrivateKeyType = ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey


def init_pki_tables(db: sqlite3.Connection) -> None:
    for stmt in PKI_SCHEMA:
        db.execute(stmt)


def _utc_from_ts(ts: int) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc)


def _ts_from_utc(dt: datetime.datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return int(dt.timestamp())


def _generate_key(key_algorithm: str) -> PrivateKeyType:
    algo = key_algorithm.strip().lower()
    if algo in {"ecdsa_p256", "p256", "es256"}:
        return ec.generate_private_key(ec.SECP256R1())
    if algo in {"ed25519"}:
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"unsupported_key_algorithm:{key_algorithm}")


def _canonical_algo_name(key: PrivateKeyType) -> str:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519"
    return "ecdsa_p256"


def _signing_hash(key: PrivateKeyType) -> hashes.SHA256 | None:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    return hashes.SHA256()


def serialize_private_key_pem(key: PrivateKeyType, passphrase: bytes | None = None) -> bytes:
    enc: serialization.KeySerializationEncryption
    if passphrase:
        enc = serialization.BestAvailableEncryption(passphrase)
    else:
        enc = serialization.NoEncryption()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )


def load_private_key_pem(pem_bytes: bytes, passphrase: bytes | None = None) -> PrivateKeyType:
    key = serialization.load_pem_private_key(pem_bytes, password=passphrase)
    if not isinstance(key, (ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey)):
        raise ValueError("unsupported_loaded_key_type")
    return key


def write_pem_atomic(path: Path | str, data: bytes, *, mode: int = 0o600) -> Path:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    for ancestor in raw.parents:
        if ancestor.is_symlink():
            if str(ancestor) not in {"/var", "/tmp", "/etc"}:
                raise PermissionError("symlink_parent_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    if dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".karak_pki_{secrets.token_hex(8)}.tmp"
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
    os.replace(tmp, dest)
    return dest


@dataclass(frozen=True)
class IssuedCertificate:
    cert_id: str
    serial_hex: str
    common_name: str
    role: str
    key_algorithm: str
    sans: tuple[str, ...]
    sha256_fingerprint: str
    not_before: int
    not_after: int
    status: str
    issuer_cert_id: str
    cert_pem: bytes
    private_key_pem: bytes = b""


@dataclass(frozen=True)
class CaBundle:
    root_cert: IssuedCertificate
    intermediate_cert: IssuedCertificate
    permitted_dns_domains: tuple[str, ...]
    permitted_ip_cidrs: tuple[str, ...]
    excluded_dns_domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class RenewalResult:
    cert_id: str
    status: str  # RENEWED | NOT_DUE | DEFERRED | SKIPPED_REVOKED
    reason_code: str
    check_state: CheckState
    new_cert: IssuedCertificate | None = None


def _cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _normalize_dns_constraint(domain: str) -> str:
    clean = domain.strip().lower()
    if not clean or any(ch in clean for ch in ("\x00", " ", "\n", "\r", "*")):
        raise ValueError(f"invalid_name_constraint_domain:{domain}")
    return clean


def _dns_matches_constraint(hostname: str, constraint: str) -> bool:
    h = hostname.strip().lower().rstrip(".")
    c = constraint.strip().lower().rstrip(".")
    if c.startswith("."):
        return h.endswith(c) and len(h) > len(c)
    return h == c or h.endswith("." + c)


def _validate_sans_against_constraints(
    dns_names: Sequence[str],
    ip_addresses: Sequence[str],
    *,
    permitted_dns: Sequence[str],
    permitted_ips: Sequence[str],
    excluded_dns: Sequence[str],
) -> None:
    for dns in dns_names:
        norm = dns.strip().lower()
        if not norm or any(ch in norm for ch in ("\x00", " ", "\n", "\r")):
            raise ValueError(f"invalid_dns_san:{dns}")
        if any(_dns_matches_constraint(norm, ex) for ex in excluded_dns):
            raise ValueError(f"name_constraint_violation:excluded_dns:{norm}")
        if permitted_dns and not any(_dns_matches_constraint(norm, perm) for perm in permitted_dns):
            raise ValueError(f"name_constraint_violation:unpermitted_dns:{norm}")

    parsed_perm_nets = [ipaddress.ip_network(cidr, strict=False) for cidr in permitted_ips]
    for raw_ip in ip_addresses:
        addr = ipaddress.ip_address(raw_ip.strip())
        if parsed_perm_nets and not any(addr in net for net in parsed_perm_nets):
            raise ValueError(f"name_constraint_violation:unpermitted_ip:{raw_ip}")


def _extract_name_constraints(cert: x509.Certificate) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.NameConstraints)
    except x509.ExtensionNotFound:
        return (), (), ()
    nc = ext.value
    perm_dns: list[str] = []
    perm_ips: list[str] = []
    excl_dns: list[str] = []
    for sub in nc.permitted_subtrees or ():
        if isinstance(sub, x509.DNSName):
            perm_dns.append(sub.value)
        elif isinstance(sub, x509.IPAddress):
            perm_ips.append(str(sub.value))
    for sub in nc.excluded_subtrees or ():
        if isinstance(sub, x509.DNSName):
            excl_dns.append(sub.value)
    return tuple(perm_dns), tuple(perm_ips), tuple(excl_dns)


def _store_cert_record(
    db: sqlite3.Connection,
    rec: IssuedCertificate,
    *,
    now: int,
) -> None:
    with db:
        init_pki_tables(db)
        db.execute(
            "INSERT INTO pki_certificates("
            "cert_id, serial_hex, common_name, role, key_algorithm, sans_json, "
            "sha256_fingerprint, not_before, not_after, revoked_at, revoke_reason, "
            "status, issuer_cert_id, cert_pem, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,NULL,'',?,?,?,?)",
            (
                rec.cert_id,
                rec.serial_hex,
                rec.common_name,
                rec.role,
                rec.key_algorithm,
                json.dumps(list(rec.sans), separators=(",", ":")),
                rec.sha256_fingerprint,
                rec.not_before,
                rec.not_after,
                rec.status,
                rec.issuer_cert_id,
                rec.cert_pem.decode("utf-8"),
                now,
            ),
        )


def create_ca_hierarchy(
    db: sqlite3.Connection,
    *,
    organization: str = "Karak Zero-Trust PKI",
    root_common_name: str = "Karak Offline Root CA",
    intermediate_common_name: str = "Karak Intermediate mTLS CA",
    permitted_dns_domains: Sequence[str] = (".karak.internal", ".local"),
    permitted_ip_cidrs: Sequence[str] = ("127.0.0.0/8", "10.0.0.0/8", "::1/128"),
    excluded_dns_domains: Sequence[str] = (),
    key_algorithm: str = "ecdsa_p256",
    root_ttl_days: int = 3650,
    intermediate_ttl_days: int = 365,
    root_key_passphrase: bytes | None = None,
    intermediate_key_passphrase: bytes | None = None,
    now: int | None = None,
) -> CaBundle:
    """Create an offline Root CA and Name-Constrained Intermediate CA recorded in `pki_certificates`."""
    if not permitted_dns_domains and not permitted_ip_cidrs:
        raise ValueError("name_constraints_required_on_intermediate")
    norm_perm_dns = tuple(_normalize_dns_constraint(d) for d in permitted_dns_domains)
    norm_excl_dns = tuple(_normalize_dns_constraint(d) for d in excluded_dns_domains)
    norm_perm_ips = tuple(str(ipaddress.ip_network(c, strict=False)) for c in permitted_ip_cidrs)

    now_ts = int(time.time()) if now is None else int(now)
    not_before = _utc_from_ts(now_ts)

    # 1. Offline Root CA (path_length=1)
    root_key = _generate_key(key_algorithm)
    root_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, root_common_name),
        ]
    )
    root_serial = x509.random_serial_number()
    root_not_after = not_before + datetime.timedelta(days=max(30, int(root_ttl_days)))
    root_pub = root_key.public_key()
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_subject)
        .issuer_name(root_subject)
        .public_key(root_pub)
        .serial_number(root_serial)
        .not_valid_before(not_before)
        .not_valid_after(root_not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_pub), critical=False)
        .sign(private_key=root_key, algorithm=_signing_hash(root_key))
    )
    root_pem = root_cert.public_bytes(serialization.Encoding.PEM)
    root_fp = _cert_fingerprint_sha256(root_cert)
    root_rec = IssuedCertificate(
        cert_id=f"ca_root_{root_fp[:16]}",
        serial_hex=format(root_serial, "x"),
        common_name=root_common_name,
        role="root_ca",
        key_algorithm=_canonical_algo_name(root_key),
        sans=(),
        sha256_fingerprint=root_fp,
        not_before=_ts_from_utc(root_cert.not_valid_before_utc),
        not_after=_ts_from_utc(root_cert.not_valid_after_utc),
        status="ACTIVE",
        issuer_cert_id="",
        cert_pem=root_pem,
        private_key_pem=serialize_private_key_pem(root_key, root_key_passphrase),
    )

    # 2. Intermediate CA (path_length=0 + critical NameConstraints)
    inter_key = _generate_key(key_algorithm)
    inter_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, intermediate_common_name),
        ]
    )
    inter_serial = x509.random_serial_number()
    inter_not_after = min(
        root_not_after,
        not_before + datetime.timedelta(days=max(7, int(intermediate_ttl_days))),
    )
    inter_pub = inter_key.public_key()
    permitted_subtrees: list[x509.GeneralName] = [x509.DNSName(d) for d in norm_perm_dns]
    permitted_subtrees.extend(x509.IPAddress(ipaddress.ip_network(c, strict=False)) for c in norm_perm_ips)
    excluded_subtrees: list[x509.GeneralName] | None = (
        [x509.DNSName(d) for d in norm_excl_dns] if norm_excl_dns else None
    )

    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_subject)
        .issuer_name(root_subject)
        .public_key(inter_pub)
        .serial_number(inter_serial)
        .not_valid_before(not_before)
        .not_valid_after(inter_not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.NameConstraints(
                permitted_subtrees=permitted_subtrees,
                excluded_subtrees=excluded_subtrees,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_pub), critical=False)
        .sign(private_key=root_key, algorithm=_signing_hash(root_key))
    )
    inter_pem = inter_cert.public_bytes(serialization.Encoding.PEM)
    inter_fp = _cert_fingerprint_sha256(inter_cert)
    inter_rec = IssuedCertificate(
        cert_id=f"ca_inter_{inter_fp[:16]}",
        serial_hex=format(inter_serial, "x"),
        common_name=intermediate_common_name,
        role="intermediate_ca",
        key_algorithm=_canonical_algo_name(inter_key),
        sans=norm_perm_dns + norm_perm_ips,
        sha256_fingerprint=inter_fp,
        not_before=_ts_from_utc(inter_cert.not_valid_before_utc),
        not_after=_ts_from_utc(inter_cert.not_valid_after_utc),
        status="ACTIVE",
        issuer_cert_id=root_rec.cert_id,
        cert_pem=inter_pem,
        private_key_pem=serialize_private_key_pem(inter_key, intermediate_key_passphrase),
    )

    _store_cert_record(db, root_rec, now=now_ts)
    _store_cert_record(db, inter_rec, now=now_ts)
    return CaBundle(
        root_cert=root_rec,
        intermediate_cert=inter_rec,
        permitted_dns_domains=norm_perm_dns,
        permitted_ip_cidrs=norm_perm_ips,
        excluded_dns_domains=norm_excl_dns,
    )


def issue_mtls_leaf_certificate(
    db: sqlite3.Connection,
    *,
    issuer_cert_pem: bytes,
    issuer_key_pem: bytes,
    common_name: str,
    dns_sans: Sequence[str] = (),
    ip_sans: Sequence[str] = (),
    key_algorithm: str = "ecdsa_p256",
    ttl_seconds: int = DEFAULT_LEAF_TTL_SECONDS,
    issuer_key_passphrase: bytes | None = None,
    leaf_key_passphrase: bytes | None = None,
    issuer_cert_id: str = "",
    extended_key_usages: Sequence[x509.ObjectIdentifier] = (
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ),
    now: int | None = None,
) -> IssuedCertificate:
    """Issue a short-lived (<=24h..7d) mTLS ECDSA P-256 or Ed25519 leaf cert enforcing CA NameConstraints."""
    if not (MIN_LEAF_TTL_SECONDS <= int(ttl_seconds) <= MAX_LEAF_TTL_SECONDS):
        raise ValueError(f"invalid_leaf_ttl:{ttl_seconds}")
    clean_cn = common_name.strip()
    if not clean_cn or any(ch in clean_cn for ch in ("\x00", "\n", "\r")):
        raise ValueError("invalid_common_name")

    issuer_cert = x509.load_pem_x509_certificate(issuer_cert_pem)
    bc = issuer_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not bc.ca:
        raise ValueError("issuer_is_not_ca")

    perm_dns, perm_ips, excl_dns = _extract_name_constraints(issuer_cert)
    effective_dns = tuple(dns_sans) if dns_sans else (() if ip_sans else (clean_cn,))
    _validate_sans_against_constraints(
        effective_dns,
        ip_sans,
        permitted_dns=perm_dns,
        permitted_ips=perm_ips,
        excluded_dns=excl_dns,
    )

    issuer_key = load_private_key_pem(issuer_key_pem, passphrase=issuer_key_passphrase)
    issuer_pub = issuer_key.public_key()
    if issuer_pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ) != issuer_cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ):
        raise ValueError("issuer_key_does_not_match_issuer_cert")
    leaf_key = _generate_key(key_algorithm)
    leaf_pub = leaf_key.public_key()

    now_ts = int(time.time()) if now is None else int(now)
    not_before = _utc_from_ts(now_ts)
    not_after = min(
        issuer_cert.not_valid_after_utc,
        not_before + datetime.timedelta(seconds=int(ttl_seconds)),
    )
    if not_after <= not_before:
        raise ValueError("issuer_certificate_expired")

    san_entries: list[x509.GeneralName] = [x509.DNSName(d.strip().lower()) for d in effective_dns]
    san_entries.extend(x509.IPAddress(ipaddress.ip_address(ip.strip())) for ip in ip_sans)
    san_labels = tuple([*(d.strip().lower() for d in effective_dns), *(str(ipaddress.ip_address(ip.strip())) for ip in ip_sans)])

    serial = x509.random_serial_number()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, clean_cn)])
    is_ed = isinstance(leaf_key, ed25519.Ed25519PrivateKey)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(leaf_pub)
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not is_ed,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage(list(extended_key_usages)), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_pub), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub),
            critical=False,
        )
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    leaf_cert = builder.sign(private_key=issuer_key, algorithm=_signing_hash(issuer_key))
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    fp = _cert_fingerprint_sha256(leaf_cert)
    eff_issuer_id = issuer_cert_id or f"ca_inter_{_cert_fingerprint_sha256(issuer_cert)[:16]}"
    rec = IssuedCertificate(
        cert_id=f"leaf_{fp[:16]}",
        serial_hex=format(serial, "x"),
        common_name=clean_cn,
        role="leaf_mtls",
        key_algorithm=_canonical_algo_name(leaf_key),
        sans=san_labels,
        sha256_fingerprint=fp,
        not_before=_ts_from_utc(leaf_cert.not_valid_before_utc),
        not_after=_ts_from_utc(leaf_cert.not_valid_after_utc),
        status="ACTIVE",
        issuer_cert_id=eff_issuer_id,
        cert_pem=leaf_pem,
        private_key_pem=serialize_private_key_pem(leaf_key, leaf_key_passphrase),
    )
    _store_cert_record(db, rec, now=now_ts)
    return rec


def _verify_x509_signature(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            sig_hash = child.signature_hash_algorithm
            if sig_hash is None:
                return False
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(sig_hash))
            return True
    except InvalidSignature:
        return False
    return False


def verify_leaf_chain(
    leaf_pem: bytes,
    intermediate_pem: bytes,
    root_pem: bytes,
    *,
    now: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verify leaf -> intermediate -> root X.509 signatures, validity window, BasicConstraints, and NameConstraints."""
    errors: list[str] = []
    leaf = x509.load_pem_x509_certificate(leaf_pem)
    inter = x509.load_pem_x509_certificate(intermediate_pem)
    root = x509.load_pem_x509_certificate(root_pem)
    now_dt = _utc_from_ts(int(time.time()) if now is None else int(now))

    for label, cert in (("leaf", leaf), ("intermediate", inter), ("root", root)):
        if now_dt < cert.not_valid_before_utc or now_dt > cert.not_valid_after_utc:
            errors.append(f"{label}_outside_validity_window")

    if leaf.issuer != inter.subject:
        errors.append("leaf_issuer_mismatch")
    if inter.issuer != root.subject:
        errors.append("intermediate_issuer_mismatch")
    if root.issuer != root.subject:
        errors.append("root_not_self_signed")

    if not _verify_x509_signature(leaf, inter):
        errors.append("leaf_signature_invalid")
    if not _verify_x509_signature(inter, root):
        errors.append("intermediate_signature_invalid")
    if not _verify_x509_signature(root, root):
        errors.append("root_signature_invalid")

    try:
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            errors.append("leaf_must_not_be_ca")
    except x509.ExtensionNotFound:
        errors.append("leaf_missing_basic_constraints")
    for label, cert in (("intermediate", inter), ("root", root)):
        try:
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                errors.append(f"{label}_not_ca")
        except x509.ExtensionNotFound:
            errors.append(f"{label}_missing_basic_constraints")

    perm_dns, perm_ips, excl_dns = _extract_name_constraints(inter)
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_list = san.get_values_for_type(x509.DNSName)
        ip_list = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
        try:
            _validate_sans_against_constraints(
                dns_list,
                ip_list,
                permitted_dns=perm_dns,
                permitted_ips=perm_ips,
                excluded_dns=excl_dns,
            )
        except ValueError as exc:
            errors.append(str(exc))
    except x509.ExtensionNotFound:
        pass

    return not errors, tuple(errors)


def revoke_certificate(
    db: sqlite3.Connection,
    cert_id: str,
    *,
    reason: str = "key_compromise",
    now: int | None = None,
) -> bool:
    now_ts = int(time.time()) if now is None else int(now)
    with db:
        init_pki_tables(db)
        cur = db.execute(
            "UPDATE pki_certificates SET status='REVOKED', revoked_at=?, revoke_reason=? "
            "WHERE cert_id=? AND status!='REVOKED'",
            (now_ts, reason, cert_id),
        )
        return cur.rowcount > 0


def is_renewal_due(not_before: int, not_after: int, now: int, *, threshold_ratio: float = DEFAULT_RENEWAL_RATIO) -> bool:
    total = max(1, int(not_after) - int(not_before))
    remaining = int(not_after) - int(now)
    return (remaining / total) <= threshold_ratio


def _is_vault_locked(vault: Any, vault_state: str) -> bool:
    if vault_state.strip().upper() == "VAULT_LOCKED":
        return True
    if vault is None:
        return False
    state_attr = getattr(vault, "vault_state", None)
    if isinstance(state_attr, str) and state_attr.strip().upper() == "VAULT_LOCKED":
        return True
    locked_attr = getattr(vault, "is_locked", None)
    if callable(locked_attr):
        return bool(locked_attr())
    if isinstance(locked_attr, bool):
        return locked_attr
    return False


def check_and_renew_due_certificates(
    db: sqlite3.Connection,
    *,
    now: int,
    issuer_cert_pem: bytes | None = None,
    issuer_key_loader: Callable[[], bytes] | None = None,
    issuer_key_passphrase: bytes | None = None,
    vault: Any = None,
    vault_state: str = "UNLOCKED",
    threshold_ratio: float = DEFAULT_RENEWAL_RATIO,
) -> tuple[RenewalResult, ...]:
    """Auto-renew ACTIVE leaf certs at <=30% remaining TTL; degrade cleanly on VAULT_LOCKED."""
    init_pki_tables(db)
    rows = db.execute(
        "SELECT cert_id, common_name, role, key_algorithm, sans_json, not_before, not_after, "
        "status, issuer_cert_id FROM pki_certificates WHERE role IN ('leaf_mtls','acme_leaf') "
        "AND status IN ('ACTIVE','RENEWAL_DEFERRED') ORDER BY created_at ASC"
    ).fetchall()

    results: list[RenewalResult] = []
    locked = _is_vault_locked(vault, vault_state)

    for row in rows:
        cert_id = str(row[0])
        common_name = str(row[1])
        key_algo = str(row[3])
        sans = json.loads(str(row[4]))
        not_before = int(row[5])
        not_after = int(row[6])
        issuer_id = str(row[8])

        if not is_renewal_due(not_before, not_after, now, threshold_ratio=threshold_ratio):
            results.append(
                RenewalResult(
                    cert_id=cert_id,
                    status="NOT_DUE",
                    reason_code="TTL_ABOVE_THRESHOLD",
                    check_state=CheckState.NOT_OBSERVED,
                )
            )
            continue

        if locked:
            with db:
                db.execute(
                    "UPDATE pki_certificates SET status='RENEWAL_DEFERRED' WHERE cert_id=?",
                    (cert_id,),
                )
            results.append(
                RenewalResult(
                    cert_id=cert_id,
                    status="DEFERRED",
                    reason_code=VAULT_LOCKED_CODE,
                    check_state=CheckState.UNKNOWN,
                )
            )
            continue

        if issuer_cert_pem is None or issuer_key_loader is None:
            results.append(
                RenewalResult(
                    cert_id=cert_id,
                    status="DEFERRED",
                    reason_code="PKI_RENEWAL_DEFERRED_MISSING_ISSUER",
                    check_state=CheckState.UNKNOWN,
                )
            )
            continue

        try:
            issuer_key_pem = issuer_key_loader()
        except (PermissionError, providers.VaultLockedError):
            with db:
                db.execute(
                    "UPDATE pki_certificates SET status='RENEWAL_DEFERRED' WHERE cert_id=?",
                    (cert_id,),
                )
            results.append(
                RenewalResult(
                    cert_id=cert_id,
                    status="DEFERRED",
                    reason_code=VAULT_LOCKED_CODE,
                    check_state=CheckState.UNKNOWN,
                )
            )
            continue

        dns_sans: list[str] = []
        ip_sans: list[str] = []
        for s in sans:
            try:
                ipaddress.ip_address(str(s))
                ip_sans.append(str(s))
            except ValueError:
                dns_sans.append(str(s))

        ttl = max(MIN_LEAF_TTL_SECONDS, min(MAX_LEAF_TTL_SECONDS, not_after - not_before))
        new_cert = issue_mtls_leaf_certificate(
            db,
            issuer_cert_pem=issuer_cert_pem,
            issuer_key_pem=issuer_key_pem,
            common_name=common_name,
            dns_sans=dns_sans,
            ip_sans=ip_sans,
            key_algorithm=key_algo,
            ttl_seconds=ttl,
            issuer_key_passphrase=issuer_key_passphrase,
            issuer_cert_id=issuer_id,
            now=now,
        )
        with db:
            db.execute(
                "UPDATE pki_certificates SET status='RENEWED' WHERE cert_id=?",
                (cert_id,),
            )
        results.append(
            RenewalResult(
                cert_id=cert_id,
                status="RENEWED",
                reason_code="AUTO_RENEWED",
                check_state=CheckState.NOT_OBSERVED,
                new_cert=new_cert,
            )
        )
    return tuple(results)


# --- Pure-Python RFC 8555 ACME HTTP-01 / DNS-01 Client (Injectable HTTP Transport) ---
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class AcmeHttpResponse:
    status_code: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


type AcmeTransport = Callable[[str, str, Mapping[str, str], bytes], AcmeHttpResponse]


@dataclass(frozen=True)
class AcmeCertificateOrder:
    order_url: str
    domains: tuple[str, ...]
    challenge_type: str
    challenge_tokens: dict[str, str]
    cert_pem: bytes
    private_key_pem: bytes
    cert_record: IssuedCertificate | None = None


_ACME_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")


class AcmeClient:
    """Pure-Python RFC 8555 ACME client supporting HTTP-01 and DNS-01 with injectable transport."""

    def __init__(
        self,
        *,
        directory_url: str,
        transport: AcmeTransport,
        account_key: ec.EllipticCurvePrivateKey | None = None,
        contact_email: str = "",
        asset_gate: network_guard.AssetGate | None = None,
    ) -> None:
        self._asset_gate = asset_gate if asset_gate is not None else network_guard.AssetGate()
        self._origin = self._validate_acme_url(directory_url, pin_origin=False)
        self.directory_url = directory_url
        self._transport = transport
        self._account_key = account_key or ec.generate_private_key(ec.SECP256R1())
        self.contact_email = contact_email
        self._directory: dict[str, str] = {}
        self._nonce: str = ""
        self._kid: str = ""

    def _validate_acme_url(self, url: str, *, pin_origin: bool = True) -> tuple[str, str, int]:
        if type(url) is not str or not url.strip() or any(ch in url for ch in ("\x00", "\r", "\n", " ")):
            raise ValueError("acme_invalid_url")
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("acme_url_must_use_https")
        if parsed.username or parsed.password:
            raise ValueError("acme_url_userinfo_forbidden")
        allowed, reason = self._asset_gate.evaluate(url)
        if not allowed:
            raise PermissionError(f"acme_ssrf_blocked:{reason}")
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port or 443
        origin = ("https", host, port)
        if pin_origin and origin != self._origin:
            raise PermissionError(f"acme_ssrf_origin_mismatch:{host}:{port}")
        return origin

    def account_jwk(self) -> dict[str, str]:
        nums = self._account_key.public_key().public_numbers()
        return {
            "crv": "P-256",
            "kty": "EC",
            "x": _b64url(nums.x.to_bytes(32, "big")),
            "y": _b64url(nums.y.to_bytes(32, "big")),
        }

    def jwk_thumbprint(self) -> str:
        canonical = json.dumps(self.account_jwk(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return _b64url(hashlib.sha256(canonical).digest())

    def compute_key_authorization(self, token: str) -> str:
        if type(token) is not str or not _ACME_TOKEN_RE.match(token):
            raise ValueError("invalid_acme_token")
        return f"{token}.{self.jwk_thumbprint()}"

    def compute_dns01_txt_value(self, token: str) -> str:
        key_auth = self.compute_key_authorization(token)
        return _b64url(hashlib.sha256(key_auth.encode("ascii")).digest())

    def _capture_nonce(self, resp: AcmeHttpResponse) -> None:
        for k, v in resp.headers.items():
            if k.lower() == "replay-nonce" and v:
                self._nonce = v
                return

    def _fetch_directory(self) -> dict[str, str]:
        if self._directory:
            return self._directory
        self._validate_acme_url(self.directory_url, pin_origin=True)
        resp = self._transport("GET", self.directory_url, {"Accept": "application/json"}, b"")
        self._capture_nonce(resp)
        if resp.status_code != 200:
            raise RuntimeError(f"acme_directory_failed:{resp.status_code}")
        data = resp.json()
        if not isinstance(data, dict):
            raise RuntimeError("acme_directory_invalid_json")
        directory = {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
        for req_key in ("newNonce", "newAccount", "newOrder"):
            if req_key in directory:
                self._validate_acme_url(directory[req_key], pin_origin=True)
        self._directory = directory
        return self._directory

    def _next_nonce(self) -> str:
        if self._nonce:
            nonce = self._nonce
            self._nonce = ""
            return nonce
        directory = self._fetch_directory()
        nonce_url = directory["newNonce"]
        self._validate_acme_url(nonce_url, pin_origin=True)
        resp = self._transport("HEAD", nonce_url, {}, b"")
        self._capture_nonce(resp)
        if not self._nonce:
            raise RuntimeError("acme_missing_replay_nonce")
        nonce = self._nonce
        self._nonce = ""
        return nonce

    def _sign_jws(self, url: str, payload: dict[str, Any] | None, *, use_jwk: bool = False) -> bytes:
        self._validate_acme_url(url, pin_origin=True)
        protected: dict[str, Any] = {
            "alg": "ES256",
            "nonce": self._next_nonce(),
            "url": url,
        }
        if use_jwk or not self._kid:
            protected["jwk"] = self.account_jwk()
        else:
            protected["kid"] = self._kid

        protected_b64 = _b64url(json.dumps(protected, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        if payload is None:
            payload_b64 = ""
        else:
            payload_b64 = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
        der_sig = self._account_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        body = {
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": _b64url(raw_sig),
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _post_jws(self, url: str, payload: dict[str, Any] | None, *, use_jwk: bool = False) -> AcmeHttpResponse:
        self._validate_acme_url(url, pin_origin=True)
        signed = self._sign_jws(url, payload, use_jwk=use_jwk)
        resp = self._transport(
            "POST",
            url,
            {"Content-Type": "application/jose+json", "Accept": "application/json"},
            signed,
        )
        self._capture_nonce(resp)
        return resp

    def register_account(self) -> str:
        directory = self._fetch_directory()
        payload: dict[str, Any] = {"termsOfServiceAgreed": True}
        if self.contact_email:
            payload["contact"] = [f"mailto:{self.contact_email}"]
        resp = self._post_jws(directory["newAccount"], payload, use_jwk=True)
        if resp.status_code not in {200, 201}:
            raise RuntimeError(f"acme_new_account_failed:{resp.status_code}")
        for k, v in resp.headers.items():
            if k.lower() == "location" and v:
                self._validate_acme_url(v, pin_origin=True)
                self._kid = v
                break
        if not self._kid:
            raise RuntimeError("acme_missing_account_location")
        return self._kid

    def obtain_certificate(
        self,
        domains: Sequence[str],
        *,
        challenge_type: str = "http-01",
        http01_responder: Callable[[str, str, str], None] | None = None,
        dns01_responder: Callable[[str, str, str], None] | None = None,
        key_algorithm: str = "ecdsa_p256",
        db: sqlite3.Connection | None = None,
        now: int | None = None,
    ) -> AcmeCertificateOrder:
        """Execute a complete RFC 8555 HTTP-01 or DNS-01 issuance flow using the injectable transport."""
        ch_type = challenge_type.strip().lower()
        if ch_type not in {"http-01", "dns-01"}:
            raise ValueError(f"unsupported_acme_challenge:{challenge_type}")
        clean_domains = tuple(_normalize_dns_constraint(d) for d in domains)
        if not clean_domains:
            raise ValueError("acme_domains_required")

        if not self._kid:
            self.register_account()
        directory = self._fetch_directory()

        order_resp = self._post_jws(
            directory["newOrder"],
            {"identifiers": [{"type": "dns", "value": d} for d in clean_domains]},
        )
        if order_resp.status_code not in {200, 201}:
            raise RuntimeError(f"acme_new_order_failed:{order_resp.status_code}")
        order_url = next((v for k, v in order_resp.headers.items() if k.lower() == "location"), directory["newOrder"])
        self._validate_acme_url(order_url, pin_origin=True)
        order_doc = order_resp.json()

        challenge_tokens: dict[str, str] = {}
        for authz_url in order_doc.get("authorizations", []):
            authz_s = str(authz_url)
            self._validate_acme_url(authz_s, pin_origin=True)
            authz_resp = self._post_jws(authz_s, None)
            if authz_resp.status_code != 200:
                raise RuntimeError(f"acme_authz_failed:{authz_resp.status_code}")
            authz_doc = authz_resp.json()
            domain = str(authz_doc["identifier"]["value"])
            matched = next(
                (c for c in authz_doc.get("challenges", []) if c.get("type") == ch_type),
                None,
            )
            if matched is None:
                raise RuntimeError(f"acme_challenge_unavailable:{ch_type}:{domain}")
            token = str(matched["token"])
            key_auth = self.compute_key_authorization(token)
            if ch_type == "http-01":
                challenge_tokens[domain] = key_auth
                if http01_responder is not None:
                    http01_responder(domain, token, key_auth)
            else:
                txt_value = self.compute_dns01_txt_value(token)
                challenge_tokens[domain] = txt_value
                if dns01_responder is not None:
                    dns01_responder(domain, f"_acme-challenge.{domain}", txt_value)
            chal_url = str(matched["url"])
            self._validate_acme_url(chal_url, pin_origin=True)
            chal_resp = self._post_jws(chal_url, {})
            if chal_resp.status_code not in {200, 202}:
                raise RuntimeError(f"acme_challenge_trigger_failed:{chal_resp.status_code}")

        # Build CSR
        leaf_key = _generate_key(key_algorithm)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, clean_domains[0])]))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(d) for d in clean_domains]),
                critical=False,
            )
            .sign(leaf_key, _signing_hash(leaf_key))
        )
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        fin_url = str(order_doc["finalize"])
        self._validate_acme_url(fin_url, pin_origin=True)
        fin_resp = self._post_jws(fin_url, {"csr": _b64url(csr_der)})
        if fin_resp.status_code not in {200, 201}:
            raise RuntimeError(f"acme_finalize_failed:{fin_resp.status_code}")
        fin_doc = fin_resp.json()
        cert_url = str(fin_doc["certificate"])
        self._validate_acme_url(cert_url, pin_origin=True)

        cert_resp = self._post_jws(cert_url, None)
        if cert_resp.status_code != 200:
            raise RuntimeError(f"acme_cert_download_failed:{cert_resp.status_code}")
        cert_pem = cert_resp.body
        key_pem = serialize_private_key_pem(leaf_key)

        cert_rec: IssuedCertificate | None = None
        if db is not None:
            parsed = x509.load_pem_x509_certificate(cert_pem)
            fp = _cert_fingerprint_sha256(parsed)
            now_ts = int(time.time()) if now is None else int(now)
            cert_rec = IssuedCertificate(
                cert_id=f"acme_{fp[:16]}",
                serial_hex=format(parsed.serial_number, "x"),
                common_name=clean_domains[0],
                role="acme_leaf",
                key_algorithm=_canonical_algo_name(leaf_key),
                sans=clean_domains,
                sha256_fingerprint=fp,
                not_before=_ts_from_utc(parsed.not_valid_before_utc),
                not_after=_ts_from_utc(parsed.not_valid_after_utc),
                status="ACTIVE",
                issuer_cert_id="acme",
                cert_pem=cert_pem,
                private_key_pem=key_pem,
            )
            _store_cert_record(db, cert_rec, now=now_ts)

        return AcmeCertificateOrder(
            order_url=order_url,
            domains=clean_domains,
            challenge_type=ch_type,
            challenge_tokens=challenge_tokens,
            cert_pem=cert_pem,
            private_key_pem=key_pem,
            cert_record=cert_rec,
        )
