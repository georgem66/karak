"""Lawful Forensics, Passive Attribution, Chain-of-Custody Dossiers & Gated Abuse Reporting.

Zero hack-back, zero external scanning, zero new mandatory dependencies:
- Passive RDAP/ASN/BGP/WHOIS via `SafeHttpClient` + `PINNED_RIR_RDAP_HOSTS` + bundled IANA
  prefix bootstrap (rejecting non-pinned redirects; degrading offline to `CheckState.UNKNOWN`).
- Passive DNS + deterministic TLS JA3 / JA4 / X.509 certificate fingerprinting.
- OS-policy-aware volatile capture recording `CheckState.UNKNOWN` +
  `MEMORY_CAPTURE_BLOCKED_BY_OS_POLICY` under macOS SIP, Linux Yama `ptrace_scope >= 1`,
  or Windows PPL while preserving OS-permitted metadata and env key names ONLY.
- SHA-256 `custody_manifest.json` + Ed25519 signature + RFC 3161 DER `TimeStampReq`/`TimeStampResp`
  (`tsa_token.tsr`, degrading offline to `TSA_OFFLINE_LOCAL_SHA256_SEAL`).
- Strict `AssetGate` + public-global unicast target IP checks rejecting RFC 1918, loopback,
  CGNAT `100.64.0.0/10`, link-local, IMDS, and `IMMUTABLE_SAFE_IPS`.
- Outbound abuse reporting (redacted RFC 5965 multipart ARF, AbuseIPDB v2 JSON, CERT/LE pack):
  * Anti-spoofing gate requiring verified kernel TCP peer (`getpeername` / `GetExtendedTcpTable`)
    or `trusted_proxy_cidrs`-verified edge IP (NEVER raw `X-Forwarded-For` or unauthenticated UDP)
  * Cooldown: max 1 report/IP/24h + 20 reports/hour global cap
  * Configurable 60s..300s local staging grace window cancellable via `rollback_containment`
  * Headless `VAULT_LOCKED` -> `ABUSE_REPORT_QUEUED_VAULT_LOCKED`
  * Post-send retraction hooks.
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from karak import edge, intel_hub, network_guard, providers, rag_guard, surface
from karak.evidence import CheckState

type DossierSigner = Ed25519PrivateKey

FORENSICS_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS forensics_abuse_reports(
 report_id TEXT PRIMARY KEY,
 incident_id TEXT NOT NULL,
 target_ip TEXT NOT NULL,
 channel TEXT NOT NULL CHECK(channel IN ('rfc5965_arf','abuseipdb_v2','cert_dossier')),
 status TEXT NOT NULL CHECK(status IN (
   'STAGED','QUEUED_VAULT_LOCKED','DISPATCHED','CANCELLED','RETRACTED','REJECTED'
 )),
 reason_code TEXT NOT NULL DEFAULT '',
 attribution_source TEXT NOT NULL,
 lease_id TEXT NOT NULL DEFAULT '',
 dossier_sha256 TEXT NOT NULL,
 payload_json TEXT NOT NULL,
 staged_at INTEGER NOT NULL,
 grace_until INTEGER NOT NULL,
 dispatched_at INTEGER,
 cancelled_at INTEGER,
 retracted_at INTEGER
)""",
    """CREATE INDEX IF NOT EXISTS idx_forensics_ip_ts ON forensics_abuse_reports(target_ip, staged_at)""",
    """CREATE INDEX IF NOT EXISTS idx_forensics_lease ON forensics_abuse_reports(lease_id)""",
)

MEMORY_CAPTURE_BLOCKED_CODE = "MEMORY_CAPTURE_BLOCKED_BY_OS_POLICY"
TSA_OFFLINE_SEAL_CODE = "TSA_OFFLINE_LOCAL_SHA256_SEAL"
ABUSE_VAULT_LOCKED_CODE = providers.ABUSE_REPORT_QUEUED_VAULT_LOCKED

MIN_GRACE_SECONDS = 60
DEFAULT_GRACE_SECONDS = 120
MAX_GRACE_SECONDS = 300
IP_COOLDOWN_SECONDS = 24 * 3600
GLOBAL_HOURLY_REPORT_CAP = 20

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IMDS_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})

# Bundled offline IANA IPv4 /8 prefix -> authoritative RIR RDAP host (all inside PINNED_RIR_RDAP_HOSTS)
IANA_IPV4_RIR_BOOTSTRAP: dict[str, str] = {
    # RIPE NCC
    "2.0.0.0/8": "rdap.db.ripe.net",
    "5.0.0.0/8": "rdap.db.ripe.net",
    "31.0.0.0/8": "rdap.db.ripe.net",
    "37.0.0.0/8": "rdap.db.ripe.net",
    "46.0.0.0/8": "rdap.db.ripe.net",
    "62.0.0.0/8": "rdap.db.ripe.net",
    "77.0.0.0/8": "rdap.db.ripe.net",
    "78.0.0.0/8": "rdap.db.ripe.net",
    "79.0.0.0/8": "rdap.db.ripe.net",
    "80.0.0.0/8": "rdap.db.ripe.net",
    "81.0.0.0/8": "rdap.db.ripe.net",
    "82.0.0.0/8": "rdap.db.ripe.net",
    "83.0.0.0/8": "rdap.db.ripe.net",
    "84.0.0.0/8": "rdap.db.ripe.net",
    "85.0.0.0/8": "rdap.db.ripe.net",
    "86.0.0.0/8": "rdap.db.ripe.net",
    "87.0.0.0/8": "rdap.db.ripe.net",
    "88.0.0.0/8": "rdap.db.ripe.net",
    "89.0.0.0/8": "rdap.db.ripe.net",
    "90.0.0.0/8": "rdap.db.ripe.net",
    "91.0.0.0/8": "rdap.db.ripe.net",
    "92.0.0.0/8": "rdap.db.ripe.net",
    "93.0.0.0/8": "rdap.db.ripe.net",
    "94.0.0.0/8": "rdap.db.ripe.net",
    "95.0.0.0/8": "rdap.db.ripe.net",
    "185.0.0.0/8": "rdap.db.ripe.net",
    "193.0.0.0/8": "rdap.db.ripe.net",
    "194.0.0.0/8": "rdap.db.ripe.net",
    "195.0.0.0/8": "rdap.db.ripe.net",
    "212.0.0.0/8": "rdap.db.ripe.net",
    "213.0.0.0/8": "rdap.db.ripe.net",
    "217.0.0.0/8": "rdap.db.ripe.net",
    # APNIC
    "1.0.0.0/8": "rdap.apnic.net",
    "14.0.0.0/8": "rdap.apnic.net",
    "27.0.0.0/8": "rdap.apnic.net",
    "36.0.0.0/8": "rdap.apnic.net",
    "39.0.0.0/8": "rdap.apnic.net",
    "42.0.0.0/8": "rdap.apnic.net",
    "49.0.0.0/8": "rdap.apnic.net",
    "58.0.0.0/8": "rdap.apnic.net",
    "59.0.0.0/8": "rdap.apnic.net",
    "60.0.0.0/8": "rdap.apnic.net",
    "61.0.0.0/8": "rdap.apnic.net",
    "101.0.0.0/8": "rdap.apnic.net",
    "103.0.0.0/8": "rdap.apnic.net",
    "110.0.0.0/8": "rdap.apnic.net",
    "111.0.0.0/8": "rdap.apnic.net",
    "112.0.0.0/8": "rdap.apnic.net",
    "113.0.0.0/8": "rdap.apnic.net",
    "114.0.0.0/8": "rdap.apnic.net",
    "115.0.0.0/8": "rdap.apnic.net",
    "116.0.0.0/8": "rdap.apnic.net",
    "117.0.0.0/8": "rdap.apnic.net",
    "118.0.0.0/8": "rdap.apnic.net",
    "119.0.0.0/8": "rdap.apnic.net",
    "120.0.0.0/8": "rdap.apnic.net",
    "121.0.0.0/8": "rdap.apnic.net",
    "122.0.0.0/8": "rdap.apnic.net",
    "123.0.0.0/8": "rdap.apnic.net",
    "124.0.0.0/8": "rdap.apnic.net",
    "125.0.0.0/8": "rdap.apnic.net",
    "126.0.0.0/8": "rdap.apnic.net",
    "202.0.0.0/8": "rdap.apnic.net",
    "203.0.0.0/8": "rdap.apnic.net",
    "210.0.0.0/8": "rdap.apnic.net",
    "211.0.0.0/8": "rdap.apnic.net",
    "218.0.0.0/8": "rdap.apnic.net",
    "219.0.0.0/8": "rdap.apnic.net",
    "220.0.0.0/8": "rdap.apnic.net",
    "221.0.0.0/8": "rdap.apnic.net",
    "222.0.0.0/8": "rdap.apnic.net",
    "223.0.0.0/8": "rdap.apnic.net",
    # LACNIC
    "177.0.0.0/8": "rdap.lacnic.net",
    "179.0.0.0/8": "rdap.lacnic.net",
    "181.0.0.0/8": "rdap.lacnic.net",
    "186.0.0.0/8": "rdap.lacnic.net",
    "187.0.0.0/8": "rdap.lacnic.net",
    "189.0.0.0/8": "rdap.lacnic.net",
    "190.0.0.0/8": "rdap.lacnic.net",
    "191.0.0.0/8": "rdap.lacnic.net",
    "200.0.0.0/8": "rdap.lacnic.net",
    "201.0.0.0/8": "rdap.lacnic.net",
    # AFRINIC
    "41.0.0.0/8": "rdap.afrinic.net",
    "102.0.0.0/8": "rdap.afrinic.net",
    "105.0.0.0/8": "rdap.afrinic.net",
    "154.0.0.0/8": "rdap.afrinic.net",
    "196.0.0.0/8": "rdap.afrinic.net",
    "197.0.0.0/8": "rdap.afrinic.net",
    # ARIN (representative)
    "3.0.0.0/8": "rdap.arin.net",
    "4.0.0.0/8": "rdap.arin.net",
    "8.0.0.0/8": "rdap.arin.net",
    "12.0.0.0/8": "rdap.arin.net",
    "13.0.0.0/8": "rdap.arin.net",
    "15.0.0.0/8": "rdap.arin.net",
    "16.0.0.0/8": "rdap.arin.net",
    "17.0.0.0/8": "rdap.arin.net",
    "18.0.0.0/8": "rdap.arin.net",
    "20.0.0.0/8": "rdap.arin.net",
    "23.0.0.0/8": "rdap.arin.net",
    "24.0.0.0/8": "rdap.arin.net",
    "34.0.0.0/8": "rdap.arin.net",
    "35.0.0.0/8": "rdap.arin.net",
    "44.0.0.0/8": "rdap.arin.net",
    "45.0.0.0/8": "rdap.arin.net",
    "50.0.0.0/8": "rdap.arin.net",
    "52.0.0.0/8": "rdap.arin.net",
    "54.0.0.0/8": "rdap.arin.net",
    "63.0.0.0/8": "rdap.arin.net",
    "64.0.0.0/8": "rdap.arin.net",
    "65.0.0.0/8": "rdap.arin.net",
    "66.0.0.0/8": "rdap.arin.net",
    "67.0.0.0/8": "rdap.arin.net",
    "68.0.0.0/8": "rdap.arin.net",
    "69.0.0.0/8": "rdap.arin.net",
    "70.0.0.0/8": "rdap.arin.net",
    "71.0.0.0/8": "rdap.arin.net",
    "72.0.0.0/8": "rdap.arin.net",
    "73.0.0.0/8": "rdap.arin.net",
    "74.0.0.0/8": "rdap.arin.net",
    "75.0.0.0/8": "rdap.arin.net",
    "76.0.0.0/8": "rdap.arin.net",
    "96.0.0.0/8": "rdap.arin.net",
    "97.0.0.0/8": "rdap.arin.net",
    "98.0.0.0/8": "rdap.arin.net",
    "99.0.0.0/8": "rdap.arin.net",
    "104.0.0.0/8": "rdap.arin.net",
    "107.0.0.0/8": "rdap.arin.net",
    "108.0.0.0/8": "rdap.arin.net",
    "198.0.0.0/8": "rdap.arin.net",
    "199.0.0.0/8": "rdap.arin.net",
    "204.0.0.0/8": "rdap.arin.net",
    "205.0.0.0/8": "rdap.arin.net",
    "206.0.0.0/8": "rdap.arin.net",
    "207.0.0.0/8": "rdap.arin.net",
    "208.0.0.0/8": "rdap.arin.net",
    "209.0.0.0/8": "rdap.arin.net",
    "216.0.0.0/8": "rdap.arin.net",
}

IANA_IPV6_RIR_BOOTSTRAP: dict[str, str] = {
    "2001:400::/23": "rdap.arin.net",
    "2001:600::/23": "rdap.db.ripe.net",
    "2001:1200::/23": "rdap.lacnic.net",
    "2001:4200::/23": "rdap.afrinic.net",
    "2400::/12": "rdap.apnic.net",
    "2600::/12": "rdap.arin.net",
    "2800::/12": "rdap.lacnic.net",
    "2a00::/12": "rdap.db.ripe.net",
    "2c00::/12": "rdap.afrinic.net",
}


def init_forensics_tables(db: sqlite3.Connection) -> None:
    for stmt in FORENSICS_SCHEMA:
        db.execute(stmt)


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> Path:
    raw = Path(dest)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    resolved = raw.resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    if resolved.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp = resolved.parent / f".karak_for_{secrets.token_hex(8)}.tmp"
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
    os.replace(tmp, resolved)
    return resolved


def _sanitize_recursive(value: Any, *, depth: int = 0) -> Any:
    if depth > 12:
        return "[TRUNCATED]"
    if isinstance(value, str):
        return rag_guard.sanitize_for_model_context(value)
    if isinstance(value, Mapping):
        return {
            rag_guard.sanitize_for_model_context(str(k)): _sanitize_recursive(v, depth=depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_recursive(item, depth=depth + 1) for item in value]
    return value


# ---------------------------------------------------------------------------
# Strict Target IP Validation (AssetGate + Public-Global Unicast)
# ---------------------------------------------------------------------------
def validate_forensic_target_ip(
    raw_ip: str,
    *,
    gate: network_guard.AssetGate | None = None,
    block_rules: tuple[network_guard.AssetRule, ...] = (),
    allow_rules: tuple[network_guard.AssetRule, ...] = (),
) -> tuple[bool, str, str]:
    """Validate that `raw_ip` is a public-global unicast IP not in RFC1918/loopback/CGNAT/IMDS/IMMUTABLE_SAFE_IPS."""
    if type(raw_ip) is not str or not raw_ip.strip():
        return False, "", "invalid_ip"
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip().split("%", 1)[0])
    except ValueError:
        return False, "", "invalid_ip"
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    norm = ip_obj.compressed
    if ip_obj.is_loopback:
        return False, norm, "forbidden_loopback_ip"
    if ip_obj.is_link_local:
        return False, norm, "forbidden_link_local_ip"
    if ip_obj.is_multicast:
        return False, norm, "forbidden_multicast_ip"
    if ip_obj.is_unspecified or ip_obj.is_reserved:
        return False, norm, "forbidden_reserved_ip"
    if ip_obj in _IMDS_IPS:
        return False, norm, "forbidden_imds_ip"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False, norm, "forbidden_cgnat_ip"
    if ip_obj.is_private or not ip_obj.is_global:
        return False, norm, "forbidden_non_public_global_ip"
    if norm in intel_hub.IMMUTABLE_SAFE_IPS:
        return False, norm, "forbidden_immutable_safe_ip"
    for net in intel_hub.IMMUTABLE_SAFE_CIDRS:
        if ip_obj.version == net.version and ip_obj in net:
            return False, norm, "forbidden_immutable_safe_cidr"

    eff_gate = gate or network_guard.AssetGate()
    allowed, reason = eff_gate.evaluate(norm, block_rules=block_rules, allow_rules=allow_rules)
    if not allowed:
        return False, norm, f"asset_gate_blocked:{reason}"
    return True, norm, "ok"


def select_rdap_bootstrap_host(ip_str: str) -> str:
    """Resolve the authoritative RIR RDAP host from bundled offline IANA prefix tables."""
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    table = IANA_IPV4_RIR_BOOTSTRAP if ip_obj.version == 4 else IANA_IPV6_RIR_BOOTSTRAP
    for prefix, host in table.items():
        if ip_obj in ipaddress.ip_network(prefix, strict=False):
            return host
    return "rdap.iana.org"


# ---------------------------------------------------------------------------
# Passive RDAP/ASN/WHOIS, Passive DNS, and TLS JA3/JA4/X.509 Fingerprinting
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RdapAttribution:
    ip: str
    rdap_host: str
    asn: str
    org_name: str
    country: str
    abuse_email: str
    cidr: str
    check_state: CheckState
    limitation_code: str = ""
    raw_handle: str = ""


@dataclass(frozen=True)
class PassiveDnsResult:
    indicator: str
    records: tuple[dict[str, str], ...]
    check_state: CheckState
    limitation_code: str = ""


@dataclass(frozen=True)
class TlsFingerprint:
    ja3_hash: str
    ja4_fingerprint: str
    cert_sha256: str = ""
    cert_subject: str = ""
    cert_issuer: str = ""
    cert_sans: tuple[str, ...] = ()


def _extract_rdap_abuse_email(doc: Mapping[str, Any]) -> str:
    entities = doc.get("entities")
    if not isinstance(entities, list):
        return ""
    fallback_email = ""
    for ent in entities:
        if not isinstance(ent, Mapping):
            continue
        roles = [str(r).lower() for r in ent.get("roles", []) if isinstance(r, str)]
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "email":
                    email = str(prop[3]).strip()
                    if "abuse" in roles:
                        return email
                    if not fallback_email:
                        fallback_email = email
    return fallback_email


def lookup_rdap_attribution(
    target_ip: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: Callable[[str, int], list[Any]] | None = None,
    timeout_seconds: float = 5.0,
) -> RdapAttribution:
    """Passive RDAP lookup pinned strictly to `PINNED_RIR_RDAP_HOSTS`; rejects non-pinned redirects."""
    ok, norm_ip, err = validate_forensic_target_ip(target_ip)
    if not ok:
        return RdapAttribution(
            ip=norm_ip or target_ip,
            rdap_host="",
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code=f"RDAP_TARGET_REJECTED:{err}",
        )

    host = select_rdap_bootstrap_host(norm_ip)
    if host not in network_guard.PINNED_RIR_RDAP_HOSTS:
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code="RDAP_HOST_NOT_PINNED",
        )

    url = f"https://{host}/ip/{norm_ip}"
    try:
        with network_guard.SafeHttpClient(
            pinned_hosts=network_guard.PINNED_RIR_RDAP_HOSTS,
            max_redirects=2,
            max_bytes=2 * 1024 * 1024,
            timeout_seconds=timeout_seconds,
            transport=transport,
            resolver=resolver,
        ) as client:
            resp = client.get(url, headers={"Accept": "application/rdap+json, application/json"})
    except network_guard.NetworkBlockedError as exc:
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code=f"RDAP_REDIRECT_BLOCKED:{exc.reason}",
        )
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code=f"RDAP_OFFLINE_UNKNOWN:{type(exc).__name__}",
        )

    final_host = (urlparse(resp.final_url).hostname or "").lower()
    if final_host not in network_guard.PINNED_RIR_RDAP_HOSTS:
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=final_host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code=f"RDAP_REDIRECT_BLOCKED:unpinned_host:{final_host}",
        )

    if resp.status_code != 200:
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=final_host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code=f"RDAP_HTTP_STATUS:{resp.status_code}",
        )

    try:
        doc = json.loads(resp.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return RdapAttribution(
            ip=norm_ip,
            rdap_host=final_host,
            asn="",
            org_name="",
            country="",
            abuse_email="",
            cidr="",
            check_state=CheckState.UNKNOWN,
            limitation_code="RDAP_INVALID_JSON",
        )

    asn = ""
    if isinstance(doc.get("arin_originas0_originautnums"), list) and doc["arin_originas0_originautnums"]:
        asn = f"AS{doc['arin_originas0_originautnums'][0]}"
    elif isinstance(doc.get("asn"), (int, str)) and str(doc.get("asn")).strip():
        raw_asn = str(doc["asn"]).strip()
        asn = raw_asn if raw_asn.upper().startswith("AS") else f"AS{raw_asn}"

    cidrs = doc.get("cidr0_cidrs")
    cidr_str = ""
    if isinstance(cidrs, list) and cidrs and isinstance(cidrs[0], Mapping):
        c0 = cidrs[0]
        pfx = c0.get("v4prefix") or c0.get("v6prefix") or ""
        plen = c0.get("length")
        if pfx and plen is not None:
            cidr_str = f"{pfx}/{plen}"

    return RdapAttribution(
        ip=norm_ip,
        rdap_host=final_host,
        asn=asn,
        org_name=rag_guard.sanitize_for_model_context(str(doc.get("name", "")))[:128],
        country=str(doc.get("country", ""))[:8],
        abuse_email=_extract_rdap_abuse_email(doc),
        cidr=cidr_str,
        check_state=CheckState.NOT_OBSERVED,
        raw_handle=str(doc.get("handle", ""))[:64],
    )


def lookup_passive_dns(
    indicator: str,
    *,
    provider: Callable[[str], Sequence[Mapping[str, str]]] | None = None,
) -> PassiveDnsResult:
    """Passive DNS lookup degrading cleanly to `CheckState.UNKNOWN` when offline/unconfigured."""
    clean = indicator.strip()
    if provider is None:
        return PassiveDnsResult(
            indicator=clean,
            records=(),
            check_state=CheckState.UNKNOWN,
            limitation_code="PASSIVE_DNS_OFFLINE_UNKNOWN",
        )
    try:
        rows = provider(clean)
        norm = tuple({str(k): str(v) for k, v in r.items()} for r in rows)
        return PassiveDnsResult(indicator=clean, records=norm, check_state=CheckState.NOT_OBSERVED)
    except Exception as exc:
        return PassiveDnsResult(
            indicator=clean,
            records=(),
            check_state=CheckState.UNKNOWN,
            limitation_code=f"PASSIVE_DNS_OFFLINE_UNKNOWN:{type(exc).__name__}",
        )


def compute_ja3_fingerprint(
    *,
    tls_version: int,
    ciphers: Sequence[int],
    extensions: Sequence[int],
    elliptic_curves: Sequence[int] = (),
    ec_point_formats: Sequence[int] = (),
) -> str:
    """Compute canonical JA3 MD5 fingerprint from ClientHello metadata."""
    ja3_str = ",".join(
        [
            str(int(tls_version)),
            "-".join(str(int(c)) for c in ciphers),
            "-".join(str(int(e)) for e in extensions),
            "-".join(str(int(g)) for g in elliptic_curves),
            "-".join(str(int(p)) for p in ec_point_formats),
        ]
    )
    return hashlib.md5(ja3_str.encode("ascii"), usedforsecurity=False).hexdigest()


def compute_ja4_fingerprint(
    *,
    protocol: str = "t",
    tls_version_code: str = "13",
    has_sni: bool = True,
    ciphers: Sequence[int] = (),
    extensions: Sequence[int] = (),
    alpn: str = "h2",
) -> str:
    """Compute deterministic JA4 ClientHello fingerprint (`a_b_c`)."""
    p = "q" if protocol.lower() == "q" else "t"
    sni = "d" if has_sni else "i"
    n_ciphers = f"{min(99, len(ciphers)):02d}"
    n_exts = f"{min(99, len(extensions)):02d}"
    alpn_clean = (alpn.strip() or "00")
    alpn_two = f"{alpn_clean[0]}{alpn_clean[-1]}" if len(alpn_clean) >= 2 else f"{alpn_clean[0]}0"
    part_a = f"{p}{tls_version_code[:2]}{sni}{n_ciphers}{n_exts}{alpn_two}"

    sorted_ciphers = ",".join(f"{int(c):04x}" for c in sorted(ciphers))
    sorted_exts = ",".join(f"{int(e):04x}" for e in sorted(extensions))
    part_b = hashlib.sha256(sorted_ciphers.encode("ascii")).hexdigest()[:12] if sorted_ciphers else "0" * 12
    part_c = hashlib.sha256(sorted_exts.encode("ascii")).hexdigest()[:12] if sorted_exts else "0" * 12
    return f"{part_a}_{part_b}_{part_c}"


def fingerprint_tls_connection(
    *,
    tls_version: int = 771,
    tls_version_code: str = "13",
    ciphers: Sequence[int] = (4865, 4866, 4867),
    extensions: Sequence[int] = (0, 10, 11, 13, 16, 43, 51),
    elliptic_curves: Sequence[int] = (29, 23, 24),
    ec_point_formats: Sequence[int] = (0,),
    alpn: str = "h2",
    cert_pem: bytes | None = None,
) -> TlsFingerprint:
    ja3 = compute_ja3_fingerprint(
        tls_version=tls_version,
        ciphers=ciphers,
        extensions=extensions,
        elliptic_curves=elliptic_curves,
        ec_point_formats=ec_point_formats,
    )
    ja4 = compute_ja4_fingerprint(
        tls_version_code=tls_version_code,
        ciphers=ciphers,
        extensions=extensions,
        alpn=alpn,
    )
    cert_sha = ""
    subj = ""
    issuer = ""
    sans: tuple[str, ...] = ()
    if cert_pem:
        cert = x509.load_pem_x509_certificate(cert_pem)
        cert_sha = cert.fingerprint(hashes.SHA256()).hex()
        subj = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            sans = tuple(san_ext.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            sans = ()
    return TlsFingerprint(
        ja3_hash=ja3,
        ja4_fingerprint=ja4,
        cert_sha256=cert_sha,
        cert_subject=subj,
        cert_issuer=issuer,
        cert_sans=sans,
    )


# ---------------------------------------------------------------------------
# OS-Policy-Aware Volatile Capture
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VolatileCaptureResult:
    platform: str
    pid: int
    proc_start_ns: int
    ppid: int
    exe_path: str
    exe_sha256: str
    codesign_summary: str
    sockets: tuple[dict[str, Any], ...]
    env_key_names: tuple[str, ...]  # Key names ONLY — NEVER secret values!
    persistence_diff: tuple[str, ...]
    os_permitted_metadata: dict[str, Any]
    memory_capture_state: CheckState
    memory_limitation_code: str = ""


def capture_volatile_metadata(
    *,
    platform_name: str,
    pid: int,
    proc_start_ns: int = 0,
    ppid: int = 0,
    exe_path: str = "",
    exe_sha256: str = "",
    codesign_summary: str = "",
    sockets: Sequence[Mapping[str, Any]] = (),
    env_keys: Sequence[str] = (),
    persistence_diff: Sequence[str] = (),
    os_policy_flags: Mapping[str, Any] | None = None,
    os_permitted_metadata: Mapping[str, Any] | None = None,
) -> VolatileCaptureResult:
    """Capture OS-permitted volatile process/network metadata with honest OS-policy degradation.

    Under macOS SIP/Hardened Runtime, Linux Yama `ptrace_scope >= 1`, or Windows PPL,
    records `CheckState.UNKNOWN` + `MEMORY_CAPTURE_BLOCKED_BY_OS_POLICY` while keeping
    permitted metadata (`/proc/<pid>/maps`, `vmmap`/open files, non-PPL summary).
    """
    plat = platform_name.strip().lower()
    flags = dict(os_policy_flags or {})
    mem_blocked = False
    reason = ""

    if plat in {"darwin", "macos"} and (flags.get("sip_enabled", True) or flags.get("hardened_runtime", False)):
        mem_blocked = True
        reason = MEMORY_CAPTURE_BLOCKED_CODE
    elif plat in {"linux", "linux2"} and int(flags.get("yama_ptrace_scope", 1)) >= 1:
        mem_blocked = True
        reason = MEMORY_CAPTURE_BLOCKED_CODE
    elif plat in {"windows", "win32"} and (flags.get("is_ppl", False) or flags.get("access_denied", False)):
        mem_blocked = True
        reason = MEMORY_CAPTURE_BLOCKED_CODE

    # Strip any values if someone accidentally passes "KEY=VAL" — keep key names ONLY!
    clean_env_keys = tuple(sorted({str(k).split("=", 1)[0].strip() for k in env_keys if str(k).strip()}))
    safe_sockets = tuple({str(k): v for k, v in s.items()} for s in sockets)

    return VolatileCaptureResult(
        platform=plat,
        pid=int(pid),
        proc_start_ns=int(proc_start_ns),
        ppid=int(ppid),
        exe_path=rag_guard.sanitize_for_model_context(exe_path),
        exe_sha256=exe_sha256,
        codesign_summary=rag_guard.sanitize_for_model_context(codesign_summary),
        sockets=safe_sockets,
        env_key_names=clean_env_keys,
        persistence_diff=tuple(rag_guard.sanitize_for_model_context(str(p)) for p in persistence_diff),
        os_permitted_metadata=dict(os_permitted_metadata or {}),
        memory_capture_state=CheckState.UNKNOWN if mem_blocked else CheckState.NOT_OBSERVED,
        memory_limitation_code=reason,
    )


# ---------------------------------------------------------------------------
# Pure-Python RFC 3161 DER TimeStampReq / TimeStampResp + Offline Fallback
# ---------------------------------------------------------------------------
def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(payload)) + payload


def _der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError("negative_der_int")
    if val == 0:
        raw = b"\x00"
    else:
        raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


# OID 2.16.840.1.101.3.4.2.1 (id-sha256)
_DER_OID_SHA256 = _der_tlv(0x06, bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]))
_DER_NULL = b"\x05\x00"
_DER_BOOL_TRUE = b"\x01\x01\xff"


def build_rfc3161_timestamp_req(sha256_digest_bytes: bytes, *, nonce: int | None = None) -> bytes:
    """Build a valid ASN.1 DER RFC 3161 `TimeStampReq` for a 32-byte SHA-256 digest."""
    if len(sha256_digest_bytes) != 32:
        raise ValueError("rfc3161_requires_32_byte_sha256")
    alg_id = _der_tlv(0x30, _DER_OID_SHA256 + _DER_NULL)
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, sha256_digest_bytes))
    n_val = secrets.randbits(63) if nonce is None else int(nonce)
    body = _der_int(1) + msg_imprint + _der_int(n_val) + _DER_BOOL_TRUE
    return _der_tlv(0x30, body)


def build_mock_rfc3161_timestamp_resp(
    sha256_digest_bytes: bytes,
    *,
    status: int = 0,
    nonce: int | None = None,
) -> bytes:
    """Build a minimal DER RFC 3161 `TimeStampResp` (status 0=granted) for offline tests."""
    pki_status_info = _der_tlv(0x30, _der_int(status))
    # ContentInfo-shaped TimeStampToken embedding digest (and optional nonce) for offline verification
    token_parts = _DER_OID_SHA256 + _der_tlv(0x04, sha256_digest_bytes)
    if nonce is not None:
        token_parts += _der_int(int(nonce))
    token_seq = _der_tlv(0x30, token_parts)
    return _der_tlv(0x30, pki_status_info + token_seq)


def _parse_der_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(buf):
        raise ValueError("der_truncated")
    tag = buf[offset]
    offset += 1
    first_len = buf[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(buf):
            raise ValueError("der_invalid_length")
        length = int.from_bytes(buf[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(buf):
        raise ValueError("der_payload_truncated")
    return tag, buf[offset : offset + length], offset + length


def _der_contains_tlv(buf: bytes, target_tag: int, target_val: bytes, *, depth: int = 0) -> bool:
    if depth > 16:
        return False
    off = 0
    while off < len(buf):
        try:
            tag, payload, off = _parse_der_tlv(buf, off)
        except ValueError:
            return False
        if tag == target_tag and payload == target_val:
            return True
        if tag in {0x30, 0x31, 0x04} or (tag & 0x20):
            if _der_contains_tlv(payload, target_tag, target_val, depth=depth + 1):
                return True
    return False


def verify_rfc3161_timestamp_resp(
    resp_der: bytes,
    *,
    expected_digest_bytes: bytes | None = None,
    expected_nonce: int | None = None,
) -> tuple[bool, int]:
    """Parse RFC 3161 `TimeStampResp` DER structure and confirm `PKIStatus` (0/1) plus digest & nonce binding."""
    try:
        tag, body, end_off = _parse_der_tlv(resp_der, 0)
        if tag != 0x30 or end_off != len(resp_der):
            return False, -1
        st_tag, st_body, off = _parse_der_tlv(body, 0)
        if st_tag != 0x30:
            return False, -1
        int_tag, int_val, _ = _parse_der_tlv(st_body, 0)
        if int_tag != 0x02 or not int_val:
            return False, -1
        status = int.from_bytes(int_val, "big")
        if status not in {0, 1} or off >= len(body):
            return False, status
        token_der = body[off:]
        if expected_digest_bytes is not None:
            if len(expected_digest_bytes) != 32:
                return False, status
            if not _der_contains_tlv(token_der, 0x04, expected_digest_bytes):
                return False, status
        if expected_nonce is not None:
            nonce_tlv = _der_int(int(expected_nonce))
            _, expected_nonce_payload, _ = _parse_der_tlv(nonce_tlv, 0)
            if not _der_contains_tlv(token_der, 0x02, expected_nonce_payload):
                return False, status
        return True, status
    except ValueError:
        return False, -1


def extract_rfc3161_req_imprint_and_nonce(req_der: bytes) -> tuple[bytes, int | None]:
    """Extract `(sha256_digest_bytes, nonce)` from a DER RFC 3161 `TimeStampReq`."""
    tag, body, _ = _parse_der_tlv(req_der, 0)
    if tag != 0x30:
        raise ValueError("invalid_tsq_sequence")
    _, _, off = _parse_der_tlv(body, 0)  # version
    mi_tag, mi_body, off = _parse_der_tlv(body, off)  # messageImprint
    if mi_tag != 0x30:
        raise ValueError("invalid_tsq_message_imprint")
    _, _, mi_off = _parse_der_tlv(mi_body, 0)  # hashAlgorithm
    dig_tag, digest_bytes, _ = _parse_der_tlv(mi_body, mi_off)
    if dig_tag != 0x04 or len(digest_bytes) != 32:
        raise ValueError("invalid_tsq_digest")
    nonce: int | None = None
    while off < len(body):
        f_tag, f_val, off = _parse_der_tlv(body, off)
        if f_tag == 0x02 and f_val:
            nonce = int.from_bytes(f_val, "big")
            break
    return digest_bytes, nonce


@dataclass(frozen=True)
class TsaSealResult:
    status: str  # TSA_GRANTED | TSA_OFFLINE_LOCAL_SHA256_SEAL
    check_state: CheckState
    token_bytes: bytes
    digest_sha256: str
    tsa_url: str = ""
    error: str = ""


def request_rfc3161_timestamp(
    digest_hex: str,
    *,
    tsa_url: str = "",
    transport: httpx.BaseTransport | None = None,
    resolver: Callable[[str, int], list[Any]] | None = None,
    timeout_seconds: float = 5.0,
    verify_nonce: bool = True,
) -> TsaSealResult:
    """Request an RFC 3161 timestamp over `SafeHttpClient`, degrading offline to `TSA_OFFLINE_LOCAL_SHA256_SEAL`."""
    digest_bytes = bytes.fromhex(digest_hex)
    nonce = secrets.randbits(63) or 1
    req_der = build_rfc3161_timestamp_req(digest_bytes, nonce=nonce)
    offline_seal = json.dumps(
        {"seal_mode": TSA_OFFLINE_SEAL_CODE, "sha256": digest_hex},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    if not tsa_url.strip():
        return TsaSealResult(
            status=TSA_OFFLINE_SEAL_CODE,
            check_state=CheckState.UNKNOWN,
            token_bytes=offline_seal,
            digest_sha256=digest_hex,
            error="tsa_url_not_configured",
        )

    try:
        parsed = urlparse(tsa_url)
        tsa_host = (parsed.hostname or "").lower()
        with network_guard.SafeHttpClient(
            pinned_hosts=(tsa_host,) if tsa_host else (),
            max_redirects=0,
            max_bytes=256 * 1024,
            timeout_seconds=timeout_seconds,
            transport=transport,
            resolver=resolver,
        ) as client:
            resp = client.post(
                tsa_url,
                headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
                content=req_der,
            )
    except (network_guard.NetworkBlockedError, httpx.HTTPError, OSError, ValueError) as exc:
        return TsaSealResult(
            status=TSA_OFFLINE_SEAL_CODE,
            check_state=CheckState.UNKNOWN,
            token_bytes=offline_seal,
            digest_sha256=digest_hex,
            tsa_url=tsa_url,
            error=type(exc).__name__,
        )

    # Verify PKIStatus + digest binding (and nonce when present or explicitly required).
    ok_tsr, pki_status = verify_rfc3161_timestamp_resp(
        resp.content,
        expected_digest_bytes=digest_bytes,
        expected_nonce=nonce if verify_nonce else None,
    )
    if resp.status_code != 200 or not ok_tsr:
        return TsaSealResult(
            status=TSA_OFFLINE_SEAL_CODE,
            check_state=CheckState.UNKNOWN,
            token_bytes=offline_seal,
            digest_sha256=digest_hex,
            tsa_url=tsa_url,
            error=f"tsa_invalid_reply:http={resp.status_code}:pki={pki_status}",
        )

    return TsaSealResult(
        status="TSA_GRANTED",
        check_state=CheckState.NOT_OBSERVED,
        token_bytes=resp.content,
        digest_sha256=digest_hex,
        tsa_url=tsa_url,
    )


# ---------------------------------------------------------------------------
# Chain-of-Custody Forensic Dossier Pack & Verifier
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ForensicDossier:
    incident_id: str
    out_dir: Path
    dossier_sha256: str
    artifact_hashes: dict[str, str]
    rdap: RdapAttribution | None
    passive_dns: PassiveDnsResult | None
    volatile: VolatileCaptureResult | None
    tls_fingerprint: TlsFingerprint | None
    tsa: TsaSealResult
    check_states: dict[str, CheckState]
    limitations: tuple[str, ...]
    manifest_signature_b64: str = ""


def collect_forensic_dossier(
    *,
    incident_id: str,
    out_dir: Path | str,
    target_ip: str = "",
    timeline: Sequence[Mapping[str, Any]] = (),
    iocs: Sequence[Mapping[str, Any]] = (),
    volatile: VolatileCaptureResult | None = None,
    tls_fingerprint: TlsFingerprint | None = None,
    rdap_transport: httpx.BaseTransport | None = None,
    rdap_resolver: Callable[[str, int], list[Any]] | None = None,
    passive_dns_provider: Callable[[str], Sequence[Mapping[str, str]]] | None = None,
    tsa_url: str = "",
    tsa_transport: httpx.BaseTransport | None = None,
    tsa_resolver: Callable[[str, int], list[Any]] | None = None,
    signing_key: DossierSigner | None = None,
    now: int | None = None,
) -> ForensicDossier:
    """Collect passive attribution + OS-policy volatile capture and seal a chain-of-custody dossier pack."""
    if not incident_id.strip():
        raise ValueError("incident_id_required")
    if surface.is_private_path(out_dir):
        raise PermissionError("private_path_forbidden")
    dest_dir = Path(out_dir).resolve(strict=False)
    if surface.is_private_path(dest_dir):
        raise PermissionError("private_path_forbidden")
    dest_dir.mkdir(parents=True, exist_ok=True)

    now_ts = int(time.time()) if now is None else int(now)
    limitations: list[str] = []
    check_states: dict[str, CheckState] = {}

    rdap_res: RdapAttribution | None = None
    pdns_res: PassiveDnsResult | None = None
    if target_ip:
        rdap_res = lookup_rdap_attribution(
            target_ip,
            transport=rdap_transport,
            resolver=rdap_resolver,
        )
        check_states["rdap"] = rdap_res.check_state
        if rdap_res.limitation_code:
            limitations.append(rdap_res.limitation_code)

        pdns_res = lookup_passive_dns(target_ip, provider=passive_dns_provider)
        check_states["passive_dns"] = pdns_res.check_state
        if pdns_res.limitation_code:
            limitations.append(pdns_res.limitation_code)

    if volatile is not None:
        check_states["volatile_memory"] = volatile.memory_capture_state
        if volatile.memory_limitation_code:
            limitations.append(volatile.memory_limitation_code)

    # 1. incident_summary.md (redacted)
    summary_lines = [
        f"# Karak Forensic Dossier — Incident `{incident_id}`",
        "",
        f"- **Sealed At (UTC):** `{datetime.datetime.fromtimestamp(now_ts, tz=datetime.timezone.utc).isoformat()}`",
        f"- **Target IP:** `{target_ip or 'N/A'}`",
        f"- **RDAP ASN / Org:** `{rdap_res.asn if rdap_res else ''} {rdap_res.org_name if rdap_res else ''}`",
        f"- **Timeline Events:** `{len(timeline)}`",
        f"- **Limitations / Unknowns:** `{', '.join(limitations) if limitations else 'none'}`",
        "",
    ]
    summary_text = rag_guard.sanitize_for_model_context("\n".join(summary_lines))
    summary_bytes = summary_text.encode("utf-8")

    # 2. timeline.json (recursively sanitized — zero secrets/sanctuary paths leak!)
    timeline_doc = {
        "incident_id": rag_guard.sanitize_for_model_context(incident_id),
        "collected_at": now_ts,
        "events": [_sanitize_recursive(dict(e)) for e in timeline],
        "volatile": (
            {
                "platform": volatile.platform,
                "pid": volatile.pid,
                "proc_start_ns": volatile.proc_start_ns,
                "ppid": volatile.ppid,
                "exe_path": volatile.exe_path,
                "exe_sha256": volatile.exe_sha256,
                "codesign_summary": volatile.codesign_summary,
                "env_key_names": list(volatile.env_key_names),
                "sockets": _sanitize_recursive(list(volatile.sockets)),
                "persistence_diff": list(volatile.persistence_diff),
                "os_permitted_metadata": _sanitize_recursive(volatile.os_permitted_metadata),
                "memory_capture_state": volatile.memory_capture_state.value,
                "memory_limitation_code": volatile.memory_limitation_code,
            }
            if volatile is not None
            else None
        ),
    }
    timeline_bytes = json.dumps(timeline_doc, sort_keys=True, indent=2).encode("utf-8")

    # 3. iocs_stix21.json (emit STIX IP strictly from validated/normalized IP only!)
    stix_objects: list[dict[str, Any]] = []
    if target_ip:
        norm_ok, norm_ip_val, _ = validate_forensic_target_ip(target_ip)
        if not norm_ok:
            try:
                norm_ip_val = ipaddress.ip_address(target_ip.strip().split("%", 1)[0]).compressed
                norm_ok = True
            except ValueError:
                norm_ok = False
        if norm_ok and norm_ip_val:
            stix_objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{hashlib.sha256(f'{incident_id}:{norm_ip_val}'.encode()).hexdigest()[:32]}",
                    "pattern_type": "stix",
                    "pattern": f"[ipv4-addr:value = '{norm_ip_val}']" if ":" not in norm_ip_val else f"[ipv6-addr:value = '{norm_ip_val}']",
                }
            )
    if tls_fingerprint is not None:
        stix_objects.append(
            {
                "type": "x-karak-tls-fingerprint",
                "ja3": tls_fingerprint.ja3_hash,
                "ja4": tls_fingerprint.ja4_fingerprint,
                "cert_sha256": tls_fingerprint.cert_sha256,
            }
        )
    for idx, ioc in enumerate(iocs):
        stix_objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{hashlib.sha256(f'{incident_id}:ioc:{idx}'.encode()).hexdigest()[:32]}",
                "data": {str(k): rag_guard.sanitize_for_model_context(str(v)) for k, v in ioc.items()},
            }
        )
    stix_doc = {
        "type": "bundle",
        "id": f"bundle--{hashlib.sha256(incident_id.encode()).hexdigest()[:32]}",
        "spec_version": "2.1",
        "objects": stix_objects,
    }
    stix_bytes = json.dumps(stix_doc, sort_keys=True, indent=2).encode("utf-8")

    _atomic_write_bytes(dest_dir / "incident_summary.md", summary_bytes)
    _atomic_write_bytes(dest_dir / "timeline.json", timeline_bytes)
    _atomic_write_bytes(dest_dir / "iocs_stix21.json", stix_bytes)

    artifact_hashes = {
        "incident_summary.md": hashlib.sha256(summary_bytes).hexdigest(),
        "timeline.json": hashlib.sha256(timeline_bytes).hexdigest(),
        "iocs_stix21.json": hashlib.sha256(stix_bytes).hexdigest(),
    }

    # 4. RFC 3161 TSA timestamp over combined artifact hash (or offline local SHA-256 seal)
    pre_manifest_digest = hashlib.sha256(
        json.dumps(artifact_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    tsa_res = request_rfc3161_timestamp(
        pre_manifest_digest,
        tsa_url=tsa_url,
        transport=tsa_transport,
        resolver=tsa_resolver,
    )
    check_states["tsa"] = tsa_res.check_state
    if tsa_res.status == TSA_OFFLINE_SEAL_CODE:
        limitations.append(TSA_OFFLINE_SEAL_CODE)

    _atomic_write_bytes(dest_dir / "tsa_token.tsr", tsa_res.token_bytes)
    artifact_hashes["tsa_token.tsr"] = hashlib.sha256(tsa_res.token_bytes).hexdigest()

    # 5. custody_manifest.json + optional Ed25519 signature
    dedup_lims = tuple(dict.fromkeys(limitations))
    manifest_core = {
        "version": 1,
        "incident_id": incident_id,
        "sealed_at": now_ts,
        "artifacts": artifact_hashes,
        "tsa_status": tsa_res.status,
        "check_states": {k: v.value for k, v in sorted(check_states.items())},
        "limitations": list(dedup_lims),
    }
    canonical_core = json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    dossier_sha256 = hashlib.sha256(canonical_core).hexdigest()
    sig_b64 = ""
    if signing_key is not None:
        sig_b64 = base64.b64encode(signing_key.sign(canonical_core)).decode("ascii")

    manifest_full = {
        **manifest_core,
        "dossier_sha256": dossier_sha256,
        "signature_ed25519_b64": sig_b64,
    }
    _atomic_write_bytes(
        dest_dir / "custody_manifest.json",
        json.dumps(manifest_full, sort_keys=True, indent=2).encode("utf-8"),
    )

    return ForensicDossier(
        incident_id=incident_id,
        out_dir=dest_dir,
        dossier_sha256=dossier_sha256,
        artifact_hashes=artifact_hashes,
        rdap=rdap_res,
        passive_dns=pdns_res,
        volatile=volatile,
        tls_fingerprint=tls_fingerprint,
        tsa=tsa_res,
        check_states=check_states,
        limitations=dedup_lims,
        manifest_signature_b64=sig_b64,
    )


def verify_forensic_dossier(
    dossier_dir: Path | str,
    *,
    public_key: Ed25519PublicKey | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verify every SHA-256 artifact hash, dossier digest, and optional Ed25519 signature."""
    if surface.is_private_path(dossier_dir):
        raise PermissionError("private_path_forbidden")
    root = Path(dossier_dir).resolve(strict=False)
    if surface.is_private_path(root):
        raise PermissionError("private_path_forbidden")
    manifest_path = root / "custody_manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return False, ("custody_manifest_missing",)

    errors: list[str] = []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False, ("custody_manifest_corrupt",)

    artifacts = manifest.get("artifacts", {})
    if not isinstance(artifacts, dict) or not artifacts:
        return False, ("custody_manifest_empty_artifacts",)

    for fname, expected_sha in artifacts.items():
        if "/" in str(fname) or "\\" in str(fname) or ".." in str(fname):
            errors.append(f"invalid_artifact_name:{fname}")
            continue
        p = root / str(fname)
        if not p.is_file() or p.is_symlink():
            errors.append(f"missing_artifact:{fname}")
            continue
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual_sha != str(expected_sha):
            errors.append(f"artifact_hash_mismatch:{fname}")

    manifest_core = {
        "version": manifest.get("version"),
        "incident_id": manifest.get("incident_id"),
        "sealed_at": manifest.get("sealed_at"),
        "artifacts": artifacts,
        "tsa_status": manifest.get("tsa_status"),
        "check_states": manifest.get("check_states"),
        "limitations": manifest.get("limitations"),
    }
    canonical_core = json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_dossier_sha = hashlib.sha256(canonical_core).hexdigest()
    if manifest.get("dossier_sha256") != expected_dossier_sha:
        errors.append("dossier_sha256_mismatch")

    if public_key is not None:
        sig_b64 = str(manifest.get("signature_ed25519_b64", ""))
        if not sig_b64:
            errors.append("missing_ed25519_signature")
        else:
            try:
                public_key.verify(base64.b64decode(sig_b64, validate=True), canonical_core)
            except (ValueError, InvalidSignature):
                errors.append("invalid_ed25519_signature")

    return not errors, tuple(errors)


# ---------------------------------------------------------------------------
# Gated Outbound Abuse Reporting (Anti-Spoofing, Cooldown, Grace & VAULT_LOCKED)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AttributionProof:
    source: str  # "kernel_tcp_peer" | "trusted_proxy_edge" | (any other rejected!)
    protocol: str = "TCP"  # Must be TCP! UDP unauthenticated rejected!
    peer_ip: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    trusted_proxy_cidrs: tuple[str, ...] = ()


@dataclass(frozen=True)
class AbuseReportRecord:
    report_id: str
    incident_id: str
    target_ip: str
    channel: str
    status: str  # STAGED | QUEUED_VAULT_LOCKED | DISPATCHED | CANCELLED | RETRACTED | REJECTED
    reason_code: str
    dossier_sha256: str
    staged_at: int
    grace_until: int
    payload: dict[str, Any] = field(default_factory=dict)


def verify_abuse_attribution(
    claimed_ip: str,
    proof: AttributionProof,
) -> tuple[bool, str, str]:
    """Strict anti-spoofing gate for outbound abuse reports.

    Accepts ONLY:
    - OS kernel-verified TCP peer (`source='kernel_tcp_peer'`, `protocol='TCP'`, `peer_ip == claimed_ip`), OR
    - `trusted_proxy_cidrs`-verified edge IP where `peer_ip` is inside `trusted_proxy_cidrs` and
      `edge.extract_client_ip(headers, peer_ip=peer_ip, trusted_proxy_cidrs=...) == claimed_ip`.
    Rejects raw `X-Forwarded-For`, unauthenticated UDP, or untrusted proxy claims!
    """
    if proof.protocol.strip().upper() != "TCP":
        return False, "", "ABUSE_ATTRIBUTION_SPOOFING_RISK:non_tcp_unauthenticated"

    src = proof.source.strip().lower()
    if src == "kernel_tcp_peer":
        if not proof.peer_ip.strip() or proof.peer_ip.strip() != claimed_ip.strip():
            return False, "", "ABUSE_ATTRIBUTION_SPOOFING_RISK:kernel_peer_mismatch"
        return True, claimed_ip.strip(), "verified_kernel_tcp_peer"

    if src == "trusted_proxy_edge":
        if not proof.trusted_proxy_cidrs or not proof.peer_ip.strip():
            return False, "", "ABUSE_ATTRIBUTION_SPOOFING_RISK:untrusted_proxy_peer"
        # Confirm peer_ip itself is genuinely inside trusted_proxy_cidrs!
        try:
            peer_obj = ipaddress.ip_address(proof.peer_ip.strip())
            peer_trusted = any(
                peer_obj.version == ipaddress.ip_network(c, strict=False).version
                and peer_obj in ipaddress.ip_network(c, strict=False)
                for c in proof.trusted_proxy_cidrs
            )
        except ValueError:
            peer_trusted = False
        if not peer_trusted:
            return False, "", "ABUSE_ATTRIBUTION_SPOOFING_RISK:peer_outside_trusted_proxy_cidrs"
        extracted = edge.extract_client_ip(
            dict(proof.headers),
            peer_ip=proof.peer_ip.strip(),
            trusted_proxy_cidrs=proof.trusted_proxy_cidrs,
        )
        if extracted != claimed_ip.strip():
            return False, "", "ABUSE_ATTRIBUTION_SPOOFING_RISK:extracted_edge_ip_mismatch"
        return True, extracted, "verified_trusted_proxy_edge"

    return False, "", f"ABUSE_ATTRIBUTION_SPOOFING_RISK:unsupported_source:{src}"


_EMAIL_HEADER_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
_SAFE_HEADER_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_CRLF_NULL_RE = re.compile(r"[\r\n\x00]")


def _validate_arf_email(val: str, field_name: str) -> str:
    if type(val) is not str or _CRLF_NULL_RE.search(val) or not _EMAIL_HEADER_RE.match(val.strip()):
        raise ValueError(f"invalid_arf_email:{field_name}")
    return val.strip()


def _validate_arf_header_token(val: str, field_name: str) -> str:
    if type(val) is not str or _CRLF_NULL_RE.search(val) or not _SAFE_HEADER_ID_RE.match(val.strip()):
        raise ValueError(f"invalid_arf_header:{field_name}")
    return val.strip()


def build_rfc5965_arf_report(
    *,
    incident_id: str,
    source_ip: str,
    summary: str,
    dossier_sha256: str,
    arrival_ts: int,
    reporter_email: str = "security@karak.invalid",
    abuse_to_email: str = "abuse@example.invalid",
) -> str:
    """Build a redacted, CRLF-injection-proof RFC 5965 multipart/report ARF message."""
    clean_inc = _validate_arf_header_token(incident_id, "incident_id")
    clean_rep = _validate_arf_email(reporter_email, "reporter_email")
    clean_to = _validate_arf_email(abuse_to_email, "abuse_to_email")
    if type(source_ip) is not str or _CRLF_NULL_RE.search(source_ip):
        raise ValueError("invalid_arf_source_ip")
    clean_ip = ipaddress.ip_address(source_ip.strip()).compressed
    clean_sha = _validate_arf_header_token(dossier_sha256, "dossier_sha256")

    boundary = f"karak-arf-{clean_sha[:16]}"
    safe_summary = _CRLF_NULL_RE.sub(" ", rag_guard.sanitize_for_model_context(summary))[:1024]
    arrival_iso = datetime.datetime.fromtimestamp(arrival_ts, tz=datetime.timezone.utc).strftime(
        "%a, %d %b %Y %H:%M:%S +0000"
    )
    return "\r\n".join(
        [
            f"From: {clean_rep}",
            f"To: {clean_to}",
            f"Subject: Abuse Report [{clean_inc}] Source {clean_ip}",
            "MIME-Version: 1.0",
            f'Content-Type: multipart/report; report-type=feedback-report; boundary="{boundary}"',
            "",
            f"--{boundary}",
            "Content-Type: text/plain; charset=utf-8",
            "",
            f"Automated redacted abuse report for incident {clean_inc}.",
            f"Summary: {safe_summary}",
            f"Chain-of-Custody SHA-256: {clean_sha}",
            "",
            f"--{boundary}",
            "Content-Type: message/feedback-report",
            "",
            "Feedback-Type: abuse",
            "User-Agent: Karak-v5/1.0",
            "Version: 1",
            f"Source-IP: {clean_ip}",
            f"Arrival-Date: {arrival_iso}",
            f"Incident-ID: {clean_inc}",
            f"Custody-SHA256: {clean_sha}",
            "",
            f"--{boundary}--",
            "",
        ]
    )


def build_abuseipdb_v2_payload(
    *,
    incident_id: str,
    source_ip: str,
    categories: Sequence[int] = (15, 21),
    summary: str,
    dossier_sha256: str,
    timestamp: int,
) -> dict[str, Any]:
    """Build a redacted AbuseIPDB v2 JSON report payload."""
    safe_comment = rag_guard.sanitize_for_model_context(
        f"[{incident_id}] {summary} (custody_sha256={dossier_sha256[:16]})"
    )[:1024]
    return {
        "ip": source_ip,
        "categories": ",".join(str(int(c)) for c in categories),
        "comment": safe_comment,
        "timestamp": datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).isoformat(),
    }


def stage_abuse_report(
    db: sqlite3.Connection,
    *,
    incident_id: str,
    target_ip: str,
    channel: str,
    attribution_proof: AttributionProof,
    summary: str,
    dossier_sha256: str,
    lease_id: str = "",
    grace_seconds: int = DEFAULT_GRACE_SECONDS,
    abuse_to_email: str = "",
    categories: Sequence[int] = (15, 21),
    now: int | None = None,
) -> AbuseReportRecord:
    """Validate anti-spoofing, AssetGate/public-unicast IP, and 24h/hourly caps, then stage with grace window."""
    ch = channel.strip().lower()
    if ch not in {"rfc5965_arf", "abuseipdb_v2", "cert_dossier"}:
        raise ValueError(f"unsupported_abuse_channel:{channel}")
    grace = int(grace_seconds)
    if not (MIN_GRACE_SECONDS <= grace <= MAX_GRACE_SECONDS):
        raise ValueError(f"invalid_grace_seconds:{grace}")
    now_ts = int(time.time()) if now is None else int(now)
    report_id = f"abr_{secrets.token_hex(12)}"

    # 1. Anti-spoofing gate
    attr_ok, verified_ip, attr_reason = verify_abuse_attribution(target_ip, attribution_proof)
    if not attr_ok:
        return AbuseReportRecord(
            report_id=report_id,
            incident_id=incident_id,
            target_ip=target_ip,
            channel=ch,
            status="REJECTED",
            reason_code=attr_reason,
            dossier_sha256=dossier_sha256,
            staged_at=now_ts,
            grace_until=now_ts,
        )

    # 2. Strict AssetGate + public-global unicast IP check
    ip_ok, norm_ip, ip_err = validate_forensic_target_ip(verified_ip)
    if not ip_ok:
        return AbuseReportRecord(
            report_id=report_id,
            incident_id=incident_id,
            target_ip=norm_ip or verified_ip,
            channel=ch,
            status="REJECTED",
            reason_code=f"ABUSE_TARGET_IP_FORBIDDEN:{ip_err}",
            dossier_sha256=dossier_sha256,
            staged_at=now_ts,
            grace_until=now_ts,
        )

    # 3. Build redacted channel payload before atomic cooldown/cap + insert transaction
    if ch == "rfc5965_arf":
        arf_msg = build_rfc5965_arf_report(
            incident_id=incident_id,
            source_ip=norm_ip,
            summary=summary,
            dossier_sha256=dossier_sha256,
            arrival_ts=now_ts,
            abuse_to_email=abuse_to_email or "abuse@example.invalid",
        )
        payload: dict[str, Any] = {"arf_message": arf_msg, "abuse_to_email": abuse_to_email or "abuse@example.invalid"}
    elif ch == "abuseipdb_v2":
        payload = build_abuseipdb_v2_payload(
            incident_id=incident_id,
            source_ip=norm_ip,
            categories=categories,
            summary=summary,
            dossier_sha256=dossier_sha256,
            timestamp=now_ts,
        )
    else:
        payload = {
            "incident_id": incident_id,
            "target_ip": norm_ip,
            "summary": rag_guard.sanitize_for_model_context(summary)[:1024],
            "dossier_sha256": dossier_sha256,
            "artifacts": [
                "incident_summary.md",
                "timeline.json",
                "iocs_stix21.json",
                "custody_manifest.json",
                "tsa_token.tsr",
            ],
        }

    # 4. Atomic BEGIN IMMEDIATE: check 24h IP cooldown + 20/hr global cap and insert STAGED row
    grace_until = now_ts + grace
    with db:
        if not db.in_transaction:
            db.execute("BEGIN IMMEDIATE")
        init_forensics_tables(db)
        ip_recent = int(
            db.execute(
                "SELECT COUNT(*) FROM forensics_abuse_reports "
                "WHERE target_ip=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED','DISPATCHED') AND staged_at>?",
                (norm_ip, now_ts - IP_COOLDOWN_SECONDS),
            ).fetchone()[0]
        )
        if ip_recent >= 1:
            return AbuseReportRecord(
                report_id=report_id,
                incident_id=incident_id,
                target_ip=norm_ip,
                channel=ch,
                status="REJECTED",
                reason_code="ABUSE_REPORT_IP_COOLDOWN_24H",
                dossier_sha256=dossier_sha256,
                staged_at=now_ts,
                grace_until=now_ts,
            )

        global_recent = int(
            db.execute(
                "SELECT COUNT(*) FROM forensics_abuse_reports "
                "WHERE status IN ('STAGED','QUEUED_VAULT_LOCKED','DISPATCHED') AND staged_at>?",
                (now_ts - 3600,),
            ).fetchone()[0]
        )
        if global_recent >= GLOBAL_HOURLY_REPORT_CAP:
            return AbuseReportRecord(
                report_id=report_id,
                incident_id=incident_id,
                target_ip=norm_ip,
                channel=ch,
                status="REJECTED",
                reason_code="ABUSE_REPORT_GLOBAL_CAP_20_HR",
                dossier_sha256=dossier_sha256,
                staged_at=now_ts,
                grace_until=now_ts,
            )

        db.execute(
            "INSERT INTO forensics_abuse_reports("
            "report_id, incident_id, target_ip, channel, status, reason_code, "
            "attribution_source, lease_id, dossier_sha256, payload_json, staged_at, grace_until"
            ") VALUES(?,?,?,?,'STAGED','STAGED_IN_GRACE_WINDOW',?,?,?,?,?,?)",
            (
                report_id,
                incident_id,
                norm_ip,
                ch,
                attr_reason,
                lease_id.strip(),
                dossier_sha256,
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                now_ts,
                grace_until,
            ),
        )

    return AbuseReportRecord(
        report_id=report_id,
        incident_id=incident_id,
        target_ip=norm_ip,
        channel=ch,
        status="STAGED",
        reason_code="STAGED_IN_GRACE_WINDOW",
        dossier_sha256=dossier_sha256,
        staged_at=now_ts,
        grace_until=grace_until,
        payload=payload,
    )


def cancel_staged_abuse_reports(
    db: sqlite3.Connection,
    *,
    report_id: str = "",
    lease_id: str = "",
    reason: str = "operator_cancelled_in_grace_window",
    now: int | None = None,
) -> tuple[str, ...]:
    """Cancel staged/queued outbound abuse reports before dispatch."""
    init_forensics_tables(db)
    now_ts = int(time.time()) if now is None else int(now)
    if not report_id.strip() and not lease_id.strip():
        raise ValueError("cancel_requires_report_id_or_lease_id")

    with db:
        if report_id.strip():
            rows = db.execute(
                "SELECT report_id FROM forensics_abuse_reports "
                "WHERE report_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                (report_id.strip(),),
            ).fetchall()
            db.execute(
                "UPDATE forensics_abuse_reports SET status='CANCELLED', cancelled_at=?, reason_code=? "
                "WHERE report_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                (now_ts, reason, report_id.strip()),
            )
        else:
            rows = db.execute(
                "SELECT report_id FROM forensics_abuse_reports "
                "WHERE lease_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                (lease_id.strip(),),
            ).fetchall()
            db.execute(
                "UPDATE forensics_abuse_reports SET status='CANCELLED', cancelled_at=?, reason_code=? "
                "WHERE lease_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED')",
                (now_ts, reason, lease_id.strip()),
            )
    return tuple(str(r[0]) for r in rows)


def _vault_is_locked(vault: Any, vault_state: str) -> bool:
    if vault_state.strip().upper() == providers.VAULT_LOCKED:
        return True
    if vault is None:
        return False
    if bool(getattr(vault, "is_locked", False)):
        return True
    st = getattr(vault, "state", getattr(vault, "vault_state", ""))
    st_val = st.value if hasattr(st, "value") else str(st)
    return st_val.strip().upper() == providers.VAULT_LOCKED


def dispatch_due_abuse_reports(
    db: sqlite3.Connection,
    *,
    now: int,
    vault: Any = None,
    vault_state: str = "UNLOCKED",
    dispatcher: Callable[[str, dict[str, Any]], tuple[bool, str]] | None = None,
    allow_local_sink: bool = False,
) -> tuple[AbuseReportRecord, ...]:
    """Claim and dispatch due abuse reports atomically (`BEGIN IMMEDIATE`); queue cleanly under VAULT_LOCKED.

    When `dispatcher is None` and `allow_local_sink` is False, due reports remain `STAGED`
    with `NO_DISPATCHER_CONFIGURED` instead of falsely marking them `DISPATCHED`.
    """
    locked = _vault_is_locked(vault, vault_state)
    out: list[AbuseReportRecord] = []
    claimed: list[tuple[str, str, str, str, str, dict[str, Any], int, int]] = []

    with db:
        if not db.in_transaction:
            db.execute("BEGIN IMMEDIATE")
        init_forensics_tables(db)
        rows = db.execute(
            "SELECT report_id, incident_id, target_ip, channel, status, dossier_sha256, "
            "payload_json, staged_at, grace_until, reason_code FROM forensics_abuse_reports "
            "WHERE status IN ('STAGED','QUEUED_VAULT_LOCKED') AND grace_until<=? ORDER BY staged_at ASC",
            (int(now),),
        ).fetchall()

        for row in rows:
            rep_id = str(row[0])
            inc_id = str(row[1])
            t_ip = str(row[2])
            ch = str(row[3])
            d_sha = str(row[5])
            payload = json.loads(str(row[6]))
            staged_at = int(row[7])
            grace_until = int(row[8])
            cur_reason = str(row[9])

            if locked:
                db.execute(
                    "UPDATE forensics_abuse_reports SET status='QUEUED_VAULT_LOCKED', reason_code=? "
                    "WHERE report_id=?",
                    (ABUSE_VAULT_LOCKED_CODE, rep_id),
                )
                out.append(
                    AbuseReportRecord(
                        report_id=rep_id,
                        incident_id=inc_id,
                        target_ip=t_ip,
                        channel=ch,
                        status="QUEUED_VAULT_LOCKED",
                        reason_code=ABUSE_VAULT_LOCKED_CODE,
                        dossier_sha256=d_sha,
                        staged_at=staged_at,
                        grace_until=grace_until,
                        payload=payload,
                    )
                )
                continue

            if dispatcher is None and not allow_local_sink:
                db.execute(
                    "UPDATE forensics_abuse_reports SET status='STAGED', reason_code='NO_DISPATCHER_CONFIGURED' "
                    "WHERE report_id=?",
                    (rep_id,),
                )
                out.append(
                    AbuseReportRecord(
                        report_id=rep_id,
                        incident_id=inc_id,
                        target_ip=t_ip,
                        channel=ch,
                        status="STAGED",
                        reason_code="NO_DISPATCHER_CONFIGURED",
                        dossier_sha256=d_sha,
                        staged_at=staged_at,
                        grace_until=grace_until,
                        payload=payload,
                    )
                )
                continue

            if cur_reason == "DISPATCH_IN_FLIGHT":
                continue

            # Claim atomically inside BEGIN IMMEDIATE before external dispatch to prevent double-send!
            claim_cur = db.execute(
                "UPDATE forensics_abuse_reports SET reason_code='DISPATCH_IN_FLIGHT' "
                "WHERE report_id=? AND status IN ('STAGED','QUEUED_VAULT_LOCKED') "
                "AND reason_code!='DISPATCH_IN_FLIGHT'",
                (rep_id,),
            )
            if claim_cur.rowcount == 1:
                claimed.append((rep_id, inc_id, t_ip, ch, d_sha, payload, staged_at, grace_until))

    for rep_id, inc_id, t_ip, ch, d_sha, payload, staged_at, grace_until in claimed:
        if dispatcher is None:
            ok, msg = True, "dispatched_local_sink"
        else:
            try:
                ok, msg = dispatcher(ch, payload)
            except Exception as exc:
                ok, msg = False, type(exc).__name__

        if ok:
            with db:
                if not db.in_transaction:
                    db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "UPDATE forensics_abuse_reports SET status='DISPATCHED', dispatched_at=?, reason_code=? "
                    "WHERE report_id=?",
                    (int(now), msg or "DISPATCHED", rep_id),
                )
            out.append(
                AbuseReportRecord(
                    report_id=rep_id,
                    incident_id=inc_id,
                    target_ip=t_ip,
                    channel=ch,
                    status="DISPATCHED",
                    reason_code=msg or "DISPATCHED",
                    dossier_sha256=d_sha,
                    staged_at=staged_at,
                    grace_until=grace_until,
                    payload=payload,
                )
            )
        else:
            with db:
                if not db.in_transaction:
                    db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "UPDATE forensics_abuse_reports SET status='STAGED', reason_code=? WHERE report_id=?",
                    (f"DISPATCH_RETRY:{msg}", rep_id),
                )
            out.append(
                AbuseReportRecord(
                    report_id=rep_id,
                    incident_id=inc_id,
                    target_ip=t_ip,
                    channel=ch,
                    status="STAGED",
                    reason_code=f"DISPATCH_RETRY:{msg}",
                    dossier_sha256=d_sha,
                    staged_at=staged_at,
                    grace_until=grace_until,
                    payload=payload,
                )
            )

    return tuple(out)


def retract_abuse_report(
    db: sqlite3.Connection,
    report_id: str,
    *,
    reason: str = "false_positive_retraction",
    retract_hook: Callable[[str, str, str], bool] | None = None,
    now: int | None = None,
) -> tuple[bool, str]:
    """Post-send retraction hook for a previously dispatched abuse report."""
    init_forensics_tables(db)
    now_ts = int(time.time()) if now is None else int(now)
    row = db.execute(
        "SELECT target_ip, channel, status FROM forensics_abuse_reports WHERE report_id=?",
        (report_id,),
    ).fetchone()
    if row is None:
        raise LookupError(f"unknown_abuse_report:{report_id}")
    if str(row[2]) != "DISPATCHED":
        return False, f"cannot_retract_status:{row[2]}"

    if retract_hook is not None and not retract_hook(report_id, str(row[0]), reason):
        return False, "retract_hook_failed"

    with db:
        db.execute(
            "UPDATE forensics_abuse_reports SET status='RETRACTED', retracted_at=?, reason_code=? "
            "WHERE report_id=?",
            (now_ts, f"RETRACTED:{reason}", report_id),
        )
    return True, "RETRACTED"
