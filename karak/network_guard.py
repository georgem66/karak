"""Defensive network, asset-gate, channel-config, and archive guards (clean-room).

Implements:
- AssetRule & AssetGate: blocklist-before-allowlist target validation over
  domains, IPs, CIDRs, and URLs with immutable IMDS/CGNAT/sensitive-TLD blocks.
- HostNetworkWatch: bounded (<=2s) local TCP/UDP listener inspection, baseline
  reconciliation against ports.Binding, and AssetGate-bounded TLS service probing.
- ChannelConfigGuard: secret masking and destination-change credential enforcement.
- SafeArchiveInspector: zip-slip, symlink, encryption, method, and zip-bomb checks.
"""

from __future__ import annotations

import fnmatch
import io
import ipaddress
import json
import math
import posixpath
import re
import socket
import stat
import struct
import subprocess
import zipfile
import zlib
from collections.abc import Callable, Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from karak import ai_guard, ports

VALID_RULE_KINDS = frozenset({
    "exact_domain",
    "fuzzy_domain",
    "exact_ip",
    "fuzzy_ip",
    "cidr",
    "exact_url",
    "fuzzy_url",
})
VALID_RULE_ACTIONS = frozenset({"block", "allow"})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IMDS_HOSTS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "instance-data",
})
_IMDS_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})
_RESERVED_TLDS = frozenset({"gov", "mil", "edu", "int", "internal", "local"})
_WILDCARD_IFACES = frozenset({"0.0.0.0", "::", "*"})

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?$")
_OBFUSCATED_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+|0[0-7]+(?:\.[0-7]+)*)$")
_NUMERIC_IPV4_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$")
_FUZZY_DOMAIN_CHARS_RE = re.compile(r"^[a-z0-9._*?:-]+$")
_FUZZY_IP_CHARS_RE = re.compile(r"^[0-9a-fA-F.:/*?\[\]-]+$")

_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR_NET = ipaddress.ip_network("2002::/16")

_DEFAULT_TIMEOUT_SECONDS = 2.0
_MAX_TIMEOUT_SECONDS = 2.0
_MAX_PROBE_BODY_BYTES = 256 * 1024

_HTTPS_SECURITY_HEADERS = (
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
)
_HTTP_LOCAL_SECURITY_HEADERS = (
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
)

_DESTINATION_KEYS = frozenset({
    "url",
    "base_url",
    "host",
    "endpoint",
    "uri",
    "proxy",
    "http_proxy",
    "https_proxy",
    "server",
    "port",
})
_SECRET_KEYS = frozenset({"secret", "token", "api_key", "password", "headers", "webhook_url"})
_EXTRA_SECRET_KEYS = frozenset({
    "signing_secret",
    "access_token",
    "auth_token",
    "bearer_token",
    "bot_token",
    "client_secret",
    "private_key",
    "smtp_password",
})
_ALL_SECRET_KEYS = _SECRET_KEYS | _EXTRA_SECRET_KEYS
_MASK_PREFIX = "__masked__"

_ALLOWED_ZIP_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_SYMLINK_MODE = stat.S_IFLNK  # 0o120000

# Immutable finite registries for authoritative Tier-1 feeds and RIR RDAP hosts.
# Keeps AssetGate._RESERVED_TLDS and ai_guard._SENSITIVE_TLDS strictly untouched
# while permitting pinned authoritative endpoints (e.g., www.cisa.gov) in SafeHttpClient.
PINNED_TIER1_ENDPOINTS: frozenset[str] = frozenset({
    "www.cisa.gov",
    "crt.sh",
    "mb-api.abuse.ch",
    "threatfox-api.abuse.ch",
    "feodotracker.abuse.ch",
    "urlhaus-api.abuse.ch",
    "urlhaus.abuse.ch",
    "api.osv.dev",
    "api.first.org",
    "api.abuseipdb.com",
})

PINNED_RIR_RDAP_HOSTS: frozenset[str] = frozenset({
    "rdap.arin.net",
    "rdap.db.ripe.net",
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
    "rdap.iana.org",
    "data.iana.org",
})

_AUTHORITATIVE_PINNED_HOSTS: frozenset[str] = PINNED_TIER1_ENDPOINTS | PINNED_RIR_RDAP_HOSTS
_SAFE_HTTP_DEFAULT_MAX_BYTES = 16 * 1024 * 1024
_SAFE_HTTP_MAX_BYTES_CAP = 16 * 1024 * 1024
_SAFE_HTTP_DEFAULT_MAX_RATIO = 20.0
_SAFE_HTTP_MAX_REDIRECTS_CAP = 2
_SAFE_HTTP_MIN_RATIO_BYTES = 1024
_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-auth-token",
    "auth-key",
    "api-key",
    "key",
    "cookie",
})


class NetworkBlockedError(PermissionError):
    """Raised when SafeHttpClient or AssetGatedNetworkBackend blocks a target or resolved IP."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured streaming byte cap."""


class DecompressionBombError(ValueError):
    """Raised when a compressed HTTP response exceeds the decompression ratio or size cap."""


@dataclass(frozen=True)
class SafeHttpResponse:
    """Bounded, SSRF-verified HTTP response returned by SafeHttpClient."""

    url: str
    status_code: int
    headers: dict[str, str]
    content: bytes
    final_url: str
    redirect_count: int = 0

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


@dataclass(frozen=True)
class AssetRule:
    kind: str
    pattern: str
    action: str = "block"
    enabled: bool = True
    note: str = ""


@dataclass(frozen=True)
class ListenerSnapshot:
    protocol: str
    family: str
    interface: str
    port: int
    process: str = ""


@dataclass(frozen=True)
class ServicePosture:
    url: str
    reachable: bool
    status_code: int | None
    security_headers_missing: tuple[str, ...]
    error: str = ""
    feed_gap: bool = False


def _unwrap_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        ip_int = int(ip)
        # IPv4-compatible IPv6 (::/96, excluding :: and ::1)
        if (ip_int >> 32) == 0 and ip_int > 1:
            return ipaddress.IPv4Address(ip_int & 0xFFFFFFFF)
        # IPv4-translated IPv6 (::ffff:0:0:0/96, RFC 2765)
        if ip.packed[:12] == b"\x00" * 8 + b"\xff\xff\x00\x00":
            return ipaddress.IPv4Address(ip.packed[12:])
        # NAT64 well-known prefix (64:ff9b::/96)
        if ip in _NAT64_NET:
            return ipaddress.IPv4Address(ip_int & 0xFFFFFFFF)
        # 6to4 prefix (2002::/16)
        if ip in _SIX_TO_FOUR_NET:
            return ipaddress.IPv4Address((ip_int >> 80) & 0xFFFFFFFF)
    return ip


def _is_obfuscated_ipv4_host(host: str) -> bool:
    if _OBFUSCATED_IP_RE.fullmatch(host):
        return True
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(_NUMERIC_IPV4_PART_RE.fullmatch(p) for p in parts):
        # Canonical 4-part decimal IPv4 (no leading zeroes) would already parse via ip_address.
        return True
    return False


def _parse_ip_safe(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    clean = raw.strip("[]")
    if not clean or "%" in clean:
        return None
    try:
        return _unwrap_ip(ipaddress.ip_address(clean))
    except ValueError:
        return None


def _is_imds_or_cgnat(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    unwrapped = _unwrap_ip(ip)
    if unwrapped in _IMDS_IPS:
        return True
    if isinstance(unwrapped, ipaddress.IPv4Address) and unwrapped in _CGNAT_NET:
        return True
    return False


def _is_finite_real(val: Any) -> bool:
    if type(val) not in (int, float) or isinstance(val, bool):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _has_control_or_space(value: str) -> bool:
    return any(ch in ("\\", " ") or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    return all(len(lbl) <= 63 and bool(_HOST_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def _normalize_url_for_match(url: str) -> str | None:
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    ip_obj = _parse_ip_safe(host)
    if ip_obj is not None:
        host_fmt = f"[{ip_obj.compressed}]" if isinstance(ip_obj, ipaddress.IPv6Address) else ip_obj.compressed
    else:
        host_fmt = host
    port_part = f":{port}" if port is not None else ""
    raw_path = parsed.path or "/"
    collapsed = re.sub(r"^/+", "/", raw_path)
    norm_path = posixpath.normpath(collapsed)
    if norm_path.startswith("//"):
        norm_path = "/" + norm_path.lstrip("/")
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if (
        norm_path != "/"
        and raw_path.endswith("/")
        and not raw_path.endswith("/./")
        and not raw_path.endswith("/../")
    ):
        norm_path += "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{host_fmt}{port_part}{norm_path}{query}"


@dataclass(frozen=True)
class _ParsedCandidate:
    host: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    is_url: bool
    scheme: str
    normalized_url: str | None
    effective_https_url: str


def _parse_candidate(candidate_url_or_host: str) -> tuple[_ParsedCandidate | None, str]:
    if type(candidate_url_or_host) is not str:
        return None, "invalid_candidate_type"
    if not candidate_url_or_host or len(candidate_url_or_host) > 2048 or _has_control_or_space(candidate_url_or_host):
        return None, "invalid_candidate"
    raw = candidate_url_or_host

    if "://" in raw:
        parsed = urlparse(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return None, "disallowed_scheme"
        if parsed.username or parsed.password:
            return None, "url_credentials_forbidden"
        if not parsed.hostname:
            return None, "missing_host"
        try:
            port = parsed.port
        except ValueError:
            return None, "invalid_port"
        if port is not None and not (1 <= port <= 65535):
            return None, "invalid_port"
        host = parsed.hostname.lower().rstrip(".")
        if not host:
            return None, "missing_host"
        ip_obj = _parse_ip_safe(host)
        if ip_obj is None and _is_obfuscated_ipv4_host(host):
            return None, "obfuscated_ip_blocked"
        if ip_obj is None and not _validate_hostname(host):
            return None, "invalid_host"
        norm_url = _normalize_url_for_match(raw)
        if norm_url is None:
            return None, "invalid_url"
        return (
            _ParsedCandidate(
                host=ip_obj.compressed if ip_obj is not None else host,
                ip=ip_obj,
                is_url=True,
                scheme=scheme,
                normalized_url=norm_url,
                effective_https_url=raw,
            ),
            "ok",
        )

    # Bare IP, [IPv6]:port, host:port, or hostname
    if any(ch in raw for ch in ("/", "?", "#", "@")):
        return None, "invalid_host_syntax"

    ip_obj = _parse_ip_safe(raw)
    if ip_obj is not None:
        host_fmt = f"[{ip_obj.compressed}]" if isinstance(ip_obj, ipaddress.IPv6Address) else ip_obj.compressed
        return (
            _ParsedCandidate(
                host=ip_obj.compressed,
                ip=ip_obj,
                is_url=False,
                scheme="https",
                normalized_url=None,
                effective_https_url=f"https://{host_fmt}",
            ),
            "ok",
        )

    host_part = raw
    port_part = ""
    if raw.startswith("[") and "]:" in raw:
        bracketed, _, pstr = raw.rpartition(":")
        if not pstr.isdigit() or not (1 <= int(pstr) <= 65535):
            return None, "invalid_port"
        ip_bracket = _parse_ip_safe(bracketed)
        if ip_bracket is None:
            return None, "invalid_ipv6_host"
        host_fmt = f"[{ip_bracket.compressed}]"
        return (
            _ParsedCandidate(
                host=ip_bracket.compressed,
                ip=ip_bracket,
                is_url=False,
                scheme="https",
                normalized_url=None,
                effective_https_url=f"https://{host_fmt}:{pstr}",
            ),
            "ok",
        )
    if ":" in raw:
        if raw.count(":") > 1:
            return None, "invalid_host_syntax"
        host_part, _, pstr = raw.partition(":")
        if not pstr.isdigit() or not (1 <= int(pstr) <= 65535):
            return None, "invalid_port"
        port_part = f":{pstr}"

    host = host_part.lower().rstrip(".")
    ip_sub = _parse_ip_safe(host)
    if ip_sub is not None:
        host_fmt = f"[{ip_sub.compressed}]" if isinstance(ip_sub, ipaddress.IPv6Address) else ip_sub.compressed
        return (
            _ParsedCandidate(
                host=ip_sub.compressed,
                ip=ip_sub,
                is_url=False,
                scheme="https",
                normalized_url=None,
                effective_https_url=f"https://{host_fmt}{port_part}",
            ),
            "ok",
        )

    if _is_obfuscated_ipv4_host(host):
        return None, "obfuscated_ip_blocked"
    if not _validate_hostname(host):
        return None, "invalid_host"

    return (
        _ParsedCandidate(
            host=host,
            ip=None,
            is_url=False,
            scheme="https",
            normalized_url=None,
            effective_https_url=f"https://{host}{port_part}",
        ),
        "ok",
    )


def _validate_rule(rule: AssetRule, *, expected_action: str | None = None) -> tuple[bool, str]:
    if type(rule) is not AssetRule:
        return False, "not_asset_rule"
    if rule.kind not in VALID_RULE_KINDS:
        return False, "invalid_rule_kind"
    if rule.action not in VALID_RULE_ACTIONS:
        return False, "invalid_rule_action"
    if expected_action is not None and rule.action != expected_action:
        return False, "mismatched_rule_action"
    if type(rule.enabled) is not bool:
        return False, "invalid_rule_enabled"
    if type(rule.pattern) is not str:
        return False, "invalid_rule_pattern_type"
    pat = rule.pattern.strip()
    if not pat or _has_control_or_space(pat):
        return False, "invalid_rule_pattern"

    if rule.kind == "exact_ip":
        if _parse_ip_safe(pat) is None:
            return False, "invalid_exact_ip"
    elif rule.kind == "cidr":
        try:
            ipaddress.ip_network(pat, strict=False)
        except ValueError:
            return False, "invalid_cidr"
    elif rule.kind == "exact_url":
        if _normalize_url_for_match(pat) is None:
            return False, "invalid_exact_url"
    elif rule.kind == "fuzzy_url":
        if "://" not in pat:
            return False, "invalid_fuzzy_url"
        parsed = urlparse(pat)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return False, "invalid_fuzzy_url"
    elif rule.kind == "exact_domain":
        dom = pat.lower().rstrip(".")
        if "*" in dom or "?" in dom or "/" in dom or not _validate_hostname(dom) or _parse_ip_safe(dom) is not None:
            return False, "invalid_exact_domain"
    elif rule.kind == "fuzzy_domain":
        dom = pat.lower().rstrip(".")
        if "/" in dom or not _FUZZY_DOMAIN_CHARS_RE.fullmatch(dom):
            return False, "invalid_fuzzy_domain"
    elif rule.kind == "fuzzy_ip":
        if not _FUZZY_IP_CHARS_RE.fullmatch(pat):
            return False, "invalid_fuzzy_ip"
        if "/" in pat:
            try:
                ipaddress.ip_network(pat, strict=False)
            except ValueError:
                return False, "invalid_fuzzy_ip_cidr"

    return True, "ok"


def _rule_matches(
    rule: AssetRule,
    cand: _ParsedCandidate,
    resolved_ip_objs: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...],
) -> bool:
    pat = rule.pattern.strip()
    candidate_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if cand.ip is not None:
        candidate_ips.append(cand.ip)
    candidate_ips.extend(resolved_ip_objs)

    if rule.kind == "exact_domain":
        if cand.ip is not None:
            return False
        return cand.host == pat.lower().rstrip(".")

    if rule.kind == "fuzzy_domain":
        if cand.ip is not None:
            return False
        dom = pat.lower().rstrip(".")
        if "*" in dom or "?" in dom:
            return fnmatch.fnmatchcase(cand.host, dom)
        if "." in dom:
            return cand.host == dom or cand.host.endswith("." + dom)
        return cand.host == dom or cand.host.endswith("." + dom) or dom in cand.host.split(".")

    if rule.kind == "exact_ip":
        target_ip = _parse_ip_safe(pat)
        if target_ip is None:
            return False
        return any(ip == target_ip for ip in candidate_ips)

    if rule.kind == "fuzzy_ip":
        if "/" in pat:
            net = ipaddress.ip_network(pat, strict=False)
            return any(ip in net for ip in candidate_ips)
        clean_pat = pat.strip("[]").lower()
        for ip in candidate_ips:
            for rep in (ip.compressed.lower(), ip.exploded.lower()):
                if "*" in clean_pat or "?" in clean_pat:
                    if fnmatch.fnmatchcase(rep, clean_pat):
                        return True
                elif clean_pat.endswith(".") or clean_pat.endswith(":"):
                    if rep.startswith(clean_pat):
                        return True
                elif rep == clean_pat:
                    return True
        return False

    if rule.kind == "cidr":
        net = ipaddress.ip_network(pat, strict=False)
        return any(ip in net for ip in candidate_ips)

    if rule.kind == "exact_url":
        if cand.normalized_url is None:
            return False
        target_url = _normalize_url_for_match(pat)
        return target_url is not None and cand.normalized_url == target_url

    if rule.kind == "fuzzy_url":
        if cand.normalized_url is None:
            return False
        parsed_pat = urlparse(pat)
        scheme_pat = parsed_pat.scheme.lower()
        netloc_pat = parsed_pat.netloc.lower()
        if "*" not in netloc_pat and "?" not in netloc_pat:
            norm_pat = _normalize_url_for_match(pat)
            if norm_pat is None:
                return False
            pat_norm = norm_pat
        else:
            pat_norm = f"{scheme_pat}://{netloc_pat}{parsed_pat.path or '/'}"
            if parsed_pat.query:
                pat_norm += f"?{parsed_pat.query}"
        if "*" in pat_norm or "?" in pat_norm:
            return fnmatch.fnmatchcase(cand.normalized_url, pat_norm)
        if cand.normalized_url == pat_norm:
            return True
        if pat_norm.endswith("/"):
            return cand.normalized_url.startswith(pat_norm)
        if cand.normalized_url.startswith(pat_norm):
            next_ch = cand.normalized_url[len(pat_norm)]
            return next_ch in {"/", "?", "#"}
        return False

    return False


class AssetGate:
    """Two-tier fail-closed asset gate (baseline + blocklist-before-allowlist)."""

    def __init__(
        self,
        *,
        block_rules: tuple[AssetRule, ...] = (),
        allow_rules: tuple[AssetRule, ...] = (),
    ) -> None:
        self.default_block_rules = tuple(block_rules)
        self.default_allow_rules = tuple(allow_rules)

    def with_aof_blocklist(self, blocklist: Any) -> AssetGate:
        """Return a new AssetGate augmented with IP/CIDR block rules from an AOF LocalBlocklist."""
        extra: list[AssetRule] = []
        rules = getattr(blocklist, "rules", ()) if blocklist is not None else ()
        for item in rules:
            if not getattr(item, "enabled", True):
                continue
            kind = getattr(item, "kind", "")
            pat = getattr(item, "pattern", "")
            note = getattr(item, "note", "")
            if kind == "ip":
                extra.append(AssetRule(kind="exact_ip", pattern=pat, action="block", enabled=True, note=note))
            elif kind == "cidr":
                extra.append(AssetRule(kind="cidr", pattern=pat, action="block", enabled=True, note=note))
        return AssetGate(
            block_rules=self.default_block_rules + tuple(extra),
            allow_rules=self.default_allow_rules,
        )

    def evaluate(
        self,
        candidate_url_or_host: str,
        *,
        block_rules: tuple[AssetRule, ...] = (),
        allow_rules: tuple[AssetRule, ...] = (),
        resolved_ips: tuple[str, ...] = (),
        allow_local_loopback: bool = False,
    ) -> tuple[bool, str]:
        if type(allow_local_loopback) is not bool:
            return False, "invalid_loopback_flag"

        cand, parse_reason = _parse_candidate(candidate_url_or_host)
        if cand is None:
            return False, parse_reason

        # Validate resolved_ips upfront (fail closed).
        resolved_ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for raw_ip in resolved_ips:
            if type(raw_ip) is not str:
                return False, "invalid_resolved_ip"
            ip_obj = _parse_ip_safe(raw_ip)
            if ip_obj is None:
                return False, "invalid_resolved_ip"
            resolved_ip_objs.append(ip_obj)
        resolved_tuple = tuple(resolved_ip_objs)

        all_block_rules = self.default_block_rules + tuple(block_rules)
        all_allow_rules = self.default_allow_rules + tuple(allow_rules)

        # Validate all rules upfront (fail closed on any malformed rule).
        for rule in all_block_rules:
            ok, reason = _validate_rule(rule, expected_action="block")
            if not ok:
                return False, f"invalid_rule:{reason}"
        for rule in all_allow_rules:
            ok, reason = _validate_rule(rule, expected_action="allow")
            if not ok:
                return False, f"invalid_rule:{reason}"

        # Always enforce IMDS, CGNAT, and reserved TLD blocks regardless of loopback/rules.
        if cand.host in _IMDS_HOSTS or (cand.ip is not None and _is_imds_or_cgnat(cand.ip)):
            return False, "imds_or_cgnat_blocked"
        tld = cand.host.rsplit(".", 1)[-1]
        if cand.ip is None and tld in _RESERVED_TLDS:
            return False, "sensitive_tld_blocked"
        for ip_obj in resolved_tuple:
            if _is_imds_or_cgnat(ip_obj):
                return False, "dns_rebinding_imds_or_cgnat"

        # Baseline SSRF / egress validation.
        is_loopback_target = (
            (cand.ip is not None and cand.ip.is_loopback)
            or (cand.ip is None and cand.host == "localhost")
        )
        if allow_local_loopback and is_loopback_target:
            # Verify resolved IPs (if supplied) are also strictly loopback.
            for ip_obj in resolved_tuple:
                if not ip_obj.is_loopback:
                    return False, "dns_rebinding_non_loopback_ip"
        else:
            if cand.ip is not None and (not cand.ip.is_global or cand.ip.is_multicast):
                return False, "non_global_ip_blocked"
            for ip_obj in resolved_tuple:
                if not ip_obj.is_global or ip_obj.is_multicast:
                    return False, "dns_rebinding_non_global_ip"
            # Standard fail-closed baseline (HTTPS + global IPs + no sensitive TLDs).
            ok, reason = ai_guard.validate_egress_url(
                cand.effective_https_url,
                allow_http=False,
                resolved_ips=tuple(ip.compressed for ip in resolved_tuple),
            )
            if not ok:
                return False, reason

        # 1. Evaluate block rules first.
        for rule in all_block_rules:
            if rule.enabled and _rule_matches(rule, cand, resolved_tuple):
                return False, f"blocked_by_rule:{rule.kind}"

        # 2. Evaluate allow rules (if any enabled allow rules exist).
        enabled_allows = tuple(r for r in all_allow_rules if r.enabled)
        if enabled_allows:
            if any(_rule_matches(rule, cand, resolved_tuple) for rule in enabled_allows):
                return True, "allowed_by_rule"
            return False, "not_in_allowlist"

        return True, "ok"


def _valid_snapshot(item: Any) -> bool:
    if type(item) is not ListenerSnapshot:
        return False
    if item.protocol not in {"TCP", "UDP"}:
        return False
    if item.family not in {"IPv4", "IPv6"}:
        return False
    if type(item.interface) is not str or not item.interface or item.interface != item.interface.strip():
        return False
    if type(item.port) is not int or isinstance(item.port, bool) or not (1 <= item.port <= 65535):
        return False
    if type(item.process) is not str:
        return False
    return True


def _normalize_iface(raw_host: str, family: str) -> str:
    host = raw_host.strip("[]")
    if "%" in host:
        host = host.split("%", 1)[0]
    if host == "*" or not host:
        return "0.0.0.0" if family == "IPv4" else "::"
    ip_obj = _parse_ip_safe(host)
    if ip_obj is not None:
        return ip_obj.compressed
    return host


def _parse_lsof_f_output(stdout: str) -> tuple[ListenerSnapshot, ...]:
    results: set[ListenerSnapshot] = set()
    cur_cmd = ""
    cur_family = ""
    cur_proto = ""

    def _flush_fd(name_val: str) -> None:
        if not name_val or cur_proto not in {"TCP", "UDP"} or cur_family not in {"IPv4", "IPv6"}:
            return
        if cur_proto == "UDP" and "->" in name_val:
            return
        local = name_val.split("->", 1)[0]
        if ":" not in local:
            return
        host_part, _, port_str = local.rpartition(":")
        if not port_str.isdigit():
            return
        port = int(port_str)
        if not (1 <= port <= 65535):
            return
        iface = _normalize_iface(host_part, cur_family)
        results.add(
            ListenerSnapshot(
                protocol=cur_proto,
                family=cur_family,
                interface=iface,
                port=port,
                process=cur_cmd,
            )
        )

    for line in stdout.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            cur_cmd = ""
            cur_family = ""
            cur_proto = ""
        elif tag == "c":
            cur_cmd = val.strip()
        elif tag == "f":
            cur_family = ""
            cur_proto = ""
        elif tag == "t":
            if val in {"IPv4", "IPv6"}:
                cur_family = val
        elif tag == "P":
            up = val.upper()
            if up in {"TCP", "UDP"}:
                cur_proto = up
        elif tag == "n":
            _flush_fd(val.strip())

    return tuple(sorted(results, key=lambda s: (s.protocol, s.family, s.interface, s.port, s.process)))


def _parse_netstat_output(stdout: str) -> tuple[ListenerSnapshot, ...]:
    results: set[ListenerSnapshot] = set()
    for raw_line in stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 4:
            continue
        proto_token = parts[0].lower()
        if not (proto_token.startswith("tcp") or proto_token.startswith("udp")):
            continue
        proto = "TCP" if proto_token.startswith("tcp") else "UDP"
        if proto == "TCP" and "LISTEN" not in parts:
            continue
        if proto == "UDP" and len(parts) >= 5:
            foreign = parts[4]
            if foreign not in {"*.*", "*:*", "0.0.0.0:*", ":::*", "[::]:*", "*"}:
                continue
        local = parts[3]
        if local in {"*.*", "*:*"}:
            continue

        family = "IPv6" if "6" in proto_token else "IPv4"
        host_part = ""
        port_str = ""
        if ":" in local and local.rpartition(":")[2].isdigit():
            host_part, _, port_str = local.rpartition(":")
            if ":" in host_part or host_part.startswith("["):
                family = "IPv6"
        elif "." in local and local.rpartition(".")[2].isdigit():
            # BSD/macOS netstat format: 127.0.0.1.8787, ::1.9000, or *.5353
            host_part, _, port_str = local.rpartition(".")
            if ":" in host_part:
                family = "IPv6"
        else:
            continue

        if not port_str.isdigit():
            continue
        port = int(port_str)
        if not (1 <= port <= 65535):
            continue
        iface = _normalize_iface(host_part, family)
        results.add(ListenerSnapshot(protocol=proto, family=family, interface=iface, port=port, process=""))

    return tuple(sorted(results, key=lambda s: (s.protocol, s.family, s.interface, s.port, s.process)))


class HostNetworkWatch:
    """Passive host socket & registered-service posture observer."""

    @staticmethod
    def collect_local_listeners(
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        collector: Callable[[], Iterable[ListenerSnapshot]] | None = None,
    ) -> tuple[ListenerSnapshot, ...]:
        if not _is_finite_real(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("invalid_timeout")
        bounded_timeout = min(float(timeout_seconds), _MAX_TIMEOUT_SECONDS)

        if collector is not None:
            raw_items = collector()
            if raw_items is None:
                raise RuntimeError("listener_collector_returned_none")
            validated: list[ListenerSnapshot] = []
            for item in raw_items:
                if not _valid_snapshot(item):
                    raise ValueError("invalid_listener_snapshot")
                validated.append(item)
            return tuple(
                sorted(set(validated), key=lambda s: (s.protocol, s.family, s.interface, s.port, s.process))
            )

        try:
            proc = subprocess.run(
                ["lsof", "-nP", "-F", "cftPn", "-iTCP", "-sTCP:LISTEN", "-iUDP"],
                capture_output=True,
                text=True,
                timeout=bounded_timeout,
                check=False,
            )
            if proc.returncode == 0 or (proc.returncode == 1 and not proc.stderr.strip()):
                return _parse_lsof_f_output(proc.stdout)
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("listener_collection_timeout") from exc
        except OSError as exc:
            raise RuntimeError(f"listener_collection_error:{type(exc).__name__}") from exc

        try:
            proc = subprocess.run(
                ["netstat", "-an"],
                capture_output=True,
                text=True,
                timeout=bounded_timeout,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError("netstat_failed")
            return _parse_netstat_output(proc.stdout)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("listener_collection_timeout") from exc
        except OSError as exc:
            raise RuntimeError(f"listener_collection_error:{type(exc).__name__}") from exc

    @staticmethod
    def reconcile_listeners(
        baseline: dict[str, ports.Binding] | None,
        observed: tuple[ListenerSnapshot, ...] | None,
    ) -> dict[str, str]:
        if type(baseline) is not dict or not isinstance(observed, (tuple, list)):
            return {"*": "FEED_GAP"}
        for alias, binding in baseline.items():
            if type(alias) is not str or not alias or not ports.valid(binding):
                return {"*": "FEED_GAP"}
        for snap in observed:
            if not _valid_snapshot(snap):
                return {"*": "FEED_GAP"}

        issues: dict[str, str] = {}
        by_key: dict[tuple[str, str, int], list[ListenerSnapshot]] = {}
        for snap in observed:
            by_key.setdefault((snap.protocol, snap.family, snap.port), []).append(snap)

        expected_keys: set[tuple[str, str, int]] = set()
        for alias in sorted(baseline):
            binding = baseline[alias]
            key = (binding.protocol, binding.family, binding.port)
            expected_keys.add(key)
            matches = by_key.get(key, [])
            if not matches:
                issues[alias] = "MISSING_LISTENER"
                continue

            exact_hit = any(m.interface == binding.interface for m in matches)
            wildcard_hit = any(
                m.interface in _WILDCARD_IFACES and binding.interface not in _WILDCARD_IFACES
                for m in matches
            )
            if not exact_hit:
                issues[alias] = "PUBLIC_WILDCARD_BIND" if wildcard_hit else "INTERFACE_DRIFT"
            else:
                for m in matches:
                    if m.interface != binding.interface:
                        extra_key = f"{m.protocol}:{m.family}:{m.interface}:{m.port}"
                        issues[extra_key] = (
                            "PUBLIC_WILDCARD_BIND"
                            if (m.interface in _WILDCARD_IFACES and binding.interface not in _WILDCARD_IFACES)
                            else "UNAPPROVED_LISTENER"
                        )

        for snap in observed:
            key = (snap.protocol, snap.family, snap.port)
            if key not in expected_keys:
                extra_key = f"{snap.protocol}:{snap.family}:{snap.interface}:{snap.port}"
                issues[extra_key] = "UNAPPROVED_LISTENER"

        for llm_key, llm_reason in HostNetworkWatch.detect_exposed_local_llm_ports(observed, baseline).items():
            issues[llm_key] = llm_reason

        return issues

    @staticmethod
    def detect_exposed_local_llm_ports(
        observed: tuple[ListenerSnapshot, ...],
        baseline: dict[str, ports.Binding] | None = None,
    ) -> dict[str, str]:
        """Flag local LLM inference daemons (Ollama/vLLM/LM Studio) bound to public wildcard interfaces."""
        llm_ports = {11434: "ollama", 8000: "vllm", 1234: "lmstudio", 8080: "llama_cpp"}
        allowed_wildcards = {
            (b.protocol, b.family, b.port)
            for b in (baseline or {}).values()
            if b.interface in _WILDCARD_IFACES
        }
        exposed: dict[str, str] = {}
        for snap in observed:
            svc = llm_ports.get(snap.port)
            if svc is None:
                continue
            if snap.interface in _WILDCARD_IFACES and (snap.protocol, snap.family, snap.port) not in allowed_wildcards:
                key = f"{snap.protocol}:{snap.family}:{snap.interface}:{snap.port}"
                exposed[key] = f"EXPOSED_LOCAL_LLM_PORT:{svc}:{snap.port}"
        return exposed

    @staticmethod
    def probe_registered_service(
        url: str,
        *,
        gate: AssetGate,
        transport: httpx.BaseTransport | None = None,
        block_rules: tuple[AssetRule, ...] = (),
        allow_rules: tuple[AssetRule, ...] = (),
        resolved_ips: tuple[str, ...] = (),
        allow_local_loopback: bool = False,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_bytes: int = _MAX_PROBE_BODY_BYTES,
    ) -> ServicePosture:
        if type(gate) is not AssetGate:
            return ServicePosture(
                url=url if type(url) is str else "",
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error="invalid_asset_gate",
                feed_gap=True,
            )
        if not _is_finite_real(timeout_seconds) or timeout_seconds <= 0:
            return ServicePosture(
                url=url if type(url) is str else "",
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error="invalid_timeout",
                feed_gap=True,
            )
        if type(max_bytes) is not int or isinstance(max_bytes, bool) or max_bytes <= 0:
            return ServicePosture(
                url=url if type(url) is str else "",
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error="invalid_max_bytes",
                feed_gap=True,
            )

        if type(url) is not str or "://" not in url:
            return ServicePosture(
                url=url if type(url) is str else "",
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error="gate_denied:invalid_url",
                feed_gap=False,
            )
        allowed, reason = gate.evaluate(
            url,
            block_rules=block_rules,
            allow_rules=allow_rules,
            resolved_ips=resolved_ips,
            allow_local_loopback=allow_local_loopback,
        )
        if not allowed:
            return ServicePosture(
                url=url if type(url) is str else "",
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error=f"gate_denied:{reason}",
                feed_gap=False,
            )

        bounded_timeout = min(float(timeout_seconds), _MAX_TIMEOUT_SECONDS)
        bounded_bytes = min(max_bytes, _MAX_PROBE_BODY_BYTES)
        parsed = urlparse(url)
        pinned_ips: tuple[str, ...] = resolved_ips

        if transport is None and not pinned_ips:
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            try:
                addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                return ServicePosture(
                    url=url,
                    reachable=False,
                    status_code=None,
                    security_headers_missing=(),
                    error="dns_resolution_failed",
                    feed_gap=True,
                )
            dns_ips_list: list[str] = []
            seen_dns: set[str] = set()
            for info in addr_infos:
                sockaddr = info[4]
                if sockaddr and isinstance(sockaddr[0], str):
                    ip_str = sockaddr[0].split("%", 1)[0]
                    if ip_str and ip_str not in seen_dns:
                        seen_dns.add(ip_str)
                        dns_ips_list.append(ip_str)
            if not dns_ips_list:
                return ServicePosture(
                    url=url,
                    reachable=False,
                    status_code=None,
                    security_headers_missing=(),
                    error="dns_resolution_failed",
                    feed_gap=True,
                )
            pinned_ips = tuple(dns_ips_list)
            allowed_dns, dns_reason = gate.evaluate(
                url,
                block_rules=block_rules,
                allow_rules=allow_rules,
                resolved_ips=pinned_ips,
                allow_local_loopback=allow_local_loopback,
            )
            if not allowed_dns:
                return ServicePosture(
                    url=url,
                    reachable=False,
                    status_code=None,
                    security_headers_missing=(),
                    error=f"gate_denied:{dns_reason}",
                    feed_gap=False,
                )

        target_url = url
        stream_kwargs: dict[str, Any] = {}
        if transport is None and pinned_ips:
            orig_host = (parsed.hostname or "").lower().rstrip(".")
            if _parse_ip_safe(orig_host) is None:
                pinned_ip_obj = _parse_ip_safe(pinned_ips[0])
                if pinned_ip_obj is None:
                    return ServicePosture(
                        url=url,
                        reachable=False,
                        status_code=None,
                        security_headers_missing=(),
                        error="invalid_resolved_ip",
                        feed_gap=True,
                    )
                target_url = str(httpx.URL(url).copy_with(host=pinned_ip_obj.compressed))
                stream_kwargs["headers"] = {"Host": parsed.netloc}
                if parsed.scheme.lower() == "https":
                    stream_kwargs["extensions"] = {"sni_hostname": orig_host}

        expected_headers = (
            _HTTPS_SECURITY_HEADERS if parsed.scheme.lower() == "https" else _HTTP_LOCAL_SECURITY_HEADERS
        )

        try:
            with httpx.Client(
                verify=True,
                follow_redirects=False,
                trust_env=False,
                timeout=bounded_timeout,
                transport=transport,
            ) as client:
                with client.stream("GET", target_url, **stream_kwargs) as resp:
                    try:
                        _read_bounded_response_body(
                            resp,
                            max_bytes=bounded_bytes,
                            max_decompression_ratio=_SAFE_HTTP_DEFAULT_MAX_RATIO,
                        )
                    except ResponseTooLargeError as exc:
                        err_code = "invalid_content_length" if "invalid_content_length" in str(exc) else "response_exceeds_max_bytes"
                        return ServicePosture(
                            url=url,
                            reachable=False,
                            status_code=resp.status_code,
                            security_headers_missing=(),
                            error=err_code,
                            feed_gap=True,
                        )
                    except DecompressionBombError:
                        return ServicePosture(
                            url=url,
                            reachable=False,
                            status_code=resp.status_code,
                            security_headers_missing=(),
                            error="response_exceeds_max_bytes",
                            feed_gap=True,
                        )

                    lower_headers = {k.lower(): v for k, v in resp.headers.items()}
                    missing = tuple(h for h in expected_headers if h not in lower_headers)
                    return ServicePosture(
                        url=url,
                        reachable=True,
                        status_code=resp.status_code,
                        security_headers_missing=missing,
                        error="",
                        feed_gap=False,
                    )
        except httpx.TimeoutException:
            return ServicePosture(
                url=url,
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error="probe_timeout",
                feed_gap=True,
            )
        except (httpx.HTTPError, OSError) as exc:
            return ServicePosture(
                url=url,
                reachable=False,
                status_code=None,
                security_headers_missing=(),
                error=f"probe_error:{type(exc).__name__}",
                feed_gap=True,
            )


def _is_masked_sentinel(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(_MASK_PREFIX)


def _mask_secret_str(value: str) -> str:
    if value.startswith(_MASK_PREFIX):
        return value
    if len(value) >= 10:
        return f"{_MASK_PREFIX}:\u2026{value[-6:]}"
    return _MASK_PREFIX


def _mask_container(value: Any) -> Any:
    if isinstance(value, str):
        return _mask_secret_str(value)
    if isinstance(value, dict):
        return {k: _mask_container(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_container(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_mask_container(item) for item in value)
    return deepcopy(value)


def _contains_nested_masked(value: Any) -> bool:
    if _is_masked_sentinel(value):
        return True
    if isinstance(value, dict):
        return any(_contains_nested_masked(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_nested_masked(item) for item in value)
    return False


def _is_destination_key(key: str) -> bool:
    low = key.lower()
    if low == "webhook_url":
        return False
    return low in _DESTINATION_KEYS or low.endswith(("_url", "_host", "_endpoint", "_proxy"))


def _is_secret_key(key: str) -> bool:
    low = key.lower()
    return low in _ALL_SECRET_KEYS or low.endswith("_secret") or low.endswith("_token") or low.endswith("_api_key")


def _secret_is_present_and_nonempty(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return val != ""
    if isinstance(val, (dict, list, tuple)):
        return len(val) > 0
    return True


def _dict_lower_map(mapping: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    lower_map: dict[str, tuple[str, Any]] = {}
    for key, val in mapping.items():
        if type(key) is not str:
            raise ValueError("invalid_channel_key")
        low = key.lower()
        if low in lower_map:
            raise ValueError("ambiguous_case_colliding_keys")
        lower_map[low] = (key, val)
    return lower_map


def _has_any_other_secret(node: Any, *, exclude_top_webhook_url: bool = False, depth: int = 0) -> bool:
    if isinstance(node, dict):
        for key, val in node.items():
            if type(key) is not str:
                continue
            low = key.lower()
            if exclude_top_webhook_url and depth == 0 and low == "webhook_url":
                continue
            if _is_secret_key(key) and _secret_is_present_and_nonempty(val):
                return True
            if _has_any_other_secret(val, exclude_top_webhook_url=False, depth=depth + 1):
                return True
    elif isinstance(node, (list, tuple)):
        return any(_has_any_other_secret(item, exclude_top_webhook_url=False, depth=depth + 1) for item in node)
    return False


def _has_destination_change(stored_node: Any, incoming_node: Any, *, root_stored: dict[str, Any], depth: int = 0) -> bool:
    if isinstance(incoming_node, dict):
        in_map = _dict_lower_map(incoming_node)
        st_map = _dict_lower_map(stored_node) if isinstance(stored_node, dict) else {}
        for low, (orig_k, in_val) in in_map.items():
            st_pair = st_map.get(low)
            st_val = st_pair[1] if st_pair is not None else None
            if _is_destination_key(orig_k):
                if st_pair is None or in_val != st_val:
                    return True
            elif low == "webhook_url" and not _is_masked_sentinel(in_val) and in_val != st_val:
                if _has_any_other_secret(root_stored, exclude_top_webhook_url=(depth == 0)):
                    return True
            elif isinstance(in_val, (dict, list, tuple)):
                if _has_destination_change(st_val, in_val, root_stored=root_stored, depth=depth + 1):
                    return True
        return False
    if isinstance(incoming_node, (list, tuple)):
        st_seq = stored_node if isinstance(stored_node, (list, tuple)) else ()
        for idx, item in enumerate(incoming_node):
            st_item = st_seq[idx] if idx < len(st_seq) else None
            if _has_destination_change(st_item, item, root_stored=root_stored, depth=depth + 1):
                return True
        return False
    return False


def _require_credentials_for_dest_change(stored_node: Any, incoming_node: Any) -> None:
    if isinstance(stored_node, dict):
        st_map = _dict_lower_map(stored_node)
        in_map = _dict_lower_map(incoming_node) if isinstance(incoming_node, dict) else {}
        for low, (sk, sval) in st_map.items():
            in_pair = in_map.get(low)
            if _is_secret_key(sk) and _secret_is_present_and_nonempty(sval):
                if in_pair is None or in_pair[1] is None:
                    raise PermissionError("destination_change_requires_credentials")
                if _contains_nested_masked(in_pair[1]):
                    raise PermissionError("destination_change_requires_credentials")
            elif isinstance(sval, (dict, list, tuple)):
                if in_pair is None:
                    if _has_any_other_secret(sval):
                        raise PermissionError("destination_change_requires_credentials")
                else:
                    _require_credentials_for_dest_change(sval, in_pair[1])
    elif isinstance(stored_node, (list, tuple)):
        in_seq = incoming_node if isinstance(incoming_node, (list, tuple)) else ()
        for idx, st_item in enumerate(stored_node):
            if idx < len(in_seq):
                _require_credentials_for_dest_change(st_item, in_seq[idx])
            elif _has_any_other_secret(st_item):
                raise PermissionError("destination_change_requires_credentials")


def _reject_masked_secrets_in_incoming(node: Any) -> None:
    if isinstance(node, dict):
        for key, val in node.items():
            if _is_secret_key(key) and _contains_nested_masked(val):
                raise PermissionError("destination_change_requires_credentials")
            if isinstance(val, (dict, list, tuple)):
                _reject_masked_secrets_in_incoming(val)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _reject_masked_secrets_in_incoming(item)


class ChannelConfigGuard:
    """Credential-masking & destination-change exfiltration guard for alert channels."""

    @staticmethod
    def mask_channel_config(kind: str, cfg: dict[str, Any]) -> dict[str, Any]:
        if type(kind) is not str or not kind.strip():
            raise ValueError("invalid_channel_kind")
        if type(cfg) is not dict:
            raise ValueError("invalid_channel_config")

        masked: dict[str, Any] = {}
        for key, val in cfg.items():
            if type(key) is not str:
                raise ValueError("invalid_channel_key")
            if _is_secret_key(key):
                if isinstance(val, str) and not val:
                    masked[key] = ""
                else:
                    masked[key] = _mask_container(val)
            elif isinstance(val, dict):
                masked[key] = ChannelConfigGuard.mask_channel_config(kind, val)
            elif isinstance(val, list):
                masked[key] = [
                    ChannelConfigGuard.mask_channel_config(kind, item)
                    if isinstance(item, dict)
                    else deepcopy(item)
                    for item in val
                ]
            elif isinstance(val, tuple):
                masked[key] = tuple(
                    ChannelConfigGuard.mask_channel_config(kind, item)
                    if isinstance(item, dict)
                    else deepcopy(item)
                    for item in val
                )
            else:
                masked[key] = deepcopy(val)
        return masked

    @staticmethod
    def prepare_channel_update(
        kind: str,
        stored: dict[str, Any],
        incoming: dict[str, Any],
    ) -> dict[str, Any]:
        if type(kind) is not str or not kind.strip():
            raise ValueError("invalid_channel_kind")
        if type(stored) is not dict or type(incoming) is not dict:
            raise ValueError("invalid_channel_config")

        for key in incoming:
            if type(key) is not str:
                raise ValueError("invalid_channel_key")

        st_map = _dict_lower_map(stored)
        in_map = _dict_lower_map(incoming)

        dest_changed = _has_destination_change(stored, incoming, root_stored=stored)

        if dest_changed:
            _require_credentials_for_dest_change(stored, incoming)
            _reject_masked_secrets_in_incoming(incoming)

        # Reject masked sentinels nested inside dicts/lists/tuples (e.g., headers) or non-secret fields.
        for key, val in incoming.items():
            if isinstance(val, (dict, list, tuple)) and _contains_nested_masked(val):
                raise ValueError("masked_sentinel_nested_not_allowed")
            if not _is_secret_key(key) and _is_masked_sentinel(val):
                raise ValueError("masked_sentinel_in_non_secret_field")

        updated: dict[str, Any] = {}
        for low, (key, val) in st_map.items():
            if low not in in_map:
                updated[key] = deepcopy(val)

        for low, (key, val) in in_map.items():
            if _is_secret_key(key) and _is_masked_sentinel(val):
                if low not in st_map:
                    raise ValueError("unknown_masked_secret")
                updated[st_map[low][0]] = deepcopy(st_map[low][1])
            else:
                updated[key] = deepcopy(val)

        return updated


def _validate_zip_member_name(info: zipfile.ZipInfo) -> tuple[bool, str, str]:
    name = info.filename
    if not name or "\x00" in name:
        return False, "invalid_entry_name", ""
    if "\\" in name or name.startswith("/"):
        return False, "path_traversal_blocked", ""
    # Reject Windows drive prefix like C:foo
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        return False, "path_traversal_blocked", ""
    # Reject control characters
    if any(ord(ch) < 32 for ch in name):
        return False, "invalid_entry_name", ""
    # Reject non-UTF8 encoded entries with non-ASCII chars (ambiguous decoding)
    if not (info.flag_bits & 0x800) and any(ord(ch) >= 128 for ch in name):
        return False, "non_utf8_entry_name", ""

    stripped = name.rstrip("/")
    if not stripped:
        return False, "path_traversal_blocked", ""
    parts = stripped.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return False, "path_traversal_blocked", ""
    return True, "ok", stripped


class SafeArchiveInspector:
    """Fail-closed zip archive inspector blocking zip-slip, symlinks, encryption & bombs."""

    @staticmethod
    def inspect_zip_bytes(
        raw: bytes,
        *,
        max_entries: int = 500,
        max_uncompressed_bytes: int = 32 * 1024 * 1024,
        max_ratio: float = 50.0,
    ) -> tuple[bool, str, tuple[str, ...]]:
        if type(raw) is not bytes or not raw:
            return False, "invalid_archive_bytes", ()
        if (
            type(max_entries) is not int
            or isinstance(max_entries, bool)
            or max_entries <= 0
            or type(max_uncompressed_bytes) is not int
            or isinstance(max_uncompressed_bytes, bool)
            or max_uncompressed_bytes <= 0
            or not _is_finite_real(max_ratio)
            or max_ratio <= 0
        ):
            return False, "invalid_limits", ()

        try:
            with zipfile.ZipFile(io.BytesIO(raw), mode="r") as zf:
                infos = zf.infolist()
                if len(infos) > max_entries:
                    return False, "too_many_entries", ()

                seen_names: set[str] = set()
                validated_names: list[str] = []
                total_declared = 0
                total_actual = 0
                total_compressed = 0

                for info in infos:
                    if info.flag_bits & 0x1:
                        return False, "encrypted_entry_blocked", ()

                    if info.compress_type not in _ALLOWED_ZIP_METHODS:
                        return False, "unsupported_compression_method", ()

                    unix_type = stat.S_IFMT(info.external_attr >> 16)
                    if unix_type == _SYMLINK_MODE:
                        return False, "symlink_entry_blocked", ()
                    if unix_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                        return False, "special_file_entry_blocked", ()

                    ok_name, name_reason, norm_name = _validate_zip_member_name(info)
                    if not ok_name:
                        return False, name_reason, ()
                    norm_key = norm_name.casefold()
                    if norm_key in seen_names:
                        return False, "duplicate_entry_blocked", ()
                    seen_names.add(norm_key)

                    if info.file_size < 0 or info.compress_size < 0:
                        return False, "invalid_entry_size", ()

                    total_declared += info.file_size
                    if info.file_size > max_uncompressed_bytes or total_declared > max_uncompressed_bytes:
                        return False, "decompression_bomb_size", ()

                    if info.file_size > 0:
                        if info.compress_size == 0:
                            return False, "decompression_bomb_ratio", ()
                        if (info.file_size / info.compress_size) > max_ratio:
                            return False, "decompression_bomb_ratio", ()

                    # Stream-verify actual decompressed bytes to catch header spoofing.
                    entry_actual = 0
                    with zf.open(info, "r") as member:
                        while True:
                            chunk = member.read(65536)
                            if not chunk:
                                break
                            entry_actual += len(chunk)
                            if entry_actual > max_uncompressed_bytes or (total_actual + entry_actual) > max_uncompressed_bytes:
                                return False, "decompression_bomb_size", ()
                            if entry_actual > info.file_size:
                                return False, "corrupt_entry_size", ()
                            if info.compress_size > 0 and (entry_actual / info.compress_size) > max_ratio:
                                return False, "decompression_bomb_ratio", ()

                    if entry_actual != info.file_size:
                        return False, "corrupt_entry_size", ()
                    if entry_actual > 0 and info.compress_size == 0:
                        return False, "decompression_bomb_ratio", ()

                    total_actual += entry_actual
                    total_compressed += info.compress_size
                    if total_actual > 0:
                        if (
                            total_compressed == 0
                            or (total_actual / total_compressed) > max_ratio
                            or (total_actual / len(raw)) > max_ratio
                        ):
                            return False, "decompression_bomb_ratio", ()

                    validated_names.append(info.filename)

                return True, "ok", tuple(validated_names)
        except (zipfile.BadZipFile, zlib.error, EOFError, struct.error, RuntimeError, NotImplementedError):
            return False, "invalid_zip_archive", ()


def _normalize_pinned_hosts(pinned_hosts: Iterable[str]) -> frozenset[str]:
    cleaned: set[str] = set()
    for raw in pinned_hosts:
        if type(raw) is not str:
            raise ValueError("pinned_hosts entries must be str")
        host = raw.strip().lower().rstrip(".")
        if not host or _has_control_or_space(host) or not _validate_hostname(host):
            raise ValueError(f"invalid_pinned_host:{raw!r}")
        cleaned.add(host)
    return frozenset(cleaned)


def _is_loopback_host_or_ip(host: str, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    if ip_obj is not None:
        return ip_obj.is_loopback and not _is_imds_or_cgnat(ip_obj)
    return host == "localhost"


def _validate_target_and_ips(
    target: str,
    *,
    gate: AssetGate,
    block_rules: tuple[AssetRule, ...] = (),
    allow_rules: tuple[AssetRule, ...] = (),
    resolved_ips: tuple[str, ...] = (),
    allow_local_loopback: bool = False,
    pinned_hosts: frozenset[str] = frozenset(),
) -> tuple[bool, str]:
    """Validate URL/host + resolved IPs against AssetGate and optional immutable pinned hosts."""
    cand, parse_reason = _parse_candidate(target)
    if cand is None:
        return False, parse_reason

    if cand.host in _IMDS_HOSTS or (cand.ip is not None and _is_imds_or_cgnat(cand.ip)):
        return False, "imds_or_cgnat_blocked"

    resolved_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for raw_ip in resolved_ips:
        if type(raw_ip) is not str:
            return False, "invalid_resolved_ip"
        ip_obj = _parse_ip_safe(raw_ip)
        if ip_obj is None:
            return False, "invalid_resolved_ip"
        if _is_imds_or_cgnat(ip_obj):
            return False, "dns_rebinding_imds_or_cgnat"
        resolved_objs.append(ip_obj)

    if pinned_hosts:
        if cand.ip is not None or cand.host not in pinned_hosts:
            return False, "host_not_in_pinned_set"
        if cand.is_url and cand.scheme != "https":
            return False, "pinned_endpoint_requires_https"
        for ip_obj in resolved_objs:
            if not ip_obj.is_global or ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_private:
                return False, "dns_rebinding_non_global_ip"
        all_block_rules = gate.default_block_rules + tuple(block_rules)
        for rule in all_block_rules:
            ok_rule, r_reason = _validate_rule(rule, expected_action="block")
            if not ok_rule:
                return False, f"invalid_rule:{r_reason}"
            if rule.enabled and _rule_matches(rule, cand, tuple(resolved_objs)):
                return False, f"blocked_by_rule:{rule.kind}"
        if cand.host in _AUTHORITATIVE_PINNED_HOSTS:
            # Authoritative finite registry entry (e.g., www.cisa.gov) verified HTTPS + global IPs.
            return True, "pinned_authoritative_ok"

    return gate.evaluate(
        target,
        block_rules=block_rules,
        allow_rules=allow_rules,
        resolved_ips=tuple(ip.compressed for ip in resolved_objs),
        allow_local_loopback=allow_local_loopback,
    )


class AssetGatedNetworkBackend(httpcore.SyncBackend):
    """DNS-pinned SSRF-safe httpcore SyncBackend validating every resolved IP before connect()."""

    def __init__(
        self,
        *,
        gate: AssetGate | None = None,
        block_rules: tuple[AssetRule, ...] = (),
        allow_rules: tuple[AssetRule, ...] = (),
        allow_local_loopback: bool = False,
        pinned_hosts: frozenset[str] = frozenset(),
        resolver: Callable[[str, int], list[Any]] | None = None,
        connector: Callable[
            [tuple[str, int], float | None, tuple[str, int] | None], socket.socket
        ]
        | None = None,
    ) -> None:
        super().__init__()
        self.gate = gate if gate is not None else AssetGate()
        self.block_rules = tuple(block_rules)
        self.allow_rules = tuple(allow_rules)
        self.allow_local_loopback = bool(allow_local_loopback)
        self.pinned_hosts = _normalize_pinned_hosts(pinned_hosts)
        self._resolver = resolver
        self._connector = connector

    def _resolve_ips(self, clean_host: str, port: int) -> tuple[str, ...]:
        literal_ip = _parse_ip_safe(clean_host)
        if literal_ip is not None:
            return (literal_ip.compressed,)
        try:
            if self._resolver is not None:
                infos = self._resolver(clean_host, port)
            else:
                infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise NetworkBlockedError(f"dns_resolution_failed:{type(exc).__name__}") from exc

        ips: list[str] = []
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4] if isinstance(info, (tuple, list)) and len(info) >= 5 else None
            if sockaddr and isinstance(sockaddr[0], str):
                ip_str = sockaddr[0].split("%", 1)[0]
                if ip_str and ip_str not in seen:
                    seen.add(ip_str)
                    ips.append(ip_str)
        if not ips:
            raise NetworkBlockedError("dns_resolution_empty")
        return tuple(ips)

    def resolve_and_validate(self, host: str, port: int) -> tuple[str, ...]:
        if type(host) is not str or not host or _has_control_or_space(host):
            raise NetworkBlockedError("invalid_host")
        if type(port) is not int or isinstance(port, bool) or not (1 <= port <= 65535):
            raise NetworkBlockedError("invalid_port")

        clean_host = host.strip("[]").lower().rstrip(".")
        if not clean_host:
            raise NetworkBlockedError("invalid_host")

        resolved_ips = self._resolve_ips(clean_host, port)
        ip_literal = _parse_ip_safe(clean_host)
        is_loopback = _is_loopback_host_or_ip(clean_host, ip_literal)
        scheme = "http" if (self.allow_local_loopback and is_loopback) else "https"
        host_fmt = (
            f"[{ip_literal.compressed}]"
            if isinstance(ip_literal, ipaddress.IPv6Address)
            else clean_host
        )
        candidate_url = f"{scheme}://{host_fmt}:{port}/"

        allowed, reason = _validate_target_and_ips(
            candidate_url,
            gate=self.gate,
            block_rules=self.block_rules,
            allow_rules=self.allow_rules,
            resolved_ips=resolved_ips,
            allow_local_loopback=self.allow_local_loopback,
            pinned_hosts=self.pinned_hosts,
        )
        if not allowed:
            raise NetworkBlockedError(reason)

        # Defense-in-depth: double-check every unwrapped resolved IP before socket connect().
        validated_ips: list[str] = []
        for raw_ip in resolved_ips:
            ip_obj = _parse_ip_safe(raw_ip)
            if ip_obj is None or _is_imds_or_cgnat(ip_obj):
                raise NetworkBlockedError("dns_rebinding_imds_or_cgnat")
            if self.allow_local_loopback and is_loopback:
                if not ip_obj.is_loopback:
                    raise NetworkBlockedError("dns_rebinding_non_loopback_ip")
            else:
                if not ip_obj.is_global or ip_obj.is_multicast or ip_obj.is_private or ip_obj.is_loopback:
                    raise NetworkBlockedError("dns_rebinding_non_global_ip")
            validated_ips.append(ip_obj.compressed)
        return tuple(validated_ips)

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        validated_ips = self.resolve_and_validate(host, port)
        last_err: Exception | None = None
        for ip_addr in validated_ips:
            try:
                if self._connector is not None:
                    src = None if local_address is None else (local_address, 0)
                    sock = self._connector((ip_addr, port), timeout, src)
                    if socket_options:
                        for opt in socket_options:
                            sock.setsockopt(*opt)
                    return httpcore._backends.sync.SyncStream(sock)  # type: ignore[attr-defined]
                return super().connect_tcp(
                    ip_addr,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_err = exc
                continue
        if last_err is not None:
            raise last_err
        raise NetworkBlockedError("no_connectable_ip")

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise NetworkBlockedError("unix_socket_blocked")


class _AssetGatedHTTPTransport(httpx.HTTPTransport):
    """httpx.HTTPTransport backed by httpcore.ConnectionPool + AssetGatedNetworkBackend."""

    def __init__(
        self,
        *,
        backend: AssetGatedNetworkBackend,
        verify: bool = True,
        http1: bool = True,
        http2: bool = False,
    ) -> None:
        super().__init__(verify=verify, trust_env=False, http1=http1, http2=http2)
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            http1=http1,
            http2=http2,
            network_backend=backend,
        )


def _read_bounded_response_body(
    resp: httpx.Response,
    *,
    max_bytes: int,
    max_decompression_ratio: float,
) -> bytes:
    """Read response body enforcing byte cap and streaming decompression-bomb abort."""
    encoding = (resp.headers.get("content-encoding") or "").strip().lower()
    if encoding in {"", "identity"}:
        is_compressed = False
    elif encoding in {"gzip", "x-gzip", "deflate"}:
        is_compressed = True
    else:
        raise DecompressionBombError(f"unsupported_content_encoding:{encoding}")

    cl_raw = resp.headers.get("content-length")
    declared_wire_len: int | None = None
    if cl_raw is not None:
        try:
            declared_wire_len = int(cl_raw)
        except ValueError as exc:
            raise ResponseTooLargeError("invalid_content_length") from exc
        if declared_wire_len < 0:
            raise ResponseTooLargeError("invalid_content_length")
        if not is_compressed and declared_wire_len > max_bytes:
            raise ResponseTooLargeError("content_length_exceeds_max_bytes")
        if is_compressed and declared_wire_len > max_bytes:
            raise ResponseTooLargeError("compressed_content_length_exceeds_max_bytes")

    # Eager MockTransport responses (Response(content=...)) or test stubs without iter_raw.
    if getattr(resp, "is_stream_consumed", False) or not hasattr(resp, "iter_raw"):
        if hasattr(resp, "content") and getattr(resp, "is_stream_consumed", False):
            data = resp.content
        else:
            chunks_b = bytearray()
            for chunk in resp.iter_bytes():
                chunks_b.extend(chunk)
                if len(chunks_b) > max_bytes:
                    if is_compressed:
                        raise DecompressionBombError("decompressed_exceeds_max_bytes")
                    raise ResponseTooLargeError("response_exceeds_max_bytes")
            data = bytes(chunks_b)
        if len(data) > max_bytes:
            if is_compressed:
                raise DecompressionBombError("decompressed_exceeds_max_bytes")
            raise ResponseTooLargeError("response_exceeds_max_bytes")
        if is_compressed and declared_wire_len is not None and len(data) >= _SAFE_HTTP_MIN_RATIO_BYTES:
            if (len(data) / max(declared_wire_len, 1)) > max_decompression_ratio:
                raise DecompressionBombError("decompression_ratio_exceeded")
        return data

    out = bytearray()
    wire_bytes = 0
    if not is_compressed:
        for chunk in resp.iter_raw(chunk_size=16384):
            wire_bytes += len(chunk)
            if wire_bytes > max_bytes:
                raise ResponseTooLargeError("response_exceeds_max_bytes")
            out.extend(chunk)
        return bytes(out)

    wbits = (16 + zlib.MAX_WBITS) if encoding in {"gzip", "x-gzip"} else zlib.MAX_WBITS
    decomp = zlib.decompressobj(wbits)
    raw_fallback_attempted = False
    try:
        for chunk in resp.iter_raw(chunk_size=16384):
            if not chunk:
                continue
            wire_bytes += len(chunk)
            if wire_bytes > max_bytes:
                raise ResponseTooLargeError("compressed_stream_exceeds_max_bytes")
            remaining = max_bytes - len(out)
            try:
                piece = decomp.decompress(chunk, remaining + 1)
            except zlib.error:
                if encoding == "deflate" and not raw_fallback_attempted and len(out) == 0:
                    raw_fallback_attempted = True
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    piece = decomp.decompress(chunk, remaining + 1)
                else:
                    raise
            out.extend(piece)
            if len(out) > max_bytes or decomp.unconsumed_tail:
                raise DecompressionBombError("decompressed_exceeds_max_bytes")
            if len(out) >= _SAFE_HTTP_MIN_RATIO_BYTES and (len(out) / max(wire_bytes, 1)) > max_decompression_ratio:
                raise DecompressionBombError("decompression_ratio_exceeded")
        tail = decomp.flush(max_bytes - len(out) + 1)
        out.extend(tail)
        if len(out) > max_bytes:
            raise DecompressionBombError("decompressed_exceeds_max_bytes")
        if len(out) >= _SAFE_HTTP_MIN_RATIO_BYTES and (len(out) / max(wire_bytes, 1)) > max_decompression_ratio:
            raise DecompressionBombError("decompression_ratio_exceeded")
    except zlib.error as exc:
        raise DecompressionBombError("corrupt_compressed_stream") from exc
    return bytes(out)


class SafeHttpClient:
    """SSRF-safe, DNS-pinned, bounded-size & bomb-protected HTTP client."""

    def __init__(
        self,
        *,
        gate: AssetGate | None = None,
        block_rules: tuple[AssetRule, ...] = (),
        allow_rules: tuple[AssetRule, ...] = (),
        allow_local_loopback: bool = False,
        pinned_hosts: Iterable[str] = (),
        max_bytes: int = _SAFE_HTTP_DEFAULT_MAX_BYTES,
        max_decompression_ratio: float = _SAFE_HTTP_DEFAULT_MAX_RATIO,
        max_redirects: int = 0,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> None:
        if type(max_bytes) is not int or isinstance(max_bytes, bool) or not (1 <= max_bytes <= _SAFE_HTTP_MAX_BYTES_CAP):
            raise ValueError("invalid max_bytes")
        if not _is_finite_real(max_decompression_ratio) or float(max_decompression_ratio) <= 0:
            raise ValueError("invalid max_decompression_ratio")
        if (
            type(max_redirects) is not int
            or isinstance(max_redirects, bool)
            or not (0 <= max_redirects <= _SAFE_HTTP_MAX_REDIRECTS_CAP)
        ):
            raise ValueError("invalid max_redirects (must be 0..2)")
        if not _is_finite_real(timeout_seconds) or not (0 < float(timeout_seconds) <= 120.0):
            raise ValueError("invalid timeout_seconds")
        if type(allow_local_loopback) is not bool:
            raise ValueError("invalid allow_local_loopback")

        self.gate = gate if gate is not None else AssetGate()
        self.block_rules = tuple(block_rules)
        self.allow_rules = tuple(allow_rules)
        self.allow_local_loopback = allow_local_loopback
        self.pinned_hosts = _normalize_pinned_hosts(pinned_hosts)
        self.max_bytes = max_bytes
        self.max_decompression_ratio = float(max_decompression_ratio)
        self.max_redirects = max_redirects
        self.timeout_seconds = float(timeout_seconds)
        self._resolver = resolver
        self._backend = AssetGatedNetworkBackend(
            gate=self.gate,
            block_rules=self.block_rules,
            allow_rules=self.allow_rules,
            allow_local_loopback=self.allow_local_loopback,
            pinned_hosts=self.pinned_hosts,
            resolver=self._resolver,
        )
        self._transport: httpx.BaseTransport = (
            transport if transport is not None else _AssetGatedHTTPTransport(backend=self._backend, verify=True)
        )
        self._client = httpx.Client(
            verify=True,
            follow_redirects=False,
            trust_env=False,
            timeout=self.timeout_seconds,
            transport=self._transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _validate_url(self, url: str) -> None:
        if type(url) is not str or "://" not in url:
            raise NetworkBlockedError("invalid_url")
        allowed, reason = _validate_target_and_ips(
            url,
            gate=self.gate,
            block_rules=self.block_rules,
            allow_rules=self.allow_rules,
            allow_local_loopback=self.allow_local_loopback,
            pinned_hosts=self.pinned_hosts,
        )
        if not allowed:
            raise NetworkBlockedError(reason)
        if self._resolver is not None:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            self._backend.resolve_and_validate(host, port)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        timeout_seconds: float | None = None,
    ) -> SafeHttpResponse:
        if type(method) is not str or method.upper() not in {"GET", "POST", "PUT", "DELETE", "HEAD"}:
            raise ValueError("unsupported_http_method")
        req_timeout = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        if not _is_finite_real(req_timeout) or not (0 < req_timeout <= 120.0):
            raise ValueError("invalid timeout_seconds")

        req_headers: dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                if type(k) is not str or type(v) is not str:
                    raise ValueError("invalid_header")
                if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
                    raise NetworkBlockedError("header_crlf_blocked")
                req_headers[k] = v
        if not any(k.lower() == "accept-encoding" for k in req_headers):
            req_headers["Accept-Encoding"] = "gzip, deflate"

        cur_url = url
        cur_method = method.upper()
        cur_headers = dict(req_headers)
        cur_json = json_body
        cur_content = content
        redirects = 0

        while True:
            self._validate_url(cur_url)
            with self._client.stream(
                cur_method,
                cur_url,
                headers=cur_headers,
                json=cur_json,
                content=cur_content,
                timeout=req_timeout,
            ) as resp:
                status = int(resp.status_code)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                location = resp_headers.get("location")
                if status in {301, 302, 303, 307, 308} and location and redirects < self.max_redirects:
                    next_url = urljoin(cur_url, location)
                    self._validate_url(next_url)
                    prev_p = urlparse(cur_url)
                    next_p = urlparse(next_url)
                    prev_origin = (
                        prev_p.scheme.lower(),
                        (prev_p.hostname or "").lower().rstrip("."),
                        prev_p.port or (443 if prev_p.scheme.lower() == "https" else 80),
                    )
                    next_origin = (
                        next_p.scheme.lower(),
                        (next_p.hostname or "").lower().rstrip("."),
                        next_p.port or (443 if next_p.scheme.lower() == "https" else 80),
                    )
                    if next_origin != prev_origin:
                        cur_headers = {
                            k: v
                            for k, v in cur_headers.items()
                            if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                        }
                    if status == 303 or (status in {301, 302} and cur_method == "POST"):
                        cur_method = "GET"
                        cur_json = None
                        cur_content = None
                    cur_url = next_url
                    redirects += 1
                    continue

                body = _read_bounded_response_body(
                    resp,
                    max_bytes=self.max_bytes,
                    max_decompression_ratio=self.max_decompression_ratio,
                )
                return SafeHttpResponse(
                    url=url,
                    status_code=status,
                    headers=resp_headers,
                    content=body,
                    final_url=cur_url,
                    redirect_count=redirects,
                )

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> SafeHttpResponse:
        return self.request("GET", url, headers=headers, timeout_seconds=timeout_seconds)

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        timeout_seconds: float | None = None,
    ) -> SafeHttpResponse:
        return self.request(
            "POST",
            url,
            headers=headers,
            json_body=json_body,
            content=content,
            timeout_seconds=timeout_seconds,
        )
