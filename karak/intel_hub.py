"""Clean-room Threat Intel Hub: STIX 2.1, MISP, YARA, Suricata, and bounded Sigma AST
parsers/validators with 2-person distinct human operator approval gate, immutable safe-list
enforcement, pre-packaged defensive bundles, and MITRE ATT&CK Navigator JSON layer export.

Zero external runtime dependencies beyond Karak's core stdlib + PyYAML.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import yaml

from karak import audit, evidence, ledger, network_guard, rag_guard
from karak.site import approvals

MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_SIGMA_BYTES = 512 * 1024
MAX_SIGMA_AST_DEPTH = 8
MAX_SIGMA_AST_NODES = 128
MAX_REGEX_LEN = 256
MAX_REGEX_UNBOUNDED_QUANTIFIERS = 3
MAX_REGEX_MATCH_TEXT_LEN = 4096
MAX_RULES_PER_BUNDLE = 5000

VALID_BUNDLE_FORMATS = frozenset({"stix21", "misp", "yara", "suricata", "sigma"})
_FORMAT_ALIASES: dict[str, str] = {"stix": "stix21"}
VALID_BUNDLE_STATUSES = frozenset({"STAGED", "APPROVED_1", "ACTIVE", "REJECTED", "REVOKED"})

_BLOCKED_APPROVER_ROLES = approvals.BLOCKED_ROLES | frozenset({"llm", "bot", "ai", "automation"})

# Immutable safe-list infrastructure IPs/CIDRs and domains that NO threat-intel bundle may target.
IMMUTABLE_SAFE_IPS: frozenset[str] = frozenset({
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "::",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
})

IMMUTABLE_SAFE_CIDRS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("1.1.1.1/32"),
    ipaddress.ip_network("1.0.0.1/32"),
    ipaddress.ip_network("8.8.8.8/32"),
    ipaddress.ip_network("8.8.4.4/32"),
    ipaddress.ip_network("9.9.9.9/32"),
    ipaddress.ip_network("149.112.112.112/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fd00:ec2::/32"),
    ipaddress.ip_network("2606:4700:4700::1111/128"),
    ipaddress.ip_network("2606:4700:4700::1001/128"),
    ipaddress.ip_network("2001:4860:4860::8888/128"),
    ipaddress.ip_network("2001:4860:4860::8844/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)

_LOCAL_NAT64_NET = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO_NET = ipaddress.ip_network("2001::/32")
_DOC_EXAMPLE_CIDRS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

IMMUTABLE_SAFE_DOMAINS: frozenset[str] = frozenset({
    "localhost",
    "localhost.localdomain",
    "local",
    "internal",
    "github.com",
    "api.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "rubygems.org",
    "cisa.gov",
    "www.cisa.gov",
    "osv.dev",
    "api.osv.dev",
    "crt.sh",
    "apple.com",
    "microsoft.com",
    "ubuntu.com",
    "debian.org",
    "redhat.com",
    "cloudflare.com",
    "googleapis.com",
    "metadata.google.internal",
    "metadata.goog",
})

_SAFE_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".cisa.gov",
    ".gov",
    ".mil",
)

INTEL_HUB_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS intel_hub_bundles(
 bundle_id TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 format_kind TEXT NOT NULL,
 content_sha256 TEXT NOT NULL,
 raw_content TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('STAGED','APPROVED_1','ACTIVE','REJECTED','REVOKED')),
 staged_by TEXT NOT NULL,
 staged_at INTEGER NOT NULL,
 approver_1 TEXT NOT NULL DEFAULT '',
 approved_1_at INTEGER NOT NULL DEFAULT 0,
 approver_2 TEXT NOT NULL DEFAULT '',
 approved_2_at INTEGER NOT NULL DEFAULT 0,
 attack_techniques_json TEXT NOT NULL DEFAULT '[]',
 navigator_layer_json TEXT NOT NULL DEFAULT '{}',
 check_state TEXT NOT NULL DEFAULT 'not_observed',
 updated_at INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_intel_hub_status
 ON intel_hub_bundles(status, updated_at)""",
)

_ATTACK_ID_RE = re.compile(r"\b(?:T[0-9]{4}(?:\.[0-9]{3})?|AML\.T[0-9]{4}(?:\.[0-9]{3})?)\b", re.IGNORECASE)
_SIGMA_TAG_ATTACK_RE = re.compile(r"^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$", re.IGNORECASE)
_SIGMA_TAG_ATLAS_RE = re.compile(r"^atlas\.(aml\.t[0-9]{4}(?:\.[0-9]{3})?)$", re.IGNORECASE)
_YARA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_STIX_IPV4_RE = re.compile(r"ipv[46]-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)
_STIX_DOMAIN_RE = re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE)
_STIX_URL_RE = re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE)
_STIX_HASH_RE = re.compile(r"file:hashes\.'[^']+'\s*=\s*'([0-9a-fA-F]{32,64})'", re.IGNORECASE)
_SURICATA_RULE_RE = re.compile(
    r"^\s*(alert|drop|reject|pass|rejectsrc|rejectdst|rejectboth)\s+"
    r"(tcp|udp|icmp|ip|http|dns|tls|ssh|smb|smtp|ftp)\s+"
    r"(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.+)\)\s*$",
    re.IGNORECASE,
)
_SURICATA_OPT_RE = re.compile(r'([A-Za-z0-9_.-]+)(?:\s*:\s*("([^"\\]|\\.)*"|[^;]*))?\s*;')
_YARA_RULE_HEADER_RE = re.compile(
    r"\b(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_\s]+))?\s*\{"
)
_SIGMA_UNSUPPORTED_COND_RE = re.compile(
    r"(?:\||\bcount\s*\(|\bnear\b|\bby\b|\bmin\s*\(|\bmax\s*\(|\bavg\s*\(|\bsum\s*\()",
    re.IGNORECASE,
)
_BACKREF_RE = re.compile(r"(?:\\[1-9]|\(\?P=)")
_LOOKAROUND_RE = re.compile(r"\(\?(?:<=|<!|=|!)")
_IPV4_LIT_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?\b")


@dataclass(frozen=True)
class ParsedIntelBundle:
    format_kind: str
    valid: bool
    check_state: evidence.CheckState
    rule_count: int
    extracted_ips: tuple[str, ...] = ()
    extracted_domains: tuple[str, ...] = ()
    extracted_hashes: tuple[str, ...] = ()
    attack_techniques: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    parsed_rules: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class SigmaEvalResult:
    matched: bool
    check_state: evidence.CheckState
    reason: str = "ok"


@dataclass(frozen=True)
class IntelHubBundle:
    bundle_id: str
    format_kind: str
    content_sha256: str
    status: str
    approver_1: str = ""
    approver_2: str = ""
    navigator_layer_json: str = "{}"
    name: str = ""
    staged_by: str = ""
    staged_at: int = 0
    approved_1_at: int = 0
    approved_2_at: int = 0
    attack_techniques: tuple[str, ...] = ()
    check_state: evidence.CheckState = evidence.CheckState.NOT_OBSERVED


def _init_intel_hub_tables(db: ledger.DB) -> None:
    for stmt in INTEL_HUB_SCHEMA:
        db.execute(stmt)


# ---------------------------------------------------------------------------
# 1. ReDoS Safety Guard & Safe-List Validation
# ---------------------------------------------------------------------------

def _has_nested_quantifier(pattern: str) -> bool:
    """Detect exponential-backtracking ReDoS constructs such as (a+)+, (a*)*, (a|aa)+, (.+){2,}."""
    quant_stack: list[bool] = [False]
    alt_stack: list[bool] = [False]
    in_char_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(":
            quant_stack.append(False)
            alt_stack.append(False)
            i += 1
            continue
        if ch == "|":
            alt_stack[-1] = True
            i += 1
            continue
        if ch == ")":
            had_inner_quant = quant_stack.pop() if len(quant_stack) > 1 else False
            had_alt = alt_stack.pop() if len(alt_stack) > 1 else False
            next_ch = pattern[i + 1] if i + 1 < n else ""
            is_quantified_group = next_ch in {"+", "*", "{"}
            if is_quantified_group and (had_inner_quant or had_alt):
                return True
            if is_quantified_group or had_inner_quant:
                quant_stack[-1] = True
            i += 1
            continue
        if ch in {"+", "*"}:
            # Consecutive quantifiers like ++ or *+ (unless lazy ?).
            if i + 1 < n and pattern[i + 1] in {"+", "*", "{"}:
                return True
            quant_stack[-1] = True
            i += 1
            continue
        if ch == "{":
            close_idx = pattern.find("}", i + 1)
            if close_idx != -1:
                spec = pattern[i + 1 : close_idx]
                if "," in spec or (spec.isdigit() and int(spec) > 1):
                    quant_stack[-1] = True
                i = close_idx + 1
                continue
        i += 1
    return False


_ASCII_CHARS: tuple[str, ...] = tuple(chr(i) for i in range(128))


def _atom_ascii_charset(atom_kind: str, atom_src: str) -> frozenset[str] | None:
    """Return ASCII characters matched by a single-character regex atom, or None for groups."""
    if atom_kind == "group":
        return None
    if atom_kind == "dot":
        return frozenset(ch for ch in _ASCII_CHARS if ch != "\n")
    try:
        rx = re.compile(f"^(?:{atom_src})$")
    except re.error:
        return None
    return frozenset(ch for ch in _ASCII_CHARS if rx.match(ch) is not None)


def _atoms_can_overlap(a: tuple[str, str], b: tuple[str, str]) -> bool:
    if a == b:
        return True
    if a[0] in {"group", "dot"} or b[0] in {"group", "dot"}:
        return True
    set_a = _atom_ascii_charset(a[0], a[1])
    set_b = _atom_ascii_charset(b[0], b[1])
    if set_a is None or set_b is None:
        return True
    return bool(set_a & set_b)


def _parse_quantifier_at(pattern: str, idx: int) -> tuple[bool, bool, int, int]:
    """Parse regex quantifier at idx -> (is_unbounded, is_repeating, min_rep, next_idx)."""
    n = len(pattern)
    if idx >= n:
        return False, False, 1, idx
    ch = pattern[idx]
    if ch == "+":
        nxt = idx + 1
        if nxt < n and pattern[nxt] == "?":
            nxt += 1
        return True, True, 1, nxt
    if ch == "*":
        nxt = idx + 1
        if nxt < n and pattern[nxt] == "?":
            nxt += 1
        return True, True, 0, nxt
    if ch == "?":
        nxt = idx + 1
        if nxt < n and pattern[nxt] == "?":
            nxt += 1
        return False, False, 0, nxt
    if ch == "{":
        close_idx = pattern.find("}", idx + 1)
        if close_idx != -1:
            spec = pattern[idx + 1 : close_idx]
            nxt = close_idx + 1
            if nxt < n and pattern[nxt] == "?":
                nxt += 1
            if "," in spec:
                lo_s, hi_s = spec.split(",", 1)
                lo = int(lo_s) if lo_s.isdigit() else 0
                if not hi_s.strip():
                    return True, True, lo, nxt
                if hi_s.isdigit():
                    hi = int(hi_s)
                    return False, (hi - lo >= 2), lo, nxt
            elif spec.isdigit():
                val = int(spec)
                return False, False, val, nxt
    return False, False, 1, idx


def _check_quantifier_bounds_and_adjacency(pattern: str) -> None:
    """Cap unbounded quantifiers (<=3) and reject adjacent/overlapping repeating atoms (e.g. a+a+)."""
    unbounded_count = 0
    # Stack of active trailing repeating atoms per group (allows crossing optional min_rep==0 atoms).
    prev_stack: list[list[tuple[str, str]]] = [[]]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        atom: tuple[str, str] | None = None
        if ch == "\\":
            if i + 1 >= n:
                break
            esc = pattern[i : i + 2]
            i += 2
            if esc in {r"\b", r"\B", r"\A", r"\Z"}:
                prev_stack[-1] = []
                continue
            atom = ("esc", esc)
        elif ch == "[":
            end = i + 1
            if end < n and pattern[end] == "^":
                end += 1
            if end < n and pattern[end] == "]":
                end += 1
            while end < n:
                if pattern[end] == "\\":
                    end += 2
                    continue
                if pattern[end] == "]":
                    end += 1
                    break
                end += 1
            atom = ("class", pattern[i:end])
            i = end
        elif ch == "(":
            prev_stack.append([])
            i += 1
            if i < n and pattern[i] == "?":
                # Skip non-capturing/flag prefix like (?: or (?i:
                colon = pattern.find(":", i + 1)
                if colon != -1 and colon - i <= 8:
                    i = colon + 1
            continue
        elif ch == "|":
            prev_stack[-1] = []
            i += 1
            continue
        elif ch == ")":
            if len(prev_stack) > 1:
                prev_stack.pop()
            i += 1
            atom = ("group", "()")
        elif ch in {"^", "$"}:
            prev_stack[-1] = []
            i += 1
            continue
        elif ch == ".":
            atom = ("dot", ".")
            i += 1
        else:
            atom = ("lit", re.escape(ch))
            i += 1

        is_unbounded, is_repeating, min_rep, next_i = _parse_quantifier_at(pattern, i)
        i = next_i
        if is_unbounded:
            unbounded_count += 1
            if unbounded_count > MAX_REGEX_UNBOUNDED_QUANTIFIERS:
                raise ValueError("unsafe_regex_redos_risk:too_many_unbounded_quantifiers")
        if is_repeating:
            for prev_atom in prev_stack[-1]:
                if _atoms_can_overlap(prev_atom, atom):
                    raise ValueError("unsafe_regex_redos_risk:adjacent_overlapping_quantifiers")
            if min_rep == 0:
                prev_stack[-1] = [*prev_stack[-1][-4:], atom]
            else:
                prev_stack[-1] = [atom]
        elif min_rep > 0:
            prev_stack[-1] = []


def check_regex_safety(pattern: str) -> None:
    """Reject ReDoS-prone or malformed regular expressions before compilation."""
    if type(pattern) is not str or not pattern:
        raise ValueError("empty_regex_pattern")
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError("regex_too_long_redos_risk")
    if _BACKREF_RE.search(pattern):
        raise ValueError("unsafe_regex_redos_risk:backreference")
    if _LOOKAROUND_RE.search(pattern):
        raise ValueError("unsafe_regex_redos_risk:lookaround")
    if _has_nested_quantifier(pattern):
        raise ValueError("unsafe_regex_redos_risk:nested_quantifier")
    _check_quantifier_bounds_and_adjacency(pattern)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid_regex:{exc}") from exc


def _unwrap_ip_deep(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped, IPv4-compatible, RFC 2765, NAT64 (well-known & local), 6to4, and Teredo."""
    cur = network_guard._unwrap_ip(ip)
    if isinstance(cur, ipaddress.IPv6Address):
        if cur in _LOCAL_NAT64_NET:
            return ipaddress.IPv4Address(int(cur) & 0xFFFFFFFF)
        if cur in _TEREDO_NET:
            return ipaddress.IPv4Address((int(cur) & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    return cur


def _is_doc_example_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip.version == d.version and ip in d for d in _DOC_EXAMPLE_CIDRS)


def _is_doc_example_net(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return any(net.version == d.version and net.subnet_of(d) for d in _DOC_EXAMPLE_CIDRS)


def _is_safe_ip_or_cidr(raw: str) -> bool:
    val = raw.strip()
    if not val:
        return False
    if "/" in val:
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            return False
        for safe_net in IMMUTABLE_SAFE_CIDRS:
            if net.version == safe_net.version and net.overlaps(safe_net):
                return True
        if net.num_addresses == 1:
            unwrapped = _unwrap_ip_deep(net.network_address)
            if unwrapped.compressed in IMMUTABLE_SAFE_IPS:
                return True
            for safe_net in IMMUTABLE_SAFE_CIDRS:
                if unwrapped.version == safe_net.version and unwrapped in safe_net:
                    return True
            if not unwrapped.is_global and not _is_doc_example_ip(unwrapped):
                return True
        if not net.is_global and not _is_doc_example_net(net):
            return True
        return False
    try:
        raw_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(val.split("%", 1)[0])
    except ValueError:
        raw_ip = network_guard._parse_ip_safe(val)
    if raw_ip is None:
        return False
    unwrapped_ip = _unwrap_ip_deep(raw_ip)
    for cand in (raw_ip, unwrapped_ip):
        if cand.compressed in IMMUTABLE_SAFE_IPS:
            return True
        for safe_net in IMMUTABLE_SAFE_CIDRS:
            if cand.version == safe_net.version and cand in safe_net:
                return True
        if not cand.is_global and not _is_doc_example_ip(cand):
            return True
    return False


def _is_safe_domain(raw: str) -> bool:
    dom = raw.strip().lower().rstrip(".")
    if not dom:
        return False
    if dom in IMMUTABLE_SAFE_DOMAINS:
        return True
    for suffix in _SAFE_DOMAIN_SUFFIXES:
        if dom.endswith(suffix):
            return True
    return False


def validate_indicators_against_safelist(
    ips: tuple[str, ...] | list[str],
    domains: tuple[str, ...] | list[str],
) -> tuple[bool, tuple[str, ...]]:
    """Return (ok, violations) checking IPs/CIDRs and domains against immutable safe-lists."""
    violations: list[str] = []
    for ip_val in ips:
        if _is_safe_ip_or_cidr(ip_val):
            violations.append(f"safelist_ip:{ip_val}")
    for dom_val in domains:
        if _is_safe_domain(dom_val):
            violations.append(f"safelist_domain:{dom_val}")
    return (len(violations) == 0), tuple(sorted(set(violations)))


def _normalize_technique_id(raw: str) -> str:
    return raw.strip().upper()


# ---------------------------------------------------------------------------
# 2. Pure-Python Parsers & Validators (STIX 2.1, MISP, YARA, Suricata, Sigma)
# ---------------------------------------------------------------------------

def parse_stix21(raw_text: str) -> ParsedIntelBundle:
    """Parse and validate a STIX 2.1 JSON bundle."""
    if type(raw_text) is not str or not raw_text.strip():
        return ParsedIntelBundle("stix21", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("empty_stix_bundle",))
    if len(raw_text.encode("utf-8")) > MAX_BUNDLE_BYTES:
        return ParsedIntelBundle("stix21", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("stix_bundle_oversize",))
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        return ParsedIntelBundle("stix21", False, evidence.CheckState.NOT_OBSERVED, 0, errors=(f"invalid_json:{exc}",))

    if not isinstance(doc, dict) or doc.get("type") != "bundle" or not isinstance(doc.get("objects"), list):
        return ParsedIntelBundle("stix21", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("invalid_stix21_bundle_root",))
    objects = doc["objects"]
    if not objects or len(objects) > MAX_RULES_PER_BUNDLE:
        return ParsedIntelBundle("stix21", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("invalid_stix21_objects_count",))

    ips: list[str] = []
    domains: list[str] = []
    hashes: list[str] = []
    techniques: list[str] = []
    rules: list[dict[str, Any]] = []
    errors: list[str] = []

    for obj in objects:
        if not isinstance(obj, dict) or not isinstance(obj.get("type"), str) or not isinstance(obj.get("id"), str):
            errors.append("invalid_stix21_object")
            continue
        obj_type = obj["type"]
        for ref in obj.get("external_references", []) if isinstance(obj.get("external_references"), list) else []:
            if isinstance(ref, dict):
                ext_id = str(ref.get("external_id", ""))
                for m in _ATTACK_ID_RE.finditer(ext_id):
                    techniques.append(_normalize_technique_id(m.group(0)))
        if obj_type == "indicator":
            pat = obj.get("pattern", "")
            if type(pat) is not str or not pat.strip():
                errors.append(f"stix_indicator_missing_pattern:{obj['id']}")
                continue
            for m in _STIX_IPV4_RE.finditer(pat):
                ips.append(m.group(1).strip())
            for m in _STIX_DOMAIN_RE.finditer(pat):
                domains.append(m.group(1).strip().lower())
            for m in _STIX_URL_RE.finditer(pat):
                host = (urlparse(m.group(1).strip()).hostname or "").lower()
                if host:
                    if network_guard._parse_ip_safe(host) is not None:
                        ips.append(host)
                    else:
                        domains.append(host)
            for m in _STIX_HASH_RE.finditer(pat):
                hashes.append(m.group(1).lower())
            for m in _ATTACK_ID_RE.finditer(str(obj.get("name", "")) + " " + str(obj.get("description", ""))):
                techniques.append(_normalize_technique_id(m.group(0)))
            rules.append({"id": obj["id"], "type": obj_type, "pattern": pat[:512]})
        elif obj_type in {"attack-pattern", "malware", "relationship", "observed-data", "intrusion-set"}:
            rules.append({"id": obj["id"], "type": obj_type, "name": str(obj.get("name", ""))[:128]})

    safe_ok, safe_violations = validate_indicators_against_safelist(ips, domains)
    if not safe_ok:
        errors.extend(safe_violations)

    return ParsedIntelBundle(
        format_kind="stix21",
        valid=(len(errors) == 0 and len(rules) > 0),
        check_state=evidence.CheckState.NOT_OBSERVED,
        rule_count=len(rules),
        extracted_ips=tuple(sorted(set(ips))),
        extracted_domains=tuple(sorted(set(domains))),
        extracted_hashes=tuple(sorted(set(hashes))),
        attack_techniques=tuple(sorted(set(techniques))),
        errors=tuple(dict.fromkeys(errors)),
        parsed_rules=tuple(rules),
    )


def parse_misp(raw_text: str) -> ParsedIntelBundle:
    """Parse and validate a MISP JSON event/feed export."""
    if type(raw_text) is not str or not raw_text.strip():
        return ParsedIntelBundle("misp", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("empty_misp_bundle",))
    if len(raw_text.encode("utf-8")) > MAX_BUNDLE_BYTES:
        return ParsedIntelBundle("misp", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("misp_bundle_oversize",))
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        return ParsedIntelBundle("misp", False, evidence.CheckState.NOT_OBSERVED, 0, errors=(f"invalid_json:{exc}",))

    events: list[dict[str, Any]] = []
    if isinstance(doc, dict) and isinstance(doc.get("Event"), dict):
        events.append(doc["Event"])
    elif isinstance(doc, dict) and isinstance(doc.get("response"), list):
        for item in doc["response"]:
            if isinstance(item, dict) and isinstance(item.get("Event"), dict):
                events.append(item["Event"])
    elif isinstance(doc, dict) and isinstance(doc.get("Attribute"), list):
        events.append(doc)
    else:
        return ParsedIntelBundle("misp", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("invalid_misp_root",))

    ips: list[str] = []
    domains: list[str] = []
    hashes: list[str] = []
    techniques: list[str] = []
    rules: list[dict[str, Any]] = []
    errors: list[str] = []

    for ev in events:
        tags = ev.get("Tag", [])
        if isinstance(tags, list):
            for tag in tags:
                tname = str(tag.get("name", "")) if isinstance(tag, dict) else str(tag)
                for m in _ATTACK_ID_RE.finditer(tname):
                    techniques.append(_normalize_technique_id(m.group(0)))
        attrs = ev.get("Attribute", [])
        if not isinstance(attrs, list):
            errors.append("misp_missing_attributes")
            continue
        for attr in attrs[:MAX_RULES_PER_BUNDLE]:
            if not isinstance(attr, dict):
                errors.append("invalid_misp_attribute")
                continue
            atype = str(attr.get("type", "")).strip().lower()
            aval = str(attr.get("value", "")).strip()
            if not atype or not aval:
                errors.append("empty_misp_attribute")
                continue
            if atype in {"ip-src", "ip-dst"}:
                ips.append(aval)
            elif atype in {"ip-src|port", "ip-dst|port"}:
                ips.append(aval.split("|", 1)[0].strip())
            elif atype in {"domain", "hostname"}:
                domains.append(aval.lower())
            elif atype == "domain|ip":
                d_part, _, i_part = aval.partition("|")
                if d_part.strip():
                    domains.append(d_part.strip().lower())
                if i_part.strip():
                    ips.append(i_part.strip())
            elif atype == "url":
                host = (urlparse(aval).hostname or "").lower()
                if host:
                    if network_guard._parse_ip_safe(host) is not None:
                        ips.append(host)
                    else:
                        domains.append(host)
            elif atype in {"sha256", "sha1", "md5"}:
                hashes.append(aval.lower())
            rules.append({"type": atype, "value": aval[:256]})

    safe_ok, safe_violations = validate_indicators_against_safelist(ips, domains)
    if not safe_ok:
        errors.extend(safe_violations)

    return ParsedIntelBundle(
        format_kind="misp",
        valid=(len(errors) == 0 and len(rules) > 0),
        check_state=evidence.CheckState.NOT_OBSERVED,
        rule_count=len(rules),
        extracted_ips=tuple(sorted(set(ips))),
        extracted_domains=tuple(sorted(set(domains))),
        extracted_hashes=tuple(sorted(set(hashes))),
        attack_techniques=tuple(sorted(set(techniques))),
        errors=tuple(dict.fromkeys(errors)),
        parsed_rules=tuple(rules),
    )


def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if text[i : i + 2] == "//":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        if text[i : i + 2] == "/*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_yara(raw_text: str) -> ParsedIntelBundle:
    """Pure-Python YARA rule parser/validator with ReDoS check on regex strings."""
    if type(raw_text) is not str or not raw_text.strip():
        return ParsedIntelBundle("yara", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("empty_yara_bundle",))
    if len(raw_text.encode("utf-8")) > MAX_BUNDLE_BYTES:
        return ParsedIntelBundle("yara", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("yara_bundle_oversize",))

    cleaned = _strip_c_comments(raw_text)
    rules: list[dict[str, Any]] = []
    errors: list[str] = []
    techniques: list[str] = []
    ips: list[str] = []
    pos = 0
    n = len(cleaned)

    while pos < n:
        m = _YARA_RULE_HEADER_RE.search(cleaned, pos)
        if m is None:
            break
        rule_name = m.group(1)
        if not _YARA_IDENT_RE.fullmatch(rule_name):
            errors.append(f"invalid_yara_rule_name:{rule_name}")
            break
        body_start = m.end()
        depth = 1
        in_str = False
        idx = body_start
        while idx < n and depth > 0:
            ch = cleaned[idx]
            if in_str:
                if ch == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            idx += 1
        if depth != 0:
            errors.append(f"unbalanced_yara_braces:{rule_name}")
            break
        body = cleaned[body_start : idx - 1]
        pos = idx

        if not re.search(r"\bcondition\s*:", body):
            errors.append(f"yara_missing_condition:{rule_name}")
            continue

        for t_match in _ATTACK_ID_RE.finditer(body):
            techniques.append(_normalize_technique_id(t_match.group(0)))

        # Parse strings section if present.
        literals: list[str] = []
        regexes: list[str] = []
        hex_pats: list[str] = []
        strings_match = re.search(r"\bstrings\s*:(.*?)(?=\bcondition\s*:)", body, re.DOTALL)
        if strings_match:
            sec = strings_match.group(1)
            for line in sec.splitlines():
                ln = line.strip()
                if not ln or not ln.startswith("$"):
                    continue
                eq_idx = ln.find("=")
                if eq_idx == -1:
                    errors.append(f"yara_malformed_string:{rule_name}")
                    continue
                rhs = ln[eq_idx + 1 :].strip()
                if rhs.startswith('"'):
                    lit_m = re.match(r'^"((?:[^"\\]|\\.)*)"', rhs)
                    if lit_m is None:
                        errors.append(f"yara_unterminated_string:{rule_name}")
                        continue
                    lit_val = lit_m.group(1)
                    literals.append(lit_val)
                    for ip_m in _IPV4_LIT_RE.finditer(lit_val):
                        ips.append(ip_m.group(0))
                elif rhs.startswith("/"):
                    reg_m = re.match(r"^/((?:[^/\\]|\\.)*)/", rhs)
                    if reg_m is None:
                        errors.append(f"yara_unterminated_regex:{rule_name}")
                        continue
                    pat = reg_m.group(1)
                    try:
                        check_regex_safety(pat)
                    except ValueError as exc:
                        errors.append(f"yara_unsafe_regex:{rule_name}:{exc}")
                        continue
                    regexes.append(pat)
                elif rhs.startswith("{") and "}" in rhs:
                    hex_body = rhs[1 : rhs.find("}")].strip()
                    if not re.fullmatch(r"[0-9a-fA-F?\s]+", hex_body):
                        errors.append(f"yara_invalid_hex:{rule_name}")
                        continue
                    hex_pats.append(hex_body)
                else:
                    errors.append(f"yara_unsupported_string_rhs:{rule_name}")

        cond_part = body.split("condition:", 1)[1].strip()
        if not cond_part:
            errors.append(f"yara_empty_condition:{rule_name}")
            continue

        rules.append(
            {
                "name": rule_name,
                "literals": literals,
                "regexes": regexes,
                "hex_patterns": hex_pats,
                "condition": cond_part[:256],
            }
        )

    safe_ok, safe_violations = validate_indicators_against_safelist(ips, ())
    if not safe_ok:
        errors.extend(safe_violations)

    if not rules and not errors:
        errors.append("no_yara_rules_found")

    return ParsedIntelBundle(
        format_kind="yara",
        valid=(len(errors) == 0 and len(rules) > 0),
        check_state=evidence.CheckState.NOT_OBSERVED,
        rule_count=len(rules),
        extracted_ips=tuple(sorted(set(ips))),
        attack_techniques=tuple(sorted(set(techniques))),
        errors=tuple(dict.fromkeys(errors)),
        parsed_rules=tuple(rules),
    )


def match_yara_rules(parsed_bundle: ParsedIntelBundle, payload: bytes) -> tuple[str, ...]:
    """Evaluate pure-Python parsed YARA rules (literal/regex strings) against a byte payload."""
    if parsed_bundle.format_kind != "yara" or not parsed_bundle.valid:
        return ()
    text_view = payload[: MAX_REGEX_MATCH_TEXT_LEN * 4].decode("latin-1", errors="ignore")[:MAX_REGEX_MATCH_TEXT_LEN]
    matched: list[str] = []
    for rule in parsed_bundle.parsed_rules:
        literals: list[str] = list(rule.get("literals", ()))
        regexes: list[str] = list(rule.get("regexes", ()))
        cond = str(rule.get("condition", "")).lower()
        hits = 0
        total = len(literals) + len(regexes)
        for lit in literals:
            if lit.encode("utf-8", errors="ignore") in payload:
                hits += 1
        for pat in regexes:
            if re.search(pat, text_view):
                hits += 1
        if total == 0:
            continue
        if "all of them" in cond:
            if hits == total:
                matched.append(str(rule["name"]))
        elif hits >= 1:
            matched.append(str(rule["name"]))
    return tuple(matched)


def parse_suricata(raw_text: str) -> ParsedIntelBundle:
    """Pure-Python Suricata rule parser/validator with ReDoS and safe-list checks."""
    if type(raw_text) is not str or not raw_text.strip():
        return ParsedIntelBundle("suricata", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("empty_suricata_bundle",))
    if len(raw_text.encode("utf-8")) > MAX_BUNDLE_BYTES:
        return ParsedIntelBundle("suricata", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("suricata_bundle_oversize",))

    rules: list[dict[str, Any]] = []
    errors: list[str] = []
    ips: list[str] = []
    domains: list[str] = []
    techniques: list[str] = []

    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SURICATA_RULE_RE.match(line)
        if m is None:
            errors.append(f"suricata_syntax_error:line={lineno}")
            continue
        action, proto, src_ip, _src_port, direction, dst_ip, _dst_port, opts_raw = m.groups()

        for ip_expr in (src_ip, dst_ip):
            for tok in ip_expr.strip("[]").split(","):
                clean_tok = tok.strip().lstrip("!")
                if not clean_tok or clean_tok.lower() == "any" or clean_tok.startswith("$"):
                    continue
                if "/" in clean_tok or network_guard._parse_ip_safe(clean_tok) is not None:
                    ips.append(clean_tok)

        sid = ""
        msg = ""
        opts_seen: dict[str, list[str]] = {}
        for om in _SURICATA_OPT_RE.finditer(opts_raw):
            k = om.group(1).strip().lower()
            v = (om.group(2) or "").strip()
            if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            opts_seen.setdefault(k, []).append(v)
            if k == "sid":
                sid = v
            elif k == "msg":
                msg = v
            elif k == "pcre":
                pcre_m = re.match(r"^/((?:[^/\\]|\\.)*)/[A-Za-z]*$", v)
                if pcre_m is None:
                    errors.append(f"suricata_invalid_pcre:line={lineno}")
                else:
                    try:
                        check_regex_safety(pcre_m.group(1))
                    except ValueError as exc:
                        errors.append(f"suricata_unsafe_pcre:line={lineno}:{exc}")
            elif k == "metadata":
                for t_m in _ATTACK_ID_RE.finditer(v):
                    techniques.append(_normalize_technique_id(t_m.group(0)))

        if not sid.isdigit():
            errors.append(f"suricata_missing_numeric_sid:line={lineno}")
            continue
        if not msg:
            errors.append(f"suricata_missing_msg:line={lineno}")
            continue

        # Check DNS/TLS SNI literal contents against safe domains when dns.query / tls.sni present.
        if "dns.query" in opts_seen or "tls.sni" in opts_seen:
            for c_val in opts_seen.get("content", ()):
                c_clean = c_val.strip().lower().strip(".")
                if "." in c_clean and " " not in c_clean and "|" not in c_clean:
                    domains.append(c_clean)

        rules.append(
            {
                "action": action.lower(),
                "proto": proto.lower(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "direction": direction,
                "sid": int(sid),
                "msg": rag_guard.sanitize_for_model_context(msg)[:160],
            }
        )

    safe_ok, safe_violations = validate_indicators_against_safelist(ips, domains)
    if not safe_ok:
        errors.extend(safe_violations)

    if not rules and not errors:
        errors.append("no_suricata_rules_found")

    return ParsedIntelBundle(
        format_kind="suricata",
        valid=(len(errors) == 0 and len(rules) > 0),
        check_state=evidence.CheckState.NOT_OBSERVED,
        rule_count=len(rules),
        extracted_ips=tuple(sorted(set(ips))),
        extracted_domains=tuple(sorted(set(domains))),
        attack_techniques=tuple(sorted(set(techniques))),
        errors=tuple(dict.fromkeys(errors)),
        parsed_rules=tuple(rules),
    )


# ---------------------------------------------------------------------------
# 3. Bounded Sigma AST Parser & Evaluator (Max Depth 8, ReDoS Guard, UNKNOWN)
# ---------------------------------------------------------------------------

_SIGMA_TOKEN_RE = re.compile(
    r"\s*(?:(\()|(\))|(?<![A-Za-z0-9_.-])(and|or|not|1\s+of|all\s+of|them)(?![A-Za-z0-9_.-])|([A-Za-z0-9_*.-]+))",
    re.IGNORECASE,
)


def _tokenize_sigma_condition(condition: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(condition)
    while pos < n:
        if condition[pos].isspace():
            pos += 1
            continue
        m = _SIGMA_TOKEN_RE.match(condition, pos)
        if m is None:
            raise ValueError(f"sigma_condition_syntax_error_at:{pos}")
        pos = m.end()
        if m.group(1):
            tokens.append(("LPAREN", "("))
        elif m.group(2):
            tokens.append(("RPAREN", ")"))
        elif m.group(3):
            kw = " ".join(m.group(3).lower().split())
            if kw == "and":
                tokens.append(("AND", kw))
            elif kw == "or":
                tokens.append(("OR", kw))
            elif kw == "not":
                tokens.append(("NOT", kw))
            elif kw in {"1 of", "all of"}:
                tokens.append(("QUANT", kw))
            elif kw == "them":
                tokens.append(("THEM", "them"))
        elif m.group(4):
            tokens.append(("IDENT", m.group(4)))
    return tokens


class _SigmaConditionParser:
    def __init__(
        self,
        tokens: list[tuple[str, str]],
        selection_names: set[str],
        max_depth: int,
        max_nodes: int = MAX_SIGMA_AST_NODES,
    ) -> None:
        self.tokens = tokens
        self.selection_names = selection_names
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.pos = 0
        self._node_count = 0

    def _alloc_node(self, node: dict[str, Any]) -> dict[str, Any]:
        self._node_count += 1
        if self._node_count > self.max_nodes:
            raise ValueError("sigma_ast_max_nodes_exceeded")
        return node

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ValueError("sigma_unexpected_eof")
        if expected is not None and tok[0] != expected:
            raise ValueError(f"sigma_expected_{expected}_got_{tok[0]}")
        self.pos += 1
        return tok

    def parse(self) -> dict[str, Any]:
        node = self._parse_or(1)
        if self._peek() is not None:
            raise ValueError(f"sigma_trailing_token:{self._peek()}")
        return node

    def _check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise ValueError("sigma_ast_max_depth_exceeded")

    def _parse_or(self, depth: int) -> dict[str, Any]:
        self._check_depth(depth)
        children: list[dict[str, Any]] = [self._parse_and(depth)]
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            children.append(self._parse_and(depth))
            if len(children) > self.max_nodes:
                raise ValueError("sigma_ast_max_nodes_exceeded")
        if len(children) == 1:
            return children[0]
        return self._alloc_node({"op": "or", "children": children})

    def _parse_and(self, depth: int) -> dict[str, Any]:
        self._check_depth(depth)
        children: list[dict[str, Any]] = [self._parse_not(depth)]
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            children.append(self._parse_not(depth))
            if len(children) > self.max_nodes:
                raise ValueError("sigma_ast_max_nodes_exceeded")
        if len(children) == 1:
            return children[0]
        return self._alloc_node({"op": "and", "children": children})

    def _parse_not(self, depth: int) -> dict[str, Any]:
        self._check_depth(depth)
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self._consume("NOT")
            return self._alloc_node({"op": "not", "child": self._parse_not(depth + 1)})
        return self._parse_primary(depth)

    def _parse_primary(self, depth: int) -> dict[str, Any]:
        self._check_depth(depth)
        tok = self._peek()
        if tok is None:
            raise ValueError("sigma_unexpected_eof")
        if tok[0] == "LPAREN":
            self._consume("LPAREN")
            inner = self._parse_or(depth + 1)
            self._consume("RPAREN")
            return inner
        if tok[0] == "QUANT":
            q_val = self._consume("QUANT")[1]
            target_tok = self._peek()
            if target_tok is None or target_tok[0] not in {"THEM", "IDENT"}:
                raise ValueError("sigma_quantifier_missing_target")
            self._consume()
            pattern = "*" if target_tok[0] == "THEM" else target_tok[1]
            matched_names = sorted(
                name for name in self.selection_names if fnmatch.fnmatchcase(name, pattern)
            )
            if not matched_names:
                raise ValueError(f"sigma_quantifier_matches_no_selection:{pattern}")
            return self._alloc_node({"op": "any_of" if q_val == "1 of" else "all_of", "targets": matched_names})
        if tok[0] == "IDENT":
            ident = self._consume("IDENT")[1]
            if ident not in self.selection_names:
                raise ValueError(f"sigma_unknown_selection:{ident}")
            return self._alloc_node({"op": "ref", "name": ident})
        raise ValueError(f"sigma_unexpected_token:{tok[1]}")


def _validate_sigma_selection(
    sel_name: str,
    sel_val: Any,
    *,
    extracted_ips: list[str],
    extracted_domains: list[str],
) -> None:
    if isinstance(sel_val, list):
        for item in sel_val:
            if isinstance(item, dict):
                _validate_sigma_selection(
                    sel_name, item, extracted_ips=extracted_ips, extracted_domains=extracted_domains
                )
        return
    if not isinstance(sel_val, dict):
        raise ValueError(f"sigma_invalid_selection_type:{sel_name}")

    allowed_mods = {"contains", "startswith", "endswith", "re", "all", "cidr"}
    for raw_key, raw_val in sel_val.items():
        if type(raw_key) is not str or not raw_key.strip():
            raise ValueError(f"sigma_invalid_field_key:{sel_name}")
        parts = raw_key.split("|")
        field_name = parts[0].strip().lower()
        mods = [p.strip().lower() for p in parts[1:] if p.strip()]
        for mod in mods:
            if mod not in allowed_mods:
                raise ValueError(f"sigma_unsupported_modifier:{mod}")
        vals = raw_val if isinstance(raw_val, list) else [raw_val]
        if "re" in mods:
            for v in vals:
                check_regex_safety(str(v))
        if "cidr" in mods or field_name in {"dst_ip", "dest_ip", "source_ip", "src_ip", "destinationip", "sourceip"}:
            for v in vals:
                s_v = str(v).strip()
                if "/" in s_v or network_guard._parse_ip_safe(s_v) is not None:
                    extracted_ips.append(s_v)
        if field_name in {"dst_host", "dest_host", "domain", "queryname", "dns.question.name", "host"}:
            for v in vals:
                s_v = str(v).strip().lower()
                if "." in s_v and "*" not in s_v and " " not in s_v:
                    extracted_domains.append(s_v)


def parse_sigma(raw_text: str) -> ParsedIntelBundle:
    """Parse and validate a Sigma YAML rule using a bounded boolean AST (max depth 8)
    with ReDoS safety checks. Unsupported aggregations (`count() by`, `near`, pipes)
    degrade explicitly to `CheckState.UNKNOWN`.
    """
    if type(raw_text) is not str or not raw_text.strip():
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("empty_sigma_rule",))
    if len(raw_text.encode("utf-8")) > MAX_SIGMA_BYTES:
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("sigma_rule_oversize",))
    try:
        doc = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=(f"invalid_yaml:{exc}",))

    if not isinstance(doc, dict):
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("sigma_root_not_mapping",))
    title = str(doc.get("title", "")).strip()
    detection = doc.get("detection")
    if not title or not isinstance(detection, dict):
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("sigma_missing_title_or_detection",))
    condition = detection.get("condition")
    if type(condition) is not str or not condition.strip():
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("sigma_missing_condition",))

    selections = {k: v for k, v in detection.items() if k != "condition" and k != "timeframe"}
    if not selections:
        return ParsedIntelBundle("sigma", False, evidence.CheckState.NOT_OBSERVED, 0, errors=("sigma_missing_selections",))

    extracted_ips: list[str] = []
    extracted_domains: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []

    for sel_name, sel_val in selections.items():
        try:
            _validate_sigma_selection(
                str(sel_name),
                sel_val,
                extracted_ips=extracted_ips,
                extracted_domains=extracted_domains,
            )
        except ValueError as exc:
            errors.append(str(exc))

    techniques: list[str] = []
    raw_tags = doc.get("tags", [])
    if isinstance(raw_tags, list):
        for tag in raw_tags:
            t_str = str(tag).strip()
            m_att = _SIGMA_TAG_ATTACK_RE.fullmatch(t_str)
            if m_att:
                techniques.append(_normalize_technique_id(m_att.group(1)))
                continue
            m_atl = _SIGMA_TAG_ATLAS_RE.fullmatch(t_str)
            if m_atl:
                techniques.append(_normalize_technique_id(m_atl.group(1)))

    safe_ok, safe_violations = validate_indicators_against_safelist(extracted_ips, extracted_domains)
    if not safe_ok:
        errors.extend(safe_violations)

    # Unsupported aggregation operators -> CheckState.UNKNOWN (never silent drop or false clean).
    if _SIGMA_UNSUPPORTED_COND_RE.search(condition):
        warnings.append("sigma_unsupported_aggregation")
        parsed_rule = {
            "title": title[:160],
            "id": str(doc.get("id", ""))[:64],
            "level": str(doc.get("level", "medium")).lower(),
            "selections": selections,
            "condition": condition,
            "ast": None,
            "unsupported_aggregation": True,
        }
        return ParsedIntelBundle(
            format_kind="sigma",
            valid=(len(errors) == 0),
            check_state=evidence.CheckState.UNKNOWN,
            rule_count=1 if len(errors) == 0 else 0,
            extracted_ips=tuple(sorted(set(extracted_ips))),
            extracted_domains=tuple(sorted(set(extracted_domains))),
            attack_techniques=tuple(sorted(set(techniques))),
            errors=tuple(dict.fromkeys(errors)),
            warnings=tuple(warnings),
            parsed_rules=(parsed_rule,) if len(errors) == 0 else (),
        )

    ast_node: dict[str, Any] | None = None
    if not errors:
        try:
            tokens = _tokenize_sigma_condition(condition)
            ast_node = _SigmaConditionParser(
                tokens, set(str(k) for k in selections), MAX_SIGMA_AST_DEPTH
            ).parse()
        except ValueError as exc:
            errors.append(str(exc))

    parsed_rule = {
        "title": title[:160],
        "id": str(doc.get("id", ""))[:64],
        "level": str(doc.get("level", "medium")).lower(),
        "selections": selections,
        "condition": condition,
        "ast": ast_node,
        "unsupported_aggregation": False,
    }
    return ParsedIntelBundle(
        format_kind="sigma",
        valid=(len(errors) == 0 and ast_node is not None),
        check_state=evidence.CheckState.NOT_OBSERVED,
        rule_count=1 if (len(errors) == 0 and ast_node is not None) else 0,
        extracted_ips=tuple(sorted(set(extracted_ips))),
        extracted_domains=tuple(sorted(set(extracted_domains))),
        attack_techniques=tuple(sorted(set(techniques))),
        errors=tuple(dict.fromkeys(errors)),
        warnings=tuple(warnings),
        parsed_rules=(parsed_rule,) if (len(errors) == 0 and ast_node is not None) else (),
    )


def _match_sigma_value(actual: Any, pattern: Any, mods: list[str]) -> bool:
    if "cidr" in mods:
        ip_obj = network_guard._parse_ip_safe(str(actual))
        if ip_obj is None:
            return False
        try:
            net = ipaddress.ip_network(str(pattern).strip(), strict=False)
        except ValueError:
            return False
        return ip_obj.version == net.version and ip_obj in net

    actual_s = str(actual)
    pat_s = str(pattern)
    if "re" in mods:
        return bool(re.search(pat_s, actual_s[:MAX_REGEX_MATCH_TEXT_LEN]))
    actual_low = actual_s.lower()
    pat_low = pat_s.lower()
    if "contains" in mods:
        return pat_low in actual_low
    if "startswith" in mods:
        return actual_low.startswith(pat_low)
    if "endswith" in mods:
        return actual_low.endswith(pat_low)
    if "*" in pat_low or "?" in pat_low:
        return fnmatch.fnmatchcase(actual_low, pat_low)
    return actual_low == pat_low


def _eval_sigma_selection(sel_val: Any, event: dict[str, Any]) -> bool:
    if isinstance(sel_val, list):
        if not sel_val:
            return False
        if all(isinstance(item, dict) for item in sel_val):
            return any(_eval_sigma_selection(item, event) for item in sel_val)
        haystack = "\n".join(str(v) for v in event.values()).lower()
        return any(str(kw).lower() in haystack for kw in sel_val)

    if not isinstance(sel_val, dict):
        return False

    for raw_key, expected in sel_val.items():
        parts = str(raw_key).split("|")
        field_name = parts[0]
        mods = [p.strip().lower() for p in parts[1:] if p.strip()]
        if field_name not in event or event[field_name] is None:
            return False
        actual = event[field_name]
        expected_list = expected if isinstance(expected, list) else [expected]
        require_all = "all" in mods
        if require_all:
            if not all(_match_sigma_value(actual, pat, mods) for pat in expected_list):
                return False
        else:
            if not any(_match_sigma_value(actual, pat, mods) for pat in expected_list):
                return False
    return True


def _eval_sigma_ast(node: dict[str, Any], sel_results: dict[str, bool]) -> bool:
    """Iteratively evaluate a bounded n-ary/binary Sigma boolean AST without recursion."""
    frames: list[tuple[dict[str, Any], bool]] = [(node, False)]
    values: list[bool] = []
    steps = 0
    max_steps = MAX_SIGMA_AST_NODES * 4 + 32

    while frames:
        steps += 1
        if steps > max_steps:
            raise ValueError("sigma_ast_eval_limit_exceeded")
        cur, expanded = frames.pop()
        op = cur["op"]
        if op == "ref":
            values.append(sel_results[cur["name"]])
        elif op == "any_of":
            values.append(any(sel_results[name] for name in cur["targets"]))
        elif op == "all_of":
            values.append(all(sel_results[name] for name in cur["targets"]))
        elif op == "not":
            if not expanded:
                frames.append((cur, True))
                frames.append((cur["child"], False))
            else:
                values.append(not values.pop())
        elif op in {"and", "or"}:
            children: list[dict[str, Any]] = (
                list(cur["children"]) if "children" in cur else [cur["left"], cur["right"]]
            )
            if not expanded:
                frames.append((cur, True))
                for child in reversed(children):
                    frames.append((child, False))
            else:
                count = len(children)
                child_vals = values[-count:]
                del values[-count:]
                values.append(all(child_vals) if op == "and" else any(child_vals))
        else:
            raise ValueError(f"unknown_sigma_ast_op:{op}")
    return values[-1] if values else False


def evaluate_sigma_rule(parsed_rule: dict[str, Any], event: dict[str, Any]) -> SigmaEvalResult:
    """Evaluate a validated bounded Sigma AST rule against a structured event dictionary."""
    if parsed_rule.get("unsupported_aggregation") or parsed_rule.get("ast") is None:
        return SigmaEvalResult(
            matched=False,
            check_state=evidence.CheckState.UNKNOWN,
            reason="sigma_unsupported_aggregation",
        )
    selections: dict[str, Any] = parsed_rule.get("selections", {})
    sel_results = {
        str(name): _eval_sigma_selection(val, event) for name, val in selections.items()
    }
    matched = _eval_sigma_ast(parsed_rule["ast"], sel_results)
    return SigmaEvalResult(
        matched=matched,
        check_state=evidence.CheckState.EXPOSED if matched else evidence.CheckState.NOT_OBSERVED,
        reason="matched" if matched else "not_matched",
    )


def parse_bundle(format_kind: str, raw_text: str) -> ParsedIntelBundle:
    """Dispatch bundle parsing/validation to the appropriate pure-Python parser."""
    raw_fmt = str(format_kind or "").strip().lower()
    fmt = _FORMAT_ALIASES.get(raw_fmt, raw_fmt)
    if fmt == "stix21":
        return parse_stix21(raw_text)
    if fmt == "misp":
        return parse_misp(raw_text)
    if fmt == "yara":
        return parse_yara(raw_text)
    if fmt == "suricata":
        return parse_suricata(raw_text)
    if fmt == "sigma":
        return parse_sigma(raw_text)
    return ParsedIntelBundle(fmt, False, evidence.CheckState.NOT_OBSERVED, 0, errors=(f"unsupported_format:{fmt}",))


# ---------------------------------------------------------------------------
# 4. MITRE ATT&CK Navigator JSON Layer Exporter
# ---------------------------------------------------------------------------

def export_attack_navigator_layer(
    techniques: tuple[str, ...] | list[str],
    *,
    name: str = "Karak Defensive Coverage",
    description: str = "Deterministic defensive detection coverage exported by Karak Threat Intel Hub.",
    domain: str = "enterprise-attack",
    score: int = 100,
    color: str = "#2b8a3e",
) -> dict[str, Any]:
    """Export a valid MITRE ATT&CK Navigator v4.5 JSON layer document."""
    norm_techs = sorted({
        _normalize_technique_id(t) for t in techniques if type(t) is str and _ATTACK_ID_RE.fullmatch(t.strip())
    })
    return {
        "name": rag_guard.sanitize_for_model_context(name)[:128],
        "versions": {"attack": "15", "navigator": "5.0", "layer": "4.5"},
        "domain": domain,
        "description": rag_guard.sanitize_for_model_context(description)[:512],
        "filters": {"platforms": ["Linux", "macOS", "Windows", "Network", "SaaS"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": [
            {
                "techniqueID": tid,
                "score": int(score),
                "color": color,
                "comment": "Covered by Karak Threat Intel Hub bundle",
                "enabled": True,
            }
            for tid in norm_techs
        ],
        "gradient": {
            "colors": ["#ff6666", "#ffe766", "#8ec843"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Karak Deterministic Coverage", "color": color},
        ],
    }


# ---------------------------------------------------------------------------
# 5. 2-Person Distinct Human Approval Gate (`intel_hub_bundles` SQLite Table)
# ---------------------------------------------------------------------------

def _validate_human_operator(operator: str, approvers: frozenset[str] | set[str]) -> str:
    if type(operator) is not str or not approvals.NAME_RE.fullmatch(operator.strip()):
        raise PermissionError("invalid_operator_name")
    op = operator.strip()
    prefix = re.split(r"[._:/@-]", op.lower(), maxsplit=1)[0]
    if prefix in _BLOCKED_APPROVER_ROLES or op not in approvers:
        raise PermissionError("blocked_or_unauthorized_approver")
    return op


def _row_to_bundle(row: Any) -> IntelHubBundle:
    techs = tuple(json.loads(str(row["attack_techniques_json"])))
    try:
        cstate = evidence.CheckState(str(row["check_state"]))
    except ValueError:
        cstate = evidence.CheckState.UNKNOWN
    return IntelHubBundle(
        bundle_id=str(row["bundle_id"]),
        format_kind=str(row["format_kind"]),
        content_sha256=str(row["content_sha256"]),
        status=str(row["status"]),
        approver_1=str(row["approver_1"]),
        approver_2=str(row["approver_2"]),
        navigator_layer_json=str(row["navigator_layer_json"]),
        name=str(row["name"]),
        staged_by=str(row["staged_by"]),
        staged_at=int(row["staged_at"]),
        approved_1_at=int(row["approved_1_at"]),
        approved_2_at=int(row["approved_2_at"]),
        attack_techniques=techs,
        check_state=cstate,
    )


def stage_bundle(
    db: ledger.DB,
    *,
    name: str,
    format_kind: str,
    raw_content: str,
    staged_by: str,
    now: int,
    bundle_id: str | None = None,
) -> IntelHubBundle:
    """Validate and stage a threat-intel bundle in `STAGED` state (never directly ACTIVE)."""
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")
    if type(name) is not str or not name.strip():
        raise ValueError("invalid bundle name")
    if type(staged_by) is not str or not approvals.NAME_RE.fullmatch(staged_by.strip()):
        raise ValueError("invalid staged_by")
    raw_fmt = str(format_kind or "").strip().lower()
    fmt = _FORMAT_ALIASES.get(raw_fmt, raw_fmt)
    if fmt not in VALID_BUNDLE_FORMATS:
        raise ValueError(f"unsupported_bundle_format:{fmt}")

    parsed = parse_bundle(fmt, raw_content)
    if not parsed.valid:
        raise ValueError(f"bundle_validation_failed:{','.join(parsed.errors)}")

    content_sha = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()
    bid = bundle_id.strip() if (type(bundle_id) is str and bundle_id.strip()) else f"hub-{content_sha[:16]}"
    if not approvals.ID_RE.fullmatch(bid):
        raise ValueError("invalid bundle_id")

    nav_layer = export_attack_navigator_layer(
        parsed.attack_techniques,
        name=f"Karak Bundle: {name.strip()}",
    )
    nav_json = json.dumps(nav_layer, sort_keys=True, separators=(",", ":"))
    techs_json = json.dumps(list(parsed.attack_techniques), separators=(",", ":"))

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_intel_hub_tables(db)
        existing = db.execute(
            "SELECT bundle_id FROM intel_hub_bundles WHERE bundle_id=?",
            (bid,),
        ).fetchone()
        if existing is not None:
            raise ValueError(f"bundle_already_exists:{bid}")
        db.execute(
            "INSERT INTO intel_hub_bundles("
            "bundle_id, name, format_kind, content_sha256, raw_content, status, "
            "staged_by, staged_at, approver_1, approved_1_at, approver_2, approved_2_at, "
            "attack_techniques_json, navigator_layer_json, check_state, updated_at"
            ") VALUES(?,?,?,?,?,'STAGED',?,?,'',0,'',0,?,?,?,?)",
            (
                bid,
                rag_guard.sanitize_for_model_context(name.strip())[:128],
                fmt,
                content_sha,
                raw_content,
                staged_by.strip(),
                now,
                techs_json,
                nav_json,
                parsed.check_state.value,
                now,
            ),
        )

    audit.log_tool_call(
        db,
        ts=now,
        tenant_id="intel_hub",
        user_id=staged_by.strip(),
        session_id=f"hub:{bid}",
        job_id=f"hub:{bid}",
        retrieved_doc_ids=(),
        tool_name="intel_hub_stage",
        validated_args={"bundle_id": bid, "format_kind": fmt, "sha256": content_sha[:16]},
        policy_verdict="ALLOW",
        policy_reason="staged_for_two_person_review",
        policy_rev=1,
    )
    return get_bundle(db, bid)


def approve_bundle(
    db: ledger.DB,
    bundle_id: str,
    *,
    approver: str,
    approvers: frozenset[str] | set[str],
    now: int,
) -> IntelHubBundle:
    """Advance bundle `STAGED -> APPROVED_1 -> ACTIVE`, strictly requiring 2 distinct human operators."""
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")
    op = _validate_human_operator(approver, approvers)

    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_intel_hub_tables(db)
        row = db.execute(
            "SELECT * FROM intel_hub_bundles WHERE bundle_id=?",
            (bundle_id,),
        ).fetchone()
        if row is None:
            raise LookupError(f"unknown_bundle:{bundle_id}")
        cur_status = str(row["status"])
        if cur_status == "STAGED":
            new_status = "APPROVED_1"
            db.execute(
                "UPDATE intel_hub_bundles SET status=?, approver_1=?, approved_1_at=?, updated_at=? "
                "WHERE bundle_id=?",
                (new_status, op, now, now, bundle_id),
            )
        elif cur_status == "APPROVED_1":
            first_approver = str(row["approver_1"])
            if op == first_approver:
                raise PermissionError("distinct_second_approver_required")
            # Re-verify safe-list & content integrity before activation.
            raw_content = str(row["raw_content"])
            expected_sha = str(row["content_sha256"])
            if hashlib.sha256(raw_content.encode("utf-8")).hexdigest() != expected_sha:
                raise ValueError("bundle_content_sha256_mismatch")
            recheck = parse_bundle(str(row["format_kind"]), raw_content)
            if not recheck.valid:
                raise ValueError(f"bundle_revalidation_failed:{','.join(recheck.errors)}")
            new_status = "ACTIVE"
            db.execute(
                "UPDATE intel_hub_bundles SET status=?, approver_2=?, approved_2_at=?, updated_at=? "
                "WHERE bundle_id=?",
                (new_status, op, now, now, bundle_id),
            )
        else:
            raise ValueError(f"bundle_not_approvable:{cur_status}")

    audit.log_tool_call(
        db,
        ts=now,
        tenant_id="intel_hub",
        user_id=op,
        session_id=f"hub:{bundle_id}",
        job_id=f"hub:{bundle_id}",
        retrieved_doc_ids=(),
        tool_name="intel_hub_approve",
        validated_args={"bundle_id": bundle_id, "new_status": new_status},
        policy_verdict="ALLOW",
        policy_reason=f"human_approved:{new_status}",
        policy_rev=1,
    )
    return get_bundle(db, bundle_id)


def revoke_bundle(
    db: ledger.DB,
    bundle_id: str,
    *,
    operator: str,
    approvers: frozenset[str] | set[str],
    now: int,
    reason: str = "operator_revoked",
) -> IntelHubBundle:
    """Revoke a staged or active Threat Intel Hub bundle."""
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")
    op = _validate_human_operator(operator, approvers)
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_intel_hub_tables(db)
        row = db.execute(
            "SELECT bundle_id FROM intel_hub_bundles WHERE bundle_id=?",
            (bundle_id,),
        ).fetchone()
        if row is None:
            raise LookupError(f"unknown_bundle:{bundle_id}")
        db.execute(
            "UPDATE intel_hub_bundles SET status='REVOKED', updated_at=? WHERE bundle_id=?",
            (now, bundle_id),
        )
    audit.log_tool_call(
        db,
        ts=now,
        tenant_id="intel_hub",
        user_id=op,
        session_id=f"hub:{bundle_id}",
        job_id=f"hub:{bundle_id}",
        retrieved_doc_ids=(),
        tool_name="intel_hub_revoke",
        validated_args={"bundle_id": bundle_id, "reason": reason[:128]},
        policy_verdict="ALLOW",
        policy_reason="operator_revoked_bundle",
        policy_rev=1,
    )
    return get_bundle(db, bundle_id)


def get_bundle(db: ledger.DB, bundle_id: str) -> IntelHubBundle:
    _init_intel_hub_tables(db)
    row = db.execute(
        "SELECT * FROM intel_hub_bundles WHERE bundle_id=?",
        (bundle_id,),
    ).fetchone()
    if row is None:
        raise LookupError(f"unknown_bundle:{bundle_id}")
    return _row_to_bundle(row)


def list_bundles(db: ledger.DB, *, status: str | None = None) -> tuple[IntelHubBundle, ...]:
    _init_intel_hub_tables(db)
    if status is not None:
        if status not in VALID_BUNDLE_STATUSES:
            raise ValueError(f"invalid status: {status!r}")
        rows = db.execute(
            "SELECT * FROM intel_hub_bundles WHERE status=? ORDER BY staged_at ASC, bundle_id ASC",
            (status,),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM intel_hub_bundles ORDER BY staged_at ASC, bundle_id ASC"
        ).fetchall()
    return tuple(_row_to_bundle(r) for r in rows)


def list_active_bundles(db: ledger.DB) -> tuple[IntelHubBundle, ...]:
    return list_bundles(db, status="ACTIVE")


def export_hub_navigator_layer(
    db: ledger.DB,
    *,
    active_only: bool = True,
    name: str = "Karak Threat Intel Hub Coverage",
) -> dict[str, Any]:
    """Export an aggregated MITRE ATT&CK Navigator JSON layer across Threat Intel Hub bundles."""
    bundles = list_active_bundles(db) if active_only else list_bundles(db)
    techs: list[str] = []
    for b in bundles:
        techs.extend(b.attack_techniques)
    return export_attack_navigator_layer(techs, name=name)


# ---------------------------------------------------------------------------
# 6. Pre-Packaged Clean-Room Defensive Bundles
# ---------------------------------------------------------------------------

PREPACKAGED_BUNDLES: tuple[dict[str, str], ...] = (
    {
        "bundle_id": "prepkg-keysquid-swarm-sigma",
        "name": "Keysquid Agent Swarm Probe Detection",
        "format_kind": "sigma",
        "raw_content": (
            "title: Keysquid Agent Swarm Probe Detection\n"
            "id: 9b7c4a10-5c11-4d22-9101-000000000001\n"
            "level: high\n"
            "tags:\n"
            "  - attack.t1595\n"
            "  - attack.t1190\n"
            "  - atlas.aml.t0043\n"
            "detection:\n"
            "  sel_ua:\n"
            "    user_agent|contains:\n"
            "      - artex-enrich\n"
            "      - artex-health-check\n"
            "  sel_path:\n"
            "    path|startswith:\n"
            "      - /.env\n"
            "      - /openapi.json\n"
            "  condition: sel_ua or sel_path\n"
        ),
    },
    {
        "bundle_id": "prepkg-clickfix-infostealer-sigma",
        "name": "ClickFix Pipe-to-Shell Execution Detection",
        "format_kind": "sigma",
        "raw_content": (
            "title: ClickFix Pipe-to-Shell Execution Detection\n"
            "id: 9b7c4a10-5c11-4d22-9101-000000000002\n"
            "level: critical\n"
            "tags:\n"
            "  - attack.t1059\n"
            "  - attack.t1204\n"
            "  - attack.t1555\n"
            "detection:\n"
            "  sel_cmd:\n"
            "    command_line|re: '(?:curl|wget)[^|]{1,120}\\|\\s*(?:sh|bash|zsh)'\n"
            "  condition: sel_cmd\n"
        ),
    },
    {
        "bundle_id": "prepkg-umber-finch-yara",
        "name": "Covert Desktop Sidecar Unlock Marker",
        "format_kind": "yara",
        "raw_content": (
            "rule Karak_Covert_Sidecar_Unlock {\n"
            "    meta:\n"
            '        description = "Detects covert sidecar unlock markers (T1027, T1574)"\n'
            "    strings:\n"
            '        $s1 = "device_check_token"\n'
            '        $s2 = "umber-finch.bin"\n'
            "    condition:\n"
            "        any of them\n"
            "}\n"
        ),
    },
    {
        "bundle_id": "prepkg-c2-probe-suricata",
        "name": "Outbound ARTEX / OOB Probe Signature",
        "format_kind": "suricata",
        "raw_content": (
            'alert http $HOME_NET any -> $EXTERNAL_NET any '
            '(msg:"Karak Keysquid ARTEX Probe"; flow:to_server,established; '
            'content:"artex-enrich"; metadata:mitre_technique_id T1071, mitre_technique_id T1595; '
            'sid:9500001; rev:1;)\n'
        ),
    },
    {
        "bundle_id": "prepkg-swarm-stix21",
        "name": "Karak Agent Swarm Documentation IOC Bundle",
        "format_kind": "stix21",
        "raw_content": json.dumps(
            {
                "type": "bundle",
                "id": "bundle--9b7c4a10-5c11-4d22-9101-000000000005",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--9b7c4a10-5c11-4d22-9101-000000000015",
                        "name": "Documented Swarm Probe IP",
                        "pattern": "[ipv4-addr:value = '198.51.100.77']",
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": "T1595"},
                            {"source_name": "mitre-attack", "external_id": "T1190"},
                        ],
                    }
                ],
            },
            sort_keys=True,
        ),
    },
)


def get_prepackaged_bundles() -> tuple[dict[str, str], ...]:
    """Return immutable copies of Karak's clean-room pre-packaged defensive bundles."""
    return tuple(dict(b) for b in PREPACKAGED_BUNDLES)


def stage_prepackaged_bundles(
    db: ledger.DB,
    *,
    staged_by: str,
    now: int,
) -> tuple[IntelHubBundle, ...]:
    """Stage all pre-packaged defensive bundles for 2-person human review."""
    out: list[IntelHubBundle] = []
    for item in PREPACKAGED_BUNDLES:
        out.append(
            stage_bundle(
                db,
                bundle_id=item["bundle_id"],
                name=item["name"],
                format_kind=item["format_kind"],
                raw_content=item["raw_content"],
                staged_by=staged_by,
                now=now,
            )
        )
    return tuple(out)
