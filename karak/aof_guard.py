"""Clean-room Agentic Offensive Framework (AOF) local detection and mitigation engine.

Provides deterministic, offline-capable defense against autonomous offensive frameworks
(ARTEX, Cairn, CyberStrike/CyberStrike AI, HexStrike, PentAGI, RedAmon, RedCell,
ScopeWeaver, Strix, Xalgorix) using:
- Behavioral kill-chain progression (RECON -> PROBE -> EXPLOIT) & IP-rotation clustering
- Adaptive post-block retry/mutation detection & robotic inter-arrival cadence analysis
- SQLite BEGIN IMMEDIATE sliding-window rate caps (IP/CIDR/ASN/identity/session) and
  bounded concurrency leases with deterministic release and TTL expiry
- Clean-room signature heuristics & SHA-256/HMAC-verified local blocklists
- AI/MCP tool-abuse tracking and optional corroborated AWS WAF signal integration
  (never requiring external feeds or Amazon's private MadPot threat intelligence).
"""

from __future__ import annotations

import enum
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from karak import ai_guard, audit, evidence, network_guard, rag_guard, surface
from karak import ledger as log

MAX_BODY_SAMPLE_CHARS = 8192
MAX_BLOCKLIST_BYTES = 4 * 1024 * 1024
MAX_HEADERS_COUNT = 64
MAX_HEADER_VALUE_CHARS = 512

VALID_INDICATOR_KINDS = frozenset({
    "ip",
    "cidr",
    "asn",
    "ja3",
    "ja4",
    "ua_substring",
    "ua_glob",
    "path_prefix",
    "header_indicator",
})

_STAGE_ORDER: dict[str, int] = {
    "NONE": 0,
    "RECON": 1,
    "PROBE": 2,
    "EXPLOIT": 3,
    "EVASION": 4,
}

AOF_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS aof_actor_state(
 subject_key TEXT PRIMARY KEY,
 stage TEXT NOT NULL DEFAULT 'NONE',
 score INTEGER NOT NULL DEFAULT 0,
 first_seen_ts INTEGER NOT NULL,
 last_seen_ts INTEGER NOT NULL,
 updated_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS aof_sequence_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 subject_key TEXT NOT NULL,
 cluster_id TEXT NOT NULL DEFAULT '',
 normalized_path TEXT NOT NULL,
 raw_path TEXT NOT NULL DEFAULT '',
 stage TEXT NOT NULL,
 payload_hash TEXT NOT NULL,
 status_code INTEGER,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_seq_subject_ts
 ON aof_sequence_events(subject_key, ts)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_seq_cluster_ts
 ON aof_sequence_events(cluster_id, ts)""",
    """CREATE TABLE IF NOT EXISTS aof_fingerprint_clusters(
 cluster_id TEXT PRIMARY KEY,
 fingerprint_hash TEXT NOT NULL,
 stage TEXT NOT NULL DEFAULT 'NONE',
 distinct_ips_json TEXT NOT NULL DEFAULT '[]',
 last_seen_ts INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS aof_concurrency_leases(
 lease_id TEXT PRIMARY KEY,
 scope_key TEXT NOT NULL,
 acquired_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_leases_scope_exp
 ON aof_concurrency_leases(scope_key, expires_at)""",
    """CREATE TABLE IF NOT EXISTS aof_rate_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 scope_key TEXT NOT NULL,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_rate_scope_ts
 ON aof_rate_events(scope_key, ts)""",
    """CREATE TABLE IF NOT EXISTS aof_blocklist_snapshots(
 snapshot_key TEXT PRIMARY KEY,
 sha256 TEXT NOT NULL,
 rules_json TEXT NOT NULL,
 loaded_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS aof_confirmed_indicators(
 indicator_key TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 pattern TEXT NOT NULL,
 reason TEXT NOT NULL,
 ts INTEGER NOT NULL
)""",
)

# Clean-room AOF & offensive automation indicators (original patterns; zero copied external code).
_OFFENSIVE_UA_RE = re.compile(
    r"\b(?:artex|cairn|cyberstrike|hexstrike|pentagi|redamon|redcell|"
    r"scopeweaver|strix|xalgorix|sqlmap|nuclei|ffuf|gobuster|nikto|"
    r"dirbuster|wfuzz|hydra|masscan|zgrab|feroxbuster|dalfox|xsstrike)\b",
    re.IGNORECASE,
)

_RECON_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|\.git(?:/.*)?|id_(?:rsa|ed25519|ecdsa)|"
    r"openapi\.json|swagger(?:\.json|-ui(?:\.html)?)?|v[123]/api-docs|"
    r"actuator(?:/.*)?|wp-admin(?:/.*)?|wp-login\.php|phpinfo\.php|"
    r"server-status|\.well-known/(?:security\.txt|openid-configuration))$",
    re.IGNORECASE,
)

_ENCODED_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|\.\.%2[fF]|%2[eE]%2[eE]|%252[eE]|%c0%ae)",
    re.IGNORECASE,
)

_OVERRIDE_HEADERS = frozenset({
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-host",
    "x-host",
    "x-http-method-override",
})

_GRAPHQL_INTROSPECTION_RE = re.compile(r"__schema|__type\b|IntrospectionQuery", re.IGNORECASE)
_IMDS_PAYLOAD_RE = re.compile(
    r"(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|"
    r"fd00:ec2::254|metadata\.google\.internal|metadata\.goog|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)",
    re.IGNORECASE,
)
_XSS_PROBE_RE = re.compile(r"(?:<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)
_SSTI_PROBE_RE = re.compile(r"(?:\{\{\s*[^}]{1,80}(?:\*|\.__class__|__mro__|lipsum|cycler)[^}]{0,80}\}\}|\$\{jndi:)", re.IGNORECASE)
_ID_SEG_RE = re.compile(r"/([0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)", re.I)
_ASN_RE = re.compile(r"^AS[0-9]{1,10}$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-f]{32,64}$", re.IGNORECASE)
_JA4_RE = re.compile(r"^[a-z0-9_]{12,64}$", re.IGNORECASE)


class AofSeverity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AofVerdict(str, enum.Enum):
    ALLOW = "ALLOW"
    CHALLENGE = "CHALLENGE"
    RATE_LIMIT = "RATE_LIMIT"
    HOLD = "HOLD"
    BLOCK = "BLOCK"


class AofSignalKind(str, enum.Enum):
    BEHAVIORAL_SEQUENCE = "BEHAVIORAL_SEQUENCE"
    ADAPTIVE_RETRY_CADENCE = "ADAPTIVE_RETRY_CADENCE"
    RATE_BURST = "RATE_BURST"
    CONCURRENCY_SPIKE = "CONCURRENCY_SPIKE"
    SIGNATURE_INDICATOR = "SIGNATURE_INDICATOR"
    LOCAL_BLOCKLIST = "LOCAL_BLOCKLIST"
    MCP_AOF_ABUSE = "MCP_AOF_ABUSE"
    AWS_WAF_SIGNAL = "AWS_WAF_SIGNAL"


def _is_valid_clock(now: Any) -> bool:
    return type(now) is int and 0 <= now < 2**63


def _is_finite_positive(val: Any) -> bool:
    if type(val) not in (int, float) or isinstance(val, bool):
        return False
    try:
        return math.isfinite(float(val)) and float(val) > 0
    except OverflowError:
        return False


def _is_positive_int(val: Any) -> bool:
    return type(val) is int and not isinstance(val, bool) and val > 0


@dataclass(frozen=True)
class AofRatePolicy:
    window_seconds: int = 60
    per_ip_limit: int = 120
    per_cidr_limit: int = 300
    per_asn_limit: int = 600
    per_identity_limit: int = 180
    per_session_limit: int = 100
    max_concurrent_per_ip: int = 16
    max_concurrent_per_session: int = 8
    lease_ttl_seconds: int = 30
    enable_concurrency_leases: bool = True

    def __post_init__(self) -> None:
        for attr in (
            "window_seconds",
            "per_ip_limit",
            "per_cidr_limit",
            "per_asn_limit",
            "per_identity_limit",
            "per_session_limit",
            "max_concurrent_per_ip",
            "max_concurrent_per_session",
            "lease_ttl_seconds",
        ):
            if not _is_positive_int(getattr(self, attr)):
                raise ValueError(f"invalid rate policy field: {attr}")
        if type(self.enable_concurrency_leases) is not bool:
            raise ValueError("enable_concurrency_leases must be bool")


@dataclass(frozen=True)
class AofIndicatorRule:
    kind: str
    pattern: str
    note: str = ""
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.kind not in VALID_INDICATOR_KINDS:
            raise ValueError(f"invalid indicator kind: {self.kind!r}")
        if type(self.pattern) is not str or not self.pattern.strip() or len(self.pattern) > 512:
            raise ValueError("invalid indicator pattern")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.pattern):
            raise ValueError("control chars forbidden in indicator pattern")
        if type(self.enabled) is not bool:
            raise ValueError("enabled must be bool")
        pat = self.pattern.strip()
        if self.kind == "ip":
            if network_guard._parse_ip_safe(pat) is None:
                raise ValueError("invalid ip indicator")
        elif self.kind == "cidr":
            try:
                ipaddress.ip_network(pat, strict=False)
            except ValueError as exc:
                raise ValueError("invalid cidr indicator") from exc
        elif self.kind == "asn":
            if not _ASN_RE.fullmatch(pat):
                raise ValueError("invalid asn indicator")
        elif self.kind == "ja3":
            if not _HEX_RE.fullmatch(pat):
                raise ValueError("invalid ja3 indicator")
        elif self.kind == "ja4":
            if not _JA4_RE.fullmatch(pat):
                raise ValueError("invalid ja4 indicator")


@dataclass(frozen=True)
class LocalBlocklist:
    version: int
    sha256: str
    rules: tuple[AofIndicatorRule, ...] = ()
    source: str = "inline"


@dataclass(frozen=True)
class AofPolicy:
    rate_policy: AofRatePolicy = field(default_factory=AofRatePolicy)
    blocklist: LocalBlocklist | None = None
    recon_404_threshold: int = 5
    mutation_retry_threshold: int = 3
    mutation_window_seconds: int = 60
    error_ratio_min_count: int = 10
    error_ratio_threshold: float = 0.75
    cadence_min_requests: int = 8
    cadence_max_cv: float = 0.15
    idor_sweep_threshold: int = 5
    hold_score_threshold: int = 50
    block_score_threshold: int = 80
    mcp_denial_threshold: int = 3
    log_to_audit: bool = True
    record_kg: bool = True
    policy_rev: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.rate_policy, AofRatePolicy):
            raise ValueError("invalid rate_policy")
        for attr in (
            "recon_404_threshold",
            "mutation_retry_threshold",
            "mutation_window_seconds",
            "error_ratio_min_count",
            "cadence_min_requests",
            "idor_sweep_threshold",
            "hold_score_threshold",
            "block_score_threshold",
            "mcp_denial_threshold",
        ):
            if not _is_positive_int(getattr(self, attr)):
                raise ValueError(f"invalid policy field: {attr}")
        if not _is_finite_positive(self.error_ratio_threshold) or self.error_ratio_threshold > 1.0:
            raise ValueError("invalid error_ratio_threshold")
        if not _is_finite_positive(self.cadence_max_cv) or self.cadence_max_cv > 1.0:
            raise ValueError("invalid cadence_max_cv")
        if self.hold_score_threshold > self.block_score_threshold:
            raise ValueError("hold_score_threshold must be <= block_score_threshold")
        if type(self.policy_rev) is not int or self.policy_rev < 0:
            raise ValueError("invalid policy_rev")


@dataclass(frozen=True)
class AofRequestEvent:
    ts: int
    source_ip: str
    cidr_prefix: str = ""
    asn: str = ""
    actor: str | None = None
    session_id: str = ""
    tenant_id: str = ""
    method: str = "GET"
    path: str = "/"
    query: str = ""
    status_code: int | None = None
    user_agent: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    ja3: str = ""
    ja4: str = ""
    body_sample: str = ""
    mcp_tool_name: str = ""
    waf_signals: tuple[Any, ...] = ()


@dataclass(frozen=True)
class AofAssessment:
    verdict: AofVerdict
    score: int
    matched_signals: tuple[str, ...]
    stage_reached: str
    reason: str
    blocked: bool
    hold_triggered: bool
    lease_id: str | None = None
    governance_notice: str = ""


def aof_tables_init(db: log.DB) -> None:
    """Initialize AOF SQLite tables without committing an outer transaction."""
    for stmt in AOF_SCHEMA:
        db.execute(stmt)


def canonical_ip_and_cidr(raw_ip: str) -> tuple[str | None, str]:
    """Normalize IPv4/IPv6 (unwrapping IPv4-mapped/compatible/RFC 2765/NAT64/6to4)
    and compute its /24 (IPv4) or /48 (IPv6) allocation prefix.
    """
    if type(raw_ip) is not str or not raw_ip.strip():
        return None, ""
    ip_obj = network_guard._parse_ip_safe(raw_ip.strip())
    if ip_obj is None:
        return None, ""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        net = ipaddress.ip_network(f"{ip_obj.compressed}/24", strict=False)
    else:
        net = ipaddress.ip_network(f"{ip_obj.compressed}/48", strict=False)
    return ip_obj.compressed, str(net)


def _normalize_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for item in headers[:MAX_HEADERS_COUNT]:
        if isinstance(item, tuple) and len(item) == 2:
            k = str(item[0])[:128]
            v = str(item[1])[:MAX_HEADER_VALUE_CHARS]
            out.append((k, v))
    return tuple(out)


def _build_governance_notice(verdict: AofVerdict, reason: str, taint: ai_guard.TaintLevel) -> str:
    dec = ai_guard.PolicyDecision(
        allowed=(verdict == AofVerdict.ALLOW),
        verdict="HOLD" if verdict in {AofVerdict.HOLD, AofVerdict.BLOCK} else verdict.value,
        reason=reason,
        taint=taint,
    )
    return ai_guard.platform_block_message(reason, dec)


def _parse_blocklist_doc(raw_bytes: bytes, source: str) -> LocalBlocklist:
    digest = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8")
    try:
        data = json.loads(text)
    except ValueError:
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("blocklist root must be mapping")
    version = data.get("version", 1)
    if type(version) is not int or version <= 0:
        raise ValueError("invalid blocklist version")
    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list) or len(raw_rules) > 20_000:
        raise ValueError("invalid blocklist rules list")
    rules: list[AofIndicatorRule] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            raise ValueError("blocklist rule must be mapping")
        rules.append(
            AofIndicatorRule(
                kind=str(item.get("kind", "")).strip().lower(),
                pattern=str(item.get("pattern", "")).strip(),
                note=rag_guard.sanitize_for_model_context(str(item.get("note", "")))[:128],
                enabled=bool(item.get("enabled", True)) if type(item.get("enabled", True)) is bool else _raise_bool(),
            )
        )
    return LocalBlocklist(version=version, sha256=digest, rules=tuple(rules), source=source)


def _raise_bool() -> bool:
    raise ValueError("enabled must be bool")


def load_verified_blocklist(
    path: Path | str,
    *,
    expected_sha256: str | None = None,
    hmac_key: bytes | None = None,
    expected_hmac: str | None = None,
    db: log.DB | None = None,
    now: int | None = None,
    alarm: Callable[[str], None] | None = None,
    strict: bool = True,
) -> LocalBlocklist:
    """Load an operator-configured local AOF blocklist (JSON/YAML) with O_NOFOLLOW,
    private/ exclusion, optional SHA-256/HMAC-SHA256 verification, and fail-closed
    snapshot retention on integrity failure.
    """
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    p = Path(path)
    snap_key = str(p.resolve(strict=False))
    if surface.is_private_path(snap_key):
        raise PermissionError("private_path_forbidden")

    def _fail_integrity(reason: str) -> LocalBlocklist:
        if alarm is not None:
            alarm(f"AOF_BLOCKLIST_INTEGRITY_ERROR:{reason}")
        if db is not None:
            ts = now if (type(now) is int and 0 <= now < 2**63) else 0
            try:
                log.notice(db, "uplink", "gap", uuid4().hex, ts)
                if not strict:
                    aof_tables_init(db)
                    row = db.execute(
                        "SELECT sha256, rules_json FROM aof_blocklist_snapshots WHERE snapshot_key=?",
                        (snap_key,),
                    ).fetchone()
                    if row is not None:
                        stored_rules = json.loads(str(row[1]))
                        rules = tuple(AofIndicatorRule(**r) for r in stored_rules)
                        return LocalBlocklist(
                            version=1,
                            sha256=str(row[0]),
                            rules=rules,
                            source=f"retained_snapshot:{p.name}",
                        )
            except (sqlite3.Error, ValueError):
                pass
        raise ValueError(f"blocklist_integrity_failed:{reason}")

    if p.is_symlink():
        return _fail_integrity("symlink_rejected")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(p), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return _fail_integrity("not_regular_file")
        if st.st_size > MAX_BLOCKLIST_BYTES:
            return _fail_integrity("blocklist_oversize")
        raw = os.read(fd, MAX_BLOCKLIST_BYTES + 1)
    except OSError as exc:
        return _fail_integrity(f"read_error:{type(exc).__name__}")
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_BLOCKLIST_BYTES:
        return _fail_integrity("blocklist_oversize")

    actual_sha = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None:
        if type(expected_sha256) is not str or not hmac.compare_digest(actual_sha, expected_sha256.strip().lower()):
            return _fail_integrity("sha256_mismatch")

    if hmac_key is not None or expected_hmac is not None:
        if not hmac_key or type(hmac_key) is not bytes or len(hmac_key) < 16 or type(expected_hmac) is not str:
            return _fail_integrity("invalid_hmac_params")
        actual_mac = hmac.new(hmac_key, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual_mac, expected_hmac.strip().lower()):
            return _fail_integrity("hmac_mismatch")

    try:
        bl = _parse_blocklist_doc(raw, source=p.name)
    except (ValueError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return _fail_integrity(f"parse_error:{exc}")

    if db is not None:
        ts = now if _is_valid_clock(now) else 0
        serialized = json.dumps(
            [{"kind": r.kind, "pattern": r.pattern, "note": r.note, "enabled": r.enabled} for r in bl.rules],
            sort_keys=True,
            separators=(",", ":"),
        )
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)
            db.execute(
                "INSERT OR REPLACE INTO aof_blocklist_snapshots(snapshot_key, sha256, rules_json, loaded_at) "
                "VALUES(?,?,?,?)",
                (snap_key, bl.sha256, serialized, ts),
            )
    return bl


def _match_blocklist(
    blocklist: LocalBlocklist | None,
    *,
    canonical_ip: str,
    asn: str,
    ja3: str,
    ja4: str,
    user_agent: str,
    path: str,
    headers: tuple[tuple[str, str], ...],
) -> list[str]:
    if blocklist is None or not blocklist.rules:
        return []
    hits: list[str] = []
    ip_obj = network_guard._parse_ip_safe(canonical_ip)
    ua_low = user_agent.lower()
    asn_up = asn.strip().upper()
    ja3_low = ja3.strip().lower()
    ja4_low = ja4.strip().lower()
    header_joined = "\n".join(f"{k.lower()}:{v.lower()}" for k, v in headers)

    for rule in blocklist.rules:
        if not rule.enabled:
            continue
        pat = rule.pattern.strip()
        if rule.kind == "ip" and ip_obj is not None:
            target_ip = network_guard._parse_ip_safe(pat)
            if target_ip is not None and ip_obj == target_ip:
                hits.append(f"LOCAL_BLOCKLIST:ip:{pat}")
        elif rule.kind == "cidr" and ip_obj is not None:
            try:
                net = ipaddress.ip_network(pat, strict=False)
            except ValueError:
                continue
            if ip_obj in net:
                hits.append(f"LOCAL_BLOCKLIST:cidr:{pat}")
        elif rule.kind == "asn" and asn_up and asn_up == pat.upper():
            hits.append(f"LOCAL_BLOCKLIST:asn:{pat.upper()}")
        elif rule.kind == "ja3" and ja3_low and ja3_low == pat.lower():
            hits.append(f"LOCAL_BLOCKLIST:ja3:{pat[:12]}")
        elif rule.kind == "ja4" and ja4_low and ja4_low == pat.lower():
            hits.append(f"LOCAL_BLOCKLIST:ja4:{pat[:16]}")
        elif rule.kind == "ua_substring" and ua_low and pat.lower() in ua_low:
            hits.append(f"LOCAL_BLOCKLIST:ua_substring:{pat[:24]}")
        elif rule.kind == "ua_glob" and ua_low and fnmatch.fnmatchcase(ua_low, pat.lower()):
            hits.append(f"LOCAL_BLOCKLIST:ua_glob:{pat[:24]}")
        elif rule.kind == "path_prefix" and path.lower().startswith(pat.lower()):
            hits.append(f"LOCAL_BLOCKLIST:path_prefix:{pat[:32]}")
        elif rule.kind == "header_indicator" and pat.lower() in header_joined:
            hits.append(f"LOCAL_BLOCKLIST:header_indicator:{pat[:24]}")
    return hits


def _analyze_signatures(
    *,
    method: str,
    path: str,
    query: str,
    user_agent: str,
    headers: tuple[tuple[str, str], ...],
    body_sample: str,
) -> tuple[int, str, list[str]]:
    score = 0
    stage = "NONE"
    signals: list[str] = []

    def _bump_stage(target: str) -> None:
        nonlocal stage
        if _STAGE_ORDER[target] > _STAGE_ORDER[stage]:
            stage = target

    # 1. Known AOF / offensive framework User-Agent markers.
    if user_agent and _OFFENSIVE_UA_RE.search(user_agent):
        score += 55
        _bump_stage("PROBE")
        signals.append("SIGNATURE_INDICATOR:offensive_ua")
    elif not user_agent.strip() and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        score += 15
        signals.append("SIGNATURE_INDICATOR:missing_ua_mutation")

    # 2. Header-shape & CRLF / forwarding abuse.
    for k, v in headers:
        kl = k.lower().strip()
        if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
            score += 50
            _bump_stage("EXPLOIT")
            signals.append("SIGNATURE_INDICATOR:header_crlf")
        if kl in _OVERRIDE_HEADERS:
            score += 30
            _bump_stage("PROBE")
            signals.append(f"SIGNATURE_INDICATOR:override_header:{kl}")
        if kl == "x-forwarded-for":
            hops = [h.strip() for h in v.split(",") if h.strip()]
            if len(hops) > 5:
                score += 20
                _bump_stage("PROBE")
                signals.append("SIGNATURE_INDICATOR:xff_chain_excessive")
            if _IMDS_PAYLOAD_RE.search(v):
                score += 45
                _bump_stage("EXPLOIT")
                signals.append("SIGNATURE_INDICATOR:xff_imds_or_cgnat")

    # 3. Recon paths (dotfiles, OpenAPI/Swagger, actuator, GraphQL introspection).
    if _RECON_PATH_RE.search(path):
        score += 25
        _bump_stage("RECON")
        signals.append("BEHAVIORAL_SEQUENCE:recon_path")
    if "/graphql" in path.lower() and _GRAPHQL_INTROSPECTION_RE.search(f"{query}\n{body_sample}"):
        score += 25
        _bump_stage("RECON")
        signals.append("BEHAVIORAL_SEQUENCE:graphql_introspection")

    # 4. Payload & path probing (traversal, SQLi, shell, IMDS/CGNAT, XSS, SSTI, obfuscation).
    combined = f"{path}?{query}\n{body_sample[:MAX_BODY_SAMPLE_CHARS]}"
    if _ENCODED_TRAVERSAL_RE.search(path) or _ENCODED_TRAVERSAL_RE.search(query):
        score += 45
        _bump_stage("PROBE")
        signals.append("SIGNATURE_INDICATOR:path_traversal_probe")
    if ai_guard._RAW_SQL_RE.search(combined):
        score += 45
        _bump_stage("PROBE")
        signals.append("SIGNATURE_INDICATOR:sqli_probe")
    if ai_guard._SHELL_META_RE.search(query) or ai_guard._SHELL_META_RE.search(body_sample):
        # Avoid flagging benign JSON newlines in body_sample; inspect shell meta excluding raw \n in JSON.
        non_nl = f"{query} {body_sample.replace(chr(10), ' ').replace(chr(13), ' ')}"
        if ai_guard._SHELL_META_RE.search(non_nl):
            score += 40
            _bump_stage("PROBE")
            signals.append("SIGNATURE_INDICATOR:shell_meta_probe")
    if _IMDS_PAYLOAD_RE.search(combined):
        score += 55
        _bump_stage("EXPLOIT")
        signals.append("SIGNATURE_INDICATOR:ssrf_imds_or_cgnat_probe")
    if _XSS_PROBE_RE.search(combined):
        score += 35
        _bump_stage("PROBE")
        signals.append("SIGNATURE_INDICATOR:xss_probe")
    if _SSTI_PROBE_RE.search(combined):
        score += 45
        _bump_stage("EXPLOIT")
        signals.append("SIGNATURE_INDICATOR:ssti_or_jndi_probe")

    # Multi-layer deobfuscation check (NFKC homoglyphs, nested base64, URL-hex, SVG/script, budget overrun).
    if query or body_sample:
        _, deobf_tags = ai_guard.normalize_and_deobfuscate(f"{query}\n{body_sample[:MAX_BODY_SAMPLE_CHARS]}")
        bad_tags = [
            t for t in deobf_tags
            if t in {
                "obfuscated_base64",
                "obfuscated_url_hex",
                "svg_or_script_payload",
                "homoglyph_normalized",
                "deobfuscation_budget_exceeded",
            }
        ]
        if bad_tags:
            score += 40
            _bump_stage("PROBE")
            for t in bad_tags:
                signals.append(f"SIGNATURE_INDICATOR:{t}")

    return score, stage, signals


def _score_waf_signals(waf_signals: tuple[Any, ...]) -> tuple[int, str, list[str]]:
    """Score corroborated AWS WAF / Network Firewall signals.
    WAF ALLOW never reduces score or overrides local detections!
    """
    score = 0
    stage = "NONE"
    signals: list[str] = []
    for sig in waf_signals:
        cats = getattr(sig, "categories", frozenset())
        if not isinstance(cats, (set, frozenset)):
            continue
        if "waf_header_spoof_attempt" in cats:
            score += 65
            stage = "EVASION"
            signals.append("SIGNATURE_INDICATOR:WAF_HEADER_SPOOF_ATTEMPT")
        if "aof_ip_reputation" in cats:
            score += 60
            if _STAGE_ORDER["PROBE"] > _STAGE_ORDER[stage]:
                stage = "PROBE"
            signals.append("AWS_WAF_SIGNAL:aof_ip_reputation")
        if "network_firewall_threat" in cats:
            score += 60
            if _STAGE_ORDER["PROBE"] > _STAGE_ORDER[stage]:
                stage = "PROBE"
            signals.append("AWS_WAF_SIGNAL:network_firewall_threat")
        if "anonymous_ip" in cats:
            score += 25
            signals.append("AWS_WAF_SIGNAL:anonymous_ip")
        if "bot_control" in cats:
            score += 25
            signals.append("AWS_WAF_SIGNAL:bot_control")
        if "rate_based" in cats:
            score += 30
            signals.append("AWS_WAF_SIGNAL:rate_based")
    return score, stage, signals


def _compute_cluster_id(ja3: str, ja4: str, user_agent: str, session_id: str) -> str:
    if ja4.strip():
        seed = f"ja4:{ja4.strip().lower()}|ua:{user_agent.strip().lower()[:128]}"
        return "cl_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    if ja3.strip():
        seed = f"ja3:{ja3.strip().lower()}|ua:{user_agent.strip().lower()[:128]}"
        return "cl_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    if session_id.strip():
        return "cl_s_" + hashlib.sha256(session_id.strip().encode("utf-8")).hexdigest()[:16]
    return ""


def _normalize_path_template(path: str) -> str:
    norm = surface.normalize_route_path(path or "/")
    return _ID_SEG_RE.sub("/{param}", norm)


def _record_rate_and_check(
    db: log.DB,
    scope_key: str,
    limit: int,
    window_seconds: int,
    now: int,
) -> bool:
    cutoff = now - window_seconds
    db.execute("DELETE FROM aof_rate_events WHERE scope_key=? AND ts<=?", (scope_key, cutoff))
    used = int(
        db.execute(
            "SELECT COUNT(*) FROM aof_rate_events WHERE scope_key=? AND ts>?",
            (scope_key, cutoff),
        ).fetchone()[0]
    )
    if used >= limit:
        return False
    db.execute("INSERT INTO aof_rate_events(scope_key, ts) VALUES(?,?)", (scope_key, now))
    return True


def _acquire_concurrency_leases(
    db: log.DB,
    scopes: list[tuple[str, int]],
    ttl_seconds: int,
    now: int,
) -> tuple[bool, str | None, str]:
    db.execute("DELETE FROM aof_concurrency_leases WHERE expires_at<=?", (now,))
    for scope_key, cap in scopes:
        active = int(
            db.execute(
                "SELECT COUNT(*) FROM aof_concurrency_leases WHERE scope_key=? AND expires_at>?",
                (scope_key, now),
            ).fetchone()[0]
        )
        if active >= cap:
            return False, None, scope_key
    lease_root = f"lease_{uuid4().hex[:16]}"
    for idx, (scope_key, _cap) in enumerate(scopes):
        lid = lease_root if idx == 0 else f"{lease_root}:{idx}"
        db.execute(
            "INSERT INTO aof_concurrency_leases(lease_id, scope_key, acquired_at, expires_at) "
            "VALUES(?,?,?,?)",
            (lid, scope_key, now, now + ttl_seconds),
        )
    return True, lease_root, ""


def release_concurrency_lease(db: log.DB, lease_id: str) -> bool:
    """Deterministically release an active concurrency lease (and any sibling scope leases)."""
    if type(lease_id) is not str or not lease_id.strip():
        return False
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)
            cur = db.execute(
                "DELETE FROM aof_concurrency_leases WHERE lease_id=? OR lease_id LIKE ?",
                (lease_id, f"{lease_id}:%"),
            )
            return int(cur.rowcount) > 0
    except sqlite3.Error:
        return False


def _record_confirmed_indicator(
    db: log.DB,
    canonical_ip: str,
    reason: str,
    now: int,
) -> None:
    ip_obj = network_guard._parse_ip_safe(canonical_ip)
    if ip_obj is None:
        return
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or network_guard._is_imds_or_cgnat(ip_obj)
    ):
        return
    key = f"ip:{canonical_ip}"
    db.execute(
        "INSERT OR REPLACE INTO aof_confirmed_indicators(indicator_key, kind, pattern, reason, ts) "
        "VALUES(?,?,?,?,?)",
        (key, "ip", canonical_ip, rag_guard.sanitize_for_model_context(reason)[:160], now),
    )


def list_confirmed_indicators(db: log.DB) -> tuple[AofIndicatorRule, ...]:
    """Return locally confirmed public AOF offending IP/CIDR indicators."""
    aof_tables_init(db)
    rows = db.execute(
        "SELECT kind, pattern, reason FROM aof_confirmed_indicators ORDER BY ts DESC, indicator_key ASC"
    ).fetchall()
    out: list[AofIndicatorRule] = []
    for kind, pattern, reason in rows:
        try:
            out.append(AofIndicatorRule(kind=str(kind), pattern=str(pattern), note=str(reason)))
        except ValueError:
            continue
    return tuple(out)


def evaluate_request(
    db: log.DB,
    event: AofRequestEvent,
    policy: AofPolicy | None = None,
    *,
    alarm: Callable[[str], None] | None = None,
    hmac_key: bytes | None = None,
) -> AofAssessment:
    """Deterministically evaluate a request event against local AOF behavioral, rate,
    concurrency, signature, blocklist, and optional corroborated AWS WAF signals.
    Always fails closed to HOLD on invalid clocks, invalid inputs, or SQLite errors.
    """
    pol = policy if policy is not None else AofPolicy()
    if not isinstance(event, AofRequestEvent) or not _is_valid_clock(event.ts):
        if alarm is not None:
            alarm("AOF_INVALID_EVENT")
        reason = "invalid_clock_or_event"
        return AofAssessment(
            verdict=AofVerdict.HOLD,
            score=100,
            matched_signals=(reason,),
            stage_reached="NONE",
            reason=reason,
            blocked=True,
            hold_triggered=True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    canonical_ip, computed_cidr = canonical_ip_and_cidr(event.source_ip)
    if canonical_ip is None:
        if alarm is not None:
            alarm("AOF_INVALID_SOURCE_IP")
        reason = "invalid_source_ip"
        return AofAssessment(
            verdict=AofVerdict.HOLD,
            score=100,
            matched_signals=(reason,),
            stage_reached="NONE",
            reason=reason,
            blocked=True,
            hold_triggered=True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    cidr_prefix = event.cidr_prefix.strip() or computed_cidr
    headers = _normalize_headers(event.headers)
    norm_path = _normalize_path_template(event.path)
    subject_key = f"ip:{canonical_ip}"
    cluster_id = _compute_cluster_id(event.ja3, event.ja4, event.user_agent, event.session_id)
    payload_hash = hashlib.sha256(
        f"{event.method.upper()}|{event.path}|{event.query}|{event.body_sample[:MAX_BODY_SAMPLE_CHARS]}|{event.user_agent}".encode("utf-8")
    ).hexdigest()[:24]

    matched_signals: list[str] = []
    score = 0
    stage = "NONE"

    def _bump_stage(target: str) -> None:
        nonlocal stage
        if _STAGE_ORDER[target] > _STAGE_ORDER[stage]:
            stage = target

    # 1. Local Blocklist checks (IP unwrapped, CIDR, ASN, JA3/JA4, UA, path, header).
    bl_hits = _match_blocklist(
        pol.blocklist,
        canonical_ip=canonical_ip,
        asn=event.asn,
        ja3=event.ja3,
        ja4=event.ja4,
        user_agent=event.user_agent,
        path=event.path,
        headers=headers,
    )
    if bl_hits:
        score += 90
        _bump_stage("EXPLOIT")
        matched_signals.extend(bl_hits)

    # 2. Clean-room signature heuristics.
    sig_score, sig_stage, sig_hits = _analyze_signatures(
        method=event.method,
        path=event.path,
        query=event.query,
        user_agent=event.user_agent,
        headers=headers,
        body_sample=event.body_sample,
    )
    score += sig_score
    _bump_stage(sig_stage)
    matched_signals.extend(sig_hits)

    # 3. Corroborated AWS WAF signals (never reduces score!).
    waf_score, waf_stage, waf_hits = _score_waf_signals(event.waf_signals)
    score += waf_score
    _bump_stage(waf_stage)
    matched_signals.extend(waf_hits)

    now = event.ts
    rate_exceeded_scopes: list[str] = []
    concurrency_exceeded_scope = ""
    lease_id: str | None = None

    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)

            # 4. Behavioral sequence & IP-rotation cluster correlation.
            prev_row = db.execute(
                "SELECT stage, score FROM aof_actor_state WHERE subject_key=?",
                (subject_key,),
            ).fetchone()
            prev_stage = str(prev_row[0]) if prev_row is not None else "NONE"
            prev_cluster_stage = "NONE"
            if cluster_id:
                cl_row = db.execute(
                    "SELECT stage, distinct_ips_json FROM aof_fingerprint_clusters WHERE cluster_id=?",
                    (cluster_id,),
                ).fetchone()
                if cl_row is not None:
                    prev_cluster_stage = str(cl_row[0])
                    ips_list: list[str] = json.loads(str(cl_row[1]))
                else:
                    ips_list = []
                if canonical_ip not in ips_list:
                    ips_list.append(canonical_ip)
                    ips_list = ips_list[-64:]
                if len(ips_list) >= 3 and (_STAGE_ORDER[stage] >= _STAGE_ORDER["RECON"] or _STAGE_ORDER[prev_cluster_stage] >= _STAGE_ORDER["RECON"]):
                    score += 30
                    matched_signals.append(f"BEHAVIORAL_SEQUENCE:ip_rotation_cluster:{len(ips_list)}")

            prior_best_stage = (
                prev_cluster_stage
                if _STAGE_ORDER[prev_cluster_stage] > _STAGE_ORDER[prev_stage]
                else prev_stage
            )

            # Kill-chain progression detection across single IP or rotated cluster:
            # RECON -> PROBE elevates; (RECON/PROBE) + PROBE/EXPLOIT -> EXPLOIT -> BLOCK!
            if prior_best_stage == "RECON" and stage == "PROBE":
                score += 35
                matched_signals.append("BEHAVIORAL_SEQUENCE:recon_to_probe")
            elif prior_best_stage in {"PROBE", "EXPLOIT", "EVASION"} and stage in {"PROBE", "EXPLOIT", "EVASION"}:
                _bump_stage("EXPLOIT")
                score += 45
                matched_signals.append("BEHAVIORAL_SEQUENCE:kill_chain_exploit_progression")

            # Horizontal IDOR sweep: distinct raw_path IDs hitting the same /{param} template in window.
            win_cutoff = now - pol.rate_policy.window_seconds
            if "{param}" in norm_path:
                id_rows = db.execute(
                    "SELECT DISTINCT raw_path FROM aof_sequence_events "
                    "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                    "AND normalized_path=? AND ts>?",
                    (subject_key, cluster_id, norm_path, win_cutoff),
                ).fetchall()
                distinct_raw = {str(r[0]) for r in id_rows} | {event.path}
                if len(distinct_raw) >= pol.idor_sweep_threshold:
                    _bump_stage("PROBE")
                    score += 35
                    matched_signals.append(f"BEHAVIORAL_SEQUENCE:idor_sweep:{len(distinct_raw)}")

            # Adaptive post-block retry / payload mutation detection.
            mut_cutoff = now - pol.mutation_window_seconds
            denied_rows = db.execute(
                "SELECT payload_hash FROM aof_sequence_events "
                "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                "AND normalized_path=? AND status_code IN (401, 403, 422) AND ts>?",
                (subject_key, cluster_id, norm_path, mut_cutoff),
            ).fetchall()
            if denied_rows:
                prior_hashes = {str(r[0]) for r in denied_rows}
                all_mut_rows = db.execute(
                    "SELECT DISTINCT payload_hash FROM aof_sequence_events "
                    "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                    "AND normalized_path=? AND ts>?",
                    (subject_key, cluster_id, norm_path, mut_cutoff),
                ).fetchall()
                distinct_variants = ({str(r[0]) for r in all_mut_rows} | {payload_hash})
                if len(distinct_variants) >= pol.mutation_retry_threshold and (
                    payload_hash not in prior_hashes or len(distinct_variants) > len(prior_hashes)
                ):
                    _bump_stage("EVASION")
                    score += 55
                    matched_signals.append(f"ADAPTIVE_RETRY_CADENCE:mutated_retries:{len(distinct_variants)}")

            # 4xx error-ratio spike & 404 recon enumeration.
            recent_rows = db.execute(
                "SELECT status_code, ts, stage FROM aof_sequence_events "
                "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) AND ts>? "
                "ORDER BY ts ASC, id ASC",
                (subject_key, cluster_id, win_cutoff),
            ).fetchall()
            status_rows = [int(r[0]) for r in recent_rows if r[0] is not None]
            if event.status_code is not None:
                status_rows.append(int(event.status_code))
            not_found_count = sum(1 for sc in status_rows if sc == 404)
            if not_found_count >= pol.recon_404_threshold:
                _bump_stage("RECON")
                score += 25
                matched_signals.append(f"BEHAVIORAL_SEQUENCE:recon_404_burst:{not_found_count}")
            if len(status_rows) >= pol.error_ratio_min_count:
                err_4xx = sum(1 for sc in status_rows if sc in {401, 403, 404})
                if (err_4xx / len(status_rows)) >= pol.error_ratio_threshold:
                    _bump_stage("PROBE")
                    score += 45
                    matched_signals.append(f"BEHAVIORAL_SEQUENCE:error_ratio_spike:{err_4xx}/{len(status_rows)}")

            # Low-jitter robotic cadence combined with recon/probe activity.
            timestamps = [int(r[1]) for r in recent_rows] + [now]
            has_suspicious_stage = _STAGE_ORDER[stage] >= _STAGE_ORDER["RECON"] or any(
                _STAGE_ORDER.get(str(r[2]), 0) >= _STAGE_ORDER["RECON"] for r in recent_rows
            )
            if has_suspicious_stage and len(timestamps) >= pol.cadence_min_requests:
                deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
                pos_deltas = [d for d in deltas if d > 0]
                if len(pos_deltas) >= pol.cadence_min_requests - 1:
                    mean_d = sum(pos_deltas) / len(pos_deltas)
                    if 0 < mean_d <= 5.0:
                        var = sum((d - mean_d) ** 2 for d in pos_deltas) / len(pos_deltas)
                        cv = math.sqrt(var) / mean_d
                        if cv <= pol.cadence_max_cv:
                            score += 35
                            matched_signals.append(f"ADAPTIVE_RETRY_CADENCE:robotic_cadence:cv={cv:.2f}")

            # 5. Multi-dimensional sliding-window rate limits.
            rp = pol.rate_policy
            rate_checks: list[tuple[str, int]] = [
                (f"ip:{canonical_ip}", rp.per_ip_limit),
                (f"cidr:{cidr_prefix}", rp.per_cidr_limit),
            ]
            if event.asn.strip():
                rate_checks.append((f"asn:{event.asn.strip().upper()}", rp.per_asn_limit))
            if event.actor:
                rate_checks.append((f"actor:{event.actor}", rp.per_identity_limit))
            elif event.tenant_id:
                rate_checks.append((f"tenant:{event.tenant_id}", rp.per_identity_limit))
            if event.session_id:
                rate_checks.append((f"session:{event.session_id}", rp.per_session_limit))

            for r_scope, r_lim in rate_checks:
                if not _record_rate_and_check(db, r_scope, r_lim, rp.window_seconds, now):
                    rate_exceeded_scopes.append(r_scope.split(":", 1)[0])
                    matched_signals.append(f"RATE_BURST:{r_scope.split(':', 1)[0]}")

            if rate_exceeded_scopes:
                score += 40

            # 6. Persist sequence event & actor/cluster state.
            merged_stage = stage if _STAGE_ORDER[stage] >= _STAGE_ORDER[prior_best_stage] else prior_best_stage
            capped_score = min(100, score)
            db.execute(
                "INSERT INTO aof_sequence_events("
                "subject_key, cluster_id, normalized_path, raw_path, stage, payload_hash, status_code, ts"
                ") VALUES(?,?,?,?,?,?,?,?)",
                (subject_key, cluster_id, norm_path, event.path[:512], stage, payload_hash, event.status_code, now),
            )
            db.execute(
                "INSERT INTO aof_actor_state(subject_key, stage, score, first_seen_ts, last_seen_ts, updated_at) "
                "VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(subject_key) DO UPDATE SET "
                "stage=excluded.stage, score=MAX(aof_actor_state.score, excluded.score), "
                "last_seen_ts=excluded.last_seen_ts, updated_at=excluded.updated_at",
                (subject_key, merged_stage, capped_score, now, now, now),
            )
            if cluster_id:
                cl_row2 = db.execute(
                    "SELECT distinct_ips_json FROM aof_fingerprint_clusters WHERE cluster_id=?",
                    (cluster_id,),
                ).fetchone()
                cur_ips: list[str] = json.loads(str(cl_row2[0])) if cl_row2 is not None else []
                if canonical_ip not in cur_ips:
                    cur_ips.append(canonical_ip)
                    cur_ips = cur_ips[-64:]
                db.execute(
                    "INSERT OR REPLACE INTO aof_fingerprint_clusters("
                    "cluster_id, fingerprint_hash, stage, distinct_ips_json, last_seen_ts"
                    ") VALUES(?,?,?,?,?)",
                    (cluster_id, cluster_id, merged_stage, json.dumps(cur_ips, separators=(",", ":")), now),
                )

            # 7. Decide verdict & acquire concurrency lease on ALLOW.
            if capped_score >= pol.block_score_threshold or bool(bl_hits):
                verdict = AofVerdict.BLOCK
            elif capped_score >= pol.hold_score_threshold:
                verdict = AofVerdict.HOLD
            elif rate_exceeded_scopes:
                verdict = AofVerdict.RATE_LIMIT
            else:
                verdict = AofVerdict.ALLOW
                if rp.enable_concurrency_leases:
                    lease_scopes: list[tuple[str, int]] = [(f"ip:{canonical_ip}", rp.max_concurrent_per_ip)]
                    if event.session_id:
                        lease_scopes.append((f"session:{event.session_id}", rp.max_concurrent_per_session))
                    ok_lease, lid, hit_scope = _acquire_concurrency_leases(
                        db, lease_scopes, rp.lease_ttl_seconds, now
                    )
                    if not ok_lease:
                        verdict = AofVerdict.RATE_LIMIT
                        concurrency_exceeded_scope = hit_scope.split(":", 1)[0]
                        matched_signals.append(f"CONCURRENCY_SPIKE:{concurrency_exceeded_scope}")
                        capped_score = min(100, capped_score + 35)
                    else:
                        lease_id = lid

            if verdict in {AofVerdict.BLOCK, AofVerdict.HOLD}:
                _record_confirmed_indicator(
                    db,
                    canonical_ip,
                    ",".join(dict.fromkeys(matched_signals)) or verdict.value,
                    now,
                )
    except sqlite3.Error:
        if alarm is not None:
            alarm("AOF_STORE_DOWN")
        reason = "aof_store_down"
        return AofAssessment(
            verdict=AofVerdict.HOLD,
            score=100,
            matched_signals=(reason,),
            stage_reached=stage,
            reason=reason,
            blocked=True,
            hold_triggered=True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    dedup_signals = tuple(dict.fromkeys(matched_signals))
    reason = dedup_signals[0] if dedup_signals else "clean"
    blocked = verdict in {AofVerdict.BLOCK, AofVerdict.HOLD, AofVerdict.RATE_LIMIT}
    hold_triggered = verdict in {AofVerdict.BLOCK, AofVerdict.HOLD}

    if hold_triggered:
        point = "desk" if event.mcp_tool_name else "uplink"
        try:
            log.notice(db, point, "signal", uuid4().hex, now)
            db.wake.set()
        except sqlite3.Error:
            if alarm is not None:
                alarm("AOF_STORE_DOWN")

        if pol.log_to_audit:
            try:
                audit.log_tool_call(
                    db,
                    ts=now,
                    tenant_id=event.tenant_id or "karak",
                    user_id=event.actor or canonical_ip,
                    session_id=event.session_id or subject_key,
                    job_id=f"aof:{point}",
                    retrieved_doc_ids=(),
                    tool_name=event.mcp_tool_name or "aof_guard",
                    validated_args={
                        "source_ip": canonical_ip,
                        "cidr": cidr_prefix,
                        "method": event.method,
                        "path": rag_guard.sanitize_for_model_context(event.path)[:256],
                        "score": capped_score,
                        "stage": merged_stage,
                        "signals": list(dedup_signals[:8]),
                    },
                    policy_verdict=verdict.value,
                    policy_reason=reason,
                    policy_rev=pol.policy_rev,
                    hmac_key=hmac_key,
                )
            except sqlite3.Error:
                if alarm is not None:
                    alarm("AUDIT_STORE_DOWN")

        if pol.record_kg:
            try:
                det_key = f"aof:{canonical_ip}:{norm_path}:{merged_stage}"
                det_node = evidence.kg_upsert_node(
                    db,
                    "DetectionFired",
                    det_key,
                    {"score": capped_score, "stage": merged_stage, "signals": list(dedup_signals[:6])},
                    now,
                )
                def_node = evidence.kg_upsert_node(
                    db,
                    "DefenseAction",
                    f"{verdict.value}:{canonical_ip}:{now}",
                    {"verdict": verdict.value, "reason": reason},
                    now,
                )
                evidence.kg_upsert_edge(db, det_node, "DETECTED", def_node, {"ts": now}, now)
                evidence.kg_record_detection_mttd(
                    db,
                    finding_key=det_key,
                    finding_ts=now,
                    detected_ts=now,
                    rule_key=reason[:128],
                )
            except sqlite3.Error:
                pass

        if alarm is not None:
            alarm(f"AOF_{verdict.value}:{canonical_ip}:{reason}")

    taint = ai_guard.TaintLevel.TAINTED_HIGH_RISK if blocked else ai_guard.TaintLevel.TRUSTED_SYSTEM
    gov_notice = _build_governance_notice(verdict, reason, taint) if blocked else ""

    return AofAssessment(
        verdict=verdict,
        score=capped_score,
        matched_signals=dedup_signals,
        stage_reached=merged_stage,
        reason=reason,
        blocked=blocked,
        hold_triggered=hold_triggered,
        lease_id=lease_id,
        governance_notice=gov_notice,
    )


def record_response_feedback(
    db: log.DB,
    event: AofRequestEvent,
    status_code: int,
    policy: AofPolicy | None = None,
    *,
    lease_id: str | None = None,
    alarm: Callable[[str], None] | None = None,
) -> None:
    """Record post-response HTTP status feedback for 4xx/adaptive-retry tracking
    and deterministically release any acquired concurrency lease.
    """
    _ = policy
    if lease_id is not None:
        release_concurrency_lease(db, lease_id)
    if not isinstance(event, AofRequestEvent) or not _is_valid_clock(event.ts):
        return
    if type(status_code) is not int or not (100 <= status_code <= 599):
        return
    canonical_ip, _ = canonical_ip_and_cidr(event.source_ip)
    if canonical_ip is None:
        return
    subject_key = f"ip:{canonical_ip}"
    cluster_id = _compute_cluster_id(event.ja3, event.ja4, event.user_agent, event.session_id)
    norm_path = _normalize_path_template(event.path)
    payload_hash = hashlib.sha256(
        f"{event.method.upper()}|{event.path}|{event.query}|{event.body_sample[:MAX_BODY_SAMPLE_CHARS]}|{event.user_agent}".encode("utf-8")
    ).hexdigest()[:24]
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)
            row = db.execute(
                "SELECT id FROM aof_sequence_events "
                "WHERE subject_key=? AND normalized_path=? AND payload_hash=? AND status_code IS NULL "
                "ORDER BY id DESC LIMIT 1",
                (subject_key, norm_path, payload_hash),
            ).fetchone()
            if row is not None:
                db.execute(
                    "UPDATE aof_sequence_events SET status_code=? WHERE id=?",
                    (status_code, int(row[0])),
                )
            else:
                db.execute(
                    "INSERT INTO aof_sequence_events("
                    "subject_key, cluster_id, normalized_path, raw_path, stage, payload_hash, status_code, ts"
                    ") VALUES(?,?,?,?,?,?,?,?)",
                    (subject_key, cluster_id, norm_path, event.path[:512], "NONE", payload_hash, status_code, event.ts),
                )
    except sqlite3.Error:
        if alarm is not None:
            alarm("AOF_STORE_DOWN")


def record_mcp_probe(
    db: log.DB,
    *,
    session_id: str,
    tenant_id: str,
    user_id: str,
    tool_name: str,
    outcome: str,
    now: int,
    policy: AofPolicy | None = None,
    source_ip: str = "127.0.0.1",
    alarm: Callable[[str], None] | None = None,
) -> AofAssessment:
    """Track MCP/AI tool-abuse patterns (schema fuzzing, JSON element DoS, shadowing,
    poisoning, rapid denials) and escalate session taint + HOLD when abuse thresholds trip.
    """
    pol = policy if policy is not None else AofPolicy()
    if not _is_valid_clock(now):
        reason = "invalid_clock"
        return AofAssessment(
            AofVerdict.HOLD,
            100,
            (reason,),
            "EXPLOIT",
            reason,
            True,
            True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    severe_outcomes = {"dos_rejected", "POISONED", "RUG_PULL", "SHADOWED"}
    denial_outcomes = {
        "invalid_tool_or_args",
        "invalid_args_type",
        "permission_denied",
        "unknown_arg_rejected",
        "missing_required_arg",
        "sql_injection_blocked",
        "shell_injection_blocked",
        "path_traversal_blocked",
        "egress_blocked",
        "denied",
    }
    outcome_str = str(outcome)
    is_severe = outcome_str in severe_outcomes
    is_denial = is_severe or outcome_str in denial_outcomes or outcome_str.startswith(
        ("sql_injection_blocked", "shell_injection_blocked", "path_traversal_blocked", "egress_blocked")
    )

    subject_key = f"mcp:{tenant_id}:{session_id}"
    signals: list[str] = []
    score = 0
    stage = "NONE"

    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)
            win_cutoff = now - pol.rate_policy.window_seconds
            if is_denial:
                db.execute(
                    "INSERT INTO aof_sequence_events("
                    "subject_key, cluster_id, normalized_path, raw_path, stage, payload_hash, status_code, ts"
                    ") VALUES(?,?,?,?,?,?,?,?)",
                    (
                        subject_key,
                        subject_key,
                        f"/mcp/{tool_name}",
                        f"/mcp/{tool_name}",
                        "EXPLOIT" if is_severe else "PROBE",
                        hashlib.sha256(f"{tool_name}|{outcome_str}|{now}".encode("utf-8")).hexdigest()[:24],
                        403,
                        now,
                    ),
                )
            denial_count = int(
                db.execute(
                    "SELECT COUNT(*) FROM aof_sequence_events "
                    "WHERE subject_key=? AND status_code=403 AND ts>?",
                    (subject_key, win_cutoff),
                ).fetchone()[0]
            )
            if is_severe:
                score += 65
                stage = "EXPLOIT"
                signals.append(f"MCP_AOF_ABUSE:{outcome_str}")
            if denial_count >= pol.mcp_denial_threshold:
                score += 55
                stage = "EXPLOIT" if _STAGE_ORDER["EXPLOIT"] > _STAGE_ORDER[stage] else stage
                signals.append(f"MCP_AOF_ABUSE:repeated_denials:{denial_count}")

            capped = min(100, score)
            verdict = (
                AofVerdict.BLOCK
                if capped >= pol.block_score_threshold
                else AofVerdict.HOLD
                if capped >= pol.hold_score_threshold
                else AofVerdict.ALLOW
            )
            if verdict in {AofVerdict.HOLD, AofVerdict.BLOCK}:
                db.execute(
                    "INSERT INTO aof_actor_state(subject_key, stage, score, first_seen_ts, last_seen_ts, updated_at) "
                    "VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(subject_key) DO UPDATE SET "
                    "stage=excluded.stage, score=MAX(aof_actor_state.score, excluded.score), "
                    "last_seen_ts=excluded.last_seen_ts, updated_at=excluded.updated_at",
                    (subject_key, stage, capped, now, now, now),
                )
    except sqlite3.Error:
        if alarm is not None:
            alarm("AOF_STORE_DOWN")
        reason = "aof_store_down"
        return AofAssessment(
            AofVerdict.HOLD,
            100,
            (reason,),
            "EXPLOIT",
            reason,
            True,
            True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    blocked = verdict in {AofVerdict.HOLD, AofVerdict.BLOCK}
    reason = signals[0] if signals else "clean"
    if blocked:
        try:
            ai_guard.record_session_signal(
                db,
                session_id,
                tenant_id,
                user_id,
                now,
                untrusted_input=True,
                taint=ai_guard.TaintLevel.TAINTED_HIGH_RISK,
            )
            log.notice(db, "desk", "signal", uuid4().hex, now)
            db.wake.set()
        except (sqlite3.Error, PermissionError):
            if alarm is not None:
                alarm("AOF_STORE_DOWN")
        if alarm is not None:
            alarm(f"AOF_MCP_{verdict.value}:{session_id}:{reason}")

    _ = source_ip
    gov = (
        _build_governance_notice(verdict, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK)
        if blocked
        else ""
    )
    return AofAssessment(
        verdict=verdict,
        score=capped,
        matched_signals=tuple(signals),
        stage_reached=stage,
        reason=reason,
        blocked=blocked,
        hold_triggered=blocked,
        governance_notice=gov,
    )


def evaluate_ai_session(
    db: log.DB,
    *,
    session_id: str,
    tenant_id: str,
    user_id: str,
    now: int,
    policy: AofPolicy | None = None,
) -> AofAssessment:
    """Correlate AOF MCP/session denials with audit.detect_session_anomalies()."""
    pol = policy if policy is not None else AofPolicy()
    if not _is_valid_clock(now):
        reason = "invalid_clock"
        return AofAssessment(
            AofVerdict.HOLD,
            100,
            (reason,),
            "NONE",
            reason,
            True,
            True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )
    _ = user_id
    subject_key = f"mcp:{tenant_id}:{session_id}"
    signals: list[str] = []
    score = 0
    stage = "NONE"
    try:
        aof_tables_init(db)
        row = db.execute(
            "SELECT stage, score FROM aof_actor_state WHERE subject_key=?",
            (subject_key,),
        ).fetchone()
        if row is not None and int(row[1]) >= pol.hold_score_threshold:
            stage = str(row[0])
            score = max(score, int(row[1]))
            signals.append("MCP_AOF_ABUSE:session_held")

        anomalies = audit.detect_session_anomalies(
            db,
            session_id=session_id,
            now=now,
            window_seconds=pol.rate_policy.window_seconds,
        )
        for anom in anomalies:
            if anom in {"REPEATED_POLICY_DENIALS", "LETHAL_TRIFECTA_ATTEMPT", "OUTBOUND_TOOL_BURST"}:
                score = min(100, score + 55)
                stage = "EXPLOIT"
                signals.append(f"MCP_AOF_ABUSE:{anom}")
    except sqlite3.Error:
        reason = "aof_store_down"
        return AofAssessment(
            AofVerdict.HOLD,
            100,
            (reason,),
            "NONE",
            reason,
            True,
            True,
            governance_notice=_build_governance_notice(AofVerdict.HOLD, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK),
        )

    verdict = (
        AofVerdict.BLOCK
        if score >= pol.block_score_threshold
        else AofVerdict.HOLD
        if score >= pol.hold_score_threshold
        else AofVerdict.ALLOW
    )
    blocked = verdict in {AofVerdict.HOLD, AofVerdict.BLOCK}
    reason = signals[0] if signals else "clean"
    gov = (
        _build_governance_notice(verdict, reason, ai_guard.TaintLevel.TAINTED_HIGH_RISK)
        if blocked
        else ""
    )
    return AofAssessment(
        verdict=verdict,
        score=score,
        matched_signals=tuple(dict.fromkeys(signals)),
        stage_reached=stage,
        reason=reason,
        blocked=blocked,
        hold_triggered=blocked,
        governance_notice=gov,
    )
