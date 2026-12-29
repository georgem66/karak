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
from collections.abc import Callable, Iterable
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
    """CREATE TABLE IF NOT EXISTS aof_keysquid_streaks(
 subject_key TEXT PRIMARY KEY,
 consec_404 INTEGER NOT NULL DEFAULT 0,
 throttle_pages_remaining INTEGER NOT NULL DEFAULT 0,
 retry_after_until INTEGER NOT NULL DEFAULT 0,
 last_status INTEGER,
 updated_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS aof_read_volume(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_key TEXT NOT NULL,
 session_id TEXT NOT NULL,
 source_ip TEXT NOT NULL,
 object_id_hash TEXT NOT NULL,
 response_bytes INTEGER NOT NULL,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_read_vol_actor_ts
 ON aof_read_volume(actor_key, ts)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_read_vol_ip_ts
 ON aof_read_volume(source_ip, ts)""",
    """CREATE TABLE IF NOT EXISTS aof_request_cadence(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 subject_key TEXT NOT NULL,
 cluster_id TEXT NOT NULL DEFAULT '',
 ts_ms INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_cadence_subject_ts
 ON aof_request_cadence(subject_key, ts_ms)""",
    """CREATE INDEX IF NOT EXISTS idx_aof_cadence_cluster_ts
 ON aof_request_cadence(cluster_id, ts_ms)""",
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

# Clean-room Keysquid / ARTEX swarm probe markers.
# NOTE: `norma` is strictly scoped to UA/headers/paths (NEVER JSON body names!).
_KEYSQUID_UNCONDITIONAL_RE = re.compile(
    r"(?:artex-enrich|artex-health-check|artex-probe-\d+|webhook\.site)",
    re.IGNORECASE,
)
_KEYSQUID_NORMA_RE = re.compile(r"(?<![A-Za-z0-9])norma(?![A-Za-z0-9])", re.IGNORECASE)
_KEYSQUID_TEST_EMAIL_RE = re.compile(r"test@example\.com", re.IGNORECASE)

MAX_OBJECT_IDS_PER_FEEDBACK = 5000


class AofMode(str, enum.Enum):
    ENFORCE = "ENFORCE"
    PASSIVE_CLASSIFY = "PASSIVE_CLASSIFY"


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
    KEYSQUID_SWARM = "KEYSQUID_SWARM"
    BULK_READ_EXFIL = "BULK_READ_EXFIL"
    PASSIVE_CLASSIFICATION = "PASSIVE_CLASSIFICATION"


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
    mode: AofMode = AofMode.ENFORCE
    recon_404_threshold: int = 5
    consecutive_404_throttle: int = 400
    consecutive_404_contain: int = 1600
    throttle_retry_after_seconds: int = 120
    throttle_min_pages: int = 2
    uniform_error_envelope: bool = False
    bulk_read_window_seconds: int = 300
    bulk_read_distinct_ids_threshold: int = 500
    bulk_read_p99_multiplier: float = 5.0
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
        if not isinstance(self.mode, AofMode):
            raise ValueError("invalid mode")
        if type(self.uniform_error_envelope) is not bool:
            raise ValueError("uniform_error_envelope must be bool")
        for attr in (
            "recon_404_threshold",
            "consecutive_404_throttle",
            "consecutive_404_contain",
            "throttle_retry_after_seconds",
            "throttle_min_pages",
            "bulk_read_window_seconds",
            "bulk_read_distinct_ids_threshold",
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
        if self.consecutive_404_throttle > self.consecutive_404_contain:
            raise ValueError("consecutive_404_throttle must be <= consecutive_404_contain")
        if not _is_finite_positive(self.bulk_read_p99_multiplier):
            raise ValueError("invalid bulk_read_p99_multiplier")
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
    ts_ms: int | None = None
    in_flight_count: int = 0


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
    retry_after_seconds: int = 0
    throttle_pages_remaining: int = 0
    owasp_tags: tuple[str, ...] = ()
    hard_swarm_contain: bool = False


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
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(str(p), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return _fail_integrity("not_regular_file")
        if st.st_size > MAX_BLOCKLIST_BYTES:
            return _fail_integrity("blocklist_oversize")
        chunks: list[bytes] = []
        remaining = MAX_BLOCKLIST_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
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


def classify_owasp_tags(matched_signals: Iterable[str]) -> tuple[str, ...]:
    """Map Karak AOF / Keysquid signals to OWASP CRS-equivalent telemetry categories."""
    tags: list[str] = []
    for sig in matched_signals:
        if "sqli_probe" in sig:
            tags.append("OWASP-CRS:942-SQLI")
        if "xss_probe" in sig or "svg_or_script_payload" in sig:
            tags.append("OWASP-CRS:941-XSS")
        if "path_traversal_probe" in sig:
            tags.append("OWASP-CRS:930-LFI")
        if "shell_meta_probe" in sig:
            tags.append("OWASP-CRS:932-RCE")
        if "ssti_or_jndi_probe" in sig:
            tags.append("OWASP-CRS:933-SSTI")
        if "ssrf_imds_or_cgnat_probe" in sig or "xff_imds_or_cgnat" in sig:
            tags.append("OWASP-CRS:931-SSRF")
        if "offensive_ua" in sig or "recon_path" in sig or "graphql_introspection" in sig:
            tags.append("OWASP-CRS:913-SCANNER")
        if "header_crlf" in sig or "override_header" in sig or "xff_chain_excessive" in sig:
            tags.append("OWASP-CRS:920-PROTOCOL")
        if any(
            marker in sig
            for marker in (
                "ARTEX_THINK_RHYTHM",
                "SWARM_PATH_ENUM",
                "SWARM_ERROR_STORM",
                "SWARM_RACE_BURST",
                "KEYSQUID_PROBE_SIGNATURE",
                "KEYSQUID_404_THROTTLE",
                "HARD_SWARM_CONTAIN",
            )
        ):
            tags.append("OWASP-CRS:949-SWARM")
        if "BULK_READ_EXFIL_ANOMALY" in sig:
            tags.append("OWASP-CRS:950-DATA-EXFIL")
    return tuple(dict.fromkeys(tags))


def _analyze_keysquid_probes(
    *,
    path: str,
    query: str,
    user_agent: str,
    headers: tuple[tuple[str, str], ...],
    body_sample: str,
) -> tuple[bool, bool]:
    """Check Keysquid probe signatures.

    Returns `(unconditional_or_scoped_match, has_test_email_marker)`.
    `norma` is strictly scoped to User-Agent, headers, and path (never JSON body names).
    """
    hdr_text = "\n".join(f"{k}:{v}" for k, v in headers)
    scoped_surface = f"{user_agent}\n{path}\n{hdr_text}"
    full_surface = f"{scoped_surface}\n{query}\n{body_sample[:MAX_BODY_SAMPLE_CHARS]}"

    direct_hit = bool(_KEYSQUID_UNCONDITIONAL_RE.search(full_surface)) or bool(
        _KEYSQUID_NORMA_RE.search(scoped_surface)
    )
    email_surface = f"{query}\n{body_sample[:MAX_BODY_SAMPLE_CHARS]}\n{hdr_text}"
    has_test_email = bool(_KEYSQUID_TEST_EMAIL_RE.search(email_surface))
    return direct_hit, has_test_email


def _detect_artex_think_rhythm(ts_ms_list: list[int]) -> bool:
    """Detect ARTEX think-then-act cadence:
    >=12 requests spaced <=1.5s apart separated by 20-38s think pauses across >=2 cycles.
    """
    if len(ts_ms_list) < 24:
        return False
    ordered = sorted(ts_ms_list)
    bursts: list[tuple[int, int, int]] = []
    b_start = ordered[0]
    b_end = ordered[0]
    b_count = 1
    for ts_ms in ordered[1:]:
        if ts_ms - b_end <= 1500:
            b_end = ts_ms
            b_count += 1
        else:
            bursts.append((b_start, b_end, b_count))
            b_start = ts_ms
            b_end = ts_ms
            b_count = 1
    bursts.append((b_start, b_end, b_count))

    qualifying = [b for b in bursts if b[2] >= 12]
    if len(qualifying) < 2:
        return False
    for idx in range(len(qualifying) - 1):
        pause_ms = qualifying[idx + 1][0] - qualifying[idx][1]
        if 20_000 <= pause_ms <= 38_000:
            return True
    return False


def _nearest_rank_p99(values: list[int]) -> int:
    if not values:
        return 0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(0.99 * len(s)) - 1))
    return s[idx]


def _check_bulk_read_anomaly_locked(
    db: log.DB,
    *,
    actor_key: str,
    source_ip: str,
    now: int,
    pol: AofPolicy,
) -> tuple[bool, str]:
    cutoff = now - pol.bulk_read_window_seconds
    distinct_objs = int(
        db.execute(
            "SELECT COUNT(DISTINCT object_id_hash) FROM aof_read_volume "
            "WHERE (actor_key=? OR source_ip=?) AND ts>?",
            (actor_key, source_ip, cutoff),
        ).fetchone()[0]
    )
    if distinct_objs >= pol.bulk_read_distinct_ids_threshold:
        return True, f"distinct_objects:{distinct_objs}"

    recent_rows = list(
        reversed(
            db.execute(
                "SELECT id, response_bytes FROM aof_read_volume "
                "WHERE (actor_key=? OR source_ip=?) AND response_bytes>0 AND ts>? "
                "ORDER BY ts DESC, id DESC LIMIT 2000",
                (actor_key, source_ip, cutoff),
            ).fetchall()
        )
    )
    if not recent_rows:
        return False, ""

    all_actor_rows = list(
        reversed(
            db.execute(
                "SELECT id, response_bytes FROM aof_read_volume "
                "WHERE (actor_key=? OR source_ip=?) AND response_bytes>0 "
                "ORDER BY ts DESC, id DESC LIMIT 4000",
                (actor_key, source_ip),
            ).fetchall()
        )
    )
    actor_vals = [int(r[1]) for r in all_actor_rows]
    recent_ids = {int(r[0]) for r in recent_rows}

    # Check latest 1..3 responses in window against preceding baseline (>=10 samples).
    for k in (1, 2, 3):
        if len(actor_vals) - k >= 10:
            tail_rows = all_actor_rows[-k:]
            if not any(int(r[0]) in recent_ids for r in tail_rows):
                continue
            baseline = actor_vals[:-k]
            p99 = _nearest_rank_p99(baseline)
            tail_max = max(int(r[1]) for r in tail_rows)
            if p99 > 0 and float(tail_max) >= float(p99) * pol.bulk_read_p99_multiplier:
                return True, f"p99_bytes:{tail_max}/{p99}"

    # Fallback: if actor has <10 prior rows, compare against global historical baseline.
    if len(actor_vals) < 11:
        global_rows = list(
            reversed(
                db.execute(
                    "SELECT id, response_bytes FROM aof_read_volume "
                    "WHERE response_bytes>0 ORDER BY ts DESC, id DESC LIMIT 4000"
                ).fetchall()
            )
        )
        baseline_global = [int(r[1]) for r in global_rows if int(r[0]) not in recent_ids]
        if len(baseline_global) >= 10:
            p99 = _nearest_rank_p99(baseline_global)
            recent_max = max(int(r[1]) for r in recent_rows)
            if p99 > 0 and float(recent_max) >= float(p99) * pol.bulk_read_p99_multiplier:
                return True, f"global_p99_bytes:{recent_max}/{p99}"

    return False, ""


def check_bulk_read_anomaly(
    db: log.DB,
    *,
    actor_key: str,
    source_ip: str,
    now: int,
    policy: AofPolicy | None = None,
) -> tuple[bool, str]:
    """Inspect aof_read_volume for >=500 distinct objects/300s or >=5x p99 bytes on 200 OK reads."""
    pol = policy if policy is not None else AofPolicy()
    if not _is_valid_clock(now):
        return False, "invalid_clock"
    canon_ip, _ = canonical_ip_and_cidr(source_ip)
    ip_val = canon_ip or source_ip
    aof_tables_init(db)
    return _check_bulk_read_anomaly_locked(
        db,
        actor_key=actor_key,
        source_ip=ip_val,
        now=now,
        pol=pol,
    )


def get_keysquid_streak(db: log.DB, source_ip: str) -> dict[str, int | None] | None:
    """Return current Keysquid 404 streak & throttle state for an IP (or None if unseen)."""
    canon_ip, _ = canonical_ip_and_cidr(source_ip)
    if canon_ip is None:
        return None
    aof_tables_init(db)
    row = db.execute(
        "SELECT consec_404, throttle_pages_remaining, retry_after_until, last_status, updated_at "
        "FROM aof_keysquid_streaks WHERE subject_key=?",
        (f"ip:{canon_ip}",),
    ).fetchone()
    if row is None:
        return None
    return {
        "consec_404": int(row[0]),
        "throttle_pages_remaining": int(row[1]),
        "retry_after_until": int(row[2]),
        "last_status": int(row[3]) if row[3] is not None else None,
        "updated_at": int(row[4]),
    }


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

    # 2b. Keysquid probe signature check (`norma` strictly scoped to UA/headers/paths).
    ks_probe_direct, ks_has_test_email = _analyze_keysquid_probes(
        path=event.path,
        query=event.query,
        user_agent=event.user_agent,
        headers=headers,
        body_sample=event.body_sample,
    )
    if ks_probe_direct:
        score += 55
        _bump_stage("PROBE")
        matched_signals.append("KEYSQUID_PROBE_SIGNATURE")

    # 3. Corroborated AWS WAF signals (never reduces score!).
    waf_score, waf_stage, waf_hits = _score_waf_signals(event.waf_signals)
    score += waf_score
    _bump_stage(waf_stage)
    matched_signals.extend(waf_hits)

    now = event.ts
    event_ts_ms = (
        event.ts_ms
        if (type(event.ts_ms) is int and 0 <= event.ts_ms < 2**63)
        else now * 1000
    )
    actor_key = f"actor:{event.actor}" if event.actor else subject_key
    rate_exceeded_scopes: list[str] = []
    concurrency_exceeded_scope = ""
    lease_id: str | None = None
    retry_after_seconds = 0
    throttle_pages_remaining = 0
    hard_swarm_contain = False
    keysquid_throttle_active = False

    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            aof_tables_init(db)

            # 3b. Keysquid consecutive-404 throttle / 1600 hard containment check.
            ks_row = db.execute(
                "SELECT consec_404, throttle_pages_remaining, retry_after_until "
                "FROM aof_keysquid_streaks WHERE subject_key=?",
                (subject_key,),
            ).fetchone()
            if ks_row is not None:
                ks_consec = int(ks_row[0])
                ks_pages = int(ks_row[1])
                ks_until = int(ks_row[2])
                if ks_consec >= pol.consecutive_404_contain:
                    hard_swarm_contain = True
                    score = 100
                    _bump_stage("EXPLOIT")
                    matched_signals.append("HARD_SWARM_CONTAIN")
                elif ks_pages > 0 or now < ks_until:
                    keysquid_throttle_active = True
                    next_pages = max(0, ks_pages - 1) if ks_pages > 0 else 0
                    rem_window = max(0, ks_until - now)
                    retry_after_seconds = (
                        max(pol.throttle_retry_after_seconds, rem_window)
                        if ks_pages > 0
                        else max(1, rem_window)
                    )
                    throttle_pages_remaining = next_pages
                    if pol.mode == AofMode.ENFORCE:
                        db.execute(
                            "UPDATE aof_keysquid_streaks SET throttle_pages_remaining=?, updated_at=? "
                            "WHERE subject_key=?",
                            (next_pages, now, subject_key),
                        )
                    matched_signals.append("KEYSQUID_404_THROTTLE")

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

            # 4b. Keysquid swarm detectors (ARTEX think rhythm, path enum, error storm, race burst, email+burst, bulk read).
            cadence_cutoff_ms = event_ts_ms - 600_000
            cad_rows = list(
                reversed(
                    db.execute(
                        "SELECT ts_ms FROM aof_request_cadence "
                        "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) AND ts_ms>=? "
                        "ORDER BY ts_ms DESC, id DESC LIMIT 2000",
                        (subject_key, cluster_id, cadence_cutoff_ms),
                    ).fetchall()
                )
            )
            cad_list = [int(r[0]) for r in cad_rows] + [event_ts_ms]
            if _detect_artex_think_rhythm(cad_list):
                _bump_stage("PROBE")
                score += 60
                matched_signals.append("ARTEX_THINK_RHYTHM")
            db.execute(
                "INSERT INTO aof_request_cadence(subject_key, cluster_id, ts_ms) VALUES(?,?,?)",
                (subject_key, cluster_id, event_ts_ms),
            )
            db.execute(
                "DELETE FROM aof_request_cadence WHERE ts_ms<?",
                (cadence_cutoff_ms,),
            )

            swarm_cutoff = now - 60
            other_paths_cnt = int(
                db.execute(
                    "SELECT COUNT(DISTINCT normalized_path) FROM aof_sequence_events "
                    "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                    "AND ts>? AND normalized_path!=?",
                    (subject_key, cluster_id, swarm_cutoff, norm_path),
                ).fetchone()[0]
            )
            if (other_paths_cnt + 1) >= 100:
                _bump_stage("PROBE")
                score += 55
                matched_signals.append("SWARM_PATH_ENUM")

            err_storm_cnt = int(
                db.execute(
                    "SELECT COUNT(*) FROM aof_sequence_events "
                    "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                    "AND status_code>=400 AND ts>?",
                    (subject_key, cluster_id, swarm_cutoff),
                ).fetchone()[0]
            ) + (1 if (event.status_code is not None and event.status_code >= 400) else 0)
            if err_storm_cnt >= 50:
                _bump_stage("PROBE")
                score += 55
                matched_signals.append("SWARM_ERROR_STORM")

            active_ip_leases = int(
                db.execute(
                    "SELECT COUNT(*) FROM aof_concurrency_leases "
                    "WHERE scope_key=? AND expires_at>?",
                    (f"ip:{canonical_ip}", now),
                ).fetchone()[0]
            )
            same_sec_same_path = int(
                db.execute(
                    "SELECT COUNT(*) FROM aof_sequence_events "
                    "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) "
                    "AND normalized_path=? AND ts=?",
                    (subject_key, cluster_id, norm_path, now),
                ).fetchone()[0]
            )
            if (
                (type(event.in_flight_count) is int and event.in_flight_count >= 32)
                or (active_ip_leases + 1) >= 32
                or (same_sec_same_path + 1) >= 32
            ):
                _bump_stage("EXPLOIT")
                score += 65
                matched_signals.append("SWARM_RACE_BURST")

            if ks_has_test_email and not ks_probe_direct:
                burst_10s = int(
                    db.execute(
                        "SELECT COUNT(*) FROM aof_sequence_events "
                        "WHERE (subject_key=? OR (cluster_id!='' AND cluster_id=?)) AND ts>=?",
                        (subject_key, cluster_id, now - 10),
                    ).fetchone()[0]
                ) + 1
                burst_60s = len(recent_rows) + 1
                if burst_10s >= 5 or burst_60s >= 15:
                    _bump_stage("PROBE")
                    score += 55
                    matched_signals.append("KEYSQUID_PROBE_SIGNATURE")

            bulk_hit, _bulk_detail = _check_bulk_read_anomaly_locked(
                db,
                actor_key=actor_key,
                source_ip=canonical_ip,
                now=now,
                pol=pol,
            )
            if bulk_hit:
                _bump_stage("EXPLOIT")
                score += 60
                matched_signals.append("BULK_READ_EXFIL_ANOMALY")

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

            # 6. Persist sequence event & actor/cluster state (+ bounded retention pruning).
            merged_stage = stage if _STAGE_ORDER[stage] >= _STAGE_ORDER[prior_best_stage] else prior_best_stage
            capped_score = min(100, score)
            seq_prune_cut = now - max(pol.rate_policy.window_seconds, pol.mutation_window_seconds, 3600)
            db.execute("DELETE FROM aof_sequence_events WHERE ts < ?", (seq_prune_cut,))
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
            if pol.mode == AofMode.PASSIVE_CLASSIFY:
                verdict = AofVerdict.ALLOW
                retry_after_seconds = 0
                throttle_pages_remaining = 0
                hard_swarm_contain = False
            elif hard_swarm_contain or bool(bl_hits):
                verdict = AofVerdict.BLOCK
            elif keysquid_throttle_active and sig_score == 0 and waf_score == 0 and not ks_probe_direct:
                verdict = AofVerdict.RATE_LIMIT
            elif capped_score >= pol.block_score_threshold:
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

            if pol.mode == AofMode.ENFORCE and verdict in {AofVerdict.BLOCK, AofVerdict.HOLD}:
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
    owasp_tags = classify_owasp_tags(dedup_signals)
    reason = dedup_signals[0] if dedup_signals else "clean"
    blocked = pol.mode == AofMode.ENFORCE and verdict in {
        AofVerdict.BLOCK,
        AofVerdict.HOLD,
        AofVerdict.RATE_LIMIT,
    }
    hold_triggered = pol.mode == AofMode.ENFORCE and verdict in {AofVerdict.BLOCK, AofVerdict.HOLD}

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
        retry_after_seconds=retry_after_seconds,
        throttle_pages_remaining=throttle_pages_remaining,
        owasp_tags=owasp_tags,
        hard_swarm_contain=hard_swarm_contain,
    )


def record_response_feedback(
    db: log.DB,
    event: AofRequestEvent,
    status_code: int,
    policy: AofPolicy | None = None,
    *,
    lease_id: str | None = None,
    alarm: Callable[[str], None] | None = None,
    response_bytes: int = 0,
    object_ids: Iterable[str] = (),
) -> None:
    """Record post-response HTTP status feedback for 4xx/adaptive-retry tracking,
    Keysquid 404 streak state machine, 200 OK bulk read-exfil volume tracking,
    and deterministically release any acquired concurrency lease.
    """
    pol = policy if policy is not None else AofPolicy()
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
    actor_key = f"actor:{event.actor}" if event.actor else subject_key
    cluster_id = _compute_cluster_id(event.ja3, event.ja4, event.user_agent, event.session_id)
    norm_path = _normalize_path_template(event.path)
    payload_hash = hashlib.sha256(
        f"{event.method.upper()}|{event.path}|{event.query}|{event.body_sample[:MAX_BODY_SAMPLE_CHARS]}|{event.user_agent}".encode("utf-8")
    ).hexdigest()[:24]
    safe_bytes = response_bytes if (type(response_bytes) is int and response_bytes > 0) else 0
    clean_obj_ids: list[str] = []
    if object_ids is not None:
        for oid in object_ids:
            if len(clean_obj_ids) >= MAX_OBJECT_IDS_PER_FEEDBACK:
                break
            s_oid = str(oid).strip()
            if s_oid:
                clean_obj_ids.append(s_oid)
    now = event.ts
    hard_contain_alarm = False
    bulk_alarm_detail = ""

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
                    (subject_key, cluster_id, norm_path, event.path[:512], "NONE", payload_hash, status_code, now),
                )

            # Keysquid consecutive-404 state machine:
            # - 2xx/3xx resets consec_404=0 (clearing throttle only after retry_after_until)
            # - 401/403 preserve streak without incrementing
            # - 404 increments consec_404 -> >=400 arm throttle_pages>=2 & retry_after_until=now+120
            #                             -> >=1600 HARD_SWARM_CONTAIN
            ks_row = db.execute(
                "SELECT consec_404, throttle_pages_remaining, retry_after_until "
                "FROM aof_keysquid_streaks WHERE subject_key=?",
                (subject_key,),
            ).fetchone()
            consec_404 = int(ks_row[0]) if ks_row is not None else 0
            throttle_pages = int(ks_row[1]) if ks_row is not None else 0
            retry_until = int(ks_row[2]) if ks_row is not None else 0

            if 200 <= status_code < 400:
                consec_404 = 0
                if now >= retry_until:
                    throttle_pages = 0
                    retry_until = 0
            elif status_code in (401, 403):
                pass
            elif status_code == 404:
                consec_404 += 1
                if consec_404 >= pol.consecutive_404_contain:
                    throttle_pages = 0
                    retry_until = max(retry_until, now + 3600)
                    if pol.mode == AofMode.ENFORCE:
                        _record_confirmed_indicator(
                            db,
                            canonical_ip,
                            f"HARD_SWARM_CONTAIN:consec_404={consec_404}",
                            now,
                        )
                    hard_contain_alarm = True
                elif consec_404 >= pol.consecutive_404_throttle:
                    if consec_404 == pol.consecutive_404_throttle or (
                        throttle_pages == 0 and now >= retry_until
                    ):
                        throttle_pages = max(throttle_pages, pol.throttle_min_pages)
                        retry_until = max(retry_until, now + pol.throttle_retry_after_seconds)

            db.execute(
                "INSERT INTO aof_keysquid_streaks("
                "subject_key, consec_404, throttle_pages_remaining, retry_after_until, last_status, updated_at"
                ") VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(subject_key) DO UPDATE SET "
                "consec_404=excluded.consec_404, "
                "throttle_pages_remaining=excluded.throttle_pages_remaining, "
                "retry_after_until=excluded.retry_after_until, "
                "last_status=excluded.last_status, "
                "updated_at=excluded.updated_at",
                (subject_key, consec_404, throttle_pages, retry_until, status_code, now),
            )

            # Silent 200 OK bulk read-exfil volume tracking (+ bounded retention pruning).
            if status_code == 200 and (clean_obj_ids or safe_bytes > 0):
                vol_prune_cut = now - max(pol.bulk_read_window_seconds * 4, 86400)
                db.execute("DELETE FROM aof_read_volume WHERE ts < ?", (vol_prune_cut,))
                if clean_obj_ids:
                    rows_to_insert = [
                        (
                            actor_key,
                            event.session_id[:128],
                            canonical_ip,
                            hashlib.sha256(oid.encode("utf-8")).hexdigest()[:24],
                            safe_bytes if idx == 0 else 0,
                            now,
                        )
                        for idx, oid in enumerate(clean_obj_ids)
                    ]
                    db.executemany(
                        "INSERT INTO aof_read_volume("
                        "actor_key, session_id, source_ip, object_id_hash, response_bytes, ts"
                        ") VALUES(?,?,?,?,?,?)",
                        rows_to_insert,
                    )
                else:
                    fallback_oid = hashlib.sha256(
                        f"{event.path}?{event.query}".encode("utf-8")
                    ).hexdigest()[:24]
                    db.execute(
                        "INSERT INTO aof_read_volume("
                        "actor_key, session_id, source_ip, object_id_hash, response_bytes, ts"
                        ") VALUES(?,?,?,?,?,?)",
                        (actor_key, event.session_id[:128], canonical_ip, fallback_oid, safe_bytes, now),
                    )
                bulk_hit, bulk_detail = _check_bulk_read_anomaly_locked(
                    db,
                    actor_key=actor_key,
                    source_ip=canonical_ip,
                    now=now,
                    pol=pol,
                )
                if bulk_hit:
                    bulk_alarm_detail = bulk_detail
    except sqlite3.Error:
        if alarm is not None:
            alarm("AOF_STORE_DOWN")
        return

    if alarm is not None and pol.mode == AofMode.ENFORCE:
        if hard_contain_alarm:
            alarm(f"AOF_HARD_SWARM_CONTAIN:{canonical_ip}")
        if bulk_alarm_detail:
            alarm(f"AOF_BULK_READ_EXFIL:{canonical_ip}:{bulk_alarm_detail}")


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
