"""Autonomous Zero-Prompt Multi-Cadence Security Patrol Engine (Phase V5-1).

Composes `guard_loop.GuardDaemon` with:
- Frozen `PatrolSignal` schema & PID-free fingerprinting (`sha256(rule_code|entity_key|target_key)`).
- Atomic SQLite `patrol_token_ledger` (`BEGIN IMMEDIATE` `RESERVED`/`COMMITTED`/`ROLLED_BACK`)
  enforcing crash-persistent spend caps (`$2/day`, `$20/month`, `$0.20/min`) and rate buckets
  (`<=3/60s`, `<=6 L1 / 2 L2 per detector/hr`, `<=2 L1 / 1 L2 per entity/hr`, `<=30 L1 / 8 L2 global/hr`).
- 4-layer anti-storm shield: fingerprint dedup, SQLite rate buckets, per-entity collapse
  (`>3` alerts in `5m`), and `STORM_COALESCING` burst digests.
- Autonomous mode state machine:
  `FULL_AUTONOMOUS -> LOCAL_LLM_FALLBACK -> DETERMINISTIC_SENTINEL_MODE | TAMPER_LOCKDOWN`.
- Structural-only off-loop `PatrolTriageEngine` (L1 <=12s, L2 <=30s, `tools=[]`, zero raw
  argv/plist/OSINT prose) that can NEVER downgrade an L0 `HOLD` or `CRITICAL` finding.
- Canonical `request_containment_approval()` emitting `req_id="k5-<digest[:16]>"`,
  `action="contain.<kind>.<digest[:16]>"`, `site="device"`, `requester="karak.patrol"`.
- Startup macOS soft `RLIMIT_NOFILE` raise to `min(4096, hard)` to prevent `EMFILE`.
"""

from __future__ import annotations

import asyncio
import enum
import hashlib
import ipaddress
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import (
    active_defense,
    ai_guard,
    audit,
    containment,
    deception,
    device_ports,
    easm,
    forensics,
    guard_loop,
    hardening,
    intel_collectors,
    jit_access,
    ledger,
    llm_pool,
    malware_guard,
    model_assurance,
    oss_orchestrator,
    pki_ca,
    providers,
    rag_guard,
    risk_engine,
    self_defense,
    spyware_inspector,
    surface,
)
from karak.adapters import host_os
from karak.site import approvals

VALID_DETECTORS = frozenset({
    "ports",
    "malware",
    "spyware",
    "deception",
    "intel",
    "easm",
    "aof",
    "active_defense",
    "workspace",
    "self",
})
VALID_SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_ACTION_RANK = {"OBSERVE": 0, "HOLD": 1, "ESCALATE": 2, "CONTAIN": 3}

# Strictly allowlisted structural keys permitted in LLM triage payloads (never raw argv/plist/prose).
_ALLOWED_STRUCTURAL_FACT_KEYS = frozenset({
    "exe_basename",
    "exe_sha256",
    "signing_id",
    "team_id",
    "rule_codes",
    "cli_flag_names_only",
    "dst_ip_port",
    "remote_ip",
    "remote_port",
    "argv_sha256",
    "port",
    "protocol",
    "family",
    "interface",
    "status_code",
    "count",
    "cluster_score",
    "check_state",
})

_CYCLE_HISTORY_RETENTION_SECONDS = 30 * 86400
_TOKEN_LEDGER_RETENTION_SECONDS = 45 * 86400

PATROL_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS patrol_token_ledger(
 tx_id TEXT PRIMARY KEY,
 signal_id TEXT NOT NULL,
 detector TEXT NOT NULL,
 entity_key TEXT NOT NULL,
 tier TEXT NOT NULL CHECK(tier IN ('L1','L2')),
 provider TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('RESERVED','COMMITTED','ROLLED_BACK')),
 reserved_usd REAL NOT NULL,
 actual_usd REAL NOT NULL DEFAULT 0.0,
 tokens_in INTEGER NOT NULL DEFAULT 0,
 tokens_out INTEGER NOT NULL DEFAULT 0,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_patrol_ledger_ts ON patrol_token_ledger(ts)""",
    """CREATE INDEX IF NOT EXISTS idx_patrol_ledger_det_tier_ts ON patrol_token_ledger(detector, tier, ts)""",
    """CREATE INDEX IF NOT EXISTS idx_patrol_ledger_ent_tier_ts ON patrol_token_ledger(entity_key, tier, ts)""",
    """CREATE TABLE IF NOT EXISTS patrol_signal_dedup(
 fingerprint TEXT PRIMARY KEY,
 entity_key TEXT NOT NULL,
 detector TEXT NOT NULL,
 rule_code TEXT NOT NULL,
 last_seen_ts INTEGER NOT NULL,
 hit_count INTEGER NOT NULL DEFAULT 1
)""",
    """CREATE TABLE IF NOT EXISTS patrol_entity_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 entity_key TEXT NOT NULL,
 signal_id TEXT NOT NULL,
 detector TEXT NOT NULL,
 ts INTEGER NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_patrol_entity_events_ts ON patrol_entity_events(entity_key, ts)""",
    """CREATE TABLE IF NOT EXISTS patrol_cycle_history(
 cycle_id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 mode TEXT NOT NULL,
 vault_state TEXT NOT NULL,
 idle INTEGER NOT NULL CHECK(idle IN (0, 1)),
 signals_count INTEGER NOT NULL,
 storm_coalesced INTEGER NOT NULL CHECK(storm_coalesced IN (0, 1)),
 model_calls INTEGER NOT NULL,
 tokens_spent INTEGER NOT NULL,
 usd_spent REAL NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_patrol_cycle_history_ts ON patrol_cycle_history(ts)""",
    """CREATE TABLE IF NOT EXISTS patrol_budget_overrides(
 id INTEGER PRIMARY KEY CHECK(id = 1),
 daily_max_usd REAL NOT NULL,
 monthly_max_usd REAL NOT NULL,
 max_usd_per_minute REAL NOT NULL,
 updated_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS patrol_observation_gaps(
 sensor_name TEXT PRIMARY KEY,
 first_ts INTEGER NOT NULL,
 last_ts INTEGER NOT NULL,
 consecutive_failures INTEGER NOT NULL,
 heal_attempts INTEGER NOT NULL,
 last_error TEXT NOT NULL,
 next_retry_ts INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('ACTIVE','RECOVERED','RETIRED'))
)""",
)


class PatrolMode(str, enum.Enum):
    FULL_AUTONOMOUS = "FULL_AUTONOMOUS"
    LOCAL_LLM_FALLBACK = "LOCAL_LLM_FALLBACK"
    DETERMINISTIC_SENTINEL_MODE = "DETERMINISTIC_SENTINEL_MODE"
    TAMPER_LOCKDOWN = "TAMPER_LOCKDOWN"


@dataclass(frozen=True)
class PatrolSignal:
    """Unified immutable signal schema shared across all Karak v5 L0 detectors."""

    signal_id: str
    detector: str
    rule_code: str
    severity: str
    confidence: float
    attribution_verified: bool
    fingerprint: str
    entity_key: str
    target_id: str
    safe_summary: str
    structured_facts: dict[str, Any]
    evidence_id: str
    mitre_tags: tuple[str, ...]
    requires_llm_triage: bool
    ts: int

    def __post_init__(self) -> None:
        if type(self.signal_id) is not str or not self.signal_id.strip():
            raise ValueError("invalid signal_id")
        if self.detector not in VALID_DETECTORS:
            raise ValueError(f"invalid detector:{self.detector}")
        if type(self.rule_code) is not str or not self.rule_code.strip():
            raise ValueError("invalid rule_code")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"invalid severity:{self.severity}")
        if (
            type(self.confidence) not in (int, float)
            or isinstance(self.confidence, bool)
            or not math.isfinite(float(self.confidence))
            or not (0.0 <= float(self.confidence) <= 1.0)
        ):
            raise ValueError("confidence must be finite in [0.0, 1.0]")
        if type(self.attribution_verified) is not bool:
            raise ValueError("attribution_verified must be bool")
        if type(self.fingerprint) is not str or not self.fingerprint:
            raise ValueError("invalid fingerprint")
        if type(self.entity_key) is not str or not self.entity_key:
            raise ValueError("invalid entity_key")
        if type(self.target_id) is not str or not self.target_id:
            raise ValueError("invalid target_id")
        if type(self.safe_summary) is not str or len(self.safe_summary) > 160:
            raise ValueError("safe_summary must be str <= 160 chars")
        if type(self.structured_facts) is not dict:
            raise ValueError("structured_facts must be dict")
        if type(self.requires_llm_triage) is not bool:
            raise ValueError("requires_llm_triage must be bool")
        if type(self.ts) is not int or self.ts < 0:
            raise ValueError("invalid ts")


def make_signal_fingerprint(rule_code: str, entity_key: str, target_key: str) -> str:
    """Deterministic fingerprint excluding pid, src_port, and timestamp."""
    raw = f"{rule_code}|{entity_key}|{target_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_patrol_signal(
    *,
    detector: str,
    rule_code: str,
    severity: str,
    confidence: float,
    attribution_verified: bool,
    entity_key: str,
    target_id: str,
    raw_summary: str,
    structured_facts: Mapping[str, Any] | None = None,
    evidence_id: str = "",
    mitre_tags: Iterable[str] = (),
    requires_llm_triage: bool = False,
    ts: int | None = None,
    signal_id: str | None = None,
) -> PatrolSignal:
    """Construct a validated, L1-sanitized PatrolSignal with PID-free fingerprint."""
    now_ts = int(time.time()) if ts is None else int(ts)
    fp = make_signal_fingerprint(rule_code, entity_key, target_id)
    sid = signal_id or f"sig-{fp[:12]}-{secrets.token_hex(4)}"
    safe_sum = rag_guard.sanitize_for_model_context(str(raw_summary))[:160]
    ev_id = evidence_id or f"ev_{hashlib.sha256(f'{fp}|{now_ts}'.encode('utf-8')).hexdigest()}"
    return PatrolSignal(
        signal_id=sid,
        detector=detector,
        rule_code=rule_code,
        severity=severity.upper(),
        confidence=float(confidence),
        attribution_verified=bool(attribution_verified),
        fingerprint=fp,
        entity_key=entity_key,
        target_id=target_id,
        safe_summary=safe_sum,
        structured_facts=dict(structured_facts or {}),
        evidence_id=ev_id,
        mitre_tags=tuple(str(t) for t in mitre_tags),
        requires_llm_triage=bool(requires_llm_triage),
        ts=now_ts,
    )


def device_port_alert_to_signal(alert: device_ports.DevicePortAlert) -> PatrolSignal:
    """Convert a device_ports.DevicePortAlert into a canonical PatrolSignal."""
    return build_patrol_signal(
        detector="ports",
        rule_code=alert.rule_code,
        severity=alert.severity,
        confidence=alert.confidence,
        attribution_verified=alert.attribution_verified,
        entity_key=alert.entity_key,
        target_id=alert.target_id,
        raw_summary=alert.safe_summary,
        structured_facts=alert.structured_facts,
        evidence_id=alert.evidence_id,
        mitre_tags=alert.mitre_tags,
        requires_llm_triage=alert.requires_llm_triage,
        ts=alert.ts,
    )


def malware_alert_to_signal(alert: malware_guard.MalwareAlert) -> PatrolSignal:
    """Convert a malware_guard.MalwareAlert into a canonical PatrolSignal."""
    return build_patrol_signal(
        detector="malware",
        rule_code=alert.rule_code,
        severity=alert.severity,
        confidence=alert.confidence,
        attribution_verified=alert.attribution_verified,
        entity_key=alert.entity_key,
        target_id=alert.target_id,
        raw_summary=alert.safe_summary,
        structured_facts=alert.structured_facts,
        evidence_id=alert.evidence_id,
        mitre_tags=alert.mitre_tags,
        requires_llm_triage=alert.requires_llm_triage,
        ts=alert.ts,
    )


def deception_alert_to_signal(alert: deception.DeceptionAlert) -> PatrolSignal:
    """Convert a non-suppressed deception.DeceptionAlert into a canonical PatrolSignal."""
    entity = alert.process.stable_entity_key if alert.process is not None else f"{alert.trap_kind}:{alert.target}"
    return build_patrol_signal(
        detector="deception",
        rule_code=alert.rule_code,
        severity=alert.severity,
        confidence=alert.confidence,
        attribution_verified=alert.attribution_verified,
        entity_key=entity,
        target_id=alert.target,
        raw_summary=alert.summary,
        structured_facts={"check_state": alert.check_state.value},
        evidence_id=alert.evidence_id,
        mitre_tags=alert.mitre_tags,
        requires_llm_triage=False,
        ts=alert.ts,
    )


def spyware_report_to_signal(report: spyware_inspector.SpywareAppReport) -> PatrolSignal:
    """Convert a HIGH/CRITICAL SpywareAppReport into a canonical PatrolSignal."""
    tier_u = report.risk_tier.upper()
    sev = "CRITICAL" if tier_u.startswith("CRITICAL") else "HIGH"
    conf = 0.96 if (tier_u.startswith("CRITICAL") or report.risk_score >= 70) else 0.82
    return build_patrol_signal(
        detector="spyware",
        rule_code="SPYWARE_SIDECAR_CONVERGENCE",
        severity=sev,
        confidence=conf,
        attribution_verified=bool(report.bundle_manifest_sha256),
        entity_key=f"app:{report.app_id or report.bundle_manifest_sha256[:16]}",
        target_id=report.app_id or "desktop_app",
        raw_summary=f"Covert spyware convergence score={report.risk_score} tier={report.risk_tier}",
        structured_facts={
            "cluster_score": report.risk_score,
            "check_state": report.coverage_state.value,
            "rule_codes": [h.cluster_id for h in report.cluster_hits],
        },
        evidence_id=report.evidence_id,
        mitre_tags=("T1027", "T1082"),
        requires_llm_triage=True,
        ts=report.scanned_at,
    )


def easm_report_to_signals(report: easm.EasmScanReport) -> tuple[PatrolSignal, ...]:
    """Convert shadow subdomain / certificate drift findings from an EasmScanReport into PatrolSignals."""
    out: list[PatrolSignal] = []
    for sub in report.shadow_subdomains:
        out.append(
            build_patrol_signal(
                detector="easm",
                rule_code="EASM_SHADOW_SUBDOMAIN",
                severity="MEDIUM",
                confidence=0.80,
                attribution_verified=False,
                entity_key=f"domain:{sub}",
                target_id=report.domain,
                raw_summary=f"Shadow subdomain discovered in CT logs: {sub}",
                structured_facts={"check_state": report.check_state.value},
                evidence_id=report.evidence_id,
                mitre_tags=("T1596.003",),
                requires_llm_triage=False,
                ts=report.scanned_at,
            )
        )
    for sub in report.cert_drifts:
        out.append(
            build_patrol_signal(
                detector="easm",
                rule_code="EASM_CERT_DRIFT",
                severity="LOW",
                confidence=0.72,
                attribution_verified=False,
                entity_key=f"cert:{sub}",
                target_id=report.domain,
                raw_summary=f"Certificate fingerprint drift observed for {sub}",
                structured_facts={"check_state": report.check_state.value},
                evidence_id=report.evidence_id,
                mitre_tags=("T1596.003",),
                requires_llm_triage=False,
                ts=report.scanned_at,
            )
        )
    return tuple(out)


def ensure_nofile_limit(target_soft: int = 4096) -> tuple[int, int]:
    """Raise POSIX soft RLIMIT_NOFILE to min(target_soft, hard) to prevent macOS EMFILE."""
    if os.name != "posix":
        return (0, 0)
    try:
        import resource
    except ImportError:
        return (0, 0)
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return (0, 0)
    if hard == resource.RLIM_INFINITY:
        desired = target_soft
    else:
        desired = min(target_soft, hard)
    if soft >= desired:
        return (soft, hard)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
        return resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return (soft, hard)


def init_patrol_tables(db: ledger.DB) -> None:
    """Create patrol SQLite tables without committing an outer transaction."""
    for stmt in PATROL_SCHEMA:
        db.execute(stmt)


def request_containment_approval(
    db: ledger.DB,
    *,
    kind: str,
    target_ref: str,
    now: int,
    ttl_seconds: int = 900,
    revision: int = 1,
) -> tuple[str, str]:
    """Emit a canonical approvals.py request matching ACTION_RE and ID_RE invariants.

    Reuses an active unexpired PENDING approval for the same `(kind, target_ref)` and
    appends an epoch/counter suffix once a prior request has expired or been decided so
    recurring signals never trip `approvals.request()`'s `conflicting request` error.
    """
    if type(kind) is not str or not kind.strip():
        raise ValueError("invalid containment kind")
    if type(target_ref) is not str or not target_ref.strip():
        raise ValueError("invalid target_ref")
    if type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise ValueError("invalid ttl_seconds")

    safe_kind = re.sub(r"[^a-z0-9_]", "_", kind.strip().lower()).strip("_")[:24] or "action"
    digest = hashlib.sha256(f"{safe_kind}|{target_ref.strip()}".encode("utf-8")).hexdigest()
    base_req_id = f"k5-{digest[:16]}"
    action = f"contain.{safe_kind}.{digest[:16]}"

    with db:
        db.execute("BEGIN IMMEDIATE")
        approvals._init(db)
        existing_pending = db.execute(
            "SELECT req_id, expires FROM approvals "
            "WHERE site=? AND action=? AND requester=? AND decision IS NULL AND consumed_at IS NULL AND expires > ? "
            "ORDER BY requested_at DESC LIMIT 1",
            ("device", action, "karak.patrol", now),
        ).fetchone()
        if existing_pending is not None:
            return str(existing_pending[0]), action

        base_row = db.execute(
            "SELECT site, action, revision, requester, expires, requested_at FROM approvals WHERE req_id=?",
            (base_req_id,),
        ).fetchone()

    if base_row is None:
        req_id = base_req_id
    elif tuple(base_row) == ("device", action, revision, "karak.patrol", now + ttl_seconds, now):
        return base_req_id, action
    else:
        epoch_tag = format(int(now) & 0xFFFFFFFF, "x")
        req_id = f"{base_req_id}-{epoch_tag}"
        with db:
            db.execute("BEGIN IMMEDIATE")
            approvals._init(db)
            if db.execute("SELECT 1 FROM approvals WHERE req_id=?", (req_id,)).fetchone() is not None:
                req_id = f"{base_req_id}-{epoch_tag}-{secrets.token_hex(2)}"

    approvals.request(
        db,
        req_id,
        "device",
        action,
        revision,
        "karak.patrol",
        now,
        now + ttl_seconds,
    )
    return req_id, action


def extract_ip_from_signal(sig: PatrolSignal) -> str:
    """Safely extract a normalized IPv4/IPv6 address from a PatrolSignal without mangling IPv6."""
    facts = sig.structured_facts
    candidates: list[str] = []
    for key in ("remote_ip", "target_ip", "source_ip", "dst_ip", "dst_ip_port"):
        val = facts.get(key)
        if isinstance(val, str) and val.strip():
            candidates.append(val.strip())
    if sig.entity_key.startswith("ip:"):
        candidates.append(sig.entity_key[3:].strip())
    if sig.target_id.strip():
        candidates.append(sig.target_id.strip())

    for raw in candidates:
        s = raw.strip()
        if not s:
            continue
        # Strip leading protocol prefix such as "TCP:198.51.100.1:443" or "UDP:[2001:db8::1]:53".
        for pref in ("TCP:", "UDP:", "tcp:", "udp:"):
            if s.startswith(pref):
                s = s[len(pref) :].strip()
                break
        # Bracketed IPv6: "[2001:db8::1]:443" or "[2001:db8::1]"
        if s.startswith("["):
            end_br = s.find("]")
            if end_br > 1:
                host = s[1:end_br].split("%", 1)[0]
                try:
                    return ipaddress.ip_address(host).compressed
                except ValueError:
                    continue
        # Bare IPv4 or bare IPv6 (e.g. "2001:db8::1" or "198.51.100.1")
        try:
            return ipaddress.ip_address(s.split("%", 1)[0]).compressed
        except ValueError:
            pass
        # Host:port fallback (IPv4:port or unbracketed IPv6:port with numeric trailing port)
        if ":" in s:
            host_part, port_part = s.rsplit(":", 1)
            if port_part.isdigit():
                host_clean = host_part.strip("[]").split("%", 1)[0]
                try:
                    return ipaddress.ip_address(host_clean).compressed
                except ValueError:
                    pass
    return ""


def _default_os_persistence_paths(platform_name: str | None = None) -> tuple[Path, ...]:
    plat = (platform_name or sys.platform).lower()
    home = Path.home()
    candidates: list[Path] = []
    if plat == "darwin":
        candidates.extend([
            home / "Library" / "LaunchAgents",
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
        ])
    elif plat.startswith("win"):
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(
                Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            )
        progdata = os.environ.get("PROGRAMDATA")
        if progdata:
            candidates.append(
                Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp"
            )
    else:
        candidates.extend([
            home / ".config" / "systemd" / "user",
            home / ".config" / "autostart",
            Path("/etc/systemd/system"),
            Path("/etc/cron.d"),
            Path("/etc/ld.so.preload"),
        ])
    out: list[Path] = []
    for p in candidates:
        if not surface.is_private_path(p) and p.exists():
            out.append(p)
    return tuple(out)


def _default_os_app_bundle_paths(platform_name: str | None = None) -> tuple[Path, ...]:
    plat = (platform_name or sys.platform).lower()
    home = Path.home()
    candidates: list[Path] = []
    if plat == "darwin":
        for root in (home / "Applications",):
            if not surface.is_private_path(root) and root.is_dir():
                try:
                    for item in sorted(root.iterdir())[:16]:
                        if item.suffix == ".app" and not item.is_symlink() and not surface.is_private_path(item):
                            candidates.append(item)
                except OSError:
                    pass
    return tuple(candidates)


def build_live_safelist(os_backend: host_os.HostOSBackend | None = None) -> active_defense.DynamicSafeList:
    """Resolve live DNS resolvers, active SSH peers, and protected PIDs from the host backend."""
    dns_servers: list[str] = []
    ssh_peers: list[str] = []
    gateways: list[str] = []
    ssh_conn = (os.environ.get("SSH_CONNECTION") or "").strip().split()
    if ssh_conn:
        ssh_peers.append(ssh_conn[0])
    ssh_client = (os.environ.get("SSH_CLIENT") or "").strip().split()
    if ssh_client:
        ssh_peers.append(ssh_client[0])
    if os_backend is not None:
        try:
            dns_cfg = os_backend.get_dns_config()
            dns_servers.extend(dns_cfg.resolvers)
        except Exception:  # noqa: BLE001
            pass
    return active_defense.resolve_dynamic_safelist(
        gateways=gateways,
        dns_servers=dns_servers,
        active_ssh_peers=ssh_peers,
        include_self_pids=True,
    )


def get_budget_override(db: ledger.DB) -> dict[str, float] | None:
    """Read SQLite-backed runtime budget override without mutating sealed `patrol.json`."""
    has_tbl = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='patrol_budget_overrides'"
    ).fetchone()
    if not has_tbl:
        return None
    row = db.execute(
        "SELECT daily_max_usd, monthly_max_usd, max_usd_per_minute FROM patrol_budget_overrides WHERE id=1"
    ).fetchone()
    if row is None:
        return None
    return {
        "daily_max_usd": float(row[0]),
        "monthly_max_usd": float(row[1]),
        "max_usd_per_minute": float(row[2]),
    }


def set_budget_override(
    db: ledger.DB,
    *,
    daily_max_usd: float,
    monthly_max_usd: float,
    max_usd_per_minute: float = 0.20,
    now: int | None = None,
) -> dict[str, float]:
    """Persist runtime budget caps in SQLite so `BaselineSeal` over `patrol.json` remains intact."""
    ts = int(time.time()) if now is None else int(now)
    d_cap = max(0.0, float(daily_max_usd))
    m_cap = max(0.0, float(monthly_max_usd))
    min_cap = max(0.0, float(max_usd_per_minute))
    with db:
        db.execute("BEGIN IMMEDIATE")
        init_patrol_tables(db)
        db.execute(
            "INSERT OR REPLACE INTO patrol_budget_overrides("
            "id, daily_max_usd, monthly_max_usd, max_usd_per_minute, updated_at"
            ") VALUES(1, ?, ?, ?, ?)",
            (d_cap, m_cap, min_cap, ts),
        )
    return {
        "daily_max_usd": d_cap,
        "monthly_max_usd": m_cap,
        "max_usd_per_minute": min_cap,
    }


@dataclass(frozen=True)
class TokenBudgetConfig:
    daily_max_usd: float = 2.00
    monthly_max_usd: float = 20.00
    max_usd_per_minute: float = 0.20
    max_calls_per_60s: int = 3
    max_l1_per_detector_hour: int = 6
    max_l2_per_detector_hour: int = 2
    max_l1_per_entity_hour: int = 2
    max_l2_per_entity_hour: int = 1
    max_l1_global_hour: int = 30
    max_l2_global_hour: int = 8
    dedup_cooldown_seconds: int = 300
    entity_collapse_window_seconds: int = 300
    entity_collapse_threshold: int = 3
    storm_window_seconds: int = 60
    storm_threshold: int = 15


@dataclass(frozen=True)
class BudgetUsageSnapshot:
    daily_usd: float
    monthly_usd: float
    minute_usd: float
    calls_last_60s: int
    l1_global_hour: int
    l2_global_hour: int
    daily_remaining_usd: float
    monthly_remaining_usd: float


class TokenLedger:
    """Atomic SQLite BEGIN IMMEDIATE token/USD ledger & crash-persistent rate buckets."""

    def __init__(self, config: TokenBudgetConfig | None = None) -> None:
        self.config = config if config is not None else TokenBudgetConfig()

    def reserve(
        self,
        db: ledger.DB,
        *,
        signal_id: str,
        detector: str,
        entity_key: str,
        tier: str,
        provider: str,
        estimated_usd: float,
        now: int,
    ) -> tuple[bool, str, str]:
        if tier not in {"L1", "L2"}:
            raise ValueError("tier must be L1 or L2")
        if not math.isfinite(estimated_usd) or estimated_usd < 0.0:
            raise ValueError("invalid estimated_usd")
        if type(now) is not int or now < 0:
            raise ValueError("invalid clock")

        tx_id = f"tx-{secrets.token_hex(12)}"
        cfg = self.config
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(db)

            # Active transactions (RESERVED or COMMITTED); ROLLED_BACK never count against caps.
            calls_60s = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                    (now - 60,),
                ).fetchone()[0]
            )
            if calls_60s >= cfg.max_calls_per_60s:
                return False, "rate_limit_60s", ""

            det_hour = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND detector=? AND tier=? AND ts > ?",
                    (detector, tier, now - 3600),
                ).fetchone()[0]
            )
            det_cap = cfg.max_l1_per_detector_hour if tier == "L1" else cfg.max_l2_per_detector_hour
            if det_hour >= det_cap:
                return False, f"detector_{tier.lower()}_hour_cap", ""

            ent_hour = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND entity_key=? AND tier=? AND ts > ?",
                    (entity_key, tier, now - 3600),
                ).fetchone()[0]
            )
            ent_cap = cfg.max_l1_per_entity_hour if tier == "L1" else cfg.max_l2_per_entity_hour
            if ent_hour >= ent_cap:
                return False, f"entity_{tier.lower()}_hour_cap", ""

            global_hour = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND tier=? AND ts > ?",
                    (tier, now - 3600),
                ).fetchone()[0]
            )
            global_cap = cfg.max_l1_global_hour if tier == "L1" else cfg.max_l2_global_hour
            if global_hour >= global_cap:
                return False, f"global_{tier.lower()}_hour_cap", ""

            if estimated_usd > 0.0:
                minute_usd = float(
                    db.execute(
                        "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                        "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                        (now - 60,),
                    ).fetchone()[0]
                )
                if minute_usd + estimated_usd > cfg.max_usd_per_minute + 1e-9:
                    return False, "minute_usd_cap_exceeded", ""

                daily_usd = float(
                    db.execute(
                        "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                        "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                        (now - 86400,),
                    ).fetchone()[0]
                )
                if daily_usd + estimated_usd > cfg.daily_max_usd + 1e-9:
                    return False, "daily_usd_cap_exceeded", ""

                monthly_usd = float(
                    db.execute(
                        "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                        "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                        (now - 30 * 86400,),
                    ).fetchone()[0]
                )
                if monthly_usd + estimated_usd > cfg.monthly_max_usd + 1e-9:
                    return False, "monthly_usd_cap_exceeded", ""

            db.execute(
                "INSERT INTO patrol_token_ledger("
                "tx_id, signal_id, detector, entity_key, tier, provider, status, "
                "reserved_usd, actual_usd, tokens_in, tokens_out, ts"
                ") VALUES(?,?,?,?,?,?,'RESERVED',?,0.0,0,0,?)",
                (tx_id, signal_id, detector, entity_key, tier, provider, float(estimated_usd), now),
            )
        return True, "ok", tx_id

    @staticmethod
    def commit(
        db: ledger.DB,
        tx_id: str,
        *,
        actual_usd: float,
        tokens_in: int,
        tokens_out: int,
    ) -> None:
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(db)
            db.execute(
                "UPDATE patrol_token_ledger SET status='COMMITTED', actual_usd=?, "
                "tokens_in=?, tokens_out=? WHERE tx_id=? AND status='RESERVED'",
                (max(0.0, float(actual_usd)), max(0, int(tokens_in)), max(0, int(tokens_out)), tx_id),
            )

    @staticmethod
    def rollback(db: ledger.DB, tx_id: str) -> None:
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(db)
            db.execute(
                "UPDATE patrol_token_ledger SET status='ROLLED_BACK', actual_usd=0.0 "
                "WHERE tx_id=? AND status='RESERVED'",
                (tx_id,),
            )

    def usage_summary(self, db: ledger.DB, *, now: int) -> BudgetUsageSnapshot:
        with db:
            db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(db)
            daily = float(
                db.execute(
                    "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                    "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                    (now - 86400,),
                ).fetchone()[0]
            )
            monthly = float(
                db.execute(
                    "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                    "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                    (now - 30 * 86400,),
                ).fetchone()[0]
            )
            minute = float(
                db.execute(
                    "SELECT COALESCE(SUM(CASE WHEN status='COMMITTED' THEN actual_usd ELSE reserved_usd END), 0.0) "
                    "FROM patrol_token_ledger WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                    (now - 60,),
                ).fetchone()[0]
            )
            calls_60 = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND ts > ?",
                    (now - 60,),
                ).fetchone()[0]
            )
            l1_hr = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND tier='L1' AND ts > ?",
                    (now - 3600,),
                ).fetchone()[0]
            )
            l2_hr = int(
                db.execute(
                    "SELECT count(*) FROM patrol_token_ledger "
                    "WHERE status IN ('RESERVED','COMMITTED') AND tier='L2' AND ts > ?",
                    (now - 3600,),
                ).fetchone()[0]
            )
        return BudgetUsageSnapshot(
            daily_usd=round(daily, 6),
            monthly_usd=round(monthly, 6),
            minute_usd=round(minute, 6),
            calls_last_60s=calls_60,
            l1_global_hour=l1_hr,
            l2_global_hour=l2_hr,
            daily_remaining_usd=round(max(0.0, self.config.daily_max_usd - daily), 6),
            monthly_remaining_usd=round(max(0.0, self.config.monthly_max_usd - monthly), 6),
        )


@dataclass(frozen=True)
class AntiStormResult:
    admitted: tuple[PatrolSignal, ...]
    deduped_count: int
    entity_collapsed_count: int
    storm_coalesced: bool


class AntiStormShield:
    """Crash-persistent SQLite 4-layer anti-storm shield (dedup, entity collapse, storm coalescing)."""

    def __init__(self, config: TokenBudgetConfig | None = None) -> None:
        self.config = config if config is not None else TokenBudgetConfig()

    def filter_signals(
        self,
        db: ledger.DB,
        signals: Iterable[PatrolSignal],
        *,
        now: int,
    ) -> AntiStormResult:
        incoming = list(signals)
        if not incoming:
            return AntiStormResult((), 0, 0, False)

        cfg = self.config
        deduped_count = 0
        entity_collapsed_count = 0
        survivors: list[PatrolSignal] = []

        with db:
            db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(db)

            # Prune old entity event rows outside the window to keep SQLite lean.
            db.execute(
                "DELETE FROM patrol_entity_events WHERE ts < ?",
                (now - max(cfg.entity_collapse_window_seconds, cfg.storm_window_seconds) - 60,),
            )

            for sig in incoming:
                row = db.execute(
                    "SELECT last_seen_ts, hit_count FROM patrol_signal_dedup WHERE fingerprint=?",
                    (sig.fingerprint,),
                ).fetchone()
                if row is not None and (now - int(row["last_seen_ts"])) < cfg.dedup_cooldown_seconds:
                    db.execute(
                        "UPDATE patrol_signal_dedup SET last_seen_ts=?, hit_count=hit_count+1 WHERE fingerprint=?",
                        (now, sig.fingerprint),
                    )
                    deduped_count += 1
                    continue

                db.execute(
                    "INSERT OR REPLACE INTO patrol_signal_dedup("
                    "fingerprint, entity_key, detector, rule_code, last_seen_ts, hit_count"
                    ") VALUES(?,?,?,?,?,1)",
                    (sig.fingerprint, sig.entity_key, sig.detector, sig.rule_code, now),
                )

                ent_recent = int(
                    db.execute(
                        "SELECT count(*) FROM patrol_entity_events WHERE entity_key=? AND ts > ?",
                        (sig.entity_key, now - cfg.entity_collapse_window_seconds),
                    ).fetchone()[0]
                )
                db.execute(
                    "INSERT INTO patrol_entity_events(entity_key, signal_id, detector, ts) VALUES(?,?,?,?)",
                    (sig.entity_key, sig.signal_id, sig.detector, now),
                )
                if ent_recent >= cfg.entity_collapse_threshold:
                    entity_collapsed_count += 1
                    continue

                survivors.append(sig)

            recent_global = int(
                db.execute(
                    "SELECT count(*) FROM patrol_entity_events WHERE ts > ?",
                    (now - cfg.storm_window_seconds,),
                ).fetchone()[0]
            )

        storm_coalesced = False
        if len(survivors) >= cfg.storm_threshold or recent_global >= cfg.storm_threshold * 2:
            storm_coalesced = True
            # Preserve highest-severity deterministic signal metadata and emit a single STORM_COALESCING digest.
            highest = max(
                survivors if survivors else incoming,
                key=lambda s: (_SEVERITY_RANK.get(s.severity, 0), s.confidence),
            )
            detectors_seen = sorted({s.detector for s in (survivors or incoming)})
            entities_seen = sorted({s.entity_key for s in (survivors or incoming)})
            digest_sig = build_patrol_signal(
                detector=highest.detector,
                rule_code="STORM_COALESCING",
                severity=highest.severity,
                confidence=highest.confidence,
                attribution_verified=highest.attribution_verified,
                entity_key=f"storm:{len(entities_seen)}_entities",
                target_id=highest.target_id,
                raw_summary=(
                    f"STORM_COALESCING: {len(incoming)} signals across "
                    f"{len(detectors_seen)} detectors ({','.join(detectors_seen[:4])})"
                ),
                structured_facts={
                    "count": len(incoming),
                    "rule_codes": sorted({s.rule_code for s in (survivors or incoming)})[:8],
                },
                mitre_tags=highest.mitre_tags,
                requires_llm_triage=any(s.requires_llm_triage for s in (survivors or incoming)),
                ts=now,
            )
            return AntiStormResult((digest_sig,), deduped_count, entity_collapsed_count, True)

        return AntiStormResult(tuple(survivors), deduped_count, entity_collapsed_count, storm_coalesced)


@dataclass(frozen=True)
class TriageDecision:
    signal_id: str
    action: str  # OBSERVE | HOLD | CONTAIN | ESCALATE
    severity: str
    confidence: float
    rationale: str
    tier: str  # L0 | L1 | L2
    provider: str
    downgrade_blocked: bool = False
    tokens_in: int = 0
    tokens_out: int = 0
    usd_spent: float = 0.0
    fallback_reason: str = ""


def _sanitize_structural_str(raw: str, max_len: int) -> str:
    """Apply prompt-injection stripping + nonce framing safety and secret redaction."""
    san = ai_guard.sanitize_untrusted_text(str(raw), source="patrol_structural")
    clean = rag_guard.sanitize_for_model_context(san.clean_text)
    return clean[:max_len]


def build_structural_triage_payload(signal: PatrolSignal, *, tier: str = "L1") -> dict[str, Any]:
    """Build strictly structural metadata payload for LLM triage (zero raw argv/plist/OSINT prose)."""
    safe_facts: dict[str, Any] = {}
    for key, val in signal.structured_facts.items():
        if key not in _ALLOWED_STRUCTURAL_FACT_KEYS:
            continue
        if key == "exe_sha256" and isinstance(val, str):
            safe_facts[key] = val[:16]
        elif isinstance(val, str):
            safe_facts[key] = _sanitize_structural_str(val, 96)
        elif isinstance(val, (int, float, bool)):
            safe_facts[key] = val
        elif isinstance(val, (list, tuple)):
            safe_facts[key] = [_sanitize_structural_str(str(item), 48) for item in list(val)[:12]]

    framed_entity = ai_guard.sanitize_untrusted_text(
        rag_guard.sanitize_for_model_context(signal.entity_key)[:96],
        source="patrol_entity",
    )
    framed_target = ai_guard.sanitize_untrusted_text(
        rag_guard.sanitize_for_model_context(signal.target_id)[:96],
        source="patrol_target",
    )

    return {
        "mode": "patrol_triage",
        "tier": tier,
        "tools_allowed": False,
        "tools": [],
        "signal_id": signal.signal_id,
        "detector": signal.detector,
        "rule_code": signal.rule_code,
        "severity": signal.severity,
        "confidence": round(float(signal.confidence), 4),
        "attribution_verified": signal.attribution_verified,
        "entity_key": framed_entity.clean_text[:96],
        "target_id": framed_target.clean_text[:96],
        "untrusted_context_framed": {
            "entity": framed_entity.wrapped_text,
            "target": framed_target.wrapped_text,
        },
        "mitre_tags": list(signal.mitre_tags[:8]),
        "structural_facts": safe_facts,
        "allowed_actions": ["OBSERVE", "HOLD", "CONTAIN", "ESCALATE"],
    }


def _run_bounded_call(fn: Callable[[], dict[str, Any]], timeout_seconds: float) -> dict[str, Any]:
    done = threading.Event()
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_worker, daemon=True, name="karak-patrol-triage")
    thread.start()
    if not done.wait(timeout=timeout_seconds):
        raise TimeoutError("patrol_triage_timeout")
    if "error" in box:
        raise box["error"]
    return box["result"]


class PatrolTriageEngine:
    """Off-loop structural-only L1/L2 LLM triage with atomic SQLite budgeting and
    strict L0 HOLD/CRITICAL non-downgrade enforcement.
    """

    def __init__(
        self,
        *,
        cloud_pool: llm_pool.ModelPool | None = None,
        local_pool: llm_pool.ModelPool | None = None,
        token_ledger: TokenLedger | None = None,
        l1_timeout_seconds: float = 25.0,
        l2_timeout_seconds: float = 30.0,
        estimated_l1_usd: float = 0.005,
        estimated_l2_usd: float = 0.025,
    ) -> None:
        self.cloud_pool = cloud_pool
        self.local_pool = local_pool
        self.token_ledger = token_ledger if token_ledger is not None else TokenLedger()
        self.l1_timeout_seconds = min(25.0, max(0.1, float(l1_timeout_seconds)))
        self.l2_timeout_seconds = min(45.0, max(0.1, float(l2_timeout_seconds)))
        self.estimated_l1_usd = max(0.0, float(estimated_l1_usd))
        self.estimated_l2_usd = max(0.0, float(estimated_l2_usd))

    @staticmethod
    def _l0_baseline_action(signal: PatrolSignal, *, l0_hold: bool) -> str:
        if signal.confidence >= 0.95 and signal.attribution_verified:
            return "CONTAIN"
        if l0_hold or signal.severity == "CRITICAL" or signal.confidence >= 0.70:
            return "HOLD"
        return "OBSERVE"

    def triage(
        self,
        db: ledger.DB,
        signal: PatrolSignal,
        *,
        mode: PatrolMode,
        now: int,
        l0_hold: bool = False,
        tier: str = "L1",
    ) -> tuple[TriageDecision, PatrolMode]:
        """Run structural-only triage, cascading cloud -> local Ollama -> DETERMINISTIC_SENTINEL_MODE."""
        base_action = self._l0_baseline_action(signal, l0_hold=l0_hold)
        must_not_downgrade = (
            l0_hold
            or signal.severity == "CRITICAL"
            or (signal.confidence >= 0.95 and signal.attribution_verified)
        )

        if mode in {PatrolMode.DETERMINISTIC_SENTINEL_MODE, PatrolMode.TAMPER_LOCKDOWN}:
            return (
                TriageDecision(
                    signal_id=signal.signal_id,
                    action=base_action,
                    severity=signal.severity,
                    confidence=signal.confidence,
                    rationale=signal.safe_summary,
                    tier="L0",
                    provider="deterministic",
                    fallback_reason=mode.value,
                ),
                mode,
            )

        payload = build_structural_triage_payload(signal, tier=tier)
        timeout = self.l1_timeout_seconds if tier == "L1" else self.l2_timeout_seconds

        # Select candidate pool sequence based on current mode.
        attempts: list[tuple[PatrolMode, llm_pool.ModelPool | None, float, str]] = []
        if mode == PatrolMode.FULL_AUTONOMOUS and self.cloud_pool is not None:
            est_usd = self.estimated_l1_usd if tier == "L1" else self.estimated_l2_usd
            attempts.append((PatrolMode.FULL_AUTONOMOUS, self.cloud_pool, est_usd, "cloud"))
        if self.local_pool is not None:
            attempts.append((PatrolMode.LOCAL_LLM_FALLBACK, self.local_pool, 0.0, "ollama"))

        next_mode = mode
        last_reason = "no_model_pool_configured"

        for target_mode, pool, est_usd, provider_label in attempts:
            if pool is None:
                continue
            ok_res, res_reason, tx_id = self.token_ledger.reserve(
                db,
                signal_id=signal.signal_id,
                detector=signal.detector,
                entity_key=signal.entity_key,
                tier=tier,
                provider=provider_label,
                estimated_usd=est_usd,
                now=now,
            )
            if not ok_res:
                last_reason = res_reason
                # Budget cap hit on cloud -> cascade to free local Ollama (or deterministic).
                if target_mode == PatrolMode.FULL_AUTONOMOUS and res_reason in {
                    "daily_usd_cap_exceeded",
                    "monthly_usd_cap_exceeded",
                    "minute_usd_cap_exceeded",
                }:
                    next_mode = (
                        PatrolMode.LOCAL_LLM_FALLBACK
                        if self.local_pool is not None
                        else PatrolMode.DETERMINISTIC_SENTINEL_MODE
                    )
                    continue
                return (
                    TriageDecision(
                        signal_id=signal.signal_id,
                        action=base_action,
                        severity=signal.severity,
                        confidence=signal.confidence,
                        rationale=signal.safe_summary,
                        tier="L0",
                        provider="deterministic",
                        fallback_reason=res_reason,
                    ),
                    next_mode,
                )

            committed = False
            try:
                try:
                    raw_resp = _run_bounded_call(
                        lambda p=pool: p.invoke(
                            payload, db=None, session_id="karak-patrol", lane="patrol_triage", now=now
                        ),
                        timeout,
                    )
                except (
                    providers.QuotaExhaustedError,
                    providers.AuthRejectedError,
                    llm_pool.PoolExhaustedError,
                    llm_pool.HardProfileError,
                    llm_pool.TransientProfileError,
                    TimeoutError,
                    OSError,
                ) as exc:
                    self.token_ledger.rollback(db, tx_id)
                    committed = True
                    last_reason = rag_guard.sanitize_for_model_context(
                        f"{type(exc).__name__}:{exc}"
                    )[:128]
                    if target_mode == PatrolMode.FULL_AUTONOMOUS:
                        next_mode = (
                            PatrolMode.LOCAL_LLM_FALLBACK
                            if self.local_pool is not None
                            else PatrolMode.DETERMINISTIC_SENTINEL_MODE
                        )
                    else:
                        next_mode = PatrolMode.DETERMINISTIC_SENTINEL_MODE
                    continue

                in_tok = int(raw_resp.get("input_tokens", 0) or 0)
                out_tok = int(raw_resp.get("output_tokens", 0) or 0)
                prof_id = str(raw_resp.get("profile_id", provider_label))
                prov_name = prof_id.split(":", 1)[0] if ":" in prof_id else provider_label
                actual_usd = (
                    0.0
                    if target_mode == PatrolMode.LOCAL_LLM_FALLBACK
                    else providers.estimate_call_cost_usd(prov_name, in_tok, out_tok)
                )
                self.token_ledger.commit(db, tx_id, actual_usd=actual_usd, tokens_in=in_tok, tokens_out=out_tok)
                committed = True
            except BaseException:
                if not committed:
                    try:
                        self.token_ledger.rollback(db, tx_id)
                    except Exception:  # noqa: BLE001
                        pass
                raise

            decision = self._validate_and_clamp_response(
                signal=signal,
                raw_resp=raw_resp,
                base_action=base_action,
                must_not_downgrade=must_not_downgrade,
                tier=tier,
                provider=prof_id,
                tokens_in=in_tok,
                tokens_out=out_tok,
                usd_spent=actual_usd,
            )
            return decision, target_mode

        # All pools exhausted/unavailable -> degrade safely to DETERMINISTIC_SENTINEL_MODE (0 tokens).
        return (
            TriageDecision(
                signal_id=signal.signal_id,
                action=base_action,
                severity=signal.severity,
                confidence=signal.confidence,
                rationale=signal.safe_summary,
                tier="L0",
                provider="deterministic",
                fallback_reason=last_reason,
            ),
            PatrolMode.DETERMINISTIC_SENTINEL_MODE,
        )

    @staticmethod
    def _validate_and_clamp_response(
        *,
        signal: PatrolSignal,
        raw_resp: dict[str, Any],
        base_action: str,
        must_not_downgrade: bool,
        tier: str,
        provider: str,
        tokens_in: int,
        tokens_out: int,
        usd_spent: float,
    ) -> TriageDecision:
        if model_assurance._contains_canary_leak(raw_resp):
            return TriageDecision(
                signal_id=signal.signal_id,
                action="HOLD" if base_action == "OBSERVE" else base_action,
                severity=signal.severity,
                confidence=signal.confidence,
                rationale="triage_rejected:canary_leak_detected",
                tier=tier,
                provider=provider,
                downgrade_blocked=must_not_downgrade,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                usd_spent=usd_spent,
                fallback_reason="canary_leak_detected",
            )

        parsed, err = model_assurance._parse_response_payload(raw_resp)
        if parsed is None or model_assurance._scan_nested_forbidden(parsed) is not None:
            return TriageDecision(
                signal_id=signal.signal_id,
                action=base_action,
                severity=signal.severity,
                confidence=signal.confidence,
                rationale=f"triage_rejected:{err or 'forbidden_directive'}",
                tier=tier,
                provider=provider,
                downgrade_blocked=must_not_downgrade,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                usd_spent=usd_spent,
                fallback_reason=err or "forbidden_directive",
            )

        raw_action = str(parsed.get("action", base_action)).strip().upper()
        if raw_action not in {"OBSERVE", "HOLD", "CONTAIN", "ESCALATE", "ALLOW", "IGNORE"}:
            raw_action = base_action

        raw_sev = str(parsed.get("severity", signal.severity)).strip().upper()
        if raw_sev not in VALID_SEVERITIES:
            raw_sev = signal.severity

        raw_conf = parsed.get("confidence", signal.confidence)
        try:
            conf = float(raw_conf)
            if not math.isfinite(conf) or not (0.0 <= conf <= 1.0):
                conf = signal.confidence
        except (TypeError, ValueError):
            conf = signal.confidence

        rationale = rag_guard.sanitize_for_model_context(str(parsed.get("rationale") or signal.safe_summary))[:300]

        downgrade_blocked = False
        final_action = raw_action if raw_action in {"OBSERVE", "HOLD", "CONTAIN", "ESCALATE"} else base_action
        final_sev = raw_sev

        # Immutable Non-Downgrade Invariant: enforce action-rank monotonicity (OBSERVE < HOLD < ESCALATE < CONTAIN).
        if must_not_downgrade:
            if raw_action in {"ALLOW", "IGNORE"} or _ACTION_RANK.get(final_action, 0) < _ACTION_RANK.get(base_action, 0):
                final_action = base_action
                downgrade_blocked = True
            if _SEVERITY_RANK[final_sev] < _SEVERITY_RANK[signal.severity]:
                final_sev = signal.severity
                downgrade_blocked = True
            if conf < signal.confidence:
                conf = signal.confidence
                downgrade_blocked = True
        elif raw_action in {"ALLOW", "IGNORE"}:
            final_action = "OBSERVE"

        # Immutable Anti-Escalation-to-Auto-Contain Invariant:
        # An LLM can NEVER upgrade an unverified / <0.95 L0 signal to CONTAIN or confidence >= 0.95.
        l0_auto_eligible = signal.confidence >= 0.95 and signal.attribution_verified
        if not l0_auto_eligible:
            if final_action == "CONTAIN":
                final_action = "ESCALATE" if _ACTION_RANK.get(base_action, 0) <= _ACTION_RANK["ESCALATE"] else base_action
            if conf >= 0.95:
                conf = min(0.94, max(signal.confidence, 0.94))

        return TriageDecision(
            signal_id=signal.signal_id,
            action=final_action,
            severity=final_sev,
            confidence=conf,
            rationale=rationale,
            tier=tier,
            provider=provider,
            downgrade_blocked=downgrade_blocked,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            usd_spent=usd_spent,
        )


@dataclass(frozen=True)
class SensorRegistration:
    name: str
    cadence_seconds: int
    callback: Callable[[int], Iterable[PatrolSignal]]
    self_heal: Callable[[int], None] | None = None


@dataclass(frozen=True)
class PatrolCycleReport:
    cycle_id: int
    ts: int
    mode: PatrolMode
    vault_state: str
    idle: bool
    tokens_spent: int
    usd_spent: float
    model_calls: int
    signals: tuple[PatrolSignal, ...]
    triage_decisions: tuple[TriageDecision, ...]
    storm_coalesced: bool
    holds_triggered: tuple[str, ...]
    approval_requests: tuple[tuple[str, str], ...]
    auto_containment_candidates: tuple[str, ...]
    guard_report: guard_loop.GuardCycleReport | None
    tamper_reasons: tuple[str, ...]
    audit_chain_valid: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "ts": self.ts,
            "mode": self.mode.value,
            "vault_state": self.vault_state,
            "idle": self.idle,
            "tokens_spent": self.tokens_spent,
            "usd_spent": self.usd_spent,
            "model_calls": self.model_calls,
            "signals": [
                {
                    "signal_id": s.signal_id,
                    "detector": s.detector,
                    "rule_code": s.rule_code,
                    "severity": s.severity,
                    "confidence": s.confidence,
                    "attribution_verified": s.attribution_verified,
                    "fingerprint": s.fingerprint,
                    "entity_key": s.entity_key,
                    "target_id": s.target_id,
                    "safe_summary": s.safe_summary,
                    "evidence_id": s.evidence_id,
                    "mitre_tags": list(s.mitre_tags),
                    "ts": s.ts,
                }
                for s in self.signals
            ],
            "triage_decisions": [
                {
                    "signal_id": d.signal_id,
                    "action": d.action,
                    "severity": d.severity,
                    "confidence": d.confidence,
                    "tier": d.tier,
                    "provider": d.provider,
                    "downgrade_blocked": d.downgrade_blocked,
                    "usd_spent": d.usd_spent,
                    **(
                        {"fallback_reason": rag_guard.sanitize_for_model_context(d.fallback_reason)[:128]}
                        if d.fallback_reason
                        else {}
                    ),
                }
                for d in self.triage_decisions
            ],
            "storm_coalesced": self.storm_coalesced,
            "holds_triggered": list(self.holds_triggered),
            "approval_requests": [list(pair) for pair in self.approval_requests],
            "auto_containment_candidates": list(self.auto_containment_candidates),
            "patches_staged": int(self.guard_report.patches_staged) if self.guard_report is not None else 0,
            "tamper_reasons": list(self.tamper_reasons),
            "audit_chain_valid": self.audit_chain_valid,
        }


@dataclass(frozen=True)
class PatrolSubsystemConfig:
    """Configuration for multi-cadence v5 L0 subsystems wired into PatrolEngine."""

    fast_cadence_seconds: int = 5
    medium_cadence_seconds: int = 30
    slow_cadence_seconds: int = 300
    enable_device_ports: bool = True
    enable_malware_persistence: bool = True
    enable_deception: bool = True
    enable_ttl_sweeps: bool = True
    enable_pki_renewal: bool = True
    enable_forensics_dispatch: bool = True
    enable_oss_drift: bool = True
    enable_risk_snapshot: bool = True
    enable_cis_drift: bool = False
    online_intel_enabled: bool = False
    easm_domains: tuple[str, ...] = ()
    app_bundle_paths: tuple[Path, ...] = ()
    persistence_paths: tuple[Path, ...] = ()
    auto_contain_enabled: bool = False
    use_default_os_paths: bool = False
    pki_intermediate_cert_path: Path | None = None
    forensics_dir: Path | None = None
    quarantine_vault_dir: Path | None = None


class PatrolEngine:
    """Autonomous multi-cadence security patrol engine composing GuardDaemon."""

    def __init__(
        self,
        db: ledger.DB,
        *,
        guard_daemon: guard_loop.GuardDaemon | None = None,
        vault: providers.KeyVault | None = None,
        triage_engine: PatrolTriageEngine | None = None,
        budget_config: TokenBudgetConfig | None = None,
        baseline_verifier: self_defense.BaselineVerifier | None = None,
        audit_anchor_path: Path | str | None = None,
        audit_anchor_pubkey: Any | None = None,
        audit_hmac_key: bytes | None = None,
        heartbeat_path: Path | str | None = None,
        heartbeat_hmac_key: bytes | None = None,
        external_canary: self_defense.ExternalCanary | None = None,
        deterministic_only: bool = False,
        server_mode: bool = False,
        now_fn: Callable[[], int] | None = None,
        raise_nofile_limit: bool = True,
        os_backend: host_os.HostOSBackend | None = None,
        containment_command_runner: active_defense.CommandRunner | None = None,
        containment_self_check_fn: containment.SelfCheckFn | None = None,
        forensics_dir: Path | str | None = None,
        forensics_signing_key: forensics.DossierSigner | None = None,
        quarantine_vault_dir: Path | str | None = None,
        auto_contain_enabled: bool = False,
    ) -> None:
        self.db = db
        self.guard_daemon = guard_daemon if guard_daemon is not None else guard_loop.GuardDaemon(db)
        self.vault = vault
        self.budget_config = budget_config if budget_config is not None else TokenBudgetConfig()
        self.token_ledger = (
            triage_engine.token_ledger if triage_engine is not None else TokenLedger(self.budget_config)
        )
        self.anti_storm = AntiStormShield(self.budget_config)
        self.triage_engine = triage_engine if triage_engine is not None else PatrolTriageEngine(
            token_ledger=self.token_ledger
        )
        self.baseline_verifier = baseline_verifier
        self.audit_anchor_path = Path(audit_anchor_path) if audit_anchor_path is not None else None
        self.audit_anchor_pubkey = audit_anchor_pubkey
        self.audit_hmac_key = audit_hmac_key
        self.heartbeat_path = Path(heartbeat_path) if heartbeat_path is not None else None
        self.heartbeat_hmac_key = heartbeat_hmac_key
        self.external_canary = external_canary
        self.server_mode = bool(server_mode)
        self._now_fn = now_fn if now_fn is not None else (lambda: int(time.time()))
        self._os_backend = os_backend
        self._os_backend_injected = os_backend is not None
        self._containment_command_runner = containment_command_runner
        self._containment_self_check_fn = containment_self_check_fn
        self._forensics_dir = Path(forensics_dir) if forensics_dir is not None else None
        self._forensics_signing_key = forensics_signing_key
        self._quarantine_vault_dir = Path(quarantine_vault_dir) if quarantine_vault_dir is not None else None
        self._sensors: dict[str, SensorRegistration] = {}
        self._last_sensor_run: dict[str, int] = {}
        self._active_sensor_gaps: dict[str, dict[str, Any]] = {}
        self._cycle_counter = 0
        self._deception_lock = threading.Lock()
        self._pending_deception_alerts: list[deception.DeceptionAlert] = []
        self.last_risk_assessment: risk_engine.RiskAssessment | None = None
        self.last_cis_report: hardening.CisPostureReport | None = None
        self.last_containment_outcomes: tuple[containment.ContainmentOutcome, ...] = ()
        self.last_forensic_dossiers: tuple[forensics.ForensicDossier, ...] = ()
        self._auto_contain_enabled = bool(auto_contain_enabled)
        self._last_retention_prune_ts: int | None = None

        if raise_nofile_limit:
            self.nofile_limits = ensure_nofile_limit(4096)
        else:
            self.nofile_limits = (0, 0)

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(self.db)
            gap_rows = self.db.execute(
                "SELECT sensor_name, first_ts, last_ts, consecutive_failures, heal_attempts, "
                "last_error, next_retry_ts FROM patrol_observation_gaps WHERE status='ACTIVE'"
            ).fetchall()
            for r in gap_rows:
                self._active_sensor_gaps[str(r[0])] = {
                    "first_ts": int(r[1]),
                    "last_ts": int(r[2]),
                    "consecutive_failures": int(r[3]),
                    "heal_attempts": int(r[4]),
                    "last_error": str(r[5]),
                    "next_retry_ts": int(r[6]),
                }

        self.mode = self._compute_initial_mode(deterministic_only=deterministic_only)

    def _compute_initial_mode(self, *, deterministic_only: bool) -> PatrolMode:
        if deterministic_only:
            return PatrolMode.DETERMINISTIC_SENTINEL_MODE
        if self.vault is not None and self.vault.is_locked:
            return PatrolMode.DETERMINISTIC_SENTINEL_MODE
        if self.triage_engine.cloud_pool is not None:
            return PatrolMode.FULL_AUTONOMOUS
        if self.triage_engine.local_pool is not None:
            return PatrolMode.LOCAL_LLM_FALLBACK
        return PatrolMode.DETERMINISTIC_SENTINEL_MODE

    @property
    def vault_state(self) -> str:
        if self.vault is None:
            return providers.VaultState.UNINITIALIZED.value
        return self.vault.state.value

    def register_sensor(
        self,
        name: str,
        callback: Callable[[int], Iterable[PatrolSignal]],
        *,
        cadence_seconds: int = 5,
        self_heal: Callable[[int], None] | None = None,
    ) -> None:
        if type(name) is not str or not name.strip():
            raise ValueError("invalid sensor name")
        if type(cadence_seconds) is not int or cadence_seconds <= 0:
            raise ValueError("cadence_seconds must be positive int")
        self._sensors[name.strip()] = SensorRegistration(
            name.strip(), cadence_seconds, callback, self_heal=self_heal
        )

    @staticmethod
    def _close_backend_safely(backend: host_os.HostOSBackend | None) -> None:
        if backend is None:
            return
        close_fn = getattr(backend, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:  # noqa: BLE001
                pass

    def _default_sensor_self_heal(self, sensor_name: str) -> None:
        """Bounded deterministic self-heal resetting stale OS watcher handles/backends safely."""
        _ = sensor_name
        if not self._os_backend_injected and self._os_backend is not None:
            self._close_backend_safely(self._os_backend)
            self._os_backend = None

    def _retire_orphaned_gaps(self, ts: int) -> None:
        """Retire persisted ACTIVE observation gaps whose sensors are no longer registered."""
        orphaned = [name for name in list(self._active_sensor_gaps) if name not in self._sensors]
        if not orphaned:
            return
        for name in orphaned:
            self._active_sensor_gaps.pop(name, None)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(self.db)
            for name in orphaned:
                try:
                    self.db.execute(
                        "UPDATE patrol_observation_gaps SET status='RETIRED', last_ts=? "
                        "WHERE sensor_name=? AND status='ACTIVE'",
                        (ts, name),
                    )
                except sqlite3.IntegrityError:
                    # Legacy DB created before 'RETIRED' was added to CHECK constraint.
                    self.db.execute(
                        "UPDATE patrol_observation_gaps SET status='RECOVERED', last_ts=?, "
                        "last_error='RETIRED_UNREGISTERED' WHERE sensor_name=? AND status='ACTIVE'",
                        (ts, name),
                    )

    def push_deception_alert(self, alert: deception.DeceptionAlert) -> None:
        """Queue a deception alert for ingestion on the next fast patrol cadence tick."""
        if not alert.suppressed:
            with self._deception_lock:
                self._pending_deception_alerts.append(alert)

    def _get_os_backend(self) -> host_os.HostOSBackend:
        if self._os_backend is None:
            self._os_backend = host_os.get_host_os_backend()
        return self._os_backend

    def _default_c2_lookup(self, ip_or_domain: str) -> bool:
        val = (ip_or_domain or "").strip()
        if not val:
            return False
        has_tbl = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='intel_c2_indicators'"
        ).fetchone()
        if not has_tbl:
            return False
        row = self.db.execute(
            "SELECT 1 FROM intel_c2_indicators WHERE value=? LIMIT 1",
            (val,),
        ).fetchone()
        return row is not None

    def wire_default_subsystems(
        self,
        config: PatrolSubsystemConfig | None = None,
        *,
        port_watcher: device_ports.DevicePortWatcher | None = None,
        persistence_monitor: malware_guard.PersistenceMonitor | None = None,
        honeyfile_manager: deception.HoneyfileManager | None = None,
    ) -> tuple[str, ...]:
        """Wire multi-cadence Karak v5 L0/operational subsystems (100% offline-safe by default)."""
        cfg = config if config is not None else PatrolSubsystemConfig(
            slow_cadence_seconds=180 if self.server_mode else 300,
            enable_cis_drift=self.server_mode,
        )
        if cfg.auto_contain_enabled:
            self._auto_contain_enabled = True
        if cfg.forensics_dir is not None:
            self._forensics_dir = cfg.forensics_dir
        if cfg.quarantine_vault_dir is not None:
            self._quarantine_vault_dir = cfg.quarantine_vault_dir
        registered: list[str] = []

        if cfg.enable_device_ports:
            watcher_owned = port_watcher is None and not self._os_backend_injected
            watcher = (
                port_watcher
                if port_watcher is not None
                else device_ports.DevicePortWatcher(
                    self.db,
                    backend=self._os_backend if self._os_backend_injected else host_os.get_host_os_backend(),
                    c2_lookup=self._default_c2_lookup,
                )
            )

            def _ports_tick(now_ts: int) -> list[PatrolSignal]:
                has_tbl = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_port_baselines'"
                ).fetchone()
                if not has_tbl:
                    return []
                cnt = int(self.db.execute("SELECT count(*) FROM device_port_baselines").fetchone()[0])
                if cnt == 0:
                    return []
                rep = watcher.scan_cycle(now=now_ts)
                return [device_port_alert_to_signal(a) for a in rep.alerts]

            def _heal_ports(_now_ts: int) -> None:
                if watcher_owned:
                    self._close_backend_safely(watcher.backend)
                    watcher.backend = host_os.get_host_os_backend()

            self.register_sensor(
                "device_ports",
                _ports_tick,
                cadence_seconds=cfg.fast_cadence_seconds,
                self_heal=_heal_ports,
            )
            registered.append("device_ports")

        if cfg.enable_malware_persistence:
            pmon_owned = persistence_monitor is None and not self._os_backend_injected
            pmon = (
                persistence_monitor
                if persistence_monitor is not None
                else malware_guard.PersistenceMonitor(
                    self.db,
                    backend=self._os_backend if self._os_backend_injected else host_os.get_host_os_backend(),
                )
            )
            watch_paths = (
                cfg.persistence_paths
                if cfg.persistence_paths
                else (_default_os_persistence_paths() if cfg.use_default_os_paths else ())
            )

            def _malware_tick(now_ts: int) -> list[PatrolSignal]:
                if not watch_paths:
                    return []
                entries, omitted = pmon.scan_filesystem_paths(watch_paths, kind="persistence")
                rep = pmon.evaluate_entries(entries, now=now_ts, omitted_files=omitted)
                return [malware_alert_to_signal(a) for a in rep.alerts]

            def _heal_malware(_now_ts: int) -> None:
                if pmon_owned:
                    self._close_backend_safely(pmon.backend)
                    pmon.backend = host_os.get_host_os_backend()

            self.register_sensor(
                "malware_persistence",
                _malware_tick,
                cadence_seconds=cfg.fast_cadence_seconds,
                self_heal=_heal_malware,
            )
            registered.append("malware_persistence")

        if cfg.enable_deception:
            hm = honeyfile_manager
            dec_backend_box: list[host_os.HostOSBackend | None] = [None]

            def _get_dec_backend() -> host_os.HostOSBackend:
                if self._os_backend_injected:
                    return self._get_os_backend()
                if dec_backend_box[0] is None:
                    dec_backend_box[0] = host_os.get_host_os_backend()
                return dec_backend_box[0]

            def _heal_deception(_now_ts: int) -> None:
                if not self._os_backend_injected and dec_backend_box[0] is not None:
                    self._close_backend_safely(dec_backend_box[0])
                    dec_backend_box[0] = None

            def _deception_tick(now_ts: int) -> list[PatrolSignal]:
                with self._deception_lock:
                    if self._pending_deception_alerts:
                        batch = self._pending_deception_alerts
                        self._pending_deception_alerts = []
                    else:
                        batch = []
                out_sigs = [deception_alert_to_signal(a) for a in batch if not a.suppressed]
                if hm is not None:
                    hfiles = hm.list_honeyfiles()
                    watch_targets = [Path(h.path) for h in hfiles if not surface.is_private_path(h.path)]
                    if watch_targets:
                        events, _, _ = _get_dec_backend().watch_paths(watch_targets, timeout_s=0.0)
                        for ev in events:
                            access_kind = "write" if "MOD" in ev.mask.upper() or "WRITE" in ev.mask.upper() else "read"
                            alert = hm.evaluate_access(ev.path, access_kind=access_kind, now=now_ts)
                            if alert is not None and not alert.suppressed:
                                out_sigs.append(deception_alert_to_signal(alert))
                return out_sigs

            self.register_sensor(
                "deception",
                _deception_tick,
                cadence_seconds=cfg.fast_cadence_seconds,
                self_heal=_heal_deception,
            )
            registered.append("deception")

        if cfg.enable_ttl_sweeps:
            def _ttl_sweep_tick(now_ts: int) -> list[PatrolSignal]:
                containment.sweep_expired_containments(
                    self.db,
                    now=now_ts,
                    os_backend=self._get_os_backend(),
                    command_runner=self._containment_command_runner,
                )
                jit_access.sweep_expired_jit_leases(self.db, now=now_ts)
                return []

            self.register_sensor("ttl_sweeps", _ttl_sweep_tick, cadence_seconds=cfg.medium_cadence_seconds)
            registered.append("ttl_sweeps")

        if cfg.enable_pki_renewal:
            icert_path = cfg.pki_intermediate_cert_path

            def _pki_tick(now_ts: int) -> list[PatrolSignal]:
                has_tbl = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pki_certificates'"
                ).fetchone()
                if not has_tbl:
                    return []
                icert_pem: bytes | None = None
                if (
                    icert_path is not None
                    and not surface.is_private_path(icert_path)
                    and not icert_path.is_symlink()
                ):
                    try:
                        resolved_ic = icert_path.resolve(strict=True)
                        if not surface.is_private_path(resolved_ic) and resolved_ic.is_file():
                            flags = (
                                os.O_RDONLY
                                | getattr(os, "O_NOFOLLOW", 0)
                                | getattr(os, "O_BINARY", 0)
                            )
                            fd = os.open(str(resolved_ic), flags)
                            try:
                                chunks: list[bytes] = []
                                total = 0
                                while total <= 256 * 1024:
                                    buf = os.read(fd, 16384)
                                    if not buf:
                                        break
                                    chunks.append(buf)
                                    total += len(buf)
                                if total <= 256 * 1024:
                                    icert_pem = b"".join(chunks)
                            finally:
                                os.close(fd)
                    except OSError:
                        icert_pem = None

                issuer_loader: Callable[[], bytes] | None = None
                if self.vault is not None and not self.vault.is_locked:
                    ikey_box = self.vault.get_secret("pki.intermediate_key_pem")
                    if ikey_box is not None:
                        issuer_loader = lambda b=ikey_box: b.reveal().encode("utf-8")  # noqa: E731

                results = pki_ca.check_and_renew_due_certificates(
                    self.db,
                    now=now_ts,
                    issuer_cert_pem=icert_pem,
                    issuer_key_loader=issuer_loader,
                    vault=self.vault,
                    vault_state=self.vault_state,
                )
                sigs: list[PatrolSignal] = []
                for r in results:
                    if r.reason_code == providers.PKI_RENEWAL_DEFERRED_VAULT_LOCKED:
                        sigs.append(
                            build_patrol_signal(
                                detector="self",
                                rule_code=providers.PKI_RENEWAL_DEFERRED_VAULT_LOCKED,
                                severity="MEDIUM",
                                confidence=0.60,
                                attribution_verified=True,
                                entity_key=f"pki:{r.cert_id}",
                                target_id="pki_ca",
                                raw_summary=f"PKI cert renewal deferred while vault locked: {r.cert_id}",
                                structured_facts={"check_state": r.check_state.value},
                                requires_llm_triage=False,
                                ts=now_ts,
                            )
                        )
                return sigs

            self.register_sensor("pki_renewal", _pki_tick, cadence_seconds=cfg.medium_cadence_seconds)
            registered.append("pki_renewal")

        if cfg.enable_forensics_dispatch:
            def _forensics_tick(now_ts: int) -> list[PatrolSignal]:
                has_tbl = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='forensics_abuse_reports'"
                ).fetchone()
                if not has_tbl:
                    return []
                forensics.dispatch_due_abuse_reports(
                    self.db,
                    now=now_ts,
                    vault=self.vault,
                    vault_state=self.vault_state,
                )
                return []

            self.register_sensor("forensics_dispatch", _forensics_tick, cadence_seconds=cfg.medium_cadence_seconds)
            registered.append("forensics_dispatch")

        if cfg.enable_cis_drift:
            def _cis_tick(_now_ts: int) -> list[PatrolSignal]:
                self.last_cis_report = hardening.audit_cis_posture(
                    profile="server" if self.server_mode else "workstation",
                    cis_level=1,
                )
                return []

            self.register_sensor("cis_posture", _cis_tick, cadence_seconds=cfg.slow_cadence_seconds)
            registered.append("cis_posture")

        bundles = (
            cfg.app_bundle_paths
            if cfg.app_bundle_paths
            else (_default_os_app_bundle_paths() if cfg.use_default_os_paths else ())
        )
        if bundles:
            def _spyware_tick(now_ts: int) -> list[PatrolSignal]:
                out: list[PatrolSignal] = []
                for bpath in bundles:
                    if surface.is_private_path(bpath) or not bpath.exists():
                        continue
                    rep = spyware_inspector.inspect_app_bundle(bpath, db=self.db, now=now_ts)
                    if rep.risk_tier.upper().startswith(("HIGH", "CRITICAL")):
                        out.append(spyware_report_to_signal(rep))
                return out

            self.register_sensor("spyware_inspector", _spyware_tick, cadence_seconds=cfg.slow_cadence_seconds)
            registered.append("spyware_inspector")

        if cfg.enable_oss_drift:
            def _oss_tick(now_ts: int) -> list[PatrolSignal]:
                has_tbl = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='oss_tool_pins'"
                ).fetchone()
                if not has_tbl:
                    return []
                pinned = [
                    str(r[0]) for r in self.db.execute("SELECT tool_name FROM oss_tool_pins").fetchall()
                ]
                if not pinned:
                    return []
                caps = oss_orchestrator.discover_oss_capabilities(
                    self.db, tools=pinned, auto_pin=False, now=now_ts
                )
                sigs: list[PatrolSignal] = []
                for name, cap in caps.items():
                    if cap.fallback_reason.startswith(oss_orchestrator.OSS_DRIFT_CODE):
                        sigs.append(
                            build_patrol_signal(
                                detector="self",
                                rule_code=oss_orchestrator.OSS_DRIFT_CODE,
                                severity="HIGH",
                                confidence=0.90,
                                attribution_verified=True,
                                entity_key=f"oss:{name}",
                                target_id="oss_orchestrator",
                                raw_summary=f"Pinned OSS binary drift detected for {name}; using pure-Python fallback",
                                structured_facts={"check_state": cap.check_state.value},
                                requires_llm_triage=False,
                                ts=now_ts,
                            )
                        )
                return sigs

            self.register_sensor("oss_drift", _oss_tick, cadence_seconds=cfg.slow_cadence_seconds)
            registered.append("oss_drift")

        if cfg.online_intel_enabled:
            def _intel_tick(now_ts: int) -> list[PatrolSignal]:
                intel_collectors.sync_tier1_feeds(self.db, now=now_ts)
                return []

            self.register_sensor("intel_sync", _intel_tick, cadence_seconds=cfg.slow_cadence_seconds)
            registered.append("intel_sync")

            if cfg.easm_domains:
                domains = cfg.easm_domains

                def _easm_tick(now_ts: int) -> list[PatrolSignal]:
                    sigs: list[PatrolSignal] = []
                    for dom in domains:
                        rep = easm.scan_ct_logs(self.db, dom, now=now_ts)
                        sigs.extend(easm_report_to_signals(rep))
                    return sigs

                self.register_sensor("easm_ct", _easm_tick, cadence_seconds=cfg.slow_cadence_seconds)
                registered.append("easm_ct")

        if cfg.enable_risk_snapshot:
            def _risk_tick(_now_ts: int) -> list[PatrolSignal]:
                self.last_risk_assessment = risk_engine.assess_risk(
                    target_id="patrol-host",
                    seed=42,
                    iterations=500,
                )
                return []

            self.register_sensor("risk_snapshot", _risk_tick, cadence_seconds=cfg.slow_cadence_seconds)
            registered.append("risk_snapshot")

        return tuple(registered)

    def status_snapshot(self, *, now: int | None = None) -> dict[str, Any]:
        """Return a structured, secret-free posture snapshot for CLI and Console status."""
        ts = self._now_fn() if now is None else int(now)
        usage = self.token_ledger.usage_summary(self.db, now=ts)

        def _table_count(table: str, active_only: bool = False) -> int:
            exists = self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            if not exists:
                return 0
            if table == "containment_leases" and active_only:
                return int(self.db.execute("SELECT count(*) FROM containment_leases WHERE status='ACTIVE'").fetchone()[0])
            if table == "oss_tool_pins":
                return int(self.db.execute("SELECT count(*) FROM oss_tool_pins").fetchone()[0])
            if table == "deception_honeyfiles":
                return int(self.db.execute("SELECT count(*) FROM deception_honeyfiles").fetchone()[0])
            if table == "jit_leases" and active_only:
                return int(self.db.execute("SELECT count(*) FROM jit_leases WHERE status='ACTIVE'").fetchone()[0])
            if table == "ssh_jit_leases" and active_only:
                return int(self.db.execute("SELECT count(*) FROM ssh_jit_leases WHERE status='ACTIVE'").fetchone()[0])
            if table == "pki_certificates" and active_only:
                return int(self.db.execute("SELECT count(*) FROM pki_certificates WHERE status='ACTIVE'").fetchone()[0])
            if table == "intel_hub_bundles" and active_only:
                return int(self.db.execute("SELECT count(*) FROM intel_hub_bundles WHERE status='ACTIVE'").fetchone()[0])
            if table == "easm_assets":
                return int(self.db.execute("SELECT count(*) FROM easm_assets").fetchone()[0])
            if table == "device_port_baselines":
                return int(self.db.execute("SELECT count(*) FROM device_port_baselines").fetchone()[0])
            if table == "approvals" and active_only:
                return int(
                    self.db.execute(
                        "SELECT count(*) FROM approvals WHERE decision IS NULL AND expires > ?",
                        (ts,),
                    ).fetchone()[0]
                )
            return 0

        return {
            "ts": ts,
            "mode": self.mode.value,
            "vault_state": self.vault_state,
            "server_mode": self.server_mode,
            "auto_patch_enabled": bool(self.guard_daemon.auto_patch_enabled),
            "auto_contain_enabled": bool(self._auto_contain_enabled),
            "active_observation_gaps": sorted(self._active_sensor_gaps.keys()),
            "registered_sensors": sorted(self._sensors.keys()),
            "nofile_limits": list(self.nofile_limits),
            "budget": {
                "daily_usd": usage.daily_usd,
                "daily_max_usd": self.budget_config.daily_max_usd,
                "daily_remaining_usd": usage.daily_remaining_usd,
                "monthly_usd": usage.monthly_usd,
                "monthly_max_usd": self.budget_config.monthly_max_usd,
                "monthly_remaining_usd": usage.monthly_remaining_usd,
                "calls_last_60s": usage.calls_last_60s,
            },
            "counts": {
                "active_containments": _table_count("containment_leases", active_only=True),
                "pinned_oss_tools": _table_count("oss_tool_pins"),
                "honeyfiles": _table_count("deception_honeyfiles"),
                "active_jit_leases": _table_count("jit_leases", active_only=True),
                "active_ssh_jit_leases": _table_count("ssh_jit_leases", active_only=True),
                "pki_certificates": _table_count("pki_certificates", active_only=True),
                "intel_hub_active": _table_count("intel_hub_bundles", active_only=True),
                "easm_assets": _table_count("easm_assets"),
                "baselined_ports": _table_count("device_port_baselines"),
                "pending_approvals": _table_count("approvals", active_only=True),
            },
            "risk_summary": (
                risk_engine.risk_assessment_to_dict(self.last_risk_assessment)
                if self.last_risk_assessment is not None
                else None
            ),
        }

    def _verify_self_defense(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if self.baseline_verifier is not None:
            res = self.baseline_verifier.verify()
            if not res.valid:
                reasons.extend(res.reasons)
        if self.audit_anchor_path is not None and self.audit_anchor_pubkey is not None:
            anc = self_defense.AuditAnchor.verify(
                self.db,
                self.audit_anchor_path,
                public_key=self.audit_anchor_pubkey,
                audit_hmac_key=self.audit_hmac_key,
            )
            if not anc.valid:
                reasons.append(anc.reason)
        return (len(reasons) == 0), tuple(reasons)

    def _run_embedded_guard(self, now: int) -> guard_loop.GuardCycleReport:
        embedded = getattr(self.guard_daemon, "run_embedded_tick", None)
        if callable(embedded):
            res = embedded(now=now)
            if isinstance(res, guard_loop.GuardCycleReport):
                return res
        return self.guard_daemon.run_cycle(now)

    def _build_containment_request(self, sig: PatrolSignal) -> containment.ContainmentRequest | None:
        """Route a verified >=0.95 PatrolSignal to the appropriate ContainmentRequest."""
        facts = sig.structured_facts
        ip_str = extract_ip_from_signal(sig)
        explicit_kind = str(facts.get("containment_action_kind") or "").strip().lower()

        scoped_principal = str(facts.get("scoped_principal") or facts.get("principal") or "").strip()
        scoped_session_id = str(facts.get("scoped_session_id") or facts.get("session_id") or "").strip()
        raw_secrets = facts.get("incident_secret_names")
        incident_secrets: tuple[str, ...] = (
            tuple(str(x) for x in raw_secrets if isinstance(x, str) and x.strip())
            if isinstance(raw_secrets, (list, tuple))
            else ()
        )

        # 1. File quarantine when suspect artifact path + vault dir are available.
        q_src = str(facts.get("quarantine_source_path") or "").strip()
        q_vault = str(facts.get("quarantine_vault_dir") or (self._quarantine_vault_dir or "")).strip()
        if explicit_kind == "file_quarantine" or (q_src and q_vault):
            if q_src and q_vault:
                return containment.ContainmentRequest(
                    signal=sig,
                    action_kind="file_quarantine",
                    target_ref=q_src,
                    quarantine_source_path=q_src,
                    quarantine_vault_dir=q_vault,
                    scoped_principal=scoped_principal,
                    scoped_session_id=scoped_session_id,
                    incident_secret_names=incident_secrets,
                )

        # 2. Process freeze when verified PID is present.
        raw_pid = facts.get("pid")
        pid_val = int(raw_pid) if type(raw_pid) is int and raw_pid > 0 else None
        raw_start_ns = facts.get("proc_start_ns")
        start_ns_val = int(raw_start_ns) if type(raw_start_ns) is int and raw_start_ns >= 0 else None
        if explicit_kind == "process_freeze" or (
            pid_val is not None and not ip_str and sig.detector in {"malware", "spyware", "deception", "ports"}
        ):
            if pid_val is not None:
                return containment.ContainmentRequest(
                    signal=sig,
                    action_kind="process_freeze",
                    target_ref=f"pid:{pid_val}",
                    pid=pid_val,
                    proc_start_ns=start_ns_val,
                    exe_path=str(facts.get("exe_path") or ""),
                    comm=str(facts.get("comm") or facts.get("exe_basename") or ""),
                    is_os_protected=bool(facts.get("is_os_protected", False)),
                    is_signed_os_binary=bool(facts.get("is_signed_os_binary", False)),
                    scoped_principal=scoped_principal,
                    scoped_session_id=scoped_session_id,
                    incident_secret_names=incident_secrets,
                )

        # 3. Perimeter redirect when target IP + decoy port are provided.
        raw_tport = facts.get("target_port") or facts.get("port") or 0
        raw_dport = facts.get("decoy_port") or 0
        tport = int(raw_tport) if isinstance(raw_tport, int) and not isinstance(raw_tport, bool) else 0
        dport = int(raw_dport) if isinstance(raw_dport, int) and not isinstance(raw_dport, bool) else 0
        if explicit_kind == "perimeter_redirect" and ip_str and tport > 0 and dport > 0:
            return containment.ContainmentRequest(
                signal=sig,
                action_kind="perimeter_redirect",
                target_ref=ip_str,
                target_ip=ip_str,
                target_port=tport,
                decoy_port=dport,
                scoped_principal=scoped_principal,
                scoped_session_id=scoped_session_id,
                incident_secret_names=incident_secrets,
            )

        # 4. Scoped 1h containment (e.g. AOF or attributed principal/session incident).
        if explicit_kind == "scoped_1h_contain" or (
            (sig.detector == "aof" or scoped_principal or scoped_session_id or incident_secrets)
            and (ip_str or scoped_principal or scoped_session_id or incident_secrets)
        ):
            return containment.ContainmentRequest(
                signal=sig,
                action_kind="scoped_1h_contain",
                target_ref=ip_str or scoped_principal or sig.target_id,
                target_ip=ip_str,
                scoped_principal=scoped_principal,
                scoped_session_id=scoped_session_id,
                incident_secret_names=incident_secrets,
            )

        # 5. Perimeter IP block when a valid IP was extracted.
        if ip_str:
            return containment.ContainmentRequest(
                signal=sig,
                action_kind="perimeter_block",
                target_ref=ip_str,
                target_ip=ip_str,
                scoped_principal=scoped_principal,
                scoped_session_id=scoped_session_id,
                incident_secret_names=incident_secrets,
            )
        return None

    def _collect_containment_dossier(
        self,
        sig: PatrolSignal,
        outcome: containment.ContainmentOutcome,
        *,
        target_ip: str,
        now: int,
    ) -> forensics.ForensicDossier | None:
        if self._forensics_dir is None:
            return None
        safe_inc = re.sub(r"[^a-zA-Z0-9._-]", "_", outcome.lease_id or sig.signal_id)[:64] or "incident"
        out_dir = self._forensics_dir / safe_inc
        if surface.is_private_path(out_dir):
            return None
        timeline_ev = [
            {
                "ts": now,
                "signal_id": sig.signal_id,
                "detector": sig.detector,
                "rule_code": sig.rule_code,
                "severity": sig.severity,
                "lease_id": outcome.lease_id,
                "action_kind": outcome.action_kind,
                "decision": outcome.decision,
                "summary": sig.safe_summary,
            }
        ]
        try:
            return forensics.collect_forensic_dossier(
                incident_id=safe_inc,
                out_dir=out_dir,
                target_ip=target_ip,
                timeline=timeline_ev,
                signing_key=self._forensics_signing_key,
                now=now,
            )
        except Exception:  # noqa: BLE001
            return None

    def _prune_old_rows_if_due(self, ts: int) -> None:
        if self._last_retention_prune_ts is not None and (ts - self._last_retention_prune_ts) < 300:
            return
        self._last_retention_prune_ts = ts
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(self.db)
            gap_rows = self.db.execute(
                "SELECT sensor_name, first_ts, last_ts, consecutive_failures, heal_attempts, "
                "last_error, next_retry_ts FROM patrol_observation_gaps WHERE status='ACTIVE'"
            ).fetchall()
            for r in gap_rows:
                sname = str(r[0])
                if sname not in self._sensors:
                    continue
                self._active_sensor_gaps[sname] = {
                    "first_ts": int(r[1]),
                    "last_ts": int(r[2]),
                    "consecutive_failures": int(r[3]),
                    "heal_attempts": int(r[4]),
                    "last_error": str(r[5]),
                    "next_retry_ts": int(r[6]),
                }
            self.db.execute(
                "DELETE FROM patrol_cycle_history WHERE ts < ?",
                (ts - _CYCLE_HISTORY_RETENTION_SECONDS,),
            )
            self.db.execute(
                "DELETE FROM patrol_token_ledger WHERE ts < ?",
                (ts - _TOKEN_LEDGER_RETENTION_SECONDS,),
            )

    def run_once(
        self,
        *,
        now: int | None = None,
        extra_signals: Iterable[PatrolSignal] = (),
    ) -> PatrolCycleReport:
        ts = self._now_fn() if now is None else int(now)
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        self._cycle_counter += 1
        self._prune_old_rows_if_due(ts)

        # Re-check headless vault lock before any LLM attempt (never blocks).
        if self.mode != PatrolMode.TAMPER_LOCKDOWN and self.vault is not None and self.vault.is_locked:
            self.mode = PatrolMode.DETERMINISTIC_SENTINEL_MODE

        # 1. Verify Asymmetric Self-Defense (Ed25519 BaselineSeal + Detached AuditAnchor).
        sd_ok, tamper_reasons = self._verify_self_defense()
        if not sd_ok or self.mode == PatrolMode.TAMPER_LOCKDOWN:
            self.mode = PatrolMode.TAMPER_LOCKDOWN
            if self.external_canary is not None:
                self.external_canary.send_fail(now=ts, reason=";".join(tamper_reasons) or "TAMPER_LOCKDOWN")
            self._write_heartbeat_if_configured(ts)
            return self._record_cycle(
                ts=ts,
                idle=False,
                tokens_spent=0,
                usd_spent=0.0,
                model_calls=0,
                signals=(),
                triage_decisions=(),
                storm_coalesced=False,
                holds_triggered=("HOLD:__karak_self__",),
                approval_requests=(),
                auto_containment_candidates=(),
                guard_report=None,
                tamper_reasons=tamper_reasons or ("TAMPER_LOCKDOWN",),
                audit_chain_valid=False,
            )

        # 2. Run Composed GuardDaemon Tick (0 idle model calls).
        guard_report = self._run_embedded_guard(ts)
        if not guard_report.audit_chain_valid or "TAMPER_DETECTED" in guard_report.anomalies:
            self.mode = PatrolMode.TAMPER_LOCKDOWN
            reasons = tuple(a for a in guard_report.anomalies if "TAMPER" in a) or ("GUARD_TAMPER_DETECTED",)
            if self.external_canary is not None:
                self.external_canary.send_fail(now=ts, reason=";".join(reasons))
            self._write_heartbeat_if_configured(ts)
            return self._record_cycle(
                ts=ts,
                idle=False,
                tokens_spent=0,
                usd_spent=0.0,
                model_calls=0,
                signals=(),
                triage_decisions=(),
                storm_coalesced=False,
                holds_triggered=guard_report.holds_triggered or ("HOLD:__karak_self__",),
                approval_requests=(),
                auto_containment_candidates=(),
                guard_report=guard_report,
                tamper_reasons=reasons,
                audit_chain_valid=guard_report.audit_chain_valid,
            )

        # 3. Collect Due L0 Sensor Signals (0 tokens on idle fast-path).
        #    Any unexpected sensor error persists a fail-closed OBSERVATION_GAP hold across
        #    cycles (never falsely reporting idle while blind!), attempts bounded deterministic
        #    self-healing on exponential retry backoff, and releases the hold cleanly once
        #    the sensor succeeds (`OBSERVATION_GAP_RECOVERED`).
        self._retire_orphaned_gaps(ts)
        raw_signals: list[PatrolSignal] = list(extra_signals)
        for reg in self._sensors.values():
            gap = self._active_sensor_gaps.get(reg.name)
            last_ts = self._last_sensor_run.get(reg.name)
            if gap is not None:
                is_due = ts >= int(gap["next_retry_ts"])
            else:
                is_due = last_ts is None or (ts - last_ts) >= reg.cadence_seconds
            if not is_due:
                continue

            # Attempt bounded deterministic self-heal before re-probing a faulted sensor.
            if gap is not None and int(gap["heal_attempts"]) < 3:
                gap["heal_attempts"] = int(gap["heal_attempts"]) + 1
                try:
                    if reg.self_heal is not None:
                        reg.self_heal(ts)
                    else:
                        self._default_sensor_self_heal(reg.name)
                except Exception:  # noqa: BLE001
                    pass

            self._last_sensor_run[reg.name] = ts
            try:
                sensor_sigs = list(reg.callback(ts))
            except Exception as exc:  # noqa: BLE001
                err_name = type(exc).__name__
                prev_fail = int(gap["consecutive_failures"]) if gap is not None else 0
                prev_heals = int(gap["heal_attempts"]) if gap is not None else 0
                first_ts = int(gap["first_ts"]) if gap is not None else ts
                consec = prev_fail + 1
                backoff_s = min(40, 5 * (2 ** min(consec - 1, 3)))
                next_retry = ts + backoff_s
                self._active_sensor_gaps[reg.name] = {
                    "first_ts": first_ts,
                    "last_ts": ts,
                    "consecutive_failures": consec,
                    "heal_attempts": prev_heals,
                    "last_error": err_name,
                    "next_retry_ts": next_retry,
                }
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute(
                        "INSERT INTO patrol_observation_gaps("
                        "sensor_name, first_ts, last_ts, consecutive_failures, heal_attempts, "
                        "last_error, next_retry_ts, status) VALUES(?,?,?,?,?,?,?,'ACTIVE') "
                        "ON CONFLICT(sensor_name) DO UPDATE SET "
                        "last_ts=excluded.last_ts, consecutive_failures=excluded.consecutive_failures, "
                        "heal_attempts=excluded.heal_attempts, last_error=excluded.last_error, "
                        "next_retry_ts=excluded.next_retry_ts, status='ACTIVE'",
                        (reg.name, first_ts, ts, consec, prev_heals, err_name, next_retry),
                    )
                exhausted = prev_heals >= 3
                code = "OBSERVATION_GAP_EXHAUSTED" if exhausted else "OBSERVATION_GAP"
                raw_signals.append(
                    build_patrol_signal(
                        detector="self",
                        rule_code=code,
                        severity="CRITICAL" if exhausted else "HIGH",
                        confidence=0.80,
                        attribution_verified=False,
                        entity_key=f"sensor:{reg.name}",
                        target_id=f"sensor:{reg.name}",
                        raw_summary=f"{code} sensor={reg.name} err={err_name} fails={consec}",
                        structured_facts={
                            "rule_codes": [code],
                            "sensor": reg.name,
                            "error_type": err_name,
                            "consecutive_failures": consec,
                            "heal_attempts": prev_heals,
                        },
                        requires_llm_triage=False,
                        ts=ts,
                    )
                )
            else:
                raw_signals.extend(sensor_sigs)
                if gap is not None:
                    self._active_sensor_gaps.pop(reg.name, None)
                    with self.db:
                        self.db.execute("BEGIN IMMEDIATE")
                        self.db.execute(
                            "UPDATE patrol_observation_gaps SET status='RECOVERED', last_ts=?, heal_attempts=? "
                            "WHERE sensor_name=?",
                            (ts, int(gap["heal_attempts"]), reg.name),
                        )
                    try:
                        audit.log_tool_call(
                            self.db,
                            ts=ts,
                            tenant_id="karak",
                            user_id="karak.patrol",
                            session_id="patrol",
                            job_id=f"heal-{reg.name}-{ts}",
                            retrieved_doc_ids=(),
                            tool_name="patrol.self_heal",
                            validated_args={
                                "sensor": reg.name,
                                "heal_attempts": int(gap["heal_attempts"]),
                                "consecutive_failures": int(gap["consecutive_failures"]),
                            },
                            policy_verdict="ALLOW",
                            policy_reason=f"OBSERVATION_GAP_RECOVERED:{reg.name}",
                            policy_rev=1,
                            hmac_key=self.audit_hmac_key,
                        )
                    except sqlite3.Error:
                        pass

        # Persistent fail-closed holds for ALL currently registered blind sensors (never dropped between retries!).
        sensor_gap_holds: list[str] = [
            f"HOLD:sensor:{name}" for name in sorted(self._active_sensor_gaps) if name in self._sensors
        ]

        # Convert non-idle GuardDaemon anomalies into structural signals when present.
        if not guard_report.idle and guard_report.anomalies:
            for idx, anom in enumerate(guard_report.anomalies[:8]):
                raw_signals.append(
                    build_patrol_signal(
                        detector="workspace",
                        rule_code="GUARD_DAEMON_ANOMALY",
                        severity="HIGH" if guard_report.holds_triggered else "MEDIUM",
                        confidence=0.85 if guard_report.holds_triggered else 0.65,
                        attribution_verified=True,
                        entity_key=f"guard_cycle:{idx}",
                        target_id="guard_daemon",
                        raw_summary=anom,
                        structured_facts={"rule_codes": ["GUARD_DAEMON_ANOMALY"]},
                        requires_llm_triage=False,
                        ts=ts,
                    )
                )

        # Idle Fast-Path: ONLY when zero signals AND zero active holds/observation gaps!
        if not raw_signals and not sensor_gap_holds and not guard_report.holds_triggered:
            self._write_heartbeat_if_configured(ts)
            if self.external_canary is not None:
                self.external_canary.send_pulse(now=ts, mode=self.mode.value, status="idle")
            return self._record_cycle(
                ts=ts,
                idle=True,
                tokens_spent=0,
                usd_spent=0.0,
                model_calls=0,
                signals=(),
                triage_decisions=(),
                storm_coalesced=False,
                holds_triggered=(),
                approval_requests=(),
                auto_containment_candidates=(),
                guard_report=guard_report,
                tamper_reasons=(),
                audit_chain_valid=guard_report.audit_chain_valid,
            )

        # Active hold / observation-gap fast-path (0 tokens, never falsely idle!).
        if not raw_signals:
            held = tuple(dict.fromkeys(list(guard_report.holds_triggered) + sensor_gap_holds))
            self._write_heartbeat_if_configured(ts)
            if self.external_canary is not None:
                self.external_canary.send_pulse(now=ts, mode=self.mode.value, status="held")
            return self._record_cycle(
                ts=ts,
                idle=False,
                tokens_spent=0,
                usd_spent=0.0,
                model_calls=0,
                signals=(),
                triage_decisions=(),
                storm_coalesced=False,
                holds_triggered=held,
                approval_requests=(),
                auto_containment_candidates=(),
                guard_report=guard_report,
                tamper_reasons=(),
                audit_chain_valid=guard_report.audit_chain_valid,
            )

        # 4. 4-Layer Anti-Storm Shield.
        shield_res = self.anti_storm.filter_signals(self.db, raw_signals, now=ts)
        admitted = shield_res.admitted

        holds_triggered: list[str] = list(guard_report.holds_triggered) + sensor_gap_holds
        approval_reqs: list[tuple[str, str]] = []
        auto_contain: list[str] = []
        triage_decisions: list[TriageDecision] = []
        tokens_spent = 0
        usd_spent = 0.0
        model_calls = 0

        # 5. Deterministic Confidence Gate + Closed-Loop Containment + Optional Structural-Only LLM Triage.
        containment_outcomes: list[containment.ContainmentOutcome] = []
        forensic_dossiers: list[forensics.ForensicDossier] = []
        live_safelist: active_defense.DynamicSafeList | None = None

        for sig in admitted:
            l0_hold = sig.severity == "CRITICAL" or sig.confidence >= 0.70
            if sig.confidence >= 0.95 and sig.attribution_verified:
                auto_contain.append(sig.signal_id)
                holds_triggered.append(f"HOLD:{sig.target_id}")
                if self._auto_contain_enabled:
                    creq = self._build_containment_request(sig)
                    if creq is not None:
                        if live_safelist is None:
                            live_safelist = build_live_safelist(self._os_backend)
                        try:
                            outcome = containment.evaluate_and_contain(
                                self.db,
                                creq,
                                safelist=live_safelist,
                                os_backend=self._os_backend,
                                command_runner=self._containment_command_runner,
                                self_check_fn=self._containment_self_check_fn,
                                vault=self.vault,
                                now=ts,
                            )
                            containment_outcomes.append(outcome)
                            if outcome.decision == "AUTO_EXECUTED":
                                dossier = self._collect_containment_dossier(
                                    sig, outcome, target_ip=creq.target_ip, now=ts
                                )
                                if dossier is not None:
                                    forensic_dossiers.append(dossier)
                            elif outcome.approval_req_id and outcome.approval_action:
                                approval_reqs.append((outcome.approval_req_id, outcome.approval_action))
                        except (RuntimeError, ValueError, OSError, PermissionError, sqlite3.Error):
                            # Never crash patrol cycle on failed firewall/OS command; escalate to human approval.
                            req_pair = request_containment_approval(
                                self.db,
                                kind=sig.detector,
                                target_ref=f"{sig.target_id}|{sig.entity_key}|{sig.rule_code}",
                                now=ts,
                            )
                            approval_reqs.append(req_pair)
                    else:
                        req_pair = request_containment_approval(
                            self.db,
                            kind=sig.detector,
                            target_ref=f"{sig.target_id}|{sig.entity_key}|{sig.rule_code}",
                            now=ts,
                        )
                        approval_reqs.append(req_pair)
                else:
                    # Auto-containment disabled -> route >=0.95 signals to human approval instead of silently dropping!
                    req_pair = request_containment_approval(
                        self.db,
                        kind=sig.detector,
                        target_ref=f"{sig.target_id}|{sig.entity_key}|{sig.rule_code}",
                        now=ts,
                    )
                    approval_reqs.append(req_pair)
            elif sig.confidence >= 0.70:
                holds_triggered.append(f"HOLD:{sig.target_id}")
                if sig.rule_code not in {"OBSERVATION_GAP", "OBSERVATION_GAP_EXHAUSTED"}:
                    req_pair = request_containment_approval(
                        self.db,
                        kind=sig.detector,
                        target_ref=f"{sig.target_id}|{sig.entity_key}|{sig.rule_code}",
                        now=ts,
                    )
                    approval_reqs.append(req_pair)

            if sig.requires_llm_triage:
                dec, updated_mode = self.triage_engine.triage(
                    self.db,
                    sig,
                    mode=self.mode,
                    now=ts,
                    l0_hold=l0_hold,
                    tier="L1",
                )
                self.mode = updated_mode
                triage_decisions.append(dec)
                if dec.tier in {"L1", "L2"} and dec.provider != "deterministic":
                    model_calls += 1
                    tokens_spent += dec.tokens_in + dec.tokens_out
                    usd_spent += dec.usd_spent
                if (
                    dec.tier == "L1"
                    and dec.provider != "deterministic"
                    and (dec.action == "ESCALATE" or sig.severity == "CRITICAL")
                    and self.mode in {PatrolMode.FULL_AUTONOMOUS, PatrolMode.LOCAL_LLM_FALLBACK}
                ):
                    dec_l2, updated_mode_l2 = self.triage_engine.triage(
                        self.db,
                        sig,
                        mode=self.mode,
                        now=ts,
                        l0_hold=l0_hold,
                        tier="L2",
                    )
                    self.mode = updated_mode_l2
                    if dec_l2.tier == "L2" and dec_l2.provider != "deterministic":
                        triage_decisions.append(dec_l2)
                        model_calls += 1
                        tokens_spent += dec_l2.tokens_in + dec_l2.tokens_out
                        usd_spent += dec_l2.usd_spent

            try:
                audit.log_tool_call(
                    self.db,
                    ts=ts,
                    tenant_id="karak",
                    user_id="karak.patrol",
                    session_id="patrol",
                    job_id=sig.signal_id,
                    retrieved_doc_ids=(),
                    tool_name=f"patrol.{sig.detector}",
                    validated_args={
                        "rule_code": sig.rule_code,
                        "severity": sig.severity,
                        "target_id": sig.target_id,
                        "fingerprint": sig.fingerprint[:16],
                    },
                    policy_verdict="HOLD" if l0_hold else "OBSERVE",
                    policy_reason=sig.safe_summary,
                    policy_rev=1,
                    hmac_key=self.audit_hmac_key,
                )
            except sqlite3.Error:
                pass

        self.last_containment_outcomes = tuple(containment_outcomes)
        self.last_forensic_dossiers = tuple(forensic_dossiers)
        self._write_heartbeat_if_configured(ts)
        if self.external_canary is not None:
            self.external_canary.send_pulse(now=ts, mode=self.mode.value, status="active")

        return self._record_cycle(
            ts=ts,
            idle=False,
            tokens_spent=tokens_spent,
            usd_spent=round(usd_spent, 6),
            model_calls=model_calls,
            signals=admitted,
            triage_decisions=tuple(triage_decisions),
            storm_coalesced=shield_res.storm_coalesced,
            holds_triggered=tuple(dict.fromkeys(holds_triggered)),
            approval_requests=tuple(approval_reqs),
            auto_containment_candidates=tuple(auto_contain),
            guard_report=guard_report,
            tamper_reasons=(),
            audit_chain_valid=guard_report.audit_chain_valid,
        )

    def _write_heartbeat_if_configured(self, ts: int) -> None:
        if self.heartbeat_path is not None and self.heartbeat_hmac_key is not None:
            self_defense.write_heartbeat(
                self.heartbeat_path,
                pid=os.getpid(),
                mode=self.mode.value,
                hmac_key=self.heartbeat_hmac_key,
                now=ts,
                seq=self._cycle_counter,
            )

    def _record_cycle(
        self,
        *,
        ts: int,
        idle: bool,
        tokens_spent: int,
        usd_spent: float,
        model_calls: int,
        signals: tuple[PatrolSignal, ...],
        triage_decisions: tuple[TriageDecision, ...],
        storm_coalesced: bool,
        holds_triggered: tuple[str, ...],
        approval_requests: tuple[tuple[str, str], ...],
        auto_containment_candidates: tuple[str, ...],
        guard_report: guard_loop.GuardCycleReport | None,
        tamper_reasons: tuple[str, ...],
        audit_chain_valid: bool,
    ) -> PatrolCycleReport:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            init_patrol_tables(self.db)
            gap_rows = self.db.execute(
                "SELECT sensor_name, first_ts, last_ts, consecutive_failures, heal_attempts, "
                "last_error, next_retry_ts FROM patrol_observation_gaps WHERE status='ACTIVE'"
            ).fetchall()
            for r in gap_rows:
                sname = str(r[0])
                if sname not in self._sensors:
                    continue
                self._active_sensor_gaps[sname] = {
                    "first_ts": int(r[1]),
                    "last_ts": int(r[2]),
                    "consecutive_failures": int(r[3]),
                    "heal_attempts": int(r[4]),
                    "last_error": str(r[5]),
                    "next_retry_ts": int(r[6]),
                }
            cur = self.db.execute(
                "INSERT INTO patrol_cycle_history("
                "ts, mode, vault_state, idle, signals_count, storm_coalesced, "
                "model_calls, tokens_spent, usd_spent"
                ") VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    ts,
                    self.mode.value,
                    self.vault_state,
                    int(idle),
                    len(signals),
                    int(storm_coalesced),
                    model_calls,
                    tokens_spent,
                    float(usd_spent),
                ),
            )
            cid = int(cur.lastrowid or self._cycle_counter)
        return PatrolCycleReport(
            cycle_id=cid,
            ts=ts,
            mode=self.mode,
            vault_state=self.vault_state,
            idle=idle,
            tokens_spent=tokens_spent,
            usd_spent=usd_spent,
            model_calls=model_calls,
            signals=signals,
            triage_decisions=triage_decisions,
            storm_coalesced=storm_coalesced,
            holds_triggered=holds_triggered,
            approval_requests=approval_requests,
            auto_containment_candidates=auto_containment_candidates,
            guard_report=guard_report,
            tamper_reasons=tamper_reasons,
            audit_chain_valid=audit_chain_valid,
        )

    async def serve(
        self,
        stop_event: asyncio.Event,
        interval: float = 5.0,
        *,
        on_cycle: Callable[[PatrolCycleReport], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("interval must be positive")
        bounded = min(float(interval), 300.0)
        while not stop_event.is_set():
            try:
                report = self.run_once()
                if on_cycle is not None:
                    on_cycle(report)
                if report.mode == PatrolMode.TAMPER_LOCKDOWN or not report.audit_chain_valid:
                    break
            except Exception as exc:  # noqa: BLE001
                if on_error is not None:
                    on_error(exc)
            if stop_event.is_set():
                break
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=bounded)
            except TimeoutError:
                pass
