"""Always-idle continuous background security guard loop (Milestone M4).

Watches host local listeners, registered online services, sensor heartbeats,
registered workspace snapshots/vulnerabilities, and approval queues with:
- Zero backing-model calls during idle cycles and observation-only gaps
- Self-integrity verification first (audit chain, baseline digests, private/ untracked)
- Fail-closed OBSERVATION_GAP handling that retains existing holds
- Persistent SQLite anomaly cooldown/watermarking (guard_anomaly_watermarks)
- Synchronous deterministic HOLD + redacted alerts + bounded AssuranceGateway +
  optional verified auto-patching with HIGH_IMPACT_RULES gating on wake.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import sqlite3
import subprocess
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from karak import (
    aof_guard,
    audit,
    autopatch,
    ledger,
    model_assurance,
    network_guard,
    ports,
    rag_guard,
    scanner,
    sensors,
    surface,
    watch,
)
from karak.adapters import aws_waf
from karak.site import approvals

GUARD_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS guard_targets(
 target_id TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 path TEXT,
 service_url TEXT,
 expected_listeners_json TEXT,
 expected_hash TEXT,
 baseline_hash TEXT,
 hold_state TEXT NOT NULL DEFAULT 'CLEAR',
 registered_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS guard_baseline_digests(
 path TEXT PRIMARY KEY,
 sha256 TEXT NOT NULL,
 recorded_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS guard_anomaly_watermarks(
 target_id TEXT NOT NULL,
 anomaly_digest TEXT NOT NULL,
 state TEXT NOT NULL,
 first_seen_ts INTEGER NOT NULL,
 last_seen_ts INTEGER NOT NULL,
 last_model_call_ts INTEGER,
 hold_event TEXT NOT NULL,
 approval_req_ids_json TEXT NOT NULL DEFAULT '[]',
 PRIMARY KEY(target_id, anomaly_digest)
)""",
    """CREATE TABLE IF NOT EXISTS guard_cycle_history(
 cycle_id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 idle INTEGER NOT NULL CHECK(idle IN (0, 1)),
 model_calls INTEGER NOT NULL,
 anomalies_json TEXT NOT NULL,
 holds_json TEXT NOT NULL,
 assurance_json TEXT NOT NULL,
 patches_staged INTEGER NOT NULL,
 audit_chain_valid INTEGER NOT NULL CHECK(audit_chain_valid IN (0, 1))
)""",
    """CREATE TABLE IF NOT EXISTS guard_audit_tip(
 id INTEGER PRIMARY KEY CHECK(id = 1),
 max_seq INTEGER NOT NULL,
 last_entry_hash TEXT NOT NULL
)""",
)

_MAX_RECENT_ALERTS = 500
_SELF_TARGET_ID = "__karak_self__"
_LISTENERS_TARGET_ID = "__host_listeners__"
_SENSORS_TARGET_ID = "__sensors__"
_APPROVALS_TARGET_ID = "__approvals__"
_AOF_TARGET_ID = "__aof__"
_WAF_TARGET_ID = "__aws_waf__"
_FEED_TARGET_KINDS = frozenset({"aof_feed", "waf_feed", "edge_log"})


@dataclass(frozen=True)
class GuardTarget:
    target_id: str
    kind: str
    path: Path | None = None
    service_url: str | None = None
    expected_listeners: dict[str, ports.Binding] | None = None
    expected_hash: str | None = None


@dataclass(frozen=True)
class GuardCycleReport:
    cycle_id: int
    ts: int
    idle: bool
    model_calls: int
    anomalies: tuple[str, ...]
    holds_triggered: tuple[str, ...]
    assurance_actions: tuple[str, ...]
    patches_staged: int
    audit_chain_valid: bool


def _init_guard_tables(db: ledger.DB) -> None:
    for stmt in GUARD_SCHEMA:
        db.execute(stmt)


def _validate_clock(now: int) -> None:
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")


def _redact(text: str) -> str:
    return rag_guard.sanitize_for_model_context(str(text))


def _event_hex(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _serialize_listeners(listeners: dict[str, ports.Binding] | None) -> str | None:
    if listeners is None:
        return None
    if type(listeners) is not dict:
        raise ValueError("expected_listeners must be dict")
    payload: dict[str, dict[str, Any]] = {}
    for alias, binding in sorted(listeners.items()):
        if type(alias) is not str or not alias or not ports.valid(binding):
            raise ValueError(f"invalid listener binding for {alias!r}")
        payload[alias] = asdict(binding)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _deserialize_listeners(raw: str | None) -> dict[str, ports.Binding] | None:
    if raw is None:
        return None
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("corrupt listener baseline")
    return {str(k): ports.Binding(**v) for k, v in data.items()}


def _is_registered_loopback_url(url: str) -> bool:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower().strip("[]").rstrip(".")
    if host == "localhost":
        return True
    ip_obj = network_guard._parse_ip_safe(host)
    return ip_obj is not None and ip_obj.is_loopback and not network_guard._is_imds_or_cgnat(ip_obj)


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_UNEXPECTED_INTEGRITY_EXTS = frozenset({".so", ".pyd", ".pth"})


def _collect_integrity_files(integrity_root: Path) -> dict[str, str]:
    if surface.is_private_path(integrity_root):
        raise PermissionError("private_path_forbidden")
    resolved_root = integrity_root.resolve(strict=True)
    if surface.is_private_path(resolved_root):
        raise PermissionError("private_path_forbidden")
    digests: dict[str, str] = {}
    for py_path in sorted(resolved_root.rglob("*.py")):
        if py_path.is_symlink() or surface.is_private_path(py_path):
            continue
        if "__pycache__" in py_path.parts:
            continue
        rel = py_path.relative_to(resolved_root).as_posix()
        digests[rel] = _compute_file_sha256(py_path)
    return digests


def _find_unexpected_integrity_artifacts(integrity_root: Path) -> list[str]:
    resolved_root = integrity_root.resolve(strict=True)
    bad: list[str] = []
    for item in sorted(resolved_root.rglob("*")):
        if "__pycache__" in item.parts or surface.is_private_path(item):
            continue
        rel = item.relative_to(resolved_root).as_posix()
        if item.is_symlink():
            bad.append(f"symlink:{rel}")
        elif item.is_file() and item.suffix.lower() in _UNEXPECTED_INTEGRITY_EXTS:
            bad.append(f"native_ext:{rel}")
    return bad


def _anomaly_digest(items: Iterable[tuple[str, str]]) -> str:
    canonical = json.dumps(sorted(set(items)), separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class GuardDaemon:
    """Always-idle background guard loop with deterministic fail-closed invariants."""

    def __init__(
        self,
        db: ledger.DB,
        *,
        listener_collector: Callable[[], Iterable[network_guard.ListenerSnapshot]] | None = None,
        service_transport: httpx.BaseTransport | None = None,
        asset_gate: network_guard.AssetGate | None = None,
        assurance_gateway: model_assurance.AssuranceGateway | None = None,
        auto_patch_enabled: bool = False,
        anomaly_cooldown_seconds: int = 300,
        repo_root: Path | str | None = None,
        integrity_root: Path | str | None = None,
        sensor_feed: Callable[[], tuple[dict[str, str], dict[str, int], dict[str, int]]] | None = None,
        alarm: Callable[[str], None] | None = None,
        approval_deadline_seconds: int = 600,
        audit_hmac_key: bytes | None = None,
        block_rules: tuple[network_guard.AssetRule, ...] = (),
        allow_rules: tuple[network_guard.AssetRule, ...] = (),
        require_security_headers: bool = False,
        auto_patch_probes: dict[str, autopatch.VerificationProbe] | None = None,
        auto_patch_stability_check: Callable[[Path], bool] | None = None,
        backup_dir: Path | None = None,
        session_id: str = "guard-daemon",
        tenant_id: str = "karak",
        user_id: str = "guard_daemon",
        policy_rev: int = 1,
        now_fn: Callable[[], int] | None = None,
        aof_policy: aof_guard.AofPolicy | None = None,
        aof_blocklist_path: Path | str | None = None,
        aof_blocklist_sha256: str | None = None,
        aof_blocklist_hmac_key: bytes | None = None,
        aof_blocklist_expected_hmac: str | None = None,
        waf_feed: Callable[[], tuple[int | None, Iterable[aws_waf.WafSignal | dict[str, Any]]]] | None = None,
        waf_feed_ttl_seconds: int = 300,
    ) -> None:
        if type(anomaly_cooldown_seconds) is not int or anomaly_cooldown_seconds <= 0:
            raise ValueError("anomaly_cooldown_seconds must be positive int")
        if type(approval_deadline_seconds) is not int or approval_deadline_seconds < 0:
            raise ValueError("approval_deadline_seconds must be non-negative int")
        if type(auto_patch_enabled) is not bool:
            raise ValueError("auto_patch_enabled must be bool")
        if type(policy_rev) is not int or policy_rev < 0:
            raise ValueError("policy_rev must be non-negative int")
        if type(waf_feed_ttl_seconds) is not int or waf_feed_ttl_seconds <= 0:
            raise ValueError("waf_feed_ttl_seconds must be positive int")
        if aof_blocklist_path is not None and surface.is_private_path(aof_blocklist_path):
            raise PermissionError("private_path_forbidden")

        default_pkg_dir = Path(__file__).resolve().parent
        default_repo_root = default_pkg_dir.parent

        self.repo_root = (
            Path(repo_root).resolve(strict=False)
            if repo_root is not None
            else default_repo_root
        )
        if surface.is_private_path(self.repo_root):
            raise PermissionError("private_path_forbidden")

        self.integrity_root = (
            Path(integrity_root).resolve(strict=True)
            if integrity_root is not None
            else default_pkg_dir
        )
        if surface.is_private_path(self.integrity_root):
            raise PermissionError("private_path_forbidden")

        self.db = db
        self.listener_collector = listener_collector
        self.service_transport = service_transport
        self.asset_gate = asset_gate if asset_gate is not None else network_guard.AssetGate()
        self.aof_policy = aof_policy
        self.aof_blocklist_path = Path(aof_blocklist_path) if aof_blocklist_path is not None else None
        self.aof_blocklist_sha256 = aof_blocklist_sha256
        self.aof_blocklist_hmac_key = aof_blocklist_hmac_key
        self.aof_blocklist_expected_hmac = aof_blocklist_expected_hmac
        self.waf_feed = waf_feed
        self.waf_feed_ttl_seconds = waf_feed_ttl_seconds
        if self.aof_policy is not None and self.aof_policy.blocklist is not None:
            self.asset_gate = self.asset_gate.with_aof_blocklist(self.aof_policy.blocklist)
        self.assurance_gateway = assurance_gateway
        self.auto_patch_enabled = auto_patch_enabled
        self.anomaly_cooldown_seconds = anomaly_cooldown_seconds
        self.sensor_feed = sensor_feed
        self._alarm_cb = alarm
        self.approval_deadline_seconds = approval_deadline_seconds
        self._audit_hmac_key = audit_hmac_key
        self.block_rules = tuple(block_rules)
        self.allow_rules = tuple(allow_rules)
        self.require_security_headers = bool(require_security_headers)
        self.auto_patch_probes = auto_patch_probes
        self.auto_patch_stability_check = auto_patch_stability_check
        self.backup_dir = backup_dir
        self.session_id = session_id
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.policy_rev = policy_rev
        self._now_fn = now_fn if now_fn is not None else (lambda: int(time.time()))

        self._recent_alerts: deque[str] = deque(maxlen=_MAX_RECENT_ALERTS)
        self._targets: dict[str, GuardTarget] = {}

        init_ts = self._now_fn()
        if type(init_ts) is not int or init_ts < 0:
            init_ts = 0

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)
            existing_digests = self.db.execute(
                "SELECT count(*) FROM guard_baseline_digests"
            ).fetchone()[0]
            if int(existing_digests) == 0:
                digests = _collect_integrity_files(self.integrity_root)
                self.db.executemany(
                    "INSERT INTO guard_baseline_digests(path, sha256, recorded_at) VALUES(?,?,?)",
                    [(rel, digest, init_ts) for rel, digest in sorted(digests.items())],
                )
            rows = self.db.execute(
                "SELECT target_id, kind, path, service_url, expected_listeners_json, expected_hash "
                "FROM guard_targets ORDER BY target_id ASC"
            ).fetchall()
            for row in rows:
                t_path = Path(row["path"]) if row["path"] is not None else None
                if t_path is not None and surface.is_private_path(t_path):
                    raise PermissionError("private_path_forbidden")
                loaded = GuardTarget(
                    target_id=str(row["target_id"]),
                    kind=str(row["kind"]),
                    path=t_path,
                    service_url=row["service_url"],
                    expected_listeners=_deserialize_listeners(row["expected_listeners_json"]),
                    expected_hash=row["expected_hash"],
                )
                self._targets[loaded.target_id] = loaded

    @property
    def targets(self) -> tuple[GuardTarget, ...]:
        return tuple(self._targets[k] for k in sorted(self._targets))

    @property
    def alerts(self) -> tuple[str, ...]:
        return tuple(self._recent_alerts)

    def _emit_alert(self, raw_msg: str) -> None:
        safe_msg = _redact(raw_msg)
        self._recent_alerts.append(safe_msg)
        if self._alarm_cb is not None:
            self._alarm_cb(safe_msg)

    def active_holds(self) -> tuple[str, ...]:
        holds: set[str] = set()
        rows = self.db.execute(
            "SELECT target_id FROM guard_targets WHERE hold_state='HELD'"
        ).fetchall()
        for row in rows:
            holds.add(str(row[0]))
        wm_rows = self.db.execute(
            "SELECT DISTINCT target_id FROM guard_anomaly_watermarks "
            "WHERE state IN ('HELD', 'AWAITING_APPROVAL')"
        ).fetchall()
        for row in wm_rows:
            holds.add(str(row[0]))
        ws_exists = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='watch_state'"
        ).fetchone()
        if ws_exists:
            ws_rows = self.db.execute(
                "SELECT subject FROM watch_state WHERE tenant='guard' AND held=1"
            ).fetchall()
            for row in ws_rows:
                holds.add(str(row[0]))
        return tuple(sorted(holds))

    def register_target(self, target: GuardTarget) -> None:
        if type(target) is not GuardTarget:
            raise ValueError("target must be GuardTarget")
        if type(target.target_id) is not str or not target.target_id.strip():
            raise ValueError("invalid target_id")
        if type(target.kind) is not str or not target.kind.strip():
            raise ValueError("invalid kind")
        if target.path is not None and surface.is_private_path(target.path):
            raise PermissionError("private_path_forbidden")

        listeners_json = _serialize_listeners(target.expected_listeners)
        path_str: str | None = None
        baseline_hash: str | None = target.expected_hash

        if target.path is not None:
            raw_p = Path(target.path)
            if surface.is_private_path(raw_p):
                raise PermissionError("private_path_forbidden")
            resolved_p = raw_p.resolve(strict=False)
            if surface.is_private_path(resolved_p):
                raise PermissionError("private_path_forbidden")
            path_str = str(resolved_p)
            if baseline_hash is None and resolved_p.is_dir():
                try:
                    baseline_hash = surface.create_snapshot(resolved_p).source_hash
                except (OSError, ValueError):
                    baseline_hash = None

        now_ts = self._now_fn()
        if type(now_ts) is not int or now_ts < 0:
            now_ts = 0

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)
            existing = self.db.execute(
                "SELECT kind, path, service_url, baseline_hash, hold_state "
                "FROM guard_targets WHERE target_id=?",
                (target.target_id,),
            ).fetchone()
            existing_hold_state = "CLEAR"
            if existing is not None:
                existing_hold_state = str(existing["hold_state"] or "CLEAR")
            if (
                existing is not None
                and target.expected_hash is None
                and existing["kind"] == target.kind
                and existing["path"] == path_str
                and existing["service_url"] == target.service_url
                and existing["baseline_hash"] is not None
            ):
                baseline_hash = str(existing["baseline_hash"])
            self.db.execute(
                "INSERT OR REPLACE INTO guard_targets("
                "target_id, kind, path, service_url, expected_listeners_json, "
                "expected_hash, baseline_hash, hold_state, registered_at"
                ") VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    target.target_id,
                    target.kind,
                    path_str,
                    target.service_url,
                    listeners_json,
                    target.expected_hash,
                    baseline_hash,
                    existing_hold_state,
                    now_ts,
                ),
            )
        normalized = GuardTarget(
            target_id=target.target_id,
            kind=target.kind,
            path=Path(path_str) if path_str is not None else None,
            service_url=target.service_url,
            expected_listeners=target.expected_listeners,
            expected_hash=target.expected_hash,
        )
        self._targets[normalized.target_id] = normalized

    def resolve_watermark(
        self,
        target_id: str,
        anomaly_digest: str | None = None,
        *,
        now: int | None = None,
    ) -> int:
        """Operator action to resolve held anomaly watermarks and clear watch_state hold."""
        ts = self._now_fn() if now is None else now
        _validate_clock(ts)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)
            if anomaly_digest is not None:
                cur = self.db.execute(
                    "UPDATE guard_anomaly_watermarks SET state='RESOLVED', last_seen_ts=? "
                    "WHERE target_id=? AND anomaly_digest=? AND state!='RESOLVED'",
                    (ts, target_id, anomaly_digest),
                )
            else:
                cur = self.db.execute(
                    "UPDATE guard_anomaly_watermarks SET state='RESOLVED', last_seen_ts=? "
                    "WHERE target_id=? AND state!='RESOLVED'",
                    (ts, target_id),
                )
            self.db.execute(
                "UPDATE guard_targets SET hold_state='CLEAR' WHERE target_id=?",
                (target_id,),
            )
            ws_exists = self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='watch_state'"
            ).fetchone()
            if ws_exists:
                self.db.execute(
                    "UPDATE watch_state SET held=0 WHERE tenant='guard' AND subject=?",
                    (target_id,),
                )
            return int(cur.rowcount)

    def _next_cycle_id(self) -> int:
        row = self.db.execute(
            "SELECT COALESCE(MAX(cycle_id), 0) FROM guard_cycle_history"
        ).fetchone()
        max_id = int(row[0]) if row else 0
        seq_id = 0
        has_seq = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
        ).fetchone()
        if has_seq:
            srow = self.db.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='guard_cycle_history'"
            ).fetchone()
            if srow and srow[0] is not None:
                seq_id = int(srow[0])
        return max(max_id, seq_id) + 1

    def _record_cycle(self, report: GuardCycleReport) -> GuardCycleReport:
        anomalies_json = json.dumps(list(report.anomalies), separators=(",", ":"))
        holds_json = json.dumps(list(report.holds_triggered), separators=(",", ":"))
        assurance_json = json.dumps(list(report.assurance_actions), separators=(",", ":"))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)
            cur = self.db.execute(
                "INSERT INTO guard_cycle_history("
                "ts, idle, model_calls, anomalies_json, holds_json, "
                "assurance_json, patches_staged, audit_chain_valid"
                ") VALUES(?,?,?,?,?,?,?,?)",
                (
                    report.ts,
                    int(report.idle),
                    report.model_calls,
                    anomalies_json,
                    holds_json,
                    assurance_json,
                    report.patches_staged,
                    int(report.audit_chain_valid),
                ),
            )
            cid = int(cur.lastrowid or report.cycle_id)
        return GuardCycleReport(
            cycle_id=cid,
            ts=report.ts,
            idle=report.idle,
            model_calls=report.model_calls,
            anomalies=report.anomalies,
            holds_triggered=report.holds_triggered,
            assurance_actions=report.assurance_actions,
            patches_staged=report.patches_staged,
            audit_chain_valid=report.audit_chain_valid,
        )

    def _place_hold(
        self,
        *,
        target_id: str,
        hold_event: str,
        reason: str,
        cycle_id: int,
        now: int,
        log_to_audit: bool,
    ) -> str:
        safe_reason = _redact(reason)
        verdict = watch.intercept(
            self.db,
            ("guard", target_id),
            "anomaly",
            False,
            frozenset(),
            hold_event,
            now,
            lambda _: None,
            self._emit_alert,
        )
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "UPDATE guard_targets SET hold_state='HELD' WHERE target_id=?",
                (target_id,),
            )
        self.db.wake.set()
        if log_to_audit:
            try:
                audit.log_tool_call(
                    self.db,
                    ts=now,
                    tenant_id=self.tenant_id,
                    user_id=self.user_id,
                    session_id=self.session_id,
                    job_id=f"guard-cycle-{cycle_id}",
                    retrieved_doc_ids=(),
                    tool_name="guard_hold",
                    validated_args={"target_id": target_id, "reason": safe_reason},
                    policy_verdict=verdict,
                    policy_reason=safe_reason,
                    policy_rev=self.policy_rev,
                    hmac_key=self._audit_hmac_key,
                )
            except sqlite3.Error:
                self._emit_alert("AUDIT_STORE_DOWN")
        return f"HOLD:{target_id}"

    def _verify_self_integrity(self) -> tuple[bool, bool, list[str]]:
        """Verify audit chain, baseline digests, and private/ untracked state."""
        tamper_reasons: list[str] = []
        audit_ok = True
        try:
            chain_ok, seq, reason = audit.verify_audit_chain(
                self.db, hmac_key=self._audit_hmac_key
            )
            if not chain_ok:
                audit_ok = False
                tamper_reasons.append(f"audit_chain:{reason}:seq={seq}")
            else:
                # Detect tail truncation or silent audit log reset via persisted monotonic tip.
                has_audit = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_audit_log'"
                ).fetchone()
                live_max = 0
                live_hash = ""
                if has_audit:
                    tip_row = self.db.execute(
                        "SELECT seq, entry_hash FROM ai_audit_log ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    if tip_row is not None:
                        live_max = int(tip_row[0])
                        live_hash = str(tip_row[1])
                stored_tip = self.db.execute(
                    "SELECT max_seq, last_entry_hash FROM guard_audit_tip WHERE id=1"
                ).fetchone()
                if stored_tip is not None:
                    prev_seq = int(stored_tip[0])
                    prev_hash = str(stored_tip[1])
                    if live_max < prev_seq:
                        audit_ok = False
                        tamper_reasons.append(
                            f"audit_chain:tail_truncation:expected_ge={prev_seq}:actual={live_max}"
                        )
                    elif prev_seq > 0 and has_audit:
                        anchor = self.db.execute(
                            "SELECT entry_hash FROM ai_audit_log WHERE seq=?",
                            (prev_seq,),
                        ).fetchone()
                        if anchor is None or str(anchor[0]) != prev_hash:
                            audit_ok = False
                            tamper_reasons.append(f"audit_chain:tip_rewrite:seq={prev_seq}")
                if audit_ok and live_max > 0:
                    with self.db:
                        self.db.execute("BEGIN IMMEDIATE")
                        self.db.execute(
                            "INSERT OR REPLACE INTO guard_audit_tip(id, max_seq, last_entry_hash) "
                            "VALUES(1, ?, ?)",
                            (live_max, live_hash),
                        )
        except sqlite3.Error as exc:
            audit_ok = False
            tamper_reasons.append(f"audit_chain_error:{type(exc).__name__}")

        try:
            rows = self.db.execute(
                "SELECT path, sha256 FROM guard_baseline_digests ORDER BY path ASC"
            ).fetchall()
            stored = {str(r["path"]): str(r["sha256"]) for r in rows}
            actual = _collect_integrity_files(self.integrity_root)
            if not stored:
                tamper_reasons.append("baseline_digests_missing")
            else:
                for rel, expected_sha in stored.items():
                    if rel not in actual:
                        tamper_reasons.append(f"baseline_missing:{rel}")
                    elif actual[rel] != expected_sha:
                        tamper_reasons.append(f"baseline_mismatch:{rel}")
                for rel in actual:
                    if rel not in stored:
                        tamper_reasons.append(f"baseline_unexpected:{rel}")
            for bad_art in _find_unexpected_integrity_artifacts(self.integrity_root):
                tamper_reasons.append(f"baseline_unexpected_artifact:{bad_art}")
        except (OSError, sqlite3.Error, PermissionError) as exc:
            tamper_reasons.append(f"baseline_check_failed:{type(exc).__name__}")

        if (self.repo_root / ".git").exists():
            try:
                proc = subprocess.run(
                    ["git", "-C", str(self.repo_root), "ls-files", "-z"],
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                    check=False,
                )
                if proc.returncode != 0:
                    tamper_reasons.append("git_ls_files_failed")
                elif any(
                    tracked and surface.is_private_path(tracked)
                    for tracked in proc.stdout.split("\x00")
                ):
                    tamper_reasons.append("private_tracked_in_git")
            except (OSError, subprocess.TimeoutExpired) as exc:
                tamper_reasons.append(f"git_check_error:{type(exc).__name__}")

        return (len(tamper_reasons) == 0), audit_ok, tamper_reasons

    def _get_target_baseline_hash(self, target_id: str) -> str | None:
        row = self.db.execute(
            "SELECT expected_hash, baseline_hash FROM guard_targets WHERE target_id=?",
            (target_id,),
        ).fetchone()
        if row is None:
            return None
        if row["expected_hash"] is not None:
            return str(row["expected_hash"])
        if row["baseline_hash"] is not None:
            return str(row["baseline_hash"])
        return None

    def _set_target_baseline_hash(self, target_id: str, source_hash: str) -> None:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "UPDATE guard_targets SET baseline_hash=? "
                "WHERE target_id=? AND expected_hash IS NULL",
                (source_hash, target_id),
            )

    def _has_approved_pending(self, req_ids_json: str, now: int) -> bool:
        try:
            req_ids = json.loads(req_ids_json)
        except ValueError:
            return False
        if not isinstance(req_ids, list):
            return False
        for req_id in req_ids:
            if type(req_id) is not str:
                continue
            try:
                if approvals.status(self.db, req_id, now) == "APPROVED":
                    return True
            except (LookupError, ValueError, sqlite3.Error):
                continue
        return False

    def _remaining_post_patch_items(
        self,
        target_id: str,
        target_path: Path,
        current_items: Iterable[tuple[str, str]],
        source_hash_after: str,
    ) -> list[tuple[str, str]]:
        post_items: list[tuple[str, str]] = [
            (code, detail)
            for code, detail in current_items
            if code != "SOURCE_HASH_DRIFT" and not code.startswith("VULNERABILITY:")
        ]
        target_obj = self._targets.get(target_id)
        expected_pinned = target_obj.expected_hash if target_obj is not None else None
        if expected_pinned is not None and source_hash_after != expected_pinned:
            post_items.append(
                (
                    "SOURCE_HASH_DRIFT",
                    f"expected={expected_pinned[:12]} actual={source_hash_after[:12]}",
                )
            )
        post_scan = scanner.scan_workspace(target_path)
        for finding in post_scan.findings:
            post_items.append(
                (f"VULNERABILITY:{finding.rule_id}", f"{finding.file}:{finding.line}:{finding.rule_id}")
            )
        return post_items

    def _clear_clean_target_holds(
        self,
        anomalies_by_target: dict[str, list[tuple[str, str]]],
        *,
        now: int,
    ) -> None:
        current_holds = set(self.active_holds())
        if not current_holds:
            return
        candidates: list[str] = []
        if _APPROVALS_TARGET_ID in current_holds and _APPROVALS_TARGET_ID not in anomalies_by_target:
            candidates.append(_APPROVALS_TARGET_ID)
        if (
            _SENSORS_TARGET_ID in current_holds
            and self.sensor_feed is not None
            and _SENSORS_TARGET_ID not in anomalies_by_target
        ):
            candidates.append(_SENSORS_TARGET_ID)
        if (
            _LISTENERS_TARGET_ID in current_holds
            and (
                self.listener_collector is not None
                or any(t.expected_listeners is not None for t in self._targets.values())
            )
            and _LISTENERS_TARGET_ID not in anomalies_by_target
        ):
            candidates.append(_LISTENERS_TARGET_ID)
        if (
            _AOF_TARGET_ID in current_holds
            and (self.aof_policy is not None or self.aof_blocklist_path is not None)
            and _AOF_TARGET_ID not in anomalies_by_target
        ):
            candidates.append(_AOF_TARGET_ID)
        if (
            _WAF_TARGET_ID in current_holds
            and self.waf_feed is not None
            and _WAF_TARGET_ID not in anomalies_by_target
        ):
            candidates.append(_WAF_TARGET_ID)
        for target_id, target in self._targets.items():
            if target_id not in current_holds or target_id in anomalies_by_target:
                continue
            if (
                target.path is not None
                or target.service_url is not None
                or target.expected_listeners is not None
                or target.kind in _FEED_TARGET_KINDS
            ):
                candidates.append(target_id)
        for target_id in candidates:
            self.resolve_watermark(target_id, now=now)

    def run_cycle(self, now: int) -> GuardCycleReport:
        """Execute one deterministic guard cycle."""
        _validate_clock(now)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)

        cycle_id = self._next_cycle_id()

        # 1. Verify Self-Integrity First (fail closed immediately on tamper).
        integrity_ok, audit_chain_valid, tamper_reasons = self._verify_self_integrity()
        if not integrity_ok:
            safe_tamper = tuple(
                dict.fromkeys(
                    ["TAMPER_DETECTED", *(_redact(f"TAMPER_DETECTED:{r}") for r in tamper_reasons)]
                )
            )
            hold_event = _event_hex(f"tamper|{cycle_id}|{','.join(tamper_reasons)}")
            hold_tag = self._place_hold(
                target_id=_SELF_TARGET_ID,
                hold_event=hold_event,
                reason=";".join(tamper_reasons),
                cycle_id=cycle_id,
                now=now,
                log_to_audit=audit_chain_valid,
            )
            self._emit_alert(f"TAMPER_DETECTED:{';'.join(tamper_reasons)}")
            report = GuardCycleReport(
                cycle_id=cycle_id,
                ts=now,
                idle=False,
                model_calls=0,
                anomalies=safe_tamper,
                holds_triggered=(hold_tag,),
                assurance_actions=(),
                patches_staged=0,
                audit_chain_valid=audit_chain_valid,
            )
            return self._record_cycle(report)

        # 2. Deterministic Passive Watch (0 Model Calls).
        gap_events: list[tuple[str, str]] = []
        anomalies_by_target: dict[str, list[tuple[str, str]]] = {}
        vulns_by_target: dict[str, tuple[Path, tuple[scanner.VerifiedFinding, ...]]] = {}

        # Validate every target path up front before scanning.
        for target in self.targets:
            if target.path is not None and surface.is_private_path(target.path):
                raise PermissionError("private_path_forbidden")

        # 2a. HostNetworkWatch local listeners vs expected baselines.
        listener_targets = [t for t in self.targets if t.expected_listeners is not None]
        if listener_targets or self.listener_collector is not None:
            try:
                observed = network_guard.HostNetworkWatch.collect_local_listeners(
                    collector=self.listener_collector
                )
            except Exception as exc:  # noqa: BLE001
                gap_target = listener_targets[0].target_id if listener_targets else _LISTENERS_TARGET_ID
                gap_events.append((gap_target, f"listener_collection_failed:{type(exc).__name__}"))
                observed = None

            if observed is not None:
                for target in listener_targets:
                    issues = network_guard.HostNetworkWatch.reconcile_listeners(
                        target.expected_listeners, observed
                    )
                    if issues.get("*") == "FEED_GAP":
                        gap_events.append((target.target_id, "listener_feed_gap"))
                    elif issues:
                        for alias, issue in sorted(issues.items()):
                            anomalies_by_target.setdefault(target.target_id, []).append(
                                (issue, f"{alias}:{issue}")
                            )

        # 2b. Registered online service URLs via probe_registered_service() gated by AssetGate.
        for target in self.targets:
            if target.service_url is None:
                continue
            allow_loopback = _is_registered_loopback_url(target.service_url)
            posture = network_guard.HostNetworkWatch.probe_registered_service(
                target.service_url,
                gate=self.asset_gate,
                transport=self.service_transport,
                block_rules=self.block_rules,
                allow_rules=self.allow_rules,
                allow_local_loopback=allow_loopback,
            )
            if posture.feed_gap:
                gap_events.append((target.target_id, f"service_probe_gap:{posture.error}"))
            elif posture.error.startswith("gate_denied:"):
                anomalies_by_target.setdefault(target.target_id, []).append(
                    ("SERVICE_GATE_DENIED", posture.error)
                )
            elif not posture.reachable:
                gap_events.append((target.target_id, f"service_unreachable:{posture.error}"))
            elif posture.status_code is not None and posture.status_code >= 500:
                anomalies_by_target.setdefault(target.target_id, []).append(
                    ("SERVICE_UNHEALTHY", f"status={posture.status_code}")
                )
            elif self.require_security_headers and posture.security_headers_missing:
                anomalies_by_target.setdefault(target.target_id, []).append(
                    ("MISSING_SECURITY_HEADERS", ",".join(posture.security_headers_missing))
                )

        # 2c. Sensor heartbeats / proofs via sensors.gaps().
        if self.sensor_feed is not None:
            try:
                feed_res = self.sensor_feed()
                if not isinstance(feed_res, tuple) or len(feed_res) != 3:
                    raise ValueError("invalid_sensor_feed")
                required, beats, proofs = feed_res
                sensor_gaps = sensors.gaps(required, beats, proofs, now)
                if sensor_gaps:
                    for point, status in sorted(sensor_gaps.items()):
                        gap_events.append((_SENSORS_TARGET_ID, f"sensor_{status}:{point}"))
            except Exception as exc:  # noqa: BLE001
                gap_events.append((_SENSORS_TARGET_ID, f"sensor_feed_gap:{type(exc).__name__}"))

        # 2d. Registered project directories via surface.create_snapshot() & scanner.scan_workspace().
        for target in self.targets:
            if target.path is None or target.kind in _FEED_TARGET_KINDS:
                continue
            if surface.is_private_path(target.path):
                raise PermissionError("private_path_forbidden")
            try:
                snapshot = surface.create_snapshot(target.path)
                scan = scanner.scan_workspace(target.path)
            except PermissionError:
                raise
            except (OSError, ValueError, RuntimeError) as exc:
                gap_events.append((target.target_id, f"snapshot_gap:{type(exc).__name__}"))
                continue

            baseline_hash = self._get_target_baseline_hash(target.target_id)
            if baseline_hash is None:
                self._set_target_baseline_hash(target.target_id, snapshot.source_hash)
            elif snapshot.source_hash != baseline_hash:
                anomalies_by_target.setdefault(target.target_id, []).append(
                    (
                        "SOURCE_HASH_DRIFT",
                        f"expected={baseline_hash[:12]} actual={snapshot.source_hash[:12]}",
                    )
                )
            if scan.findings:
                vulns_by_target[target.target_id] = (target.path, scan.findings)
                for finding in scan.findings:
                    anomalies_by_target.setdefault(target.target_id, []).append(
                        (f"VULNERABILITY:{finding.rule_id}", f"{finding.file}:{finding.line}:{finding.rule_id}")
                    )

        # 2e. Stalled approvals via approvals.watch_queue().
        try:
            stalled = approvals.watch_queue(
                self.db, now, self.approval_deadline_seconds, lambda _msg: None
            )
            if stalled > 0:
                anomalies_by_target.setdefault(_APPROVALS_TARGET_ID, []).append(
                    ("APPROVAL_QUEUE_STALLED", f"overdue={stalled}")
                )
        except (sqlite3.Error, ValueError) as exc:
            gap_events.append((_APPROVALS_TARGET_ID, f"approval_watch_gap:{type(exc).__name__}"))

        # 2f. Deterministic passive AOF blocklist integrity & optional AWS WAF feed watch (0 model calls).
        if self.aof_blocklist_path is not None:
            try:
                loaded_bl = aof_guard.load_verified_blocklist(
                    self.aof_blocklist_path,
                    expected_sha256=self.aof_blocklist_sha256,
                    hmac_key=self.aof_blocklist_hmac_key,
                    expected_hmac=self.aof_blocklist_expected_hmac,
                    db=self.db,
                    now=now,
                    alarm=self._emit_alert,
                    strict=True,
                )
                base_pol = self.aof_policy if self.aof_policy is not None else aof_guard.AofPolicy()
                self.aof_policy = replace(base_pol, blocklist=loaded_bl)
                self.asset_gate = self.asset_gate.with_aof_blocklist(loaded_bl)
            except PermissionError:
                raise
            except (OSError, ValueError, sqlite3.Error) as exc:
                gap_events.append((_AOF_TARGET_ID, f"aof_blocklist_gap:{type(exc).__name__}"))

        for target in self.targets:
            if target.kind == "waf_feed" and target.path is not None:
                try:
                    sigs, assessments = aws_waf.ingest_aws_waf_log_file(
                        target.path,
                        db=self.db,
                        policy=self.aof_policy,
                        alarm=self._emit_alert,
                    )
                    for sig, ass in zip(sigs, assessments):
                        if ass.hold_triggered:
                            anomalies_by_target.setdefault(target.target_id, []).append(
                                ("AOF_WAF_HOLD", f"{sig.client_ip}:{ass.reason}")
                            )
                except PermissionError:
                    raise
                except (OSError, ValueError, sqlite3.Error) as exc:
                    gap_events.append((target.target_id, f"waf_feed_gap:{type(exc).__name__}"))

        if self.waf_feed is not None:
            try:
                last_ts, raw_items = self.waf_feed()
                status = aws_waf.check_waf_feed_status(
                    last_ts,
                    now,
                    ttl_seconds=self.waf_feed_ttl_seconds,
                    configured=True,
                )
                if status.stale or not status.healthy:
                    gap_events.append((_WAF_TARGET_ID, f"waf_feed_gap:{status.error}"))
                else:
                    for item in raw_items:
                        sig = (
                            item
                            if isinstance(item, aws_waf.WafSignal)
                            else aws_waf.parse_aws_waf_log_record(item, source_kind="aws_waf_log")
                        )
                        ass = aof_guard.evaluate_request(
                            self.db,
                            aws_waf.waf_signal_to_aof_event(sig),
                            policy=self.aof_policy,
                            alarm=self._emit_alert,
                            hmac_key=self._audit_hmac_key,
                        )
                        if ass.hold_triggered:
                            anomalies_by_target.setdefault(_WAF_TARGET_ID, []).append(
                                ("AOF_WAF_HOLD", f"{sig.client_ip}:{ass.reason}")
                            )
            except Exception as exc:  # noqa: BLE001
                gap_events.append((_WAF_TARGET_ID, f"waf_feed_gap:{type(exc).__name__}"))

        if self.aof_policy is not None:
            try:
                has_aof = self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='aof_actor_state'"
                ).fetchone()
                if has_aof:
                    win_cut = now - self.aof_policy.rate_policy.window_seconds
                    hot_rows = self.db.execute(
                        "SELECT subject_key, stage, score FROM aof_actor_state "
                        "WHERE score>=? AND last_seen_ts>? ORDER BY subject_key ASC",
                        (self.aof_policy.hold_score_threshold, win_cut),
                    ).fetchall()
                    for subj, stg, sc in hot_rows:
                        anomalies_by_target.setdefault(_AOF_TARGET_ID, []).append(
                            ("AOF_CAMPAIGN_HOLD", f"{subj}:stage={stg}:score={int(sc)}")
                        )
            except sqlite3.Error as exc:
                gap_events.append((_AOF_TARGET_ID, f"aof_state_gap:{type(exc).__name__}"))

        # Resolve stale holds for clean targets and cleared approval-queue stalls when no gaps occurred.
        if not gap_events:
            self._clear_clean_target_holds(anomalies_by_target, now=now)

        # 4. Idle Fast-Path (0 model calls).
        if not gap_events and not anomalies_by_target:
            report = GuardCycleReport(
                cycle_id=cycle_id,
                ts=now,
                idle=True,
                model_calls=0,
                anomalies=(),
                holds_triggered=(),
                assurance_actions=(),
                patches_staged=0,
                audit_chain_valid=True,
            )
            return self._record_cycle(report)

        all_anomalies: list[str] = []
        holds_triggered: list[str] = []
        assurance_actions: list[str] = []
        model_calls = 0
        patches_staged = 0

        # 3. Fail-Closed Observation-Gap Handling (never invokes backing model on gaps).
        if gap_events:
            all_anomalies.append("OBSERVATION_GAP")
            for g_target, g_detail in gap_events:
                safe_detail = _redact(f"OBSERVATION_GAP:{g_target}:{g_detail}")
                all_anomalies.append(safe_detail)
                point = "uplink" if g_target == _LISTENERS_TARGET_ID else "desk"
                try:
                    ledger.notice(
                        self.db,
                        point,
                        "gap",
                        _event_hex(f"gap|{cycle_id}|{g_target}|{g_detail}"),
                        now,
                    )
                except (sqlite3.Error, ValueError):
                    self._emit_alert("GAP_LEDGER_STORE_ERROR")
                self._emit_alert(safe_detail)

            # Retain all existing holds AND place deterministic holds on every newly gapped target.
            existing_holds = set(self.active_holds())
            for h_tid in sorted(existing_holds):
                holds_triggered.append(f"HOLD:{h_tid}")
            seen_gap_targets: list[str] = []
            for g_target, _ in gap_events:
                if g_target not in seen_gap_targets:
                    seen_gap_targets.append(g_target)
            for g_target in seen_gap_targets:
                if g_target not in existing_holds:
                    target_reasons = ";".join(d for t, d in gap_events if t == g_target)
                    hold_tag = self._place_hold(
                        target_id=g_target,
                        hold_event=_event_hex(f"gap_hold|{g_target}|{cycle_id}"),
                        reason=target_reasons,
                        cycle_id=cycle_id,
                        now=now,
                        log_to_audit=True,
                    )
                    holds_triggered.append(hold_tag)
            self.db.wake.set()

            if not anomalies_by_target:
                report = GuardCycleReport(
                    cycle_id=cycle_id,
                    ts=now,
                    idle=False,
                    model_calls=0,
                    anomalies=tuple(dict.fromkeys(all_anomalies)),
                    holds_triggered=tuple(dict.fromkeys(holds_triggered)),
                    assurance_actions=(),
                    patches_staged=0,
                    audit_chain_valid=True,
                )
                return self._record_cycle(report)

        # 5 & 6. Persistent Anomaly Cooldown / Watermarking + Wake-on-New-Anomaly Path.
        for target_id in sorted(anomalies_by_target):
            items = anomalies_by_target[target_id]
            for code, detail in items:
                all_anomalies.append(_redact(f"{target_id}:{code}:{detail}"))

            digest = _anomaly_digest(items)
            wm = self.db.execute(
                "SELECT state, last_model_call_ts, hold_event, approval_req_ids_json "
                "FROM guard_anomaly_watermarks WHERE target_id=? AND anomaly_digest=?",
                (target_id, digest),
            ).fetchone()

            operator_approved = False
            if (
                wm is not None
                and wm["state"] == "AWAITING_APPROVAL"
                and self.auto_patch_enabled
                and target_id in vulns_by_target
            ):
                operator_approved = self._has_approved_pending(
                    str(wm["approval_req_ids_json"]), now
                )

            within_cooldown = False
            if wm is not None and not operator_approved:
                wm_state = str(wm["state"])
                last_call = wm["last_model_call_ts"]
                if wm_state in {"HELD", "AWAITING_APPROVAL"}:
                    within_cooldown = True
                elif (
                    wm_state == "TRIAGED"
                    and last_call is not None
                    and (now - int(last_call)) < self.anomaly_cooldown_seconds
                ):
                    within_cooldown = True

            if within_cooldown and wm is not None:
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute(
                        "UPDATE guard_anomaly_watermarks SET last_seen_ts=? "
                        "WHERE target_id=? AND anomaly_digest=?",
                        (now, target_id, digest),
                    )
                    self.db.execute(
                        "UPDATE guard_targets SET hold_state='HELD' WHERE target_id=?",
                        (target_id,),
                    )
                holds_triggered.append(f"HOLD:{target_id}")
                continue

            # Operator approved a previously held patch -> apply without extra model call.
            if operator_approved and target_id in vulns_by_target and self.auto_patch_enabled:
                t_path, _ = vulns_by_target[target_id]
                ap_report = autopatch.auto_patch_workspace(
                    self.db,
                    t_path,
                    now=now,
                    mode=autopatch.RolloutMode.AUTO_APPLY_VERIFIED,
                    probes=self.auto_patch_probes,
                    stability_check=self.auto_patch_stability_check,
                    policy_rev=self.policy_rev,
                    alarm=self._emit_alert,
                    gate_high_impact=True,
                    backup_dir=self.backup_dir,
                )
                patches_staged += sum(
                    1
                    for o in ap_report.outcomes
                    if o.status in {"APPLIED", "AWAITING_APPROVAL", "VERIFIED_DRY_RUN"}
                )
                if ap_report.patched_count > 0:
                    self._set_target_baseline_hash(target_id, ap_report.source_hash_after)
                post_items = self._remaining_post_patch_items(
                    target_id, t_path, items, ap_report.source_hash_after
                )
                if (
                    ap_report.awaiting_approval_count == 0
                    and ap_report.rejected_count == 0
                    and not post_items
                ):
                    self.resolve_watermark(target_id, now=now)
                else:
                    req_ids = [o.approval_req_id for o in ap_report.outcomes if o.approval_req_id]
                    new_state = (
                        "AWAITING_APPROVAL"
                        if ap_report.awaiting_approval_count > 0 and req_ids
                        else "HELD"
                    )
                    req_ids_json = json.dumps(req_ids, separators=(",", ":"))
                    post_patch_digest = (
                        _anomaly_digest(post_items)
                        if ap_report.patched_count > 0 and post_items
                        else None
                    )
                    with self.db:
                        self.db.execute("BEGIN IMMEDIATE")
                        if post_patch_digest is not None and post_patch_digest != digest:
                            self.db.execute(
                                "UPDATE guard_anomaly_watermarks SET state='RESOLVED', last_seen_ts=? "
                                "WHERE target_id=? AND anomaly_digest=?",
                                (now, target_id, digest),
                            )
                            last_call_val = (
                                wm["last_model_call_ts"]
                                if wm is not None and wm["last_model_call_ts"] is not None
                                else now
                            )
                            hold_ev_val = (
                                str(wm["hold_event"])
                                if wm is not None
                                else _event_hex(f"hold|{target_id}|{post_patch_digest}")
                            )
                            self.db.execute(
                                "INSERT OR REPLACE INTO guard_anomaly_watermarks("
                                "target_id, anomaly_digest, state, first_seen_ts, last_seen_ts, "
                                "last_model_call_ts, hold_event, approval_req_ids_json"
                                ") VALUES(?,?,?,?,?,?,?,?)",
                                (
                                    target_id,
                                    post_patch_digest,
                                    new_state,
                                    now,
                                    now,
                                    last_call_val,
                                    hold_ev_val,
                                    req_ids_json,
                                ),
                            )
                        else:
                            self.db.execute(
                                "UPDATE guard_anomaly_watermarks SET state=?, last_seen_ts=?, "
                                "approval_req_ids_json=? WHERE target_id=? AND anomaly_digest=?",
                                (new_state, now, req_ids_json, target_id, digest),
                            )
                    holds_triggered.append(f"HOLD:{target_id}")
                continue

            # Wake-on-New-Anomaly Path:
            summary_raw = "; ".join(f"{code} ({detail})" for code, detail in items)
            safe_summary = _redact(summary_raw)
            hold_event = _event_hex(f"hold|{target_id}|{digest}|{cycle_id}")
            hold_tag = self._place_hold(
                target_id=target_id,
                hold_event=hold_event,
                reason=safe_summary,
                cycle_id=cycle_id,
                now=now,
                log_to_audit=True,
            )
            holds_triggered.append(hold_tag)
            self._emit_alert(f"GUARD_HOLD:{target_id}:{safe_summary}")

            # Engage AssuranceGateway (bounded ReviewContext, 1 model call per newly woken target).
            last_model_ts: int | None = None
            if self.assurance_gateway is not None:
                target_obj = self._targets.get(target_id)
                domain = target_obj.kind if target_obj is not None else "guard"
                ctx = model_assurance.build_review_context(
                    case_id=f"guard-{cycle_id}-{target_id}",
                    domain=domain,
                    event_tag="anomaly",
                    raw_summary=safe_summary,
                    allowed_actions=("HOLD", "CONTAIN", "AUTO_PATCH", "ESCALATE", "ABSTAIN"),
                    policy_rev=self.policy_rev,
                )
                decision = self.assurance_gateway.analyze(
                    ctx,
                    db=self.db,
                    session_id=self.session_id,
                    lane="guard_loop",
                    now=now,
                    wake=True,
                    alarm=self._emit_alert,
                )
                model_calls += 1
                last_model_ts = now
                assurance_actions.append(f"{target_id}:{decision.action}")

            wm_state = "HELD"
            req_ids: list[str] = []
            post_patch_digest: str | None = None
            remediated_cleanly = False

            if self.auto_patch_enabled and target_id in vulns_by_target:
                t_path, _ = vulns_by_target[target_id]
                ap_report = autopatch.auto_patch_workspace(
                    self.db,
                    t_path,
                    now=now,
                    mode=autopatch.RolloutMode.AUTO_APPLY_VERIFIED,
                    probes=self.auto_patch_probes,
                    stability_check=self.auto_patch_stability_check,
                    policy_rev=self.policy_rev,
                    alarm=self._emit_alert,
                    gate_high_impact=True,
                    backup_dir=self.backup_dir,
                )
                patches_staged += sum(
                    1
                    for o in ap_report.outcomes
                    if o.status in {"APPLIED", "AWAITING_APPROVAL", "VERIFIED_DRY_RUN"}
                )
                req_ids = [o.approval_req_id for o in ap_report.outcomes if o.approval_req_id]
                if ap_report.patched_count > 0:
                    self._set_target_baseline_hash(target_id, ap_report.source_hash_after)
                post_items = self._remaining_post_patch_items(
                    target_id, t_path, items, ap_report.source_hash_after
                )
                if (
                    ap_report.awaiting_approval_count == 0
                    and ap_report.rejected_count == 0
                    and not post_items
                ):
                    remediated_cleanly = True
                    wm_state = "RESOLVED"
                else:
                    if ap_report.awaiting_approval_count > 0:
                        wm_state = "AWAITING_APPROVAL"
                    if ap_report.patched_count > 0 and post_items:
                        post_patch_digest = _anomaly_digest(post_items)

            req_ids_json = json.dumps(req_ids, separators=(",", ":"))
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if post_patch_digest is not None and post_patch_digest != digest:
                    # Supersede pre-patch watermark as RESOLVED and persist only post_patch_digest.
                    self.db.execute(
                        "INSERT OR REPLACE INTO guard_anomaly_watermarks("
                        "target_id, anomaly_digest, state, first_seen_ts, last_seen_ts, "
                        "last_model_call_ts, hold_event, approval_req_ids_json"
                        ") VALUES(?,?,?,?,?,?,?,?)",
                        (
                            target_id,
                            digest,
                            "RESOLVED",
                            now,
                            now,
                            last_model_ts if last_model_ts is not None else now,
                            hold_event,
                            "[]",
                        ),
                    )
                    self.db.execute(
                        "INSERT OR REPLACE INTO guard_anomaly_watermarks("
                        "target_id, anomaly_digest, state, first_seen_ts, last_seen_ts, "
                        "last_model_call_ts, hold_event, approval_req_ids_json"
                        ") VALUES(?,?,?,?,?,?,?,?)",
                        (
                            target_id,
                            post_patch_digest,
                            wm_state,
                            now,
                            now,
                            last_model_ts if last_model_ts is not None else now,
                            hold_event,
                            req_ids_json,
                        ),
                    )
                else:
                    self.db.execute(
                        "INSERT OR REPLACE INTO guard_anomaly_watermarks("
                        "target_id, anomaly_digest, state, first_seen_ts, last_seen_ts, "
                        "last_model_call_ts, hold_event, approval_req_ids_json"
                        ") VALUES(?,?,?,?,?,?,?,?)",
                        (
                            target_id,
                            digest,
                            wm_state,
                            now,
                            now,
                            last_model_ts if last_model_ts is not None else now,
                            hold_event,
                            req_ids_json,
                        ),
                    )
            if remediated_cleanly:
                self.resolve_watermark(target_id, now=now)

        report = GuardCycleReport(
            cycle_id=cycle_id,
            ts=now,
            idle=False,
            model_calls=model_calls,
            anomalies=tuple(dict.fromkeys(all_anomalies)),
            holds_triggered=tuple(dict.fromkeys(holds_triggered)),
            assurance_actions=tuple(assurance_actions),
            patches_staged=patches_staged,
            audit_chain_valid=True,
        )
        return self._record_cycle(report)

    def run_embedded_tick(self, now: int | None = None) -> GuardCycleReport:
        """Non-blocking embedded lifecycle hook for PatrolEngine composition."""
        ts = self._now_fn() if now is None else now
        _validate_clock(ts)
        return self.run_cycle(ts)

    def verify_integrity_only(self) -> tuple[bool, bool, tuple[str, ...]]:
        """Run self-integrity verification without executing a full watch cycle."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _init_guard_tables(self.db)
        integrity_ok, audit_ok, reasons = self._verify_self_integrity()
        return integrity_ok, audit_ok, tuple(reasons)

    def embedded_status(self) -> dict[str, Any]:
        """Return a lightweight status snapshot for parent orchestrators (e.g., patrol.py)."""
        last_row = self.db.execute(
            "SELECT cycle_id, ts, idle, model_calls, audit_chain_valid "
            "FROM guard_cycle_history ORDER BY cycle_id DESC LIMIT 1"
        ).fetchone()
        return {
            "targets_count": len(self._targets),
            "active_holds": self.active_holds(),
            "recent_alerts_count": len(self._recent_alerts),
            "last_cycle": (
                {
                    "cycle_id": int(last_row["cycle_id"]),
                    "ts": int(last_row["ts"]),
                    "idle": bool(last_row["idle"]),
                    "model_calls": int(last_row["model_calls"]),
                    "audit_chain_valid": bool(last_row["audit_chain_valid"]),
                }
                if last_row is not None
                else None
            ),
        }

    async def serve(
        self,
        stop_event: asyncio.Event,
        interval: float = 5.0,
        *,
        on_cycle: Callable[[GuardCycleReport], None] | None = None,
    ) -> None:
        """Background async loop yielding to db.wake or stop_event with 0 model calls while idle."""
        if (
            type(interval) not in (int, float)
            or isinstance(interval, bool)
            or not math.isfinite(float(interval))
            or interval <= 0
        ):
            raise ValueError("interval must be positive")
        bounded_interval = min(float(interval), 300.0)

        while not stop_event.is_set():
            report = self.run_cycle(self._now_fn())
            if on_cycle is not None:
                on_cycle(report)
            if stop_event.is_set():
                break
            # Clear wake after cycle so only external wake signals interrupt sleep early.
            self.db.wake.clear()
            stop_task = asyncio.create_task(stop_event.wait())
            wake_task = asyncio.create_task(self.db.wake.wait())
            try:
                done, pending = await asyncio.wait(
                    {stop_task, wake_task},
                    timeout=bounded_interval,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                if wake_task in done and not stop_event.is_set():
                    self.db.wake.clear()
            except asyncio.CancelledError:
                stop_task.cancel()
                wake_task.cancel()
                await asyncio.gather(stop_task, wake_task, return_exceptions=True)
                raise
