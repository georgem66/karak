"""Phase 7 + Karak v5 — Local-First & Self-Hostable Web Command Console & Authenticated JSON API.

Zero external CDN dependencies, hardened HTTP security headers (CSP, X-Frame-Options: DENY,
X-Content-Type-Options: nosniff), constant-time bearer auth, strict CSRF header enforcement
on all POST mutations, and full HTML escaping preventing stored XSS.
"""

from __future__ import annotations

import hmac
import html
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from karak import (
    active_defense,
    audit,
    containment,
    deception,
    forensics,
    integrations,
    intel_hub,
    ledger,
    rag_guard,
    risk_engine,
    surface,
    threat_intel,
)
from karak.adapters import host_os
from karak.site import approvals

MAX_CONSOLE_BODY_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
_MAX_COOKIE_HEADER_BYTES = 4096
_SESSION_COOKIE_NAME = "karak_session"
_BLOCKED_OPERATOR_ROLES = approvals.BLOCKED_ROLES | frozenset({"llm", "bot", "ai"})
_VALID_ALLOW_SUBJECT_KINDS = frozenset({"comm", "exe_sha256", "exe_path", "signing_id"})

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _detect_db_file_path(db: ledger.DB) -> Path | None:
    try:
        rows = db.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        name = str(row[1]) if len(row) > 1 else ""
        file_str = str(row[2]) if len(row) > 2 else ""
        if name == "main" and file_str and file_str != ":memory:":
            return Path(file_str)
    return None


@dataclass(frozen=True)
class ConsoleResponse:
    status_code: int
    content_type: str
    body: bytes
    headers: dict[str, str]


class CommandConsole:
    """Hardened Karak Command Console & Operator API."""

    def __init__(
        self,
        db: ledger.DB,
        *,
        operator_tokens: dict[str, str],  # token -> operator_id (human)
        approvers: frozenset[str],
        csrf_token: str | None = None,
        license_tier: str = "community",
        state_dir: Path | str | None = None,
        patrol_mode: str = "DETERMINISTIC_SENTINEL_MODE",
        daily_budget_usd: float = 2.0,
        monthly_budget_usd: float = 20.0,
        risk_seed: int = 42,
        os_backend: host_os.HostOSBackend | None = None,
        containment_command_runner: active_defense.CommandRunner | None = None,
        db_path: Path | str | None = None,
    ) -> None:
        if state_dir is not None and surface.is_private_path(state_dir):
            raise PermissionError("private_path_forbidden")
        self._db = db
        self._db_owner_tid = threading.get_ident()
        self._db_path = Path(db_path) if db_path is not None else _detect_db_file_path(db)
        self._lock = threading.RLock()
        self._operator_tokens = {k: v for k, v in operator_tokens.items() if k and v}
        self._active_sessions: dict[str, str] = {}
        self._approvers = frozenset(approvers)
        self.csrf_token = csrf_token or secrets.token_hex(24)
        self._license_tier = license_tier
        self._state_dir = Path(state_dir).resolve(strict=False) if state_dir is not None else None
        if self._state_dir is not None and surface.is_private_path(self._state_dir):
            raise PermissionError("private_path_forbidden")
        self._patrol_mode = str(patrol_mode or "DETERMINISTIC_SENTINEL_MODE")
        self._daily_budget_usd = float(daily_budget_usd)
        self._monthly_budget_usd = float(monthly_budget_usd)
        self._risk_seed = int(risk_seed)
        self._os_backend = os_backend
        self._containment_command_runner = containment_command_runner

    def _open_request_db(self) -> tuple[ledger.DB, bool]:
        if threading.get_ident() == self._db_owner_tid:
            return self._db, False
        if self._db_path is not None:
            return ledger.open_db(self._db_path), True
        return self._db, False

    def _table_exists(self, db: ledger.DB, table_name: str) -> bool:
        return (
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,),
            ).fetchone()
            is not None
        )

    def _is_authorized_human(self, operator: str) -> bool:
        prefix = re.split(r"[._:/@-]", operator.strip().lower(), maxsplit=1)[0]
        return prefix not in _BLOCKED_OPERATOR_ROLES and operator in self._approvers

    def _latest_patrol_mode(self, db: ledger.DB) -> tuple[str, str]:
        if self._table_exists(db, "patrol_cycle_history"):
            try:
                cols = {str(r[1]) for r in db.execute("PRAGMA table_info(patrol_cycle_history)").fetchall()}
                if "mode" in cols:
                    if "vault_state" in cols:
                        row = db.execute(
                            "SELECT mode, vault_state FROM patrol_cycle_history ORDER BY rowid DESC LIMIT 1"
                        ).fetchone()
                        if row is not None and row[0]:
                            return str(row[0]), str(row[1] or "")
                    else:
                        row = db.execute(
                            "SELECT mode FROM patrol_cycle_history ORDER BY rowid DESC LIMIT 1"
                        ).fetchone()
                        if row is not None and row[0]:
                            return str(row[0]), ""
            except sqlite3.Error:
                pass
        return self._patrol_mode, ""

    def _extract_session_cookie(self, headers: dict[str, str]) -> str:
        cookie_raw = headers.get("cookie", "")
        if not cookie_raw or len(cookie_raw) > _MAX_COOKIE_HEADER_BYTES:
            return ""
        for part in cookie_raw.split(";"):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            if k.strip() == _SESSION_COOKIE_NAME:
                val = v.strip()
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1].strip()
                return val
        return ""

    def _create_session(self, operator_id: str) -> str:
        sid = secrets.token_hex(32)
        with self._lock:
            if len(self._active_sessions) >= 64:
                oldest = next(iter(self._active_sessions))
                self._active_sessions.pop(oldest, None)
            self._active_sessions[sid] = operator_id
        return sid

    def _revoke_session(self, presented_sid: str) -> None:
        if not presented_sid:
            return
        with self._lock:
            for sid in list(self._active_sessions):
                if hmac.compare_digest(presented_sid, sid):
                    self._active_sessions.pop(sid, None)

    def _authenticate(self, headers: dict[str, str]) -> str | None:
        auth = headers.get("authorization", "")
        if auth:
            if not auth.lower().startswith("bearer "):
                return None
            presented = auth[7:].strip()
            matched_op: str | None = None
            for tok, operator_id in self._operator_tokens.items():
                if hmac.compare_digest(presented, tok):
                    matched_op = operator_id
            return matched_op
        presented_cookie = self._extract_session_cookie(headers)
        if presented_cookie:
            with self._lock:
                sessions = list(self._active_sessions.items())
            matched_op = None
            for sid, operator_id in sessions:
                if hmac.compare_digest(presented_cookie, sid):
                    matched_op = operator_id
            return matched_op
        return None

    def _check_csrf(self, headers: dict[str, str], form_csrf: str = "") -> bool:
        presented = (headers.get("x-karak-csrf", "") or form_csrf).strip()
        return bool(presented) and hmac.compare_digest(presented, self.csrf_token)

    def _collect_active_observation_gaps(self, db: ledger.DB) -> list[dict[str, Any]]:
        active_obs_gaps: list[dict[str, Any]] = []
        if self._table_exists(db, "patrol_observation_gaps"):
            for r in db.execute(
                "SELECT sensor_name, consecutive_failures, heal_attempts, last_error, next_retry_ts "
                "FROM patrol_observation_gaps WHERE status='ACTIVE' ORDER BY sensor_name ASC LIMIT 100"
            ).fetchall():
                active_obs_gaps.append(
                    {
                        "sensor_name": rag_guard.sanitize_for_model_context(str(r[0]))[:64],
                        "consecutive_failures": int(r[1]),
                        "heal_attempts": int(r[2]),
                        "last_error": rag_guard.sanitize_for_model_context(str(r[3]))[:64],
                        "next_retry_ts": int(r[4]),
                    }
                )
        return active_obs_gaps

    def _collect_status(self, db: ledger.DB, now: int) -> dict[str, Any]:
        audit._init_audit_tables(db)
        chain_ok, _chain_cnt, chain_detail = audit.verify_audit_chain(db)
        live_mode, _vault_state = self._latest_patrol_mode(db)
        holds: list[dict[str, Any]] = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='watch_state'").fetchone():
            for row in db.execute("SELECT tenant, subject, previous, held FROM watch_state WHERE held = 1").fetchall():
                holds.append({"tenant": str(row[0]), "subject": str(row[1]), "state": str(row[2])})

        pending_approvals: list[dict[str, Any]] = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='approvals'").fetchone():
            for row in db.execute(
                "SELECT req_id, site, action, requester, expires FROM approvals WHERE decision IS NULL AND consumed_at IS NULL"
            ).fetchall():
                if int(row[4]) > now:
                    pending_approvals.append(
                        {"req_id": str(row[0]), "site": str(row[1]), "action": str(row[2]), "requester": str(row[3])}
                    )

        quarantined_osint = 0
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='intel_osint_candidates'").fetchone():
            quarantined_osint = int(
                db.execute("SELECT COUNT(*) FROM intel_osint_candidates WHERE status = 'QUARANTINED'").fetchone()[0]
            )

        active_obs_gaps = self._collect_active_observation_gaps(db)

        return {
            "service": "karak-command-console",
            "version": "5.0.0",
            "license_tier": self._license_tier,
            "patrol_mode": "TAMPER_LOCKDOWN" if not chain_ok else live_mode,
            "audit_chain_valid": bool(chain_ok),
            "audit_chain_detail": str(chain_detail),
            "active_holds": holds,
            "active_observation_gaps": active_obs_gaps,
            "pending_approvals": pending_approvals,
            "quarantined_osint_count": quarantined_osint,
            "idle_model_calls": 0,
        }

    def _collect_patrol_status(self, db: ledger.DB, now: int) -> dict[str, Any]:
        audit._init_audit_tables(db)
        chain_ok, _cnt, chain_detail = audit.verify_audit_chain(db)
        live_mode, vault_state = self._latest_patrol_mode(db)
        mode = "TAMPER_LOCKDOWN" if not chain_ok else live_mode

        daily_spent = 0.0
        monthly_spent = 0.0
        reserved_usd = 0.0
        tokens_in = 0
        tokens_out = 0
        if self._table_exists(db, "patrol_token_ledger"):
            day_cut = max(0, now - 86400)
            mon_cut = max(0, now - 30 * 86400)
            r_day = db.execute(
                "SELECT COALESCE(SUM(actual_usd), 0.0), COALESCE(SUM(tokens_in), 0), COALESCE(SUM(tokens_out), 0) "
                "FROM patrol_token_ledger WHERE status='COMMITTED' AND ts>=?",
                (day_cut,),
            ).fetchone()
            daily_spent = round(float(r_day[0]), 6)
            tokens_in = int(r_day[1])
            tokens_out = int(r_day[2])
            r_mon = db.execute(
                "SELECT COALESCE(SUM(actual_usd), 0.0) FROM patrol_token_ledger "
                "WHERE status='COMMITTED' AND ts>=?",
                (mon_cut,),
            ).fetchone()
            monthly_spent = round(float(r_mon[0]), 6)
            r_res = db.execute(
                "SELECT COALESCE(SUM(reserved_usd), 0.0) FROM patrol_token_ledger WHERE status='RESERVED'"
            ).fetchone()
            reserved_usd = round(float(r_res[0]), 6)

        oss_tools: list[dict[str, Any]] = []
        if self._table_exists(db, "oss_tool_pins"):
            for r in db.execute(
                "SELECT tool_name, resolved_binary_path, sha256, pinned_at FROM oss_tool_pins ORDER BY tool_name ASC"
            ).fetchall():
                oss_tools.append(
                    {
                        "tool_name": str(r[0]),
                        "binary_path": rag_guard.sanitize_for_model_context(str(r[1]))[:160],
                        "sha256_prefix": str(r[2])[:16],
                        "pinned_at": int(r[3]),
                    }
                )

        honeyfiles_count = 0
        allowlist_count = 0
        deception_events_count = 0
        if self._table_exists(db, "deception_honeyfiles"):
            honeyfiles_count = int(
                db.execute("SELECT COUNT(*) FROM deception_honeyfiles WHERE active=1").fetchone()[0]
            )
        if self._table_exists(db, "deception_allowlist"):
            allowlist_count = int(db.execute("SELECT COUNT(*) FROM deception_allowlist").fetchone()[0])
        if self._table_exists(db, "deception_events"):
            deception_events_count = int(db.execute("SELECT COUNT(*) FROM deception_events").fetchone()[0])

        fresh_ok, fresh_gaps = threat_intel.check_feed_freshness(db, now=now)

        active_jit: list[dict[str, Any]] = []
        if self._table_exists(db, "jit_leases"):
            for r in db.execute(
                "SELECT lease_id, target_kind, principal, expires_at, status FROM jit_leases "
                "WHERE status='ACTIVE' AND expires_at>? ORDER BY expires_at ASC LIMIT 200",
                (now,),
            ).fetchall():
                active_jit.append(
                    {
                        "lease_id": str(r[0]),
                        "target_kind": str(r[1]),
                        "principal": rag_guard.sanitize_for_model_context(str(r[2]))[:64],
                        "expires_at": int(r[3]),
                        "status": str(r[4]),
                    }
                )

        active_ssh_jit = 0
        if self._table_exists(db, "ssh_jit_leases"):
            active_ssh_jit = int(
                db.execute(
                    "SELECT COUNT(*) FROM ssh_jit_leases WHERE status='ACTIVE' AND expires_at>?",
                    (now,),
                ).fetchone()[0]
            )

        active_containments = 0
        if self._table_exists(db, "containment_leases"):
            active_containments = int(
                db.execute(
                    "SELECT COUNT(*) FROM containment_leases WHERE status='ACTIVE' AND expires_at>?",
                    (now,),
                ).fetchone()[0]
            )

        hub_counts = {"STAGED": 0, "APPROVED_1": 0, "ACTIVE": 0}
        if self._table_exists(db, "intel_hub_bundles"):
            for r in db.execute(
                "SELECT status, COUNT(*) FROM intel_hub_bundles GROUP BY status"
            ).fetchall():
                st_key = str(r[0])
                if st_key in hub_counts:
                    hub_counts[st_key] = int(r[1])

        active_obs_gaps = self._collect_active_observation_gaps(db)

        return {
            "mode": mode,
            "vault_state": vault_state,
            "audit_chain_valid": bool(chain_ok),
            "audit_chain_detail": str(chain_detail),
            "token_budget": {
                "daily_max_usd": self._daily_budget_usd,
                "monthly_max_usd": self._monthly_budget_usd,
                "daily_spent_usd": daily_spent,
                "monthly_spent_usd": monthly_spent,
                "reserved_usd": reserved_usd,
                "tokens_in_24h": tokens_in,
                "tokens_out_24h": tokens_out,
            },
            "oss_tools": oss_tools,
            "deception": {
                "honeyfiles_active": honeyfiles_count,
                "allowlist_entries": allowlist_count,
                "events_recorded": deception_events_count,
            },
            "intel_freshness": {
                "fresh": bool(fresh_ok),
                "gaps": list(fresh_gaps),
            },
            "jit_leases": {
                "active_count": len(active_jit),
                "active_ssh_count": active_ssh_jit,
                "leases": active_jit,
            },
            "active_containments": active_containments,
            "intel_hub_bundles": hub_counts,
            "active_observation_gaps": active_obs_gaps,
        }

    def _collect_risk_summary(
        self,
        db: ledger.DB,
        *,
        target_id: str = "host-default",
        seed: int | None = None,
    ) -> dict[str, Any]:
        eff_seed = self._risk_seed if seed is None else seed
        csf2_active: list[str] = ["GV.OC-01", "GV.PO-01", "DE.CM-01", "DE.AE-02", "RS.MA-01", "RC.RP-01"]
        d3fend_active: list[str] = ["D3-NTA", "D3-PSA"]

        if self._table_exists(db, "deception_honeyfiles"):
            if int(db.execute("SELECT COUNT(*) FROM deception_honeyfiles WHERE active=1").fetchone()[0]) > 0:
                d3fend_active.append("D3-DA")
                csf2_active.append("DE.CM-09")
        if self._table_exists(db, "jit_leases") or self._table_exists(db, "ssh_jit_leases"):
            d3fend_active.append("D3-MFA")
            csf2_active.append("PR.AA-01")
        if self._table_exists(db, "containment_leases"):
            d3fend_active.append("D3-NI")
            csf2_active.append("RS.MI-01")
        if self._table_exists(db, "intel_hub_bundles"):
            if int(db.execute("SELECT COUNT(*) FROM intel_hub_bundles WHERE status='ACTIVE'").fetchone()[0]) > 0:
                d3fend_active.append("D3-FA")
                csf2_active.append("ID.RA-05")

        assessment = risk_engine.assess_risk(
            rag_guard.sanitize_for_model_context(target_id)[:64] or "host-default",
            csf2_subcategories=tuple(sorted(set(csf2_active))),
            d3fend_techniques=tuple(sorted(set(d3fend_active))),
            seed=eff_seed,
        )
        return risk_engine.risk_assessment_to_dict(assessment)

    def _collect_forensics_dossiers(self) -> dict[str, Any]:
        if self._state_dir is None or not self._state_dir.exists():
            return {"count": 0, "dossiers": []}

        candidates: list[Path] = []
        search_roots = [self._state_dir]
        for sub in ("forensics", "dossiers"):
            sub_p = self._state_dir / sub
            if sub_p.is_dir() and not sub_p.is_symlink() and not surface.is_private_path(sub_p):
                search_roots.append(sub_p)

        seen_dirs: set[Path] = set()
        for root in search_roots:
            try:
                entries = sorted(root.iterdir())
            except OSError:
                continue
            for item in entries:
                if item.is_symlink() or surface.is_private_path(item):
                    continue
                if item.is_dir():
                    resolved = item.resolve(strict=False)
                    if surface.is_private_path(resolved) or resolved in seen_dirs:
                        continue
                    manifest_p = resolved / "custody_manifest.json"
                    if manifest_p.is_file() and not manifest_p.is_symlink():
                        seen_dirs.add(resolved)
                        candidates.append(manifest_p)
                elif item.name == "custody_manifest.json" and item.is_file():
                    resolved_parent = item.parent.resolve(strict=False)
                    if not surface.is_private_path(resolved_parent) and resolved_parent not in seen_dirs:
                        seen_dirs.add(resolved_parent)
                        candidates.append(item)

        dossiers: list[dict[str, Any]] = []
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        for mf in candidates[:200]:
            fd = -1
            try:
                fd = os.open(str(mf), flags)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MANIFEST_BYTES:
                    continue
                chunks = bytearray()
                while len(chunks) <= MAX_MANIFEST_BYTES:
                    chunk = os.read(fd, 16384)
                    if not chunk:
                        break
                    chunks.extend(chunk)
                raw = bytes(chunks)
            except OSError:
                continue
            finally:
                if fd >= 0:
                    os.close(fd)
            if len(raw) > MAX_MANIFEST_BYTES:
                continue
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                continue
            if not isinstance(doc, dict) or not doc.get("incident_id"):
                continue
            artifacts = doc.get("artifacts", {})
            raw_cs = doc.get("check_states", {})
            safe_cs = (
                {
                    rag_guard.sanitize_for_model_context(str(k))[:64]: rag_guard.sanitize_for_model_context(str(v))[:64]
                    for k, v in list(raw_cs.items())[:32]
                }
                if isinstance(raw_cs, dict)
                else {}
            )
            dossiers.append(
                {
                    "dossier_name": rag_guard.sanitize_for_model_context(mf.parent.name)[:128],
                    "incident_id": rag_guard.sanitize_for_model_context(str(doc.get("incident_id", "")))[:128],
                    "sealed_at": int(doc.get("sealed_at", 0) or 0),
                    "dossier_sha256": str(doc.get("dossier_sha256", ""))[:64],
                    "tsa_status": rag_guard.sanitize_for_model_context(str(doc.get("tsa_status", "")))[:64],
                    "signed": bool(doc.get("signature_ed25519_b64")),
                    "artifact_count": len(artifacts) if isinstance(artifacts, dict) else 0,
                    "check_states": safe_cs,
                    "limitations": [
                        rag_guard.sanitize_for_model_context(str(x))[:128]
                        for x in (doc.get("limitations", []) if isinstance(doc.get("limitations"), list) else [])[:32]
                    ],
                }
            )
        dossiers.sort(key=lambda d: (-int(d["sealed_at"]), str(d["incident_id"])))
        return {"count": len(dossiers), "dossiers": dossiers}

    def _render_login_html(self, *, error_msg: str = "") -> str:
        parts = [
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
            "<title>Karak Command Console — Operator Sign In</title>",
            "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#090c12;color:#e5e7eb;",
            "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}",
            ".box{background:#111621;border:1px solid #253047;border-radius:12px;padding:2rem;width:100%;max-width:420px;}",
            "h1{margin:0 0 .5rem;font-size:1.35rem;color:#f8fafc;}p{color:#94a3b8;font-size:.92rem;}",
            "input{width:100%;box-sizing:border-box;padding:.65rem .75rem;border-radius:8px;border:1px solid #334155;",
            "background:#0b101b;color:#f8fafc;margin:.75rem 0 1rem;font-family:ui-monospace,monospace;}",
            "button{width:100%;padding:.65rem 1rem;border:0;border-radius:8px;background:#0ea5e9;color:#081018;",
            "font-weight:700;cursor:pointer;}.err{background:#3b1219;border:1px solid #dc2626;color:#fca5a5;",
            "padding:.6rem .75rem;border-radius:8px;margin-bottom:.75rem;font-size:.88rem;}</style></head><body>",
            "<div class='box'><h1>Karak Command Console</h1>",
            "<p>Localhost-only zero-JS operator console. Paste the single-session operator token printed by <code>karak console</code>.</p>",
        ]
        if error_msg:
            parts.append(f"<div class='err'>{html.escape(error_msg)}</div>")
        parts.extend(
            [
                "<form method='POST' action='/login'>",
                "<label for='tok'>Session Token</label>",
                "<input id='tok' name='token' type='password' autocomplete='off' required autofocus>",
                "<button type='submit'>Sign In</button>",
                "</form></div></body></html>",
            ]
        )
        return "".join(parts)

    def _render_dashboard_html(self, status: dict[str, Any], *, operator: str = "") -> str:
        obs_gaps = status.get("active_observation_gaps") or []
        hold_items = [
            f"<li><code>{html.escape(h['tenant'])}:{html.escape(h['subject'])}</code> ({html.escape(h['state'])})</li>"
            for h in status["active_holds"]
        ]
        for g in obs_gaps:
            hold_items.append(
                f"<li><code>HOLD:sensor:{html.escape(str(g['sensor_name']))}</code> "
                f"(OBSERVATION_GAP: {html.escape(str(g['last_error']))}, "
                f"failures={int(g['consecutive_failures'])}, heals={int(g['heal_attempts'])})</li>"
            )
        holds_html = "".join(hold_items) or "<li>None — Guard Standing Watch Clean</li>"
        gaps_html = "".join(
            f"<li><code>{html.escape(str(g['sensor_name']))}</code> — "
            f"{html.escape(str(g['last_error']))} "
            f"(failures={int(g['consecutive_failures'])}, heals={int(g['heal_attempts'])})</li>"
            for g in obs_gaps
        ) or "<li>None — All Sensors Reporting</li>"
        csrf_esc = html.escape(self.csrf_token, quote=True)
        approval_items: list[str] = []
        for a in status["pending_approvals"]:
            req_esc = html.escape(a["req_id"], quote=True)
            approval_items.append(
                f"<li><code>{html.escape(a['req_id'])}</code> — {html.escape(a['action'])} "
                f"(by {html.escape(a['requester'])}) "
                f"<form method='POST' action='/ui/approvals/decide' style='display:inline;margin-left:.5rem;'>"
                f"<input type='hidden' name='csrf_token' value='{csrf_esc}'>"
                f"<input type='hidden' name='req_id' value='{req_esc}'>"
                f"<button type='submit' name='decision' value='APPROVE' class='btn-ok'>Approve</button> "
                f"<button type='submit' name='decision' value='DENY' class='btn-no'>Deny</button>"
                f"</form></li>"
            )
        approvals_html = "".join(approval_items) or "<li>No pending approvals</li>"
        chain_badge = "VALID" if status["audit_chain_valid"] else "TAMPER ALERT"
        op_bar = (
            f" | <strong>Operator:</strong> {html.escape(operator)}"
            if operator
            else ""
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Karak Command Console</title>"
            "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#090c12;color:#e5e7eb;margin:2rem;max-width:1040px;}"
            ".hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem;}"
            ".card{background:#111621;border:1px solid #253047;border-radius:10px;padding:1rem 1.25rem;margin-bottom:1rem;}"
            "code{color:#38bdf8;}a.btn,button{border-radius:6px;padding:.3rem .65rem;font-size:.82rem;cursor:pointer;text-decoration:none;border:1px solid #334155;background:#1e293b;color:#e2e8f0;}"
            ".btn-ok{background:#065f46;border-color:#10b981;color:#ecfdf5;}.btn-no{background:#7f1d1d;border-color:#ef4444;color:#fef2f2;}"
            "li{margin:.4rem 0;}</style></head><body>"
            f"<div class='hdr'><h1>Karak Command Console <small>({html.escape(status['license_tier'])})</small></h1>"
            f"<div><a class='btn' href='/'>Refresh</a> "
            f"<form method='POST' action='/logout' style='display:inline;margin-left:.4rem;'>"
            f"<input type='hidden' name='csrf_token' value='{csrf_esc}'>"
            "<button type='submit'>Sign Out</button></form></div></div>"
            f"<div class='card'><strong>Patrol Mode:</strong> {html.escape(str(status.get('patrol_mode', '')))} | "
            f"<strong>Audit Chain:</strong> {html.escape(chain_badge)} | "
            f"<strong>Idle Model Calls:</strong> 0 | "
            f"<strong>Active Observation Gaps:</strong> {len(obs_gaps)} | "
            f"<strong>Quarantined OSINT:</strong> {int(status['quarantined_osint_count'])}{op_bar}</div>"
            f"<div class='card'><h2>Active Holds</h2><ul>{holds_html}</ul></div>"
            f"<div class='card'><h2>Active Observation Gaps</h2><ul>{gaps_html}</ul></div>"
            f"<div class='card'><h2>Pending Human Approvals</h2><ul>{approvals_html}</ul></div>"
            "</body></html>"
        )

    def _json_resp(self, code: int, data: dict[str, Any]) -> ConsoleResponse:
        return ConsoleResponse(
            status_code=code,
            content_type="application/json; charset=utf-8",
            body=json.dumps(data, sort_keys=True).encode("utf-8"),
            headers=dict(SECURITY_HEADERS),
        )

    def handle_request(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
        body_bytes: bytes = b"",
        now: int | None = None,
    ) -> ConsoleResponse:
        ts = int(time.time()) if now is None else int(now)
        norm_hdrs = {k.lower(): v for k, v in headers.items()}
        parsed_url = urlparse(path)
        route = parsed_url.path
        query_params = parse_qs(parsed_url.query)
        m = method.upper()

        if m == "GET" and route == "/login":
            return ConsoleResponse(
                200,
                "text/html; charset=utf-8",
                self._render_login_html().encode("utf-8"),
                dict(SECURITY_HEADERS),
            )

        if m == "POST" and route == "/login":
            if len(body_bytes) > MAX_CONSOLE_BODY_BYTES:
                return self._json_resp(413, {"error": "payload_too_large"})
            try:
                form = parse_qs(body_bytes.decode("utf-8"), keep_blank_values=False)
            except UnicodeDecodeError:
                form = {}
            presented = str((form.get("token") or [""])[0]).strip()
            matched_op: str | None = None
            for tok, op_id in self._operator_tokens.items():
                if presented and hmac.compare_digest(presented, tok):
                    matched_op = op_id
            if matched_op is None:
                return ConsoleResponse(
                    401,
                    "text/html; charset=utf-8",
                    self._render_login_html(error_msg="Invalid session token.").encode("utf-8"),
                    dict(SECURITY_HEADERS),
                )
            sid = self._create_session(matched_op)
            hdrs_out = dict(SECURITY_HEADERS)
            hdrs_out["Set-Cookie"] = (
                f"{_SESSION_COOKIE_NAME}={sid}; "
                "HttpOnly; SameSite=Strict; Path=/"
            )
            hdrs_out["Location"] = "/"
            return ConsoleResponse(303, "text/plain; charset=utf-8", b"See Other", hdrs_out)

        operator = self._authenticate(norm_hdrs)
        if operator is None:
            if m == "GET" and route == "/" and "text/html" in norm_hdrs.get("accept", "").lower():
                hdrs_out = dict(SECURITY_HEADERS)
                hdrs_out["Location"] = "/login"
                return ConsoleResponse(303, "text/plain; charset=utf-8", b"See Other", hdrs_out)
            return self._json_resp(401, {"error": "unauthorized_operator"})

        with self._lock:
            db, should_close = self._open_request_db()
            try:
                if m == "GET" and route == "/":
                    st = self._collect_status(db, ts)
                    html_body = self._render_dashboard_html(st, operator=operator).encode("utf-8")
                    return ConsoleResponse(200, "text/html; charset=utf-8", html_body, dict(SECURITY_HEADERS))

                if m == "POST" and route == "/logout":
                    if len(body_bytes) > MAX_CONSOLE_BODY_BYTES:
                        return self._json_resp(413, {"error": "payload_too_large"})
                    try:
                        form = parse_qs(body_bytes.decode("utf-8"), keep_blank_values=False)
                    except UnicodeDecodeError:
                        form = {}
                    form_csrf = str((form.get("csrf_token") or [""])[0])
                    if not self._check_csrf(norm_hdrs, form_csrf=form_csrf):
                        return self._json_resp(403, {"error": "csrf_token_invalid"})
                    self._revoke_session(self._extract_session_cookie(norm_hdrs))
                    hdrs_out = dict(SECURITY_HEADERS)
                    hdrs_out["Set-Cookie"] = (
                        f"{_SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                    )
                    hdrs_out["Location"] = "/login"
                    return ConsoleResponse(303, "text/plain; charset=utf-8", b"See Other", hdrs_out)

                if m == "POST" and route == "/ui/approvals/decide":
                    if len(body_bytes) > MAX_CONSOLE_BODY_BYTES:
                        return self._json_resp(413, {"error": "payload_too_large"})
                    try:
                        form = parse_qs(body_bytes.decode("utf-8"), keep_blank_values=False)
                    except UnicodeDecodeError:
                        return self._json_resp(400, {"error": "invalid_form"})
                    form_csrf = str((form.get("csrf_token") or [""])[0])
                    if not self._check_csrf(norm_hdrs, form_csrf=form_csrf):
                        return self._json_resp(403, {"error": "csrf_token_invalid"})
                    if not self._is_authorized_human(operator):
                        return self._json_resp(403, {"error": "approval_denied:not_an_approver"})
                    req_id = str((form.get("req_id") or [""])[0]).strip()
                    decision = str((form.get("decision") or [""])[0]).strip().upper()
                    alarms: list[str] = []
                    try:
                        verdict = approvals.decide(db, req_id, operator, decision, ts, self._approvers, alarms.append)
                    except (ValueError, PermissionError, LookupError) as exc:
                        return self._json_resp(400, {"error": str(exc)})
                    audit.log_tool_call(
                        db,
                        ts=ts,
                        tenant_id="console",
                        user_id=operator,
                        session_id="console-ui",
                        job_id=f"approval:{req_id}",
                        retrieved_doc_ids=(),
                        tool_name="approval_decision",
                        validated_args={"req_id": req_id, "decision": verdict},
                        policy_verdict="ALLOW",
                        policy_reason="human_console_approval",
                        policy_rev=1,
                    )
                    hdrs_out = dict(SECURITY_HEADERS)
                    hdrs_out["Location"] = "/"
                    return ConsoleResponse(303, "text/plain; charset=utf-8", b"See Other", hdrs_out)

                if m == "GET" and route == "/api/v1/status":
                    return self._json_resp(200, self._collect_status(db, ts))

                if m == "GET" and route == "/api/v1/compliance":
                    pack = integrations.build_compliance_evidence_pack(db, now=ts)
                    return self._json_resp(200, pack)

                if m == "GET" and route == "/api/v1/patrol/status":
                    return self._json_resp(200, self._collect_patrol_status(db, ts))

                if m == "GET" and route == "/api/v1/risk/summary":
                    target_param = query_params.get("target", ["host-default"])[0]
                    seed_param: int | None = None
                    if "seed" in query_params and query_params["seed"]:
                        try:
                            seed_param = int(query_params["seed"][0])
                        except ValueError:
                            return self._json_resp(400, {"error": "invalid_seed"})
                    return self._json_resp(200, self._collect_risk_summary(db, target_id=target_param, seed=seed_param))

                if m == "GET" and route == "/api/v1/forensics/dossiers":
                    return self._json_resp(200, self._collect_forensics_dossiers())

                if m == "POST":
                    if not self._check_csrf(norm_hdrs):
                        return self._json_resp(403, {"error": "csrf_token_invalid"})
                    if len(body_bytes) > MAX_CONSOLE_BODY_BYTES:
                        return self._json_resp(413, {"error": "payload_too_large"})
                    try:
                        payload = json.loads(body_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        return self._json_resp(400, {"error": "invalid_json"})
                    if not isinstance(payload, dict):
                        return self._json_resp(400, {"error": "json_object_required"})

                    if route == "/api/v1/approvals/decide":
                        if not self._is_authorized_human(operator):
                            return self._json_resp(403, {"error": "approval_denied:not_an_approver"})
                        req_id = str(payload.get("req_id", "")).strip()
                        decision = str(payload.get("decision", "")).strip().upper()
                        alarms: list[str] = []
                        try:
                            verdict = approvals.decide(db, req_id, operator, decision, ts, self._approvers, alarms.append)
                        except (PermissionError, ValueError, LookupError) as exc:
                            return self._json_resp(403, {"error": f"approval_denied:{exc}"})
                        return self._json_resp(200, {"req_id": req_id, "decision": verdict, "operator": operator})

                    if route == "/api/v1/intel/promote":
                        cid = str(payload.get("candidate_id", "")).strip()
                        allow_flagged = bool(payload.get("allow_flagged_injection", False))
                        ok, reason = threat_intel.promote_osint_candidate(
                            db,
                            cid,
                            approver=operator,
                            approvers=self._approvers,
                            now=ts,
                            allow_flagged_injection=allow_flagged,
                        )
                        return self._json_resp(200 if ok else 403, {"ok": ok, "reason": reason, "candidate_id": cid})

                    if route == "/api/v1/deception/allow":
                        if not self._is_authorized_human(operator):
                            return self._json_resp(403, {"error": "operator_not_authorized"})
                        subj_kind = str(payload.get("subject_kind", "")).strip().lower()
                        val = str(payload.get("value", "")).strip()
                        reason = str(payload.get("reason", "")).strip()
                        if subj_kind not in _VALID_ALLOW_SUBJECT_KINDS or not val:
                            return self._json_resp(400, {"error": "invalid_deception_allow_params"})
                        if subj_kind == "exe_path" and surface.is_private_path(val):
                            return self._json_resp(403, {"error": "private_path_forbidden"})
                        mgr = deception.HoneyfileManager(db)
                        mgr.allow(subject_kind=subj_kind, value=val, reason=reason, now=ts)
                        audit.log_tool_call(
                            db,
                            ts=ts,
                            tenant_id="console",
                            user_id=operator,
                            session_id=f"console:{operator}",
                            job_id="console:deception_allow",
                            retrieved_doc_ids=(),
                            tool_name="deception_allow",
                            validated_args={"subject_kind": subj_kind, "value": val[:128]},
                            policy_verdict="ALLOW",
                            policy_reason="operator_deception_allowlist",
                            policy_rev=1,
                        )
                        return self._json_resp(
                            200,
                            {"ok": True, "subject_kind": subj_kind, "value": val, "operator": operator},
                        )

                    if route == "/api/v1/intel-hub/approve":
                        bid = str(payload.get("bundle_id", "")).strip()
                        if not bid:
                            return self._json_resp(400, {"error": "bundle_id_required"})
                        try:
                            bundle = intel_hub.approve_bundle(
                                db,
                                bid,
                                approver=operator,
                                approvers=self._approvers,
                                now=ts,
                            )
                        except PermissionError as exc:
                            return self._json_resp(403, {"error": f"approval_denied:{exc}"})
                        except LookupError as exc:
                            return self._json_resp(404, {"error": str(exc)})
                        except ValueError as exc:
                            return self._json_resp(400, {"error": str(exc)})
                        return self._json_resp(
                            200,
                            {
                                "bundle_id": bundle.bundle_id,
                                "status": bundle.status,
                                "approver_1": bundle.approver_1,
                                "approver_2": bundle.approver_2,
                                "content_sha256": bundle.content_sha256,
                                "operator": operator,
                            },
                        )

                    if route == "/api/v1/containment/rollback":
                        if not self._is_authorized_human(operator):
                            return self._json_resp(403, {"error": "operator_not_authorized"})
                        lease_id = str(payload.get("lease_id", "")).strip()
                        reason = str(payload.get("reason", "console_operator_rollback")).strip() or "console_operator_rollback"
                        if not lease_id:
                            return self._json_resp(400, {"error": "lease_id_required"})
                        try:
                            rb = containment.rollback_containment(
                                db,
                                lease_id,
                                reason=reason,
                                os_backend=self._os_backend,
                                command_runner=self._containment_command_runner,
                                cancel_abuse_hook=lambda conn, lid, t: forensics.cancel_staged_abuse_reports(
                                    conn, lease_id=lid, reason=reason, now=t
                                ),
                                now=ts,
                            )
                        except LookupError as exc:
                            return self._json_resp(404, {"error": str(exc)})
                        except ValueError as exc:
                            return self._json_resp(400, {"error": str(exc)})
                        audit.log_tool_call(
                            db,
                            ts=ts,
                            tenant_id="console",
                            user_id=operator,
                            session_id=f"console:{operator}",
                            job_id=f"console:rollback:{lease_id}",
                            retrieved_doc_ids=(),
                            tool_name="containment_rollback",
                            validated_args={"lease_id": lease_id, "reason": reason[:128]},
                            policy_verdict="ALLOW",
                            policy_reason="operator_containment_rollback",
                            policy_rev=1,
                        )
                        return self._json_resp(
                            200,
                            {
                                "lease_id": rb.lease_id,
                                "rolled_back": rb.rolled_back,
                                "status": rb.status,
                                "reason": rb.reason,
                                "cancelled_abuse_reports": list(rb.cancelled_abuse_reports),
                                "errors": list(rb.errors),
                                "operator": operator,
                            },
                        )

                return self._json_resp(404, {"error": "not_found"})
            finally:
                if should_close:
                    db.close()


def create_console_http_server(
    console: CommandConsole,
    *,
    host: str = "127.0.0.1",
    port: int = 8788,
) -> HTTPServer:
    """Create a thread-safe local-first HTTP server for the Karak Web Command Console.

    Uses `ThreadingHTTPServer` with per-request SQLite connections when backed by a DB file.
    When `console` was constructed with an `:memory:` DB, mirrors it via SQLite `backup()` into
    a private temp SQLite file so worker threads never hit cross-thread `sqlite3.ProgrammingError`.
    """
    temp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    temp_db_file: Path | None = None
    orig_owner_tid = console._db_owner_tid
    if console._db_path is None:
        temp_dir_obj = tempfile.TemporaryDirectory(prefix="karak_console_http_")
        temp_db_file = Path(temp_dir_obj.name) / "console.sqlite"
        dest_conn = ledger.open_db(temp_db_file)
        try:
            console._db.backup(dest_conn)
        finally:
            dest_conn.close()
        console._db_path = temp_db_file
        console._db_owner_tid = -1

    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_CONSOLE_BODY_BYTES:
                self.send_response(413)
                self.end_headers()
                return
            body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            resp = console.handle_request(method=method, path=self.path, headers=hdrs, body_bytes=body)
            self.send_response(resp.status_code)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            for hk, hv in resp.headers.items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(resp.body)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    addr_family = socket.AF_INET6 if ":" in host else socket.AF_INET

    class _ConsoleHTTPServer(ThreadingHTTPServer):
        address_family = addr_family

        def server_close(self) -> None:
            super().server_close()
            if temp_dir_obj is not None:
                try:
                    if temp_db_file is not None and threading.get_ident() == orig_owner_tid:
                        src_conn = ledger.open_db(temp_db_file)
                        try:
                            src_conn.backup(console._db)
                        finally:
                            src_conn.close()
                except sqlite3.Error:
                    pass
                finally:
                    console._db_path = None
                    console._db_owner_tid = orig_owner_tid
                    temp_dir_obj.cleanup()

    return _ConsoleHTTPServer((host, int(port)), _Handler)
