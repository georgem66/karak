"""Phase V5-3 — Pure-Python Certificate Transparency (`crt.sh`) External Attack Surface Management (EASM).

Queries `crt.sh` JSON strictly via `SafeHttpClient` pinned to `crt.sh` (`<= 4 MiB`, `<= 10s`),
diffs discovered SANs, wildcards, expired certificates, and shadow subdomains against
registered `guard_targets`, persists records into SQLite `easm_assets`, and degrades
honestly to `CheckState.UNKNOWN` when offline or unreachable.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from karak import evidence, ledger, network_guard, rag_guard

EASM_MAX_BYTES = 4 * 1024 * 1024
EASM_TIMEOUT_SECONDS = 10.0
EASM_MAX_ENTRIES = 10_000

EASM_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS easm_assets (
        asset_key TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        subdomain TEXT NOT NULL,
        cert_sha256 TEXT NOT NULL,
        san_list_json TEXT NOT NULL,
        not_after TEXT NOT NULL,
        is_wildcard INTEGER NOT NULL CHECK(is_wildcard IN (0, 1)),
        drift_state TEXT NOT NULL,
        check_state TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS idx_easm_assets_domain
        ON easm_assets(domain, subdomain)""",
)

_DOMAIN_VALID_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


@dataclass(frozen=True)
class EasmAsset:
    domain: str
    subdomain: str
    cert_sha256: str
    san_list: tuple[str, ...]
    not_after: str
    is_wildcard: bool
    drift_state: str  # KNOWN | EASM_SHADOW_SUBDOMAIN | EASM_CERT_DRIFT | EXPIRED_CERT | UNKNOWN_OFFLINE
    check_state: evidence.CheckState


@dataclass(frozen=True)
class EasmScanReport:
    domain: str
    assets: tuple[EasmAsset, ...]
    shadow_subdomains: tuple[str, ...]
    cert_drifts: tuple[str, ...]
    expired_certs: tuple[str, ...]
    wildcards: tuple[str, ...]
    findings: tuple[str, ...]
    check_state: evidence.CheckState
    evidence_id: str
    scanned_at: int
    error: str = ""


def ensure_easm_tables(db: ledger.DB) -> None:
    for stmt in EASM_SCHEMA:
        db.execute(stmt)


def _normalize_domain(raw_domain: str) -> str:
    dom = str(raw_domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_VALID_RE.fullmatch(dom):
        raise ValueError(f"invalid_easm_domain:{raw_domain!r}")
    return dom


def _parse_iso_timestamp(raw_ts: str) -> int | None:
    txt = str(raw_ts or "").strip()
    if not txt:
        return None
    norm = txt.replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.UTC)
    return int(dt.timestamp())


def _registered_guard_hosts(db: ledger.DB, extra_known_hosts: Iterable[str]) -> set[str]:
    hosts: set[str] = set()
    for h in extra_known_hosts:
        clean = str(h or "").strip().lower().rstrip(".")
        if clean:
            hosts.add(clean)
    has_tbl = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='guard_targets'"
    ).fetchone()
    if has_tbl is not None:
        rows = db.execute(
            "SELECT service_url FROM guard_targets WHERE service_url IS NOT NULL"
        ).fetchall()
        for row in rows:
            url = str(row[0] or "").strip()
            if not url:
                continue
            host = (urlparse(url).hostname or "").lower().rstrip(".")
            if host:
                hosts.add(host)
    return hosts


def _extract_cert_fingerprint(entry: dict[str, Any], sans: tuple[str, ...], not_after: str) -> str:
    for key in ("cert_sha256", "sha256", "fingerprint_sha256"):
        val = str(entry.get(key, "")).strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", val):
            return val
    seed = json.dumps(
        {
            "id": entry.get("id", ""),
            "serial": entry.get("serial_number", ""),
            "cn": str(entry.get("common_name", "")).lower(),
            "sans": list(sans),
            "not_after": not_after,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(seed).hexdigest()


def _in_domain_scope(host: str, domain: str) -> bool:
    clean = host.lstrip("*.").lower().rstrip(".")
    return clean == domain or clean.endswith("." + domain)


def scan_ct_logs(
    db: ledger.DB,
    domain: str,
    *,
    now: int,
    known_hosts: Iterable[str] = (),
    transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = EASM_TIMEOUT_SECONDS,
) -> EasmScanReport:
    """Query `crt.sh` CT logs via `SafeHttpClient` pinned to `crt.sh` (`<= 4 MiB`, `<= 10s`),
    diff against `guard_targets` + prior `easm_assets`, and degrade offline to `CheckState.UNKNOWN`.
    """
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")
    norm_domain = _normalize_domain(domain)
    bounded_timeout = min(max(0.5, float(timeout_seconds)), EASM_TIMEOUT_SECONDS)

    url = f"https://crt.sh/?q={quote('%.' + norm_domain, safe='')}&output=json"
    error_detail = ""
    raw_entries: list[dict[str, Any]] | None = None

    try:
        with network_guard.SafeHttpClient(
            pinned_hosts=frozenset({"crt.sh"}),
            max_bytes=EASM_MAX_BYTES,
            max_decompression_ratio=20.0,
            max_redirects=0,
            timeout_seconds=bounded_timeout,
            transport=transport,
        ) as client:
            resp = client.get(url)
        if resp.status_code != 200:
            error_detail = f"crt_sh_http_{resp.status_code}"
        else:
            parsed = json.loads(resp.content.decode("utf-8"))
            if isinstance(parsed, list):
                raw_entries = [item for item in parsed[:EASM_MAX_ENTRIES] if isinstance(item, dict)]
            else:
                error_detail = "crt_sh_invalid_payload"
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
        UnicodeDecodeError,
        ValueError,
    ) as exc:
        error_detail = f"crt_sh_offline:{type(exc).__name__}"

    # Offline / unreachable degradation: NEVER emit false NOT_OBSERVED!
    if raw_entries is None:
        unknown_asset = EasmAsset(
            domain=norm_domain,
            subdomain=norm_domain,
            cert_sha256="",
            san_list=(),
            not_after="",
            is_wildcard=False,
            drift_state="UNKNOWN_OFFLINE",
            check_state=evidence.CheckState.UNKNOWN,
        )
        ev = evidence.make_evidence(
            subject_sha256=hashlib.sha256(norm_domain.encode("utf-8")).hexdigest(),
            tool="easm",
            operation="scan_ct_logs",
            parameters={"domain": norm_domain},
            normalized_result={"check_state": evidence.CheckState.UNKNOWN.value, "error": error_detail},
            confidence=evidence.Confidence.DERIVED,
            authority=evidence.Authority.EXTERNAL_SERVICE,
            coverage="unknown",
            limitations=(error_detail or "crt_sh_unavailable",),
        )
        return EasmScanReport(
            domain=norm_domain,
            assets=(unknown_asset,),
            shadow_subdomains=(),
            cert_drifts=(),
            expired_certs=(),
            wildcards=(),
            findings=(),
            check_state=evidence.CheckState.UNKNOWN,
            evidence_id=ev.evidence_id,
            scanned_at=now,
            error=error_detail,
        )

    known_set = _registered_guard_hosts(db, known_hosts)

    # Collapse CT entries by subdomain keeping the latest certificate (by not_after timestamp).
    by_sub: dict[str, tuple[int, str, set[str], str, bool]] = {}
    for entry in raw_entries:
        name_value = str(entry.get("name_value", "") or "")
        cn = str(entry.get("common_name", "") or "").strip().lower()
        raw_names = [ln.strip().lower().rstrip(".") for ln in name_value.splitlines() if ln.strip()]
        if cn and cn not in raw_names:
            raw_names.append(cn)
        in_scope = sorted({n for n in raw_names if _in_domain_scope(n, norm_domain)})
        if not in_scope:
            continue
        not_after = str(entry.get("not_after", "") or "").strip()[:64]
        not_after_ts = _parse_iso_timestamp(not_after) or 0
        cert_sha = _extract_cert_fingerprint(entry, tuple(in_scope), not_after)
        for sub in in_scope:
            is_wc = sub.startswith("*.")
            prev = by_sub.get(sub)
            if prev is None:
                by_sub[sub] = (not_after_ts, cert_sha, set(in_scope), not_after, is_wc)
            else:
                prev_ts, prev_sha, prev_sans, prev_na, prev_wc = prev
                merged_sans = prev_sans | set(in_scope)
                if not_after_ts >= prev_ts:
                    by_sub[sub] = (not_after_ts, cert_sha, merged_sans, not_after, prev_wc or is_wc)
                else:
                    by_sub[sub] = (prev_ts, prev_sha, merged_sans, prev_na, prev_wc or is_wc)

    assets: list[EasmAsset] = []
    shadow_subdomains: list[str] = []
    cert_drifts: list[str] = []
    expired_certs: list[str] = []
    wildcards: list[str] = []
    findings: list[str] = []

    with db:
        db.execute("BEGIN IMMEDIATE")
        ensure_easm_tables(db)
        prev_rows = db.execute(
            "SELECT subdomain, cert_sha256 FROM easm_assets WHERE domain = ?",
            (norm_domain,),
        ).fetchall()
        prev_certs = {str(r["subdomain"]): str(r["cert_sha256"]) for r in prev_rows}

        for sub in sorted(by_sub):
            not_after_ts, cert_sha, san_set, not_after, is_wc = by_sub[sub]
            bare_sub = sub.lstrip("*.")
            is_known = sub in known_set or bare_sub in known_set
            is_expired = not_after_ts > 0 and not_after_ts < now
            prev_sha = prev_certs.get(sub)
            has_cert_drift = prev_sha is not None and prev_sha != "" and prev_sha != cert_sha

            if is_wc:
                wildcards.append(sub)

            if has_cert_drift:
                drift_state = "EASM_CERT_DRIFT"
                cstate = evidence.CheckState.EXPOSED
                cert_drifts.append(sub)
                findings.append(f"EASM_CERT_DRIFT:{sub}")
            elif not is_known:
                drift_state = "EASM_SHADOW_SUBDOMAIN"
                cstate = evidence.CheckState.EXPOSED
                shadow_subdomains.append(sub)
                findings.append(f"EASM_SHADOW_SUBDOMAIN:{sub}")
            elif is_expired:
                drift_state = "EXPIRED_CERT"
                cstate = evidence.CheckState.EXPOSED
                expired_certs.append(sub)
                findings.append(f"EASM_EXPIRED_CERT:{sub}")
            else:
                drift_state = "KNOWN"
                cstate = evidence.CheckState.NOT_OBSERVED

            if is_expired and sub not in expired_certs:
                expired_certs.append(sub)
                findings.append(f"EASM_EXPIRED_CERT:{sub}")

            asset = EasmAsset(
                domain=norm_domain,
                subdomain=sub,
                cert_sha256=cert_sha,
                san_list=tuple(sorted(san_set)),
                not_after=not_after,
                is_wildcard=is_wc,
                drift_state=drift_state,
                check_state=cstate,
            )
            assets.append(asset)
            akey = f"{norm_domain}::{sub}"
            db.execute(
                """
                INSERT INTO easm_assets(
                    asset_key, domain, subdomain, cert_sha256, san_list_json,
                    not_after, is_wildcard, drift_state, check_state, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_key) DO UPDATE SET
                    cert_sha256 = excluded.cert_sha256,
                    san_list_json = excluded.san_list_json,
                    not_after = excluded.not_after,
                    is_wildcard = excluded.is_wildcard,
                    drift_state = excluded.drift_state,
                    check_state = excluded.check_state,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    akey,
                    norm_domain,
                    sub,
                    cert_sha,
                    json.dumps(list(asset.san_list), separators=(",", ":")),
                    not_after,
                    1 if is_wc else 0,
                    drift_state,
                    cstate.value,
                    now,
                    now,
                ),
            )

    overall_state = (
        evidence.CheckState.EXPOSED if findings else evidence.CheckState.NOT_OBSERVED
    )
    ev = evidence.make_evidence(
        subject_sha256=hashlib.sha256(
            f"{norm_domain}:{','.join(sorted(findings))}".encode("utf-8")
        ).hexdigest(),
        tool="easm",
        operation="scan_ct_logs",
        parameters={"domain": norm_domain},
        normalized_result={
            "assets_count": len(assets),
            "shadow_count": len(shadow_subdomains),
            "drift_count": len(cert_drifts),
            "expired_count": len(expired_certs),
            "check_state": overall_state.value,
        },
        confidence=evidence.Confidence.OBSERVED,
        authority=evidence.Authority.EXTERNAL_SERVICE,
    )
    return EasmScanReport(
        domain=norm_domain,
        assets=tuple(assets),
        shadow_subdomains=tuple(sorted(set(shadow_subdomains))),
        cert_drifts=tuple(sorted(set(cert_drifts))),
        expired_certs=tuple(sorted(set(expired_certs))),
        wildcards=tuple(sorted(set(wildcards))),
        findings=tuple(dict.fromkeys(rag_guard.sanitize_for_model_context(f) for f in findings)),
        check_state=overall_state,
        evidence_id=ev.evidence_id,
        scanned_at=now,
    )


def list_easm_assets(db: ledger.DB, *, domain: str | None = None) -> tuple[EasmAsset, ...]:
    ensure_easm_tables(db)
    if domain is not None:
        rows = db.execute(
            "SELECT domain, subdomain, cert_sha256, san_list_json, not_after, is_wildcard, drift_state, check_state "
            "FROM easm_assets WHERE domain = ? ORDER BY subdomain ASC",
            (domain.strip().lower().rstrip("."),),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT domain, subdomain, cert_sha256, san_list_json, not_after, is_wildcard, drift_state, check_state "
            "FROM easm_assets ORDER BY domain ASC, subdomain ASC"
        ).fetchall()
    out: list[EasmAsset] = []
    for r in rows:
        try:
            cs = evidence.CheckState(str(r["check_state"]))
        except ValueError:
            cs = evidence.CheckState.UNKNOWN
        out.append(
            EasmAsset(
                domain=str(r["domain"]),
                subdomain=str(r["subdomain"]),
                cert_sha256=str(r["cert_sha256"]),
                san_list=tuple(json.loads(str(r["san_list_json"]))),
                not_after=str(r["not_after"]),
                is_wildcard=bool(int(r["is_wildcard"])),
                drift_state=str(r["drift_state"]),
                check_state=cs,
            )
        )
    return tuple(out)
