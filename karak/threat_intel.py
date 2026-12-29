"""Phase 6 — Zero-Trust Live Threat Intelligence Plane & CTEM Prioritization.

Strict two-tier separation prevents adversarial poisoning / prompt injection from web or X/Twitter:
  - Tier 1 (Authoritative Signed Feeds — Auto-Enforceable):
      * CISA KEV (Known Exploited Vulnerabilities)
      * OSV.dev / GitHub Security Advisories + EPSS exploit probability
      * abuse.ch ThreatFox / Feodo / URLhaus IOCs -> compiled into SHA-256-signed
        aof_guard.LocalBlocklist (filtering RFC 1918 / loopback / IMDS / CGNAT / multicast!)
      * MITRE ATT&CK / ATLAS technique mapping + CTEM prioritization
  - Tier 2 (Quarantined OSINT / X / Security-Blog Early-Warning Radar — Advisory-Only):
      * Every external post passes through ai_guard.sanitize_untrusted_text() & secret redaction.
      * Extracts ONLY strict regex indicators into a quarantined SQLite staging queue.
      * NEVER auto-blocks IPs, NEVER edits firewalls, NEVER feeds privileged LLMs; requires
        either Tier 1 corroboration or distinct human operator promotion.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any

from karak import ai_guard, aof_guard, audit, evidence, intel_hub, ledger, network_guard, rag_guard
from karak.site import approvals

_CVE_RE = re.compile(r"\bCVE-(?:1999|20[0-9]{2})-[0-9]{4,7}\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BLOCKED_APPROVER_PREFIXES = frozenset({"model", "assistant", "agent", "leader", "llm", "bot"})

MIN_SHRINKAGE_RATIO = 0.40

GENERIC_ARTIFACT_DENYLIST: frozenset[str] = frozenset({
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "index.js",
    "index.ts",
    "index.html",
    "main.js",
    "main.ts",
    "main.py",
    "app.js",
    "app.py",
    "__init__.py",
    "setup.py",
    "pyproject.toml",
    "requirements.txt",
    "readme.md",
    "license",
    "config.json",
    "settings.json",
    "manifest.json",
    "info.plist",
    "desktop.ini",
    ".ds_store",
    "thumbs.db",
    "dockerfile",
    "makefile",
    "cargo.toml",
    "go.mod",
    "robots.txt",
    "favicon.ico",
    ".env",
})

MITRE_ATLAS_MAP: dict[str, tuple[str, ...]] = {
    "prompt_injection": ("AML.T0051", "OWASP-ASI01"),
    "mcp_rug_pull": ("AML.T0053", "OWASP-ASI02", "OWASP-ASI04"),
    "mcpoison": ("AML.T0010", "OWASP-ASI04"),
    "rules_file_backdoor": ("AML.T0051.001", "OWASP-ASI04"),
    "llmjacking": ("AML.T0040", "T1078"),
    "aof_kill_chain": ("T1595", "T1190", "AML.T0043"),
    "ebpf_shell_spawn": ("T1059", "OWASP-ASI05"),
    "a2a_confused_deputy": ("T1550", "OWASP-ASI03", "OWASP-ASI07"),
}


def _ensure_intel_tables(db: ledger.DB) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_feed_status (
            feed_name TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            item_count INTEGER NOT NULL,
            synced_at INTEGER NOT NULL,
            last_error TEXT NOT NULL DEFAULT ''
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_kev_entries (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            date_added TEXT NOT NULL,
            ransomware TEXT NOT NULL DEFAULT 'Unknown',
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_osv_advisories (
            advisory_id TEXT PRIMARY KEY,
            cve_id TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            package_name TEXT NOT NULL,
            fixed_version TEXT NOT NULL DEFAULT '',
            epss_score REAL NOT NULL DEFAULT 0.1,
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_intel_osv_pkg
        ON intel_osv_advisories(ecosystem, package_name)
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_osint_candidates (
            candidate_id TEXT PRIMARY KEY,
            source_kind TEXT NOT NULL,
            source_url TEXT NOT NULL,
            author TEXT NOT NULL,
            clean_excerpt TEXT NOT NULL,
            extracted_cves_json TEXT NOT NULL,
            extracted_ips_json TEXT NOT NULL,
            injection_detected INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'QUARANTINED',
            ingested_at INTEGER NOT NULL,
            promoted_by TEXT NOT NULL DEFAULT '',
            promoted_at INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_malware_hashes (
            sha256 TEXT PRIMARY KEY,
            family TEXT NOT NULL DEFAULT 'unknown',
            source_feed TEXT NOT NULL,
            file_type TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL DEFAULT '',
            sync_generation INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_intel_malware_feed_gen
        ON intel_malware_hashes(source_feed, sync_generation)
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_c2_indicators (
            indicator_key TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            family TEXT NOT NULL DEFAULT 'unknown',
            confidence REAL NOT NULL DEFAULT 0.9,
            source_feed TEXT NOT NULL,
            sync_generation INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_intel_c2_kind_val
        ON intel_c2_indicators(kind, value)
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_intel_c2_feed_gen
        ON intel_c2_indicators(source_feed, sync_generation)
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_osint_iocs (
            ioc_id TEXT PRIMARY KEY,
            candidate_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            trust_score REAL NOT NULL DEFAULT 0.0,
            status TEXT NOT NULL DEFAULT 'QUARANTINED',
            corroborated_count INTEGER NOT NULL DEFAULT 1,
            sources_json TEXT NOT NULL DEFAULT '[]',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_intel_osint_iocs_kv
        ON intel_osint_iocs(kind, value)
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_audit_runs (
            run_id TEXT PRIMARY KEY,
            artifact_name TEXT NOT NULL,
            trigger_candidate_id TEXT NOT NULL,
            check_state TEXT NOT NULL,
            matched_count INTEGER NOT NULL DEFAULT 0,
            max_risk_score INTEGER NOT NULL DEFAULT 0,
            evidence_id TEXT NOT NULL,
            ran_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS intel_collector_cursors (
            collector_name TEXT PRIMARY KEY,
            cursor_token TEXT NOT NULL DEFAULT '',
            etag TEXT NOT NULL DEFAULT '',
            last_modified TEXT NOT NULL DEFAULT '',
            sync_generation INTEGER NOT NULL DEFAULT 0,
            last_item_count INTEGER NOT NULL DEFAULT 0,
            last_sync_at INTEGER NOT NULL DEFAULT 0,
            last_status TEXT NOT NULL DEFAULT 'IDLE',
            last_error TEXT NOT NULL DEFAULT ''
        )
        """
    )


_TRANSITION_PREFIXES: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("2001::/32"),
)


def _is_strictly_global_ip(raw_ip: str) -> str | None:
    clean = str(raw_ip or "").strip().split("%", 1)[0]
    if not clean:
        return None
    try:
        parsed_raw = ipaddress.ip_address(clean)
    except ValueError:
        parsed_raw = network_guard._parse_ip_safe(clean)
        if parsed_raw is None:
            return None
    ip = intel_hub._unwrap_ip_deep(parsed_raw)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return None
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.IPv4Network("100.64.0.0/10"):
        return None
    return ip.compressed


def _is_strictly_global_cidr(raw_cidr: str) -> str | None:
    try:
        net = ipaddress.ip_network(raw_cidr.strip(), strict=False)
    except ValueError:
        return None
    if isinstance(net, ipaddress.IPv6Network):
        for pfx in _TRANSITION_PREFIXES:
            if net.overlaps(pfx):
                return None
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
        or not net.is_global
    ):
        return None
    if isinstance(net, ipaddress.IPv4Network) and net.overlaps(ipaddress.IPv4Network("100.64.0.0/10")):
        return None
    return str(net)


# ---------------------------------------------------------------------------
# Tier 1: Authoritative Signed Feeds (CISA KEV, OSV.dev, abuse.ch)
# ---------------------------------------------------------------------------

def ingest_cisa_kev_catalog(
    db: ledger.DB,
    raw_bytes: bytes,
    *,
    now: int,
    expected_sha256: str | None = None,
) -> tuple[bool, int, str]:
    """Ingest CISA KEV JSON catalog with optional SHA-256 verification (retains prior state on tamper)."""
    digest = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256.strip().lower():
        return False, 0, "kev_sha256_mismatch"
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, 0, "kev_invalid_json"
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        return False, 0, "kev_missing_vulnerabilities"

    _ensure_intel_tables(db)
    count = 0
    with db:
        db.execute("BEGIN IMMEDIATE")
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cveID", "")).strip().upper()
            if not _CVE_RE.fullmatch(cve):
                continue
            db.execute(
                """
                INSERT INTO intel_kev_entries(cve_id, vendor, product, date_added, ransomware, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    vendor = excluded.vendor,
                    product = excluded.product,
                    date_added = excluded.date_added,
                    ransomware = excluded.ransomware,
                    updated_at = excluded.updated_at
                """,
                (
                    cve,
                    str(item.get("vendorProject", ""))[:128],
                    str(item.get("product", ""))[:128],
                    str(item.get("dateAdded", ""))[:32],
                    str(item.get("knownRansomwareCampaignUse", "Unknown"))[:32],
                    int(now),
                ),
            )
            count += 1
        db.execute(
            """
            INSERT INTO intel_feed_status(feed_name, sha256, item_count, synced_at, last_error)
            VALUES ('cisa_kev', ?, ?, ?, '')
            ON CONFLICT(feed_name) DO UPDATE SET
                sha256 = excluded.sha256,
                item_count = excluded.item_count,
                synced_at = excluded.synced_at,
                last_error = ''
            """,
            (digest, count, int(now)),
        )
    return True, count, "ok"


def ingest_osv_advisories(
    db: ledger.DB,
    advisories: list[dict[str, Any]],
    *,
    now: int,
) -> int:
    """Ingest OSV.dev / GHSA package advisories with optional EPSS scores."""
    _ensure_intel_tables(db)
    count = 0
    digest = hashlib.sha256(json.dumps(advisories, sort_keys=True).encode("utf-8")).hexdigest()
    with db:
        db.execute("BEGIN IMMEDIATE")
        for adv in advisories:
            if not isinstance(adv, dict):
                continue
            adv_id = str(adv.get("id", "")).strip()
            eco = str(adv.get("ecosystem", "")).strip().lower()
            pkg = str(adv.get("package_name", "")).strip().lower()
            if not adv_id or not eco or not pkg:
                continue
            cve = str(adv.get("cve_id", "")).strip().upper()
            fixed = str(adv.get("fixed_version", "")).strip()[:64]
            try:
                epss = max(0.0, min(1.0, float(adv.get("epss_score", 0.1))))
            except (TypeError, ValueError):
                epss = 0.1
            db.execute(
                """
                INSERT INTO intel_osv_advisories(advisory_id, cve_id, ecosystem, package_name, fixed_version, epss_score, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(advisory_id) DO UPDATE SET
                    cve_id = excluded.cve_id,
                    ecosystem = excluded.ecosystem,
                    package_name = excluded.package_name,
                    fixed_version = excluded.fixed_version,
                    epss_score = excluded.epss_score,
                    updated_at = excluded.updated_at
                """,
                (adv_id[:64], cve[:32], eco[:32], pkg[:128], fixed, epss, int(now)),
            )
            count += 1
        db.execute(
            """
            INSERT INTO intel_feed_status(feed_name, sha256, item_count, synced_at, last_error)
            VALUES ('osv_dev', ?, ?, ?, '')
            ON CONFLICT(feed_name) DO UPDATE SET
                sha256 = excluded.sha256,
                item_count = excluded.item_count,
                synced_at = excluded.synced_at,
                last_error = ''
            """,
            (digest, count, int(now)),
        )
    return count


def compile_abusech_blocklist(
    db: ledger.DB,
    ioc_records: list[dict[str, Any]],
    *,
    source_name: str = "abusech_threatfox",
    now: int,
) -> aof_guard.LocalBlocklist:
    """Validate Tier-1 IOCs (dropping private/IMDS/CGNAT/loopback) into a signed AOF LocalBlocklist."""
    rules: list[aof_guard.AofIndicatorRule] = []
    seen: set[tuple[str, str]] = set()
    for rec in ioc_records:
        if not isinstance(rec, dict):
            continue
        kind = str(rec.get("kind", "")).strip().lower()
        pat = str(rec.get("pattern", "")).strip()
        note = str(rec.get("note", source_name))[:128]
        if kind == "ip":
            norm_ip = _is_strictly_global_ip(pat)
            if norm_ip and ("ip", norm_ip) not in seen:
                ok_safe, _ = intel_hub.validate_indicators_against_safelist((pat, norm_ip), ())
                if not ok_safe:
                    continue
                seen.add(("ip", norm_ip))
                rules.append(aof_guard.AofIndicatorRule(kind="ip", pattern=norm_ip, note=note))
        elif kind == "cidr":
            norm_cidr = _is_strictly_global_cidr(pat)
            if norm_cidr and ("cidr", norm_cidr) not in seen:
                ok_safe, _ = intel_hub.validate_indicators_against_safelist((pat, norm_cidr), ())
                if not ok_safe:
                    continue
                seen.add(("cidr", norm_cidr))
                rules.append(aof_guard.AofIndicatorRule(kind="cidr", pattern=norm_cidr, note=note))
        elif kind in {"asn", "ja3", "ja4", "ua_substring", "path_prefix"}:
            try:
                rule = aof_guard.AofIndicatorRule(kind=kind, pattern=pat, note=note)
            except ValueError:
                continue
            if (kind, pat) not in seen:
                seen.add((kind, pat))
                rules.append(rule)

    rules.sort(key=lambda r: (r.kind, r.pattern))
    canonical = json.dumps(
        [{"kind": r.kind, "pattern": r.pattern, "note": r.note} for r in rules],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()

    _ensure_intel_tables(db)
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT INTO intel_feed_status(feed_name, sha256, item_count, synced_at, last_error)
            VALUES (?, ?, ?, ?, '')
            ON CONFLICT(feed_name) DO UPDATE SET
                sha256 = excluded.sha256,
                item_count = excluded.item_count,
                synced_at = excluded.synced_at,
                last_error = ''
            """,
            (source_name[:64], digest, len(rules), int(now)),
        )
    return aof_guard.LocalBlocklist(version=1, sha256=digest, rules=tuple(rules), source=source_name)


@dataclass(frozen=True)
class PackageRiskReport:
    ecosystem: str
    package_name: str
    advisories: tuple[str, ...]
    cves: tuple[str, ...]
    in_cisa_kev: bool
    max_epss: float
    ctem_score: float
    ctem_tier: str


def enrich_package_risk(
    db: ledger.DB,
    *,
    ecosystem: str,
    package_name: str,
    asset_criticality: float = 5.0,
    reachability: evidence.Reachability = evidence.Reachability.DECLARED,
) -> PackageRiskReport:
    """Join OSV + CISA KEV + EPSS to produce a deterministic CTEM prioritization score."""
    _ensure_intel_tables(db)
    rows = db.execute(
        """
        SELECT advisory_id, cve_id, epss_score
        FROM intel_osv_advisories
        WHERE ecosystem = ? AND package_name = ?
        """,
        (ecosystem.strip().lower(), package_name.strip().lower()),
    ).fetchall()
    if not rows:
        return PackageRiskReport(
            ecosystem=ecosystem,
            package_name=package_name,
            advisories=(),
            cves=(),
            in_cisa_kev=False,
            max_epss=0.0,
            ctem_score=0.0,
            ctem_tier="P3_NORMAL",
        )
    adv_ids = tuple(sorted({str(r["advisory_id"]) for r in rows}))
    cves = tuple(sorted({str(r["cve_id"]) for r in rows if r["cve_id"]}))
    max_epss = max(float(r["epss_score"]) for r in rows)

    in_kev = False
    for cve in cves:
        if db.execute("SELECT 1 FROM intel_kev_entries WHERE cve_id = ?", (cve,)).fetchone() is not None:
            in_kev = True
            break

    score, tier = evidence.compute_ctem_priority(
        asset_criticality,
        in_cisa_kev=in_kev,
        epss_score=max_epss,
        reachability=reachability,
    )
    return PackageRiskReport(
        ecosystem=ecosystem,
        package_name=package_name,
        advisories=adv_ids,
        cves=cves,
        in_cisa_kev=in_kev,
        max_epss=max_epss,
        ctem_score=score,
        ctem_tier=tier,
    )


# ---------------------------------------------------------------------------
# Tier 2: Quarantined OSINT / X / Blog Early-Warning Radar (Never Auto-Enforced!)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OsintCandidateRecord:
    candidate_id: str
    source_kind: str
    extracted_cves: tuple[str, ...]
    extracted_global_ips: tuple[str, ...]
    injection_detected: bool
    status: str  # QUARANTINED | PROMOTED | REJECTED


def ingest_quarantined_osint_post(
    db: ledger.DB,
    *,
    source_kind: str,  # x_feed | rss | blog | advisory_webhook
    source_url: str,
    author: str,
    raw_text: str,
    now: int,
) -> OsintCandidateRecord:
    """Sanitize untrusted web/X post and quarantine structured indicators for human review only."""
    san = ai_guard.sanitize_untrusted_text(raw_text or "")
    redacted = rag_guard.redact_pii_and_secrets(san.clean_text).text
    injection_detected = bool(san.injection_hits) or (san.taint == ai_guard.TaintLevel.TAINTED_HIGH_RISK)

    cves = tuple(sorted({m.group(0).upper() for m in _CVE_RE.finditer(redacted)}))
    global_ips: list[str] = []
    for m in _IPV4_RE.finditer(redacted):
        norm = _is_strictly_global_ip(m.group(0))
        if norm and norm not in global_ips:
            global_ips.append(norm)
    ips_tuple = tuple(sorted(global_ips))

    cid = "osint_" + hashlib.sha256(
        f"{source_kind}|{source_url}|{author}|{redacted[:512]}".encode("utf-8")
    ).hexdigest()[:20]

    _ensure_intel_tables(db)
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT OR IGNORE INTO intel_osint_candidates(
                candidate_id, source_kind, source_url, author, clean_excerpt,
                extracted_cves_json, extracted_ips_json, injection_detected, status, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'QUARANTINED', ?)
            """,
            (
                cid,
                source_kind[:32],
                rag_guard.redact_pii_and_secrets(source_url).text[:256],
                rag_guard.redact_pii_and_secrets(author).text[:128],
                redacted[:512],
                json.dumps(list(cves)),
                json.dumps(list(ips_tuple)),
                1 if injection_detected else 0,
                int(now),
            ),
        )
    return OsintCandidateRecord(
        candidate_id=cid,
        source_kind=source_kind,
        extracted_cves=cves,
        extracted_global_ips=ips_tuple,
        injection_detected=injection_detected,
        status="QUARANTINED",
    )


def promote_osint_candidate(
    db: ledger.DB,
    candidate_id: str,
    *,
    approver: str,
    approvers: frozenset[str],
    now: int,
    allow_flagged_injection: bool = False,
) -> tuple[bool, str]:
    """Human-only promotion of a quarantined OSINT/X candidate into reviewed intel."""
    if type(approver) is not str or not approvals.NAME_RE.fullmatch(approver.strip()):
        return False, "not_an_authorized_human_approver"
    op = approver.strip()
    prefix = re.split(r"[._:/@-]", op.lower(), maxsplit=1)[0]
    if prefix in _BLOCKED_APPROVER_PREFIXES or op not in approvers:
        return False, "not_an_authorized_human_approver"

    _ensure_intel_tables(db)
    row = db.execute(
        "SELECT status, injection_detected FROM intel_osint_candidates WHERE candidate_id = ?",
        (candidate_id,),
    ).fetchone()
    if row is None:
        return False, "unknown_osint_candidate"
    if int(row["injection_detected"]) == 1 and not allow_flagged_injection:
        return False, "osint_candidate_flagged_for_prompt_injection"
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            UPDATE intel_osint_candidates
            SET status = 'PROMOTED', promoted_by = ?, promoted_at = ?
            WHERE candidate_id = ?
            """,
            (approver, int(now), candidate_id),
        )
    audit.log_tool_call(
        db,
        ts=int(now),
        tenant_id="intel",
        user_id=approver,
        session_id=f"intel:{candidate_id}",
        job_id=f"intel:{candidate_id}",
        retrieved_doc_ids=(),
        tool_name="promote_osint_candidate",
        validated_args={"candidate_id": candidate_id},
        policy_verdict="ALLOW",
        policy_reason="human_promoted_osint_intel",
        policy_rev=1,
    )
    return True, "promoted"


def check_feed_freshness(
    db: ledger.DB,
    *,
    required_feeds: tuple[str, ...] = ("cisa_kev", "osv_dev"),
    max_age_seconds: int = 86400,
    now: int,
) -> tuple[bool, tuple[str, ...]]:
    """Fail-closed freshness check for Tier-1 threat intelligence feeds."""
    _ensure_intel_tables(db)
    gaps: list[str] = []
    for feed in required_feeds:
        row = db.execute(
            "SELECT synced_at FROM intel_feed_status WHERE feed_name = ?",
            (feed,),
        ).fetchone()
        if row is None:
            gaps.append(f"INTEL_FEED_MISSING:{feed}")
        elif (int(now) - int(row["synced_at"])) > int(max_age_seconds):
            gaps.append(f"INTEL_FEED_STALE:{feed}")
    return (len(gaps) == 0), tuple(gaps)


# ---------------------------------------------------------------------------
# Phase V5-3 Extensions: Atomic Generation Swap, Shrinkage Guard & Lookups
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SyncSwapResult:
    feed_name: str
    accepted: bool
    sync_generation: int
    item_count: int
    prev_count: int
    reason: str = "ok"


def is_generic_artifact(name: str) -> bool:
    """Return True if a filename is too generic to trigger a targeted OSINT audit."""
    clean = str(name or "").strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    return (not clean) or len(clean) < 4 or clean in GENERIC_ARTIFACT_DENYLIST


def get_collector_cursor(db: ledger.DB, collector_name: str) -> dict[str, Any] | None:
    _ensure_intel_tables(db)
    row = db.execute(
        "SELECT collector_name, cursor_token, etag, last_modified, sync_generation, "
        "last_item_count, last_sync_at, last_status, last_error "
        "FROM intel_collector_cursors WHERE collector_name = ?",
        (collector_name.strip()[:64],),
    ).fetchone()
    if row is None:
        return None
    return {
        "collector_name": str(row["collector_name"]),
        "cursor_token": str(row["cursor_token"]),
        "etag": str(row["etag"]),
        "last_modified": str(row["last_modified"]),
        "sync_generation": int(row["sync_generation"]),
        "last_item_count": int(row["last_item_count"]),
        "last_sync_at": int(row["last_sync_at"]),
        "last_status": str(row["last_status"]),
        "last_error": str(row["last_error"]),
    }


def update_collector_cursor(
    db: ledger.DB,
    *,
    collector_name: str,
    now: int,
    cursor_token: str | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    sync_generation: int | None = None,
    last_item_count: int | None = None,
    status: str = "OK",
    error: str = "",
) -> None:
    cname = collector_name.strip()[:64]
    with db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_intel_tables(db)
        prev = db.execute(
            "SELECT cursor_token, etag, last_modified, sync_generation, last_item_count "
            "FROM intel_collector_cursors WHERE collector_name = ?",
            (cname,),
        ).fetchone()
        p_tok = str(prev["cursor_token"]) if prev is not None else ""
        p_etag = str(prev["etag"]) if prev is not None else ""
        p_lm = str(prev["last_modified"]) if prev is not None else ""
        p_gen = int(prev["sync_generation"]) if prev is not None else 0
        p_cnt = int(prev["last_item_count"]) if prev is not None else 0
        db.execute(
            """
            INSERT INTO intel_collector_cursors(
                collector_name, cursor_token, etag, last_modified,
                sync_generation, last_item_count, last_sync_at, last_status, last_error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(collector_name) DO UPDATE SET
                cursor_token = excluded.cursor_token,
                etag = excluded.etag,
                last_modified = excluded.last_modified,
                sync_generation = excluded.sync_generation,
                last_item_count = excluded.last_item_count,
                last_sync_at = excluded.last_sync_at,
                last_status = excluded.last_status,
                last_error = excluded.last_error
            """,
            (
                cname,
                (p_tok if cursor_token is None else cursor_token)[:256],
                (p_etag if etag is None else etag)[:128],
                (p_lm if last_modified is None else last_modified)[:128],
                p_gen if sync_generation is None else int(sync_generation),
                p_cnt if last_item_count is None else int(last_item_count),
                int(now),
                status[:64],
                rag_guard.redact_pii_and_secrets(error).text[:256],
            ),
        )


def atomic_swap_malware_hashes(
    db: ledger.DB,
    *,
    source_feed: str,
    records: list[dict[str, Any]],
    now: int,
    allow_shrinkage: bool = False,
) -> SyncSwapResult:
    """Atomically swap a Tier-1 feed's malware hashes using monotonic `sync_generation`
    and `<40%` shrinkage protection (retains previous generation intact on suspicious drop).
    """
    feed = source_feed.strip()[:64]
    clean: dict[str, tuple[str, str, str]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        sha = str(rec.get("sha256", rec.get("sha256_hash", ""))).strip().lower()
        if not _SHA256_RE.fullmatch(sha):
            continue
        fam = rag_guard.sanitize_for_model_context(
            str(rec.get("family", rec.get("signature", "unknown")) or "unknown")
        )[:128]
        ftype = rag_guard.sanitize_for_model_context(str(rec.get("file_type", "") or ""))[:32]
        fseen = str(rec.get("first_seen", "") or "")[:32]
        clean[sha] = (fam, ftype, fseen)

    digest = hashlib.sha256(
        json.dumps(sorted(clean.keys()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    with db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_intel_tables(db)
        prev_cnt = int(
            db.execute(
                "SELECT COUNT(*) FROM intel_malware_hashes WHERE source_feed = ?",
                (feed,),
            ).fetchone()[0]
        )
        cur_row = db.execute(
            "SELECT sync_generation FROM intel_collector_cursors WHERE collector_name = ?",
            (feed,),
        ).fetchone()
        prev_gen = int(cur_row[0]) if cur_row is not None else 0

        if prev_cnt > 0 and not allow_shrinkage and (len(clean) / prev_cnt) < MIN_SHRINKAGE_RATIO:
            db.execute(
                """
                INSERT INTO intel_collector_cursors(
                    collector_name, sync_generation, last_item_count, last_sync_at, last_status, last_error
                ) VALUES (?, ?, ?, ?, 'SHRINKAGE_REJECTED', ?)
                ON CONFLICT(collector_name) DO UPDATE SET
                    last_sync_at = excluded.last_sync_at,
                    last_status = excluded.last_status,
                    last_error = excluded.last_error
                """,
                (feed, prev_gen, prev_cnt, int(now), f"shrinkage:{len(clean)}/{prev_cnt}"),
            )
            return SyncSwapResult(
                feed_name=feed,
                accepted=False,
                sync_generation=prev_gen,
                item_count=len(clean),
                prev_count=prev_cnt,
                reason="shrinkage_protection_triggered",
            )

        next_gen = prev_gen + 1
        db.executemany(
            """
            INSERT INTO intel_malware_hashes(
                sha256, family, source_feed, file_type, first_seen, sync_generation, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO UPDATE SET
                family = excluded.family,
                source_feed = excluded.source_feed,
                file_type = excluded.file_type,
                first_seen = excluded.first_seen,
                sync_generation = excluded.sync_generation,
                updated_at = excluded.updated_at
            """,
            [
                (sha, fam, feed, ftype, fseen, next_gen, int(now))
                for sha, (fam, ftype, fseen) in sorted(clean.items())
            ],
        )
        db.execute(
            "DELETE FROM intel_malware_hashes WHERE source_feed = ? AND sync_generation < ?",
            (feed, next_gen),
        )
        db.execute(
            """
            INSERT INTO intel_feed_status(feed_name, sha256, item_count, synced_at, last_error)
            VALUES (?, ?, ?, ?, '')
            ON CONFLICT(feed_name) DO UPDATE SET
                sha256 = excluded.sha256,
                item_count = excluded.item_count,
                synced_at = excluded.synced_at,
                last_error = ''
            """,
            (feed, digest, len(clean), int(now)),
        )
        db.execute(
            """
            INSERT INTO intel_collector_cursors(
                collector_name, sync_generation, last_item_count, last_sync_at, last_status, last_error
            ) VALUES (?, ?, ?, ?, 'OK', '')
            ON CONFLICT(collector_name) DO UPDATE SET
                sync_generation = excluded.sync_generation,
                last_item_count = excluded.last_item_count,
                last_sync_at = excluded.last_sync_at,
                last_status = 'OK',
                last_error = ''
            """,
            (feed, next_gen, len(clean), int(now)),
        )
    return SyncSwapResult(
        feed_name=feed,
        accepted=True,
        sync_generation=next_gen,
        item_count=len(clean),
        prev_count=prev_cnt,
        reason="ok",
    )


def atomic_swap_c2_indicators(
    db: ledger.DB,
    *,
    source_feed: str,
    records: list[dict[str, Any]],
    now: int,
    allow_shrinkage: bool = False,
) -> SyncSwapResult:
    """Atomically swap Tier-1 C2 IP/CIDR/domain/URL indicators with safe-list filtering
    and `<40%` shrinkage protection.
    """
    feed = source_feed.strip()[:64]
    clean: dict[str, tuple[str, str, str, float]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        kind = str(rec.get("kind", "")).strip().lower()
        val = str(rec.get("value", "")).strip()
        if not kind or not val:
            continue
        fam = rag_guard.sanitize_for_model_context(str(rec.get("family", "unknown") or "unknown"))[:128]
        try:
            conf = max(0.0, min(1.0, float(rec.get("confidence", 0.9))))
        except (TypeError, ValueError):
            conf = 0.9

        if kind == "ip":
            ip_obj = network_guard._parse_ip_safe(val)
            if ip_obj is None:
                continue
            ok_safe, _ = intel_hub.validate_indicators_against_safelist((ip_obj.compressed,), ())
            if not ok_safe:
                continue
            norm_val = ip_obj.compressed
        elif kind == "cidr":
            ok_safe, _ = intel_hub.validate_indicators_against_safelist((val,), ())
            if not ok_safe:
                continue
            try:
                norm_val = str(ipaddress.ip_network(val, strict=False))
            except ValueError:
                continue
        elif kind == "domain":
            dom = val.lower().rstrip(".")
            ok_safe, _ = intel_hub.validate_indicators_against_safelist((), (dom,))
            if not ok_safe or "." not in dom or " " in dom:
                continue
            norm_val = dom
        elif kind == "url":
            from urllib.parse import urlparse

            host = (urlparse(val).hostname or "").lower().rstrip(".")
            if not host:
                continue
            if network_guard._parse_ip_safe(host) is not None:
                ok_safe, _ = intel_hub.validate_indicators_against_safelist((host,), ())
            else:
                ok_safe, _ = intel_hub.validate_indicators_against_safelist((), (host,))
            if not ok_safe:
                continue
            norm_val = rag_guard.redact_pii_and_secrets(val).text[:512]
        else:
            continue

        ikey = f"{feed}:{kind}:{hashlib.sha256(norm_val.encode('utf-8')).hexdigest()[:24]}"
        clean[ikey] = (kind, norm_val, fam, conf)

    digest = hashlib.sha256(
        json.dumps(sorted((v[0], v[1]) for v in clean.values()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    with db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_intel_tables(db)
        prev_cnt = int(
            db.execute(
                "SELECT COUNT(*) FROM intel_c2_indicators WHERE source_feed = ?",
                (feed,),
            ).fetchone()[0]
        )
        cur_row = db.execute(
            "SELECT sync_generation FROM intel_collector_cursors WHERE collector_name = ?",
            (feed,),
        ).fetchone()
        prev_gen = int(cur_row[0]) if cur_row is not None else 0

        if prev_cnt > 0 and not allow_shrinkage and (len(clean) / prev_cnt) < MIN_SHRINKAGE_RATIO:
            db.execute(
                """
                INSERT INTO intel_collector_cursors(
                    collector_name, sync_generation, last_item_count, last_sync_at, last_status, last_error
                ) VALUES (?, ?, ?, ?, 'SHRINKAGE_REJECTED', ?)
                ON CONFLICT(collector_name) DO UPDATE SET
                    last_sync_at = excluded.last_sync_at,
                    last_status = excluded.last_status,
                    last_error = excluded.last_error
                """,
                (feed, prev_gen, prev_cnt, int(now), f"shrinkage:{len(clean)}/{prev_cnt}"),
            )
            return SyncSwapResult(
                feed_name=feed,
                accepted=False,
                sync_generation=prev_gen,
                item_count=len(clean),
                prev_count=prev_cnt,
                reason="shrinkage_protection_triggered",
            )

        next_gen = prev_gen + 1
        db.executemany(
            """
            INSERT INTO intel_c2_indicators(
                indicator_key, kind, value, family, confidence, source_feed, sync_generation, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(indicator_key) DO UPDATE SET
                family = excluded.family,
                confidence = excluded.confidence,
                sync_generation = excluded.sync_generation,
                updated_at = excluded.updated_at
            """,
            [
                (ikey, kind, val, fam, conf, feed, next_gen, int(now))
                for ikey, (kind, val, fam, conf) in sorted(clean.items())
            ],
        )
        db.execute(
            "DELETE FROM intel_c2_indicators WHERE source_feed = ? AND sync_generation < ?",
            (feed, next_gen),
        )
        db.execute(
            """
            INSERT INTO intel_feed_status(feed_name, sha256, item_count, synced_at, last_error)
            VALUES (?, ?, ?, ?, '')
            ON CONFLICT(feed_name) DO UPDATE SET
                sha256 = excluded.sha256,
                item_count = excluded.item_count,
                synced_at = excluded.synced_at,
                last_error = ''
            """,
            (feed, digest, len(clean), int(now)),
        )
        db.execute(
            """
            INSERT INTO intel_collector_cursors(
                collector_name, sync_generation, last_item_count, last_sync_at, last_status, last_error
            ) VALUES (?, ?, ?, ?, 'OK', '')
            ON CONFLICT(collector_name) DO UPDATE SET
                sync_generation = excluded.sync_generation,
                last_item_count = excluded.last_item_count,
                last_sync_at = excluded.last_sync_at,
                last_status = 'OK',
                last_error = ''
            """,
            (feed, next_gen, len(clean), int(now)),
        )
    return SyncSwapResult(
        feed_name=feed,
        accepted=True,
        sync_generation=next_gen,
        item_count=len(clean),
        prev_count=prev_cnt,
        reason="ok",
    )


def lookup_malware_hash(db: ledger.DB, sha256_hex: str) -> dict[str, Any] | None:
    _ensure_intel_tables(db)
    sha = str(sha256_hex or "").strip().lower()
    if not _SHA256_RE.fullmatch(sha):
        return None
    row = db.execute(
        "SELECT sha256, family, source_feed, file_type, first_seen, sync_generation, updated_at "
        "FROM intel_malware_hashes WHERE sha256 = ?",
        (sha,),
    ).fetchone()
    if row is None:
        return None
    return {
        "sha256": str(row["sha256"]),
        "family": str(row["family"]),
        "source_feed": str(row["source_feed"]),
        "file_type": str(row["file_type"]),
        "first_seen": str(row["first_seen"]),
        "sync_generation": int(row["sync_generation"]),
        "updated_at": int(row["updated_at"]),
    }


def lookup_c2_indicator(
    db: ledger.DB,
    value: str,
    *,
    kind: str | None = None,
) -> dict[str, Any] | None:
    _ensure_intel_tables(db)
    raw = str(value or "").strip()
    if not raw:
        return None
    ip_obj = network_guard._parse_ip_safe(raw)
    norm_val = ip_obj.compressed if ip_obj is not None else raw.lower().rstrip(".")
    if kind is not None:
        row = db.execute(
            "SELECT indicator_key, kind, value, family, confidence, source_feed, sync_generation, updated_at "
            "FROM intel_c2_indicators WHERE kind = ? AND value = ? ORDER BY confidence DESC LIMIT 1",
            (kind.strip().lower(), norm_val),
        ).fetchone()
    else:
        row = db.execute(
            "SELECT indicator_key, kind, value, family, confidence, source_feed, sync_generation, updated_at "
            "FROM intel_c2_indicators WHERE value = ? ORDER BY confidence DESC LIMIT 1",
            (norm_val,),
        ).fetchone()
    if row is None:
        return None
    return {
        "indicator_key": str(row["indicator_key"]),
        "kind": str(row["kind"]),
        "value": str(row["value"]),
        "family": str(row["family"]),
        "confidence": float(row["confidence"]),
        "source_feed": str(row["source_feed"]),
        "sync_generation": int(row["sync_generation"]),
        "updated_at": int(row["updated_at"]),
    }


def is_known_c2_indicator(db: ledger.DB, value: str, *, kind: str | None = None) -> bool:
    return lookup_c2_indicator(db, value, kind=kind) is not None


def record_osint_ioc(
    db: ledger.DB,
    *,
    candidate_id: str,
    kind: str,
    value: str,
    trust_score: float,
    status: str,
    source_author: str,
    is_trusted_source: bool,
    now: int,
) -> tuple[str, int, float]:
    """Upsert a quarantined Tier-2 OSINT IOC tracking distinct trusted corroborators."""
    norm_kind = kind.strip().lower()[:32]
    norm_val = value.strip().lower()[:256]
    ioc_id = "osintioc_" + hashlib.sha256(f"{norm_kind}|{norm_val}".encode("utf-8")).hexdigest()[:20]
    norm_author = rag_guard.redact_pii_and_secrets(source_author.strip().lower()).text[:128]

    with db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_intel_tables(db)
        row = db.execute(
            "SELECT trust_score, status, sources_json FROM intel_osint_iocs WHERE ioc_id = ?",
            (ioc_id,),
        ).fetchone()
        if row is not None:
            prev_sources: list[dict[str, Any]] = json.loads(str(row["sources_json"]))
            prev_score = float(row["trust_score"])
            prev_status = str(row["status"])
        else:
            prev_sources = []
            prev_score = 0.0
            prev_status = status

        is_injection = status == "QUARANTINED_INJECTION"
        existing_authors = {str(s.get("author", "")) for s in prev_sources if isinstance(s, dict)}
        if not is_injection and norm_author and norm_author not in existing_authors:
            prev_sources.append({"author": norm_author, "trusted": bool(is_trusted_source)})
            prev_sources = prev_sources[-64:]

        trusted_count = sum(1 for s in prev_sources if isinstance(s, dict) and s.get("trusted"))
        if is_injection:
            merged_score = 0.0 if prev_score == 0.0 else prev_score
            merged_status = "QUARANTINED_INJECTION" if prev_score == 0.0 else prev_status
        elif trusted_count >= 2:
            merged_score = max(prev_score, trust_score, 0.80)
            merged_status = "CORROBORATED"
        elif trusted_count == 1:
            merged_score = max(prev_score, min(trust_score, 0.60))
            merged_status = "QUARANTINED"
        else:
            # Anti-Sybil cap: unlimited unverified accounts NEVER exceed 0.20!
            merged_score = min(0.20, max(prev_score, trust_score))
            merged_status = "QUARANTINED"

        db.execute(
            """
            INSERT INTO intel_osint_iocs(
                ioc_id, candidate_id, kind, value, trust_score, status,
                corroborated_count, sources_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ioc_id) DO UPDATE SET
                trust_score = excluded.trust_score,
                status = excluded.status,
                corroborated_count = excluded.corroborated_count,
                sources_json = excluded.sources_json,
                updated_at = excluded.updated_at
            """,
            (
                ioc_id,
                candidate_id[:64],
                norm_kind,
                norm_val,
                round(merged_score, 4),
                merged_status,
                trusted_count if trusted_count > 0 else len(prev_sources),
                json.dumps(prev_sources, separators=(",", ":")),
                int(now),
                int(now),
            ),
        )
    return ioc_id, trusted_count, round(merged_score, 4)


def record_intel_audit_run(
    db: ledger.DB,
    *,
    artifact_name: str,
    trigger_candidate_id: str,
    check_state: evidence.CheckState,
    matched_count: int,
    max_risk_score: int,
    evidence_id: str,
    now: int,
) -> str:
    run_id = "auditrun_" + hashlib.sha256(
        f"{artifact_name}|{trigger_candidate_id}|{evidence_id}|{now}".encode("utf-8")
    ).hexdigest()[:20]
    with db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_intel_tables(db)
        db.execute(
            """
            INSERT OR REPLACE INTO intel_audit_runs(
                run_id, artifact_name, trigger_candidate_id, check_state,
                matched_count, max_risk_score, evidence_id, ran_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                artifact_name[:128],
                trigger_candidate_id[:64],
                check_state.value,
                int(matched_count),
                int(max_risk_score),
                evidence_id[:96],
                int(now),
            ),
        )
    return run_id
