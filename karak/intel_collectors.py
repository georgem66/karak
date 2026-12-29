"""Phase V5-3 — Live Threat Intelligence Collectors (Tier-1 Pinned + Tier-2 Quarantined OSINT).

Tier-1 Authoritative Collectors (backed by `SafeHttpClient` + `PINNED_TIER1_ENDPOINTS`):
  - CISA KEV (`www.cisa.gov`), MalwareBazaar (`mb-api.abuse.ch`), ThreatFox (`threatfox-api.abuse.ch`),
    Feodo Tracker (`feodotracker.abuse.ch`), URLhaus (`urlhaus-api.abuse.ch` / `urlhaus.abuse.ch`),
    OSV.dev (`api.osv.dev`), and FIRST EPSS (`api.first.org`).
  - Enforce immutable safe-list IPs/domains (`intel_hub.IMMUTABLE_SAFE_IPS`/`DOMAINS`), atomic
    `sync_generation` swap, and `<40%` shrinkage protection.

Tier-2 Quarantined Early-Warning OSINT Collectors (Advisory-Only, NEVER Auto-Blocking):
  - XXE-proof `xml.parsers.expat` RSS/Atom parser (strictly rejects DOCTYPE/ENTITY/external refs).
  - X API v2, Nitter RSS bridge, and manual `ingest_post()`.
  - Anti-Sybil trust scoring (`<= 0.20` unverified flood cap; `0.00` `QUARANTINED_INJECTION` on
    prompt injection).
  - Corroborated trusted researcher posts mentioning non-generic artifacts trigger READ-ONLY
    `spyware_inspector.run_targeted_osint_audit()` and record runs in `intel_audit_runs`.
"""

from __future__ import annotations

import json
import re
import xml.parsers.expat as expat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from karak import ai_guard, evidence, intel_hub, ledger, network_guard, rag_guard, spyware_inspector, threat_intel

DEFAULT_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
DEFAULT_THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
DEFAULT_FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
DEFAULT_URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
DEFAULT_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_EPSS_URL = "https://api.first.org/data/v1/epss"
DEFAULT_X_SEARCH_URL = "https://api.x.com/2/tweets/search/recent"

MAX_RSS_BYTES = 2 * 1024 * 1024
MAX_RSS_ITEMS = 500
UNVERIFIED_TRUST_CAP = 0.20
CORROBORATION_THRESHOLD = 0.75

_CVE_RE = re.compile(r"\bCVE-(?:1999|20[0-9]{2})-[0-9]{4,7}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_ARTIFACT_FILE_RE = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._-]{2,60}\.(?:bin|dylib|so|dll|exe|asar|wasm|plist|pkg|dmg|ps1|sh))\b",
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_XXE_PRECHECK_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


@dataclass(frozen=True)
class CollectorRunResult:
    collector_name: str
    ok: bool
    item_count: int
    sync_generation: int
    check_state: evidence.CheckState
    reason: str = "ok"
    error: str = ""


@dataclass(frozen=True)
class OsintPost:
    source_kind: str
    source_url: str
    author: str
    text: str
    published: str = ""


@dataclass(frozen=True)
class OsintIngestionResult:
    candidate_id: str
    status: str  # QUARANTINED | QUARANTINED_INJECTION | CORROBORATED
    trust_score: float
    injection_detected: bool
    extracted_cves: tuple[str, ...]
    extracted_ips: tuple[str, ...]
    extracted_domains: tuple[str, ...]
    extracted_hashes: tuple[str, ...]
    extracted_artifacts: tuple[str, ...]
    triggered_audits: tuple[spyware_inspector.OsintAuditResult, ...] = ()
    auto_blocked: bool = False  # INVARIANT: Tier-2 OSINT NEVER auto-blocks!


def _tier1_client(
    *,
    transport: httpx.BaseTransport | None = None,
    max_bytes: int = 16 * 1024 * 1024,
    timeout_seconds: float = 15.0,
) -> network_guard.SafeHttpClient:
    return network_guard.SafeHttpClient(
        pinned_hosts=network_guard.PINNED_TIER1_ENDPOINTS,
        max_bytes=max_bytes,
        max_decompression_ratio=20.0,
        max_redirects=1,
        timeout_seconds=timeout_seconds,
        transport=transport,
    )


def _extract_ip_from_ip_port(raw: str) -> str:
    """Extract an IPv4 or IPv6 address cleanly from ThreatFox `ip:port` strings."""
    val = str(raw or "").strip()
    if not val:
        return ""
    if val.startswith("["):
        end = val.find("]")
        if end != -1:
            return val[1:end].strip()
    if network_guard._parse_ip_safe(val) is not None:
        return val
    if ":" in val:
        host_part, port_part = val.rsplit(":", 1)
        if port_part.isdigit() and network_guard._parse_ip_safe(host_part.strip()) is not None:
            return host_part.strip()
    return val


# ---------------------------------------------------------------------------
# 1. Tier-1 Authoritative Collectors (SafeHttpClient + PINNED_TIER1_ENDPOINTS)
# ---------------------------------------------------------------------------


def collect_cisa_kev(
    db: ledger.DB,
    *,
    now: int,
    url: str = DEFAULT_CISA_KEV_URL,
    expected_sha256: str | None = None,
    transport: httpx.BaseTransport | None = None,
    allow_shrinkage: bool = False,
) -> CollectorRunResult:
    """Fetch and ingest CISA KEV via pinned `www.cisa.gov` with shrinkage protection."""
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.get(url)
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="cisa_kev", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult(
            collector_name="cisa_kev",
            ok=False,
            item_count=0,
            sync_generation=0,
            check_state=evidence.CheckState.UNKNOWN,
            reason="fetch_failed",
            error=str(exc),
        )

    if resp.status_code != 200:
        threat_intel.update_collector_cursor(
            db, collector_name="cisa_kev", now=now, status="HTTP_ERROR", error=f"http_{resp.status_code}"
        )
        return CollectorRunResult(
            collector_name="cisa_kev",
            ok=False,
            item_count=0,
            sync_generation=0,
            check_state=evidence.CheckState.UNKNOWN,
            reason=f"http_{resp.status_code}",
            error=f"http_{resp.status_code}",
        )

    try:
        parsed = json.loads(resp.content.decode("utf-8"))
        vulns = parsed.get("vulnerabilities", []) if isinstance(parsed, dict) else []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult(
            collector_name="cisa_kev",
            ok=False,
            item_count=0,
            sync_generation=0,
            check_state=evidence.CheckState.UNKNOWN,
            reason="invalid_json",
            error=str(exc),
        )

    prev_cur = threat_intel.get_collector_cursor(db, "cisa_kev")
    prev_cnt = int(prev_cur["last_item_count"]) if prev_cur else 0
    prev_gen = int(prev_cur["sync_generation"]) if prev_cur else 0
    if (
        prev_cnt > 0
        and not allow_shrinkage
        and isinstance(vulns, list)
        and (len(vulns) / prev_cnt) < threat_intel.MIN_SHRINKAGE_RATIO
    ):
        threat_intel.update_collector_cursor(
            db,
            collector_name="cisa_kev",
            now=now,
            status="SHRINKAGE_REJECTED",
            error=f"shrinkage:{len(vulns)}/{prev_cnt}",
        )
        return CollectorRunResult(
            collector_name="cisa_kev",
            ok=False,
            item_count=len(vulns),
            sync_generation=prev_gen,
            check_state=evidence.CheckState.UNKNOWN,
            reason="shrinkage_protection_triggered",
        )

    ok, count, reason = threat_intel.ingest_cisa_kev_catalog(
        db, resp.content, now=now, expected_sha256=expected_sha256
    )
    if not ok:
        threat_intel.update_collector_cursor(
            db, collector_name="cisa_kev", now=now, status="INGEST_ERROR", error=reason
        )
        return CollectorRunResult(
            collector_name="cisa_kev",
            ok=False,
            item_count=0,
            sync_generation=prev_gen,
            check_state=evidence.CheckState.UNKNOWN,
            reason=reason,
            error=reason,
        )

    next_gen = prev_gen + 1
    threat_intel.update_collector_cursor(
        db,
        collector_name="cisa_kev",
        now=now,
        etag=resp.headers.get("etag", ""),
        last_modified=resp.headers.get("last-modified", ""),
        sync_generation=next_gen,
        last_item_count=count,
        status="OK",
        error="",
    )
    return CollectorRunResult(
        collector_name="cisa_kev",
        ok=True,
        item_count=count,
        sync_generation=next_gen,
        check_state=evidence.CheckState.NOT_OBSERVED,
    )


def collect_malwarebazaar(
    db: ledger.DB,
    *,
    now: int,
    url: str = DEFAULT_MALWAREBAZAAR_URL,
    transport: httpx.BaseTransport | None = None,
    allow_shrinkage: bool = False,
) -> CollectorRunResult:
    """Fetch recent SHA-256 malware hashes from MalwareBazaar (`mb-api.abuse.ch`)."""
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.post(url, json_body={"query": "get_recent", "selector": "100"})
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="malwarebazaar", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult(
            "malwarebazaar", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc)
        )

    if resp.status_code != 200:
        return CollectorRunResult(
            "malwarebazaar", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}"
        )
    try:
        doc = json.loads(resp.content.decode("utf-8"))
        rows = doc.get("data", []) if isinstance(doc, dict) else []
        if not isinstance(rows, list):
            rows = []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("malwarebazaar", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    swap = threat_intel.atomic_swap_malware_hashes(
        db, source_feed="malwarebazaar", records=rows, now=now, allow_shrinkage=allow_shrinkage
    )
    return CollectorRunResult(
        collector_name="malwarebazaar",
        ok=swap.accepted,
        item_count=swap.item_count,
        sync_generation=swap.sync_generation,
        check_state=evidence.CheckState.NOT_OBSERVED if swap.accepted else evidence.CheckState.UNKNOWN,
        reason=swap.reason,
    )


def collect_threatfox(
    db: ledger.DB,
    *,
    now: int,
    url: str = DEFAULT_THREATFOX_URL,
    transport: httpx.BaseTransport | None = None,
    allow_shrinkage: bool = False,
) -> CollectorRunResult:
    """Fetch recent C2 & hash IOCs from ThreatFox (`threatfox-api.abuse.ch`)."""
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.post(url, json_body={"query": "get_iocs", "days": 1})
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="threatfox", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult("threatfox", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc))

    if resp.status_code != 200:
        return CollectorRunResult("threatfox", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}")

    try:
        doc = json.loads(resp.content.decode("utf-8"))
        raw_items = doc.get("data", []) if isinstance(doc, dict) else []
        if not isinstance(raw_items, list):
            raw_items = []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("threatfox", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    c2_records: list[dict[str, Any]] = []
    hash_records: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("ioc_type", "")).strip().lower()
        ioc_val = str(item.get("ioc", "")).strip()
        malware = str(item.get("malware", item.get("malware_printable", "unknown")) or "unknown")
        conf = float(item.get("confidence_level", 90)) / 100.0
        if itype == "ip:port":
            ip_only = _extract_ip_from_ip_port(ioc_val)
            c2_records.append({"kind": "ip", "value": ip_only, "family": malware, "confidence": conf})
        elif itype == "ip":
            c2_records.append({"kind": "ip", "value": ioc_val, "family": malware, "confidence": conf})
        elif itype == "domain":
            c2_records.append({"kind": "domain", "value": ioc_val, "family": malware, "confidence": conf})
        elif itype == "url":
            c2_records.append({"kind": "url", "value": ioc_val, "family": malware, "confidence": conf})
        elif itype == "sha256_hash":
            hash_records.append({"sha256": ioc_val, "family": malware})

    swap_c2 = threat_intel.atomic_swap_c2_indicators(
        db, source_feed="threatfox", records=c2_records, now=now, allow_shrinkage=allow_shrinkage
    )
    if hash_records:
        threat_intel.atomic_swap_malware_hashes(
            db, source_feed="threatfox_hashes", records=hash_records, now=now, allow_shrinkage=allow_shrinkage
        )
    return CollectorRunResult(
        collector_name="threatfox",
        ok=swap_c2.accepted,
        item_count=swap_c2.item_count + len(hash_records),
        sync_generation=swap_c2.sync_generation,
        check_state=evidence.CheckState.NOT_OBSERVED if swap_c2.accepted else evidence.CheckState.UNKNOWN,
        reason=swap_c2.reason,
    )


def collect_feodo_tracker(
    db: ledger.DB,
    *,
    now: int,
    url: str = DEFAULT_FEODO_URL,
    transport: httpx.BaseTransport | None = None,
    allow_shrinkage: bool = False,
) -> CollectorRunResult:
    """Fetch Feodo Tracker botnet C2 IPs (`feodotracker.abuse.ch`)."""
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.get(url)
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="feodo_tracker", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult("feodo_tracker", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc))

    if resp.status_code != 200:
        return CollectorRunResult("feodo_tracker", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}")
    try:
        raw_list = json.loads(resp.content.decode("utf-8"))
        if not isinstance(raw_list, list):
            raw_list = []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("feodo_tracker", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    records = [
        {
            "kind": "ip",
            "value": str(item.get("ip_address", "")).strip(),
            "family": str(item.get("malware", "feodo") or "feodo"),
            "confidence": 0.95,
        }
        for item in raw_list
        if isinstance(item, dict) and item.get("ip_address")
    ]
    swap = threat_intel.atomic_swap_c2_indicators(
        db, source_feed="feodo_tracker", records=records, now=now, allow_shrinkage=allow_shrinkage
    )
    return CollectorRunResult(
        collector_name="feodo_tracker",
        ok=swap.accepted,
        item_count=swap.item_count,
        sync_generation=swap.sync_generation,
        check_state=evidence.CheckState.NOT_OBSERVED if swap.accepted else evidence.CheckState.UNKNOWN,
        reason=swap.reason,
    )


def collect_urlhaus(
    db: ledger.DB,
    *,
    now: int,
    url: str = DEFAULT_URLHAUS_URL,
    transport: httpx.BaseTransport | None = None,
    allow_shrinkage: bool = False,
) -> CollectorRunResult:
    """Fetch recent malicious URLs/hosts from URLhaus (`urlhaus-api.abuse.ch`)."""
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.get(url)
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="urlhaus", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult("urlhaus", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc))

    if resp.status_code != 200:
        return CollectorRunResult("urlhaus", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}")
    try:
        doc = json.loads(resp.content.decode("utf-8"))
        entries = doc.get("urls", []) if isinstance(doc, dict) else []
        if not isinstance(entries, list):
            entries = []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("urlhaus", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    records: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        u = str(item.get("url", "")).strip()
        host = str(item.get("host", "")).strip()
        threat = str(item.get("threat", "malware_download") or "malware_download")
        if u:
            records.append({"kind": "url", "value": u, "family": threat, "confidence": 0.9})
        if host:
            k = "ip" if network_guard._parse_ip_safe(host) is not None else "domain"
            records.append({"kind": k, "value": host, "family": threat, "confidence": 0.85})

    swap = threat_intel.atomic_swap_c2_indicators(
        db, source_feed="urlhaus", records=records, now=now, allow_shrinkage=allow_shrinkage
    )
    return CollectorRunResult(
        collector_name="urlhaus",
        ok=swap.accepted,
        item_count=swap.item_count,
        sync_generation=swap.sync_generation,
        check_state=evidence.CheckState.NOT_OBSERVED if swap.accepted else evidence.CheckState.UNKNOWN,
        reason=swap.reason,
    )


def collect_osv_advisories(
    db: ledger.DB,
    *,
    packages: Sequence[tuple[str, str]],
    now: int,
    url: str = DEFAULT_OSV_BATCH_URL,
    transport: httpx.BaseTransport | None = None,
) -> CollectorRunResult:
    """Query OSV.dev (`api.osv.dev`) for package advisories and ingest into `intel_osv_advisories`."""
    valid_packages = [
        (eco.strip(), pkg.strip())
        for eco, pkg in packages
        if eco.strip() and pkg.strip()
    ]
    queries = [
        {"package": {"ecosystem": eco, "name": pkg}}
        for eco, pkg in valid_packages
    ]
    if not queries:
        return CollectorRunResult("osv_dev", True, 0, 0, evidence.CheckState.NOT_OBSERVED, "no_packages")

    try:
        with _tier1_client(transport=transport) as client:
            resp = client.post(url, json_body={"queries": queries})
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="osv_dev", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult("osv_dev", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc))

    if resp.status_code != 200:
        return CollectorRunResult("osv_dev", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}")

    try:
        doc = json.loads(resp.content.decode("utf-8"))
        results = doc.get("results", []) if isinstance(doc, dict) else []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("osv_dev", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    advisories: list[dict[str, Any]] = []
    for (eco, pkg), res in zip(valid_packages, results):
        if not isinstance(res, dict):
            continue
        for vuln in res.get("vulns", []) if isinstance(res.get("vulns"), list) else []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id", "")).strip()
            aliases = vuln.get("aliases", []) if isinstance(vuln.get("aliases"), list) else []
            cve = next((str(a).upper() for a in aliases if _CVE_RE.fullmatch(str(a).strip())), "")
            advisories.append(
                {
                    "id": vid,
                    "cve_id": cve,
                    "ecosystem": eco.lower(),
                    "package_name": pkg.lower(),
                    "fixed_version": str(vuln.get("fixed_version", "")),
                    "epss_score": float(vuln.get("epss_score", 0.1)),
                }
            )

    cnt = threat_intel.ingest_osv_advisories(db, advisories, now=now)
    prev_cur = threat_intel.get_collector_cursor(db, "osv_dev")
    next_gen = (int(prev_cur["sync_generation"]) if prev_cur else 0) + 1
    threat_intel.update_collector_cursor(
        db, collector_name="osv_dev", now=now, sync_generation=next_gen, last_item_count=cnt, status="OK"
    )
    return CollectorRunResult("osv_dev", True, cnt, next_gen, evidence.CheckState.NOT_OBSERVED)


def collect_epss_scores(
    db: ledger.DB,
    *,
    cves: Sequence[str],
    now: int,
    url: str = DEFAULT_EPSS_URL,
    transport: httpx.BaseTransport | None = None,
) -> CollectorRunResult:
    """Query FIRST EPSS (`api.first.org`) and enrich `intel_osv_advisories.epss_score`."""
    valid_cves = sorted({c.strip().upper() for c in cves if _CVE_RE.fullmatch(c.strip())})[:100]
    if not valid_cves:
        return CollectorRunResult("epss", True, 0, 0, evidence.CheckState.NOT_OBSERVED, "no_cves")

    query_url = f"{url}?cve={quote(','.join(valid_cves), safe=',')}"
    try:
        with _tier1_client(transport=transport) as client:
            resp = client.get(query_url)
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(
            db, collector_name="epss", now=now, status="ERROR", error=str(exc)
        )
        return CollectorRunResult("epss", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc))

    if resp.status_code != 200:
        return CollectorRunResult("epss", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}")

    try:
        doc = json.loads(resp.content.decode("utf-8"))
        rows = doc.get("data", []) if isinstance(doc, dict) else []
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("epss", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc))

    updated = 0
    with db:
        db.execute("BEGIN IMMEDIATE")
        threat_intel._ensure_intel_tables(db)
        for item in rows if isinstance(rows, list) else []:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cve", "")).strip().upper()
            if not _CVE_RE.fullmatch(cve):
                continue
            try:
                epss_val = max(0.0, min(1.0, float(item.get("epss", 0.0))))
            except (TypeError, ValueError):
                continue
            db.execute(
                "UPDATE intel_osv_advisories SET epss_score = ?, updated_at = ? WHERE cve_id = ?",
                (epss_val, int(now), cve),
            )
            updated += 1

    prev_cur = threat_intel.get_collector_cursor(db, "epss")
    next_gen = (int(prev_cur["sync_generation"]) if prev_cur else 0) + 1
    threat_intel.update_collector_cursor(
        db, collector_name="epss", now=now, sync_generation=next_gen, last_item_count=updated, status="OK"
    )
    return CollectorRunResult("epss", True, updated, next_gen, evidence.CheckState.NOT_OBSERVED)


def sync_tier1_feeds(
    db: ledger.DB,
    *,
    now: int,
    transport: httpx.BaseTransport | None = None,
    packages: Sequence[tuple[str, str]] = (),
    cves: Sequence[str] = (),
) -> dict[str, CollectorRunResult]:
    """Run all Tier-1 pinned feeds deterministically."""
    results = {
        "cisa_kev": collect_cisa_kev(db, now=now, transport=transport),
        "malwarebazaar": collect_malwarebazaar(db, now=now, transport=transport),
        "threatfox": collect_threatfox(db, now=now, transport=transport),
        "feodo_tracker": collect_feodo_tracker(db, now=now, transport=transport),
        "urlhaus": collect_urlhaus(db, now=now, transport=transport),
    }
    if packages:
        results["osv_dev"] = collect_osv_advisories(db, packages=packages, now=now, transport=transport)
    if cves:
        results["epss"] = collect_epss_scores(db, cves=cves, now=now, transport=transport)
    return results


# ---------------------------------------------------------------------------
# 2. Tier-2 XXE-Proof Expat RSS/Atom, X API v2, Nitter & Anti-Sybil Ingest
# ---------------------------------------------------------------------------


def parse_rss_atom_safe(
    raw_xml: bytes | str,
    *,
    source_kind: str = "rss",
    default_url: str = "",
) -> tuple[OsintPost, ...]:
    """Parse RSS 2.0 / Atom 1.0 XML with strict expat XXE, DOCTYPE, and entity-expansion blocking."""
    raw_bytes = raw_xml.encode("utf-8") if isinstance(raw_xml, str) else raw_xml
    if type(raw_bytes) is not bytes or not raw_bytes.strip():
        raise ValueError("empty_xml_feed")
    if len(raw_bytes) > MAX_RSS_BYTES:
        raise ValueError("xml_feed_oversize")
    if _XXE_PRECHECK_RE.search(raw_bytes):
        raise ValueError("xxe_dtd_or_entity_forbidden")

    posts: list[OsintPost] = []
    in_item = False
    cur_tag = ""
    cur_title: list[str] = []
    cur_body: list[str] = []
    cur_link_href = ""
    cur_link_text = ""
    cur_link_parts: list[str] = []
    cur_author: list[str] = []
    cur_pub: list[str] = []
    in_author_elem = False

    def _reject_dtd(*_args: Any) -> None:
        raise ValueError("xxe_dtd_or_entity_forbidden")

    def _reject_ext(*_args: Any) -> int:
        raise ValueError("xxe_external_entity_forbidden")

    def _start_elem(name: str, attrs: dict[str, str]) -> None:
        nonlocal in_item, cur_tag, cur_link_href, cur_link_text, in_author_elem
        local = name.split(":", 1)[-1].lower()
        if local in {"item", "entry"}:
            if len(posts) >= MAX_RSS_ITEMS:
                return
            in_item = True
            cur_title.clear()
            cur_body.clear()
            cur_link_href = ""
            cur_link_text = ""
            cur_link_parts.clear()
            cur_author.clear()
            cur_pub.clear()
            in_author_elem = False
            cur_tag = ""
            return
        if not in_item:
            return
        if local == "author":
            in_author_elem = True
        if local == "link":
            if "href" in attrs and not cur_link_href:
                cur_link_href = str(attrs["href"]).strip()
            if not cur_link_text:
                cur_link_parts.clear()
        cur_tag = local

    def _end_elem(name: str) -> None:
        nonlocal in_item, cur_tag, cur_link_text, in_author_elem
        local = name.split(":", 1)[-1].lower()
        if local == "author":
            in_author_elem = False
        if local == "link" and in_item and not cur_link_text:
            joined = "".join(cur_link_parts).strip()
            if joined:
                cur_link_text = joined
            cur_link_parts.clear()
        if local in {"item", "entry"} and in_item:
            in_item = False
            if len(posts) < MAX_RSS_ITEMS:
                title_s = "".join(cur_title).strip()
                body_s = "".join(cur_body).strip()
                combined = f"{title_s}\n{body_s}".strip()
                author_s = "".join(cur_author).strip() or "unknown"
                posts.append(
                    OsintPost(
                        source_kind=source_kind,
                        source_url=cur_link_href or cur_link_text or default_url,
                        author=author_s[:128],
                        text=combined[:4096],
                        published="".join(cur_pub).strip()[:64],
                    )
                )
        cur_tag = ""

    def _char_data(data: str) -> None:
        if not in_item or not cur_tag:
            return
        if cur_tag == "title":
            cur_title.append(data)
        elif cur_tag in {"description", "summary", "content"}:
            cur_body.append(data)
        elif cur_tag == "link" and not cur_link_text:
            cur_link_parts.append(data)
        elif cur_tag in {"creator", "author"} or (in_author_elem and cur_tag == "name"):
            cur_author.append(data)
        elif cur_tag in {"pubdate", "published", "updated"}:
            cur_pub.append(data)

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.NotationDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = _reject_ext
    parser.StartElementHandler = _start_elem
    parser.EndElementHandler = _end_elem
    parser.CharacterDataHandler = _char_data

    try:
        parser.Parse(raw_bytes, True)
    except expat.ExpatError as exc:
        raise ValueError(f"invalid_xml_feed:{exc}") from exc
    return tuple(posts)


def ingest_post(
    db: ledger.DB,
    *,
    source_kind: str,
    source_url: str,
    author: str,
    raw_text: str,
    now: int,
    trusted_researchers: frozenset[str] = frozenset(),
    corroborated_by: Sequence[str] = (),
    search_roots: Sequence[Path | str] = (),
    runtime: spyware_inspector.RuntimeSpywareTelemetry | None = None,
) -> OsintIngestionResult:
    """Quarantine and score an untrusted Tier-2 OSINT post (X/RSS/Nitter/manual).

    - Prompt injection posts receive `trust_score = 0.0` (`QUARANTINED_INJECTION`).
    - Unverified accounts are capped at `<= 0.20` regardless of Sybil flood volume.
    - Safe-list IPs/domains (`IMMUTABLE_SAFE_IPS`/`DOMAINS`) and generic filenames
      (`GENERIC_ARTIFACT_DENYLIST`) are filtered out.
    - Corroborated trusted researcher posts trigger READ-ONLY
      `spyware_inspector.run_targeted_osint_audit()` (NEVER auto-blocking!).
    """
    cand = threat_intel.ingest_quarantined_osint_post(
        db,
        source_kind=source_kind,
        source_url=source_url,
        author=author,
        raw_text=raw_text,
        now=now,
    )
    san = ai_guard.sanitize_untrusted_text(raw_text or "")
    redacted = rag_guard.redact_pii_and_secrets(san.clean_text).text

    norm_trusted = {t.strip().lower().lstrip("@") for t in trusted_researchers if t.strip()}
    norm_author = author.strip().lower().lstrip("@")
    is_trusted = norm_author in norm_trusted
    extra_trusted = [
        c.strip().lower().lstrip("@")
        for c in corroborated_by
        if c.strip().lower().lstrip("@") in norm_trusted and c.strip().lower().lstrip("@") != norm_author
    ]

    if cand.injection_detected:
        base_score = 0.0
        base_status = "QUARANTINED_INJECTION"
    elif is_trusted and extra_trusted:
        base_score = 0.85
        base_status = "CORROBORATED"
    elif is_trusted:
        base_score = 0.55
        base_status = "QUARANTINED"
    else:
        base_score = 0.15
        base_status = "QUARANTINED"

    # Extract indicators strictly filtered against safe-lists and generic artifact denylist.
    cves = tuple(sorted({m.group(0).upper() for m in _CVE_RE.finditer(redacted)}))
    hashes = tuple(sorted({m.group(0).lower() for m in _SHA256_RE.finditer(redacted)}))

    ips: list[str] = []
    for m in _IPV4_RE.finditer(redacted):
        ip_obj = network_guard._parse_ip_safe(m.group(0))
        if ip_obj is None:
            continue
        ok_safe, _ = intel_hub.validate_indicators_against_safelist((ip_obj.compressed,), ())
        if ok_safe and ip_obj.compressed not in ips:
            ips.append(ip_obj.compressed)

    artifacts: list[str] = []
    for m in _ARTIFACT_FILE_RE.finditer(redacted):
        fname = m.group(1).strip()
        if not threat_intel.is_generic_artifact(fname) and fname.lower() not in {a.lower() for a in artifacts}:
            artifacts.append(fname)

    artifact_lower_set = {a.lower() for a in artifacts}
    domains: list[str] = []
    for m in _DOMAIN_RE.finditer(redacted):
        dom = m.group(0).strip().lower().rstrip(".")
        if dom in artifact_lower_set or network_guard._parse_ip_safe(dom) is not None:
            continue
        ok_safe, _ = intel_hub.validate_indicators_against_safelist((), (dom,))
        if ok_safe and dom not in domains:
            domains.append(dom)

    max_score = base_score
    final_status = base_status
    corroborated_artifacts: list[str] = []

    def _record_all_sources(kind: str, val: str) -> tuple[int, float]:
        _id, t_cnt, m_score = threat_intel.record_osint_ioc(
            db,
            candidate_id=cand.candidate_id,
            kind=kind,
            value=val,
            trust_score=base_score,
            status=base_status,
            source_author=norm_author or "anonymous",
            is_trusted_source=is_trusted,
            now=now,
        )
        for extra in extra_trusted:
            _id, t_cnt, m_score = threat_intel.record_osint_ioc(
                db,
                candidate_id=cand.candidate_id,
                kind=kind,
                value=val,
                trust_score=base_score,
                status=base_status,
                source_author=extra,
                is_trusted_source=True,
                now=now,
            )
        return t_cnt, m_score

    for ip_val in ips:
        t_cnt, m_score = _record_all_sources("ip", ip_val)
        if not cand.injection_detected:
            max_score = max(max_score, m_score)
            if t_cnt >= 2:
                final_status = "CORROBORATED"
    for dom_val in domains:
        t_cnt, m_score = _record_all_sources("domain", dom_val)
        if not cand.injection_detected:
            max_score = max(max_score, m_score)
            if t_cnt >= 2:
                final_status = "CORROBORATED"
    for h_val in hashes:
        t_cnt, m_score = _record_all_sources("sha256", h_val)
        if not cand.injection_detected:
            max_score = max(max_score, m_score)
            if t_cnt >= 2:
                final_status = "CORROBORATED"
    for art_val in artifacts:
        t_cnt, m_score = _record_all_sources("artifact", art_val)
        if not cand.injection_detected:
            max_score = max(max_score, m_score)
            if t_cnt >= 2 and m_score >= CORROBORATION_THRESHOLD:
                final_status = "CORROBORATED"
                corroborated_artifacts.append(art_val)

    # Anti-Sybil hard clamp: unverified sources NEVER exceed 0.20, injections ALWAYS 0.0.
    if cand.injection_detected:
        max_score = 0.0
        final_status = "QUARANTINED_INJECTION"
    elif not is_trusted and final_status != "CORROBORATED":
        max_score = min(UNVERIFIED_TRUST_CAP, max_score)

    # Corroborated trusted researcher post triggers READ-ONLY targeted OSINT audit!
    triggered_audits: list[spyware_inspector.OsintAuditResult] = []
    if not cand.injection_detected and corroborated_artifacts and search_roots:
        for art in corroborated_artifacts:
            audit_res = spyware_inspector.run_targeted_osint_audit(
                art,
                search_roots=search_roots,
                db=db,
                runtime=runtime,
                now=now,
            )
            triggered_audits.append(audit_res)
            threat_intel.record_intel_audit_run(
                db,
                artifact_name=art,
                trigger_candidate_id=cand.candidate_id,
                check_state=audit_res.check_state,
                matched_count=len(audit_res.matched_paths),
                max_risk_score=max((r.risk_score for r in audit_res.reports), default=0),
                evidence_id=audit_res.evidence_id,
                now=now,
            )

    return OsintIngestionResult(
        candidate_id=cand.candidate_id,
        status=final_status,
        trust_score=round(max_score, 4),
        injection_detected=cand.injection_detected,
        extracted_cves=cves,
        extracted_ips=tuple(sorted(ips)),
        extracted_domains=tuple(sorted(domains)),
        extracted_hashes=hashes,
        extracted_artifacts=tuple(artifacts),
        triggered_audits=tuple(triggered_audits),
        auto_blocked=False,
    )


def collect_rss_feed(
    db: ledger.DB,
    *,
    feed_url: str,
    now: int,
    source_kind: str = "rss",
    transport: httpx.BaseTransport | None = None,
    trusted_researchers: frozenset[str] = frozenset(),
    trusted_feed_domains: frozenset[str] = frozenset(),
    search_roots: Sequence[Path | str] = (),
) -> tuple[CollectorRunResult, tuple[OsintIngestionResult, ...]]:
    """Fetch an RSS/Atom (or Nitter RSS) feed safely and quarantine extracted posts.

    Untrusted RSS XML `<author>` tags are NEVER trusted for corroboration unless the feed's
    authenticated/pinned hostname is explicitly listed in `trusted_feed_domains`.
    """
    cname = f"osint_{source_kind}"
    try:
        with network_guard.SafeHttpClient(
            max_bytes=MAX_RSS_BYTES,
            max_decompression_ratio=20.0,
            max_redirects=1,
            timeout_seconds=10.0,
            transport=transport,
        ) as client:
            resp = client.get(feed_url)
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(db, collector_name=cname, now=now, status="ERROR", error=str(exc))
        return CollectorRunResult(cname, False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc)), ()

    if resp.status_code != 200:
        return CollectorRunResult(cname, False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}"), ()

    try:
        posts = parse_rss_atom_safe(resp.content, source_kind=source_kind, default_url=feed_url)
    except ValueError as exc:
        threat_intel.update_collector_cursor(db, collector_name=cname, now=now, status="XML_REJECTED", error=str(exc))
        return CollectorRunResult(cname, False, 0, 0, evidence.CheckState.UNKNOWN, str(exc), str(exc)), ()

    # Bind trusted_researchers strictly to pinned/authenticated feed domains; untrusted
    # RSS <author> tags cannot forge corroboration.
    feed_host = (urlparse(feed_url).hostname or "").strip().lower().rstrip(".")
    norm_trusted_domains = {d.strip().lower().rstrip(".") for d in trusted_feed_domains if d.strip()}
    effective_trusted = trusted_researchers if (feed_host and feed_host in norm_trusted_domains) else frozenset()

    ingested = tuple(
        ingest_post(
            db,
            source_kind=p.source_kind,
            source_url=p.source_url,
            author=p.author,
            raw_text=p.text,
            now=now,
            trusted_researchers=effective_trusted,
            search_roots=search_roots,
        )
        for p in posts
    )
    threat_intel.update_collector_cursor(
        db, collector_name=cname, now=now, last_item_count=len(ingested), status="OK"
    )
    return CollectorRunResult(cname, True, len(ingested), 1, evidence.CheckState.NOT_OBSERVED), ingested


def collect_nitter_feed(
    db: ledger.DB,
    *,
    feed_url: str,
    now: int,
    transport: httpx.BaseTransport | None = None,
    trusted_researchers: frozenset[str] = frozenset(),
    trusted_feed_domains: frozenset[str] = frozenset(),
    search_roots: Sequence[Path | str] = (),
) -> tuple[CollectorRunResult, tuple[OsintIngestionResult, ...]]:
    """Collect a Nitter RSS bridge feed through the XXE-proof RSS/Atom parser."""
    return collect_rss_feed(
        db,
        feed_url=feed_url,
        now=now,
        source_kind="nitter",
        transport=transport,
        trusted_researchers=trusted_researchers,
        trusted_feed_domains=trusted_feed_domains,
        search_roots=search_roots,
    )


def collect_x_api_v2(
    db: ledger.DB,
    *,
    query: str,
    bearer_token: str,
    now: int,
    url: str = DEFAULT_X_SEARCH_URL,
    transport: httpx.BaseTransport | None = None,
    trusted_researchers: frozenset[str] = frozenset(),
    search_roots: Sequence[Path | str] = (),
) -> tuple[CollectorRunResult, tuple[OsintIngestionResult, ...]]:
    """Collect recent security posts from X API v2 into the quarantined Tier-2 staging queue."""
    if not bearer_token.strip():
        return CollectorRunResult("osint_x_api_v2", False, 0, 0, evidence.CheckState.UNKNOWN, "missing_bearer_token"), ()

    req_url = f"{url}?query={quote(query.strip(), safe='')}&tweet.fields=author_id,created_at&expansions=author_id"
    try:
        with network_guard.SafeHttpClient(
            pinned_hosts=frozenset({"api.x.com", "api.twitter.com"}),
            max_bytes=2 * 1024 * 1024,
            max_redirects=0,
            timeout_seconds=10.0,
            transport=transport,
        ) as client:
            resp = client.get(req_url, headers={"Authorization": f"Bearer {bearer_token.strip()}"})
    except (
        network_guard.NetworkBlockedError,
        network_guard.ResponseTooLargeError,
        network_guard.DecompressionBombError,
        httpx.HTTPError,
        OSError,
    ) as exc:
        threat_intel.update_collector_cursor(db, collector_name="osint_x_api_v2", now=now, status="ERROR", error=str(exc))
        return CollectorRunResult("osint_x_api_v2", False, 0, 0, evidence.CheckState.UNKNOWN, "fetch_failed", str(exc)), ()

    if resp.status_code != 200:
        return CollectorRunResult("osint_x_api_v2", False, 0, 0, evidence.CheckState.UNKNOWN, f"http_{resp.status_code}", f"http_{resp.status_code}"), ()

    try:
        doc = json.loads(resp.content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return CollectorRunResult("osint_x_api_v2", False, 0, 0, evidence.CheckState.UNKNOWN, "invalid_json", str(exc)), ()

    users_map: dict[str, str] = {}
    includes = doc.get("includes", {}) if isinstance(doc, dict) else {}
    if isinstance(includes, dict) and isinstance(includes.get("users"), list):
        for u in includes["users"]:
            if isinstance(u, dict) and u.get("id") and u.get("username"):
                users_map[str(u["id"])] = f"@{u['username']}"

    tweets = doc.get("data", []) if isinstance(doc, dict) else []
    ingested: list[OsintIngestionResult] = []
    for tw in tweets if isinstance(tweets, list) else []:
        if not isinstance(tw, dict):
            continue
        tid = str(tw.get("id", ""))
        aid = str(tw.get("author_id", ""))
        handle = users_map.get(aid, aid or "unknown")
        ingested.append(
            ingest_post(
                db,
                source_kind="x_feed",
                source_url=f"https://x.com/i/web/status/{tid}" if tid else "https://x.com/",
                author=handle,
                raw_text=str(tw.get("text", "")),
                now=now,
                trusted_researchers=trusted_researchers,
                search_roots=search_roots,
            )
        )

    newest_id = str(doc.get("meta", {}).get("newest_id", "")) if isinstance(doc, dict) and isinstance(doc.get("meta"), dict) else ""
    threat_intel.update_collector_cursor(
        db,
        collector_name="osint_x_api_v2",
        now=now,
        cursor_token=newest_id,
        last_item_count=len(ingested),
        status="OK",
    )
    return CollectorRunResult("osint_x_api_v2", True, len(ingested), 1, evidence.CheckState.NOT_OBSERVED), tuple(ingested)
