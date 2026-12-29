"""Optional clean-room AWS WAF & Network Firewall signal ingestion and rule export adapter.

Zero boto3 / cloud SDK dependency: operates entirely on stdlib + Karak modules.
AWS WAF signals (AWSManagedIPReputationList, AnonymousIpList, BotControl, rate-based,
and Network Firewall EVE alerts) are strictly optional corroborating telemetry:
- Karak stays 100% functional locally when AWS WAF is omitted.
- Untrusted x-amzn-waf-* headers are stripped and flagged as WAF_HEADER_SPOOF_ATTEMPT.
- AWS WAF ALLOW never overrides a local Karak BLOCK/HOLD.
- Exported WAF IPSet / Web ACL templates strictly exclude private/loopback/IMDS/CGNAT
  addresses and reject private/ paths.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from karak import aof_guard, network_guard, rag_guard, surface
from karak import ledger as log

MAX_WAF_LOG_BYTES = 32 * 1024 * 1024
MAX_WAF_RECORDS = 50_000
MAX_WEBHOOK_BYTES = 262_144
MAX_LABELS_PER_SIGNAL = 64

VALID_WAF_ACTIONS = frozenset({"ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE"})
_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
})
_IMDS_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_IMDS_V6_NET = ipaddress.ip_network("fd00:ec2::/32")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_EMBEDDED_V6_NETS = (
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)


@dataclass(frozen=True)
class WafSignal:
    source_kind: str  # aws_waf_log | aws_waf_webhook | aws_waf_header_envelope | aws_network_firewall_eve
    ts: int
    client_ip: str
    action: str
    terminating_rule_id: str
    rule_group_list: tuple[str, ...]
    labels: tuple[str, ...]
    categories: frozenset[str]
    http_method: str
    uri: str
    user_agent: str
    raw_digest: str


@dataclass(frozen=True)
class WafFeedStatus:
    configured: bool
    healthy: bool
    stale: bool
    last_event_ts: int | None
    ingested_count: int
    error: str = ""


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _normalize_timestamp_seconds(raw_ts: Any) -> int:
    if type(raw_ts) is not int or isinstance(raw_ts, bool) or raw_ts < 0:
        raise ValueError("invalid_waf_timestamp")
    # AWS WAF JSON logs emit millisecond timestamps (>= 1e12).
    ts_sec = raw_ts // 1000 if raw_ts >= 1_000_000_000_000 else raw_ts
    if not 0 <= ts_sec < 2**63:
        raise ValueError("invalid_waf_timestamp")
    return ts_sec


def _classify_aws_waf_labels(
    labels: tuple[str, ...],
    rule_groups: tuple[str, ...],
    terminating_rule_id: str,
) -> frozenset[str]:
    cats: set[str] = set()
    for lbl in labels:
        low = lbl.lower()
        if low.startswith("awswaf:managed:aws:amazon-ip-list:"):
            cats.add("aof_ip_reputation")
        elif low.startswith("awswaf:managed:aws:anonymous-ip-list:"):
            cats.add("anonymous_ip")
        elif low.startswith("awswaf:managed:aws:bot-control:"):
            cats.add("bot_control")
        elif "rate" in low:
            cats.add("rate_based")

    joined_rules = " ".join((*rule_groups, terminating_rule_id)).lower()
    if "amazonipreputationlist" in joined_rules or "awsmanagedipreputationlist" in joined_rules:
        cats.add("aof_ip_reputation")
    if "anonymousiplist" in joined_rules:
        cats.add("anonymous_ip")
    if "botcontrol" in joined_rules:
        cats.add("bot_control")
    if re.search(r"\brate(?:[-_]?based|[-_]?limit)", joined_rules):
        cats.add("rate_based")
    return frozenset(cats)


def _extract_sanitized_headers(raw_headers: Any) -> tuple[str, tuple[tuple[str, str], ...]]:
    user_agent = ""
    cleaned: list[tuple[str, str]] = []
    if isinstance(raw_headers, list):
        for item in raw_headers[:64]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()[:128]
            val = str(item.get("value", ""))[:512]
            if not name:
                continue
            if name.lower() in _SENSITIVE_HEADER_NAMES:
                val = "[REDACTED:HEADER]"
            else:
                val = rag_guard.sanitize_for_model_context(val)[:512]
            if name.lower() == "user-agent":
                user_agent = val
            cleaned.append((name, val))
    elif isinstance(raw_headers, dict):
        for name_raw, val_raw in list(raw_headers.items())[:64]:
            name = str(name_raw).strip()[:128]
            val = str(val_raw)[:512]
            if not name:
                continue
            if name.lower() in _SENSITIVE_HEADER_NAMES:
                val = "[REDACTED:HEADER]"
            else:
                val = rag_guard.sanitize_for_model_context(val)[:512]
            if name.lower() == "user-agent":
                user_agent = val
            cleaned.append((name, val))
    return user_agent, tuple(cleaned)


def parse_aws_waf_log_record(
    record: dict[str, Any],
    *,
    source_kind: str = "aws_waf_log",
) -> WafSignal:
    """Parse an AWS WAF v2 JSON log record or AWS Network Firewall EVE alert into WafSignal."""
    if not isinstance(record, dict):
        raise ValueError("waf_record_must_be_dict")
    raw_digest = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()

    # Support AWS Network Firewall EVE JSON alerts compatibly with sensors.observe("eve", ...).
    if record.get("event_type") == "alert" and isinstance(record.get("alert"), dict):
        src_ip = str(record.get("src_ip", "")).strip()
        canon_ip, _ = aof_guard.canonical_ip_and_cidr(src_ip)
        if canon_ip is None:
            raise ValueError("invalid_eve_client_ip")
        raw_ts = record.get("ts") or record.get("timestamp")
        if type(raw_ts) is int:
            ts = _normalize_timestamp_seconds(raw_ts)
        else:
            ts = 0
        alert_obj = record["alert"]
        sig = rag_guard.sanitize_for_model_context(str(alert_obj.get("signature", "eve_alert")))[:128]
        cat = rag_guard.sanitize_for_model_context(str(alert_obj.get("category", "network_threat")))[:128]
        act_raw = str(alert_obj.get("action", "blocked")).upper()
        action = "BLOCK" if act_raw in {"BLOCKED", "BLOCK", "DROP"} else "COUNT"
        return WafSignal(
            source_kind="aws_network_firewall_eve",
            ts=ts,
            client_ip=canon_ip,
            action=action,
            terminating_rule_id=sig,
            rule_group_list=(cat,),
            labels=(f"eve:{cat.lower()}",),
            categories=frozenset({"network_firewall_threat"}),
            http_method=str(record.get("http", {}).get("http_method", "GET"))[:16]
            if isinstance(record.get("http"), dict)
            else "GET",
            uri=rag_guard.sanitize_for_model_context(
                str(record.get("http", {}).get("url", "/"))
            )[:512]
            if isinstance(record.get("http"), dict)
            else "/",
            user_agent=rag_guard.sanitize_for_model_context(
                str(record.get("http", {}).get("http_user_agent", ""))
            )[:256]
            if isinstance(record.get("http"), dict)
            else "",
            raw_digest=raw_digest,
        )

    ts = _normalize_timestamp_seconds(record.get("timestamp"))
    action = str(record.get("action", "")).strip().upper()
    if action not in VALID_WAF_ACTIONS:
        raise ValueError(f"invalid_waf_action:{action!r}")

    http_req = record.get("httpRequest")
    if not isinstance(http_req, dict):
        raise ValueError("missing_httpRequest")
    client_ip_raw = str(http_req.get("clientIp", "")).strip()
    canon_ip, _ = aof_guard.canonical_ip_and_cidr(client_ip_raw)
    if canon_ip is None:
        raise ValueError("invalid_waf_client_ip")

    method = str(http_req.get("httpMethod", "GET")).strip().upper()[:16] or "GET"
    raw_uri = str(http_req.get("uri", "/"))
    raw_args = str(http_req.get("args", ""))
    full_uri = f"{raw_uri}?{raw_args}" if raw_args and "?" not in raw_uri else raw_uri
    safe_uri = rag_guard.sanitize_for_model_context(full_uri)[:1024]
    user_agent, _ = _extract_sanitized_headers(http_req.get("headers", ()))

    terminating_rule = rag_guard.sanitize_for_model_context(
        str(record.get("terminatingRuleId", "Default_Action"))
    )[:128]

    rg_names: list[str] = []
    raw_rgs = record.get("ruleGroupList", [])
    if isinstance(raw_rgs, list):
        for rg_item in raw_rgs[:32]:
            if isinstance(rg_item, dict):
                rg_id = str(rg_item.get("ruleGroupId", "")).strip()
                if rg_id:
                    rg_names.append(rag_guard.sanitize_for_model_context(rg_id)[:128])
                term = rg_item.get("terminatingRule")
                if isinstance(term, dict) and term.get("ruleId"):
                    rg_names.append(rag_guard.sanitize_for_model_context(str(term["ruleId"]))[:128])
            elif isinstance(rg_item, str) and rg_item.strip():
                rg_names.append(rag_guard.sanitize_for_model_context(rg_item.strip())[:128])

    labels_list: list[str] = []
    raw_labels = record.get("labels", [])
    if isinstance(raw_labels, list):
        for lbl in raw_labels[:MAX_LABELS_PER_SIGNAL]:
            if isinstance(lbl, dict) and isinstance(lbl.get("name"), str):
                name = lbl["name"].strip()
                if name:
                    labels_list.append(rag_guard.sanitize_for_model_context(name)[:160])
            elif isinstance(lbl, str) and lbl.strip():
                labels_list.append(rag_guard.sanitize_for_model_context(lbl.strip())[:160])

    labels_tuple = tuple(dict.fromkeys(labels_list))
    rg_tuple = tuple(dict.fromkeys(rg_names))
    cats = _classify_aws_waf_labels(labels_tuple, rg_tuple, terminating_rule)

    return WafSignal(
        source_kind=source_kind,
        ts=ts,
        client_ip=canon_ip,
        action=action,
        terminating_rule_id=terminating_rule,
        rule_group_list=rg_tuple,
        labels=labels_tuple,
        categories=cats,
        http_method=method,
        uri=safe_uri,
        user_agent=user_agent,
        raw_digest=raw_digest,
    )


def waf_signal_to_aof_event(signal: WafSignal) -> aof_guard.AofRequestEvent:
    path_part, _, query_part = signal.uri.partition("?")
    return aof_guard.AofRequestEvent(
        ts=signal.ts,
        source_ip=signal.client_ip,
        method=signal.http_method,
        path=path_part or "/",
        query=query_part,
        user_agent=signal.user_agent,
        waf_signals=(signal,),
    )


def ingest_aws_waf_log_file(
    path: Path | str,
    *,
    db: log.DB | None = None,
    policy: aof_guard.AofPolicy | None = None,
    alarm: Callable[[str], None] | None = None,
    max_bytes: int = MAX_WAF_LOG_BYTES,
    max_records: int = MAX_WAF_RECORDS,
) -> tuple[tuple[WafSignal, ...], tuple[aof_guard.AofAssessment, ...]]:
    """Safely read & ingest an AWS WAF JSON/NDJSON log file (O_NOFOLLOW, bounded, no private/)."""
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    p = Path(path)
    if p.is_symlink() or surface.is_private_path(p.resolve(strict=False)):
        raise ValueError("symlink_or_private_waf_log_rejected")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(str(p), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("waf_log_not_regular_file")
        if st.st_size > max_bytes:
            raise ValueError("waf_log_oversize")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > max_bytes:
        raise ValueError("waf_log_oversize")
    text = raw.decode("utf-8").strip()
    if not text:
        return (), ()

    records: list[dict[str, Any]] = []
    if text.startswith("["):
        parsed = json.loads(text, object_pairs_hook=_unique_json_pairs)
        if not isinstance(parsed, list) or len(parsed) > max_records:
            raise ValueError("invalid_waf_log_batch")
        for item in parsed:
            if not isinstance(item, dict):
                raise ValueError("invalid_waf_log_entry")
            records.append(item)
    else:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) > max_records:
            raise ValueError("waf_log_record_cap_exceeded")
        for ln in lines:
            item = json.loads(ln, object_pairs_hook=_unique_json_pairs)
            if not isinstance(item, dict):
                raise ValueError("invalid_waf_log_entry")
            records.append(item)

    signals: list[WafSignal] = []
    assessments: list[aof_guard.AofAssessment] = []
    for rec in records:
        sig = parse_aws_waf_log_record(rec, source_kind="aws_waf_log")
        signals.append(sig)
        if db is not None:
            assessments.append(
                aof_guard.evaluate_request(db, waf_signal_to_aof_event(sig), policy=policy, alarm=alarm)
            )
    return tuple(signals), tuple(assessments)


def verify_and_parse_waf_webhook(
    raw_body: bytes,
    *,
    signature_hex: str,
    signed_ts: int,
    hmac_key: bytes,
    now: int,
    max_skew_seconds: int = 60,
    db: log.DB | None = None,
    alarm: Callable[[str], None] | None = None,
) -> tuple[WafSignal, ...]:
    """Authenticate an AWS WAF webhook envelope via HMAC-SHA256 + anti-replay timestamp skew
    + strict duplicate-key-free JSON parsing. Fails closed on any mismatch.
    """
    def _deny(exc_cls: type[Exception], reason: str) -> None:
        if db is not None and type(now) is int and now >= 0:
            try:
                log.notice(db, "uplink", "denial", uuid4().hex, now)
            except sqlite3.Error:
                pass
        if alarm is not None:
            alarm(f"WAF_WEBHOOK_DENIED:{reason}")
        raise exc_cls(reason)

    if type(raw_body) is not bytes or not raw_body or len(raw_body) > MAX_WEBHOOK_BYTES:
        _deny(ValueError, "invalid_webhook_body_size")
    if type(hmac_key) is not bytes or len(hmac_key) < 16:
        _deny(ValueError, "weak_webhook_hmac_key")
    if type(signature_hex) is not str or not re.fullmatch(r"[0-9a-fA-F]{64}", signature_hex.strip()):
        _deny(PermissionError, "invalid_webhook_signature_format")
    if type(signed_ts) is not int or type(now) is not int or signed_ts < 0 or now < 0:
        _deny(ValueError, "invalid_webhook_clock")
    if type(max_skew_seconds) is not int or max_skew_seconds < 0:
        _deny(ValueError, "invalid_max_skew")
    if abs(now - signed_ts) > max_skew_seconds:
        _deny(PermissionError, "webhook_timestamp_replay_skew")

    expected = hmac.new(hmac_key, f"{signed_ts}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_hex.strip().lower()):
        _deny(PermissionError, "webhook_hmac_mismatch")

    try:
        payload = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_unique_json_pairs)
    except (UnicodeDecodeError, ValueError) as exc:
        _deny(ValueError, f"webhook_json_error:{exc}")

    if isinstance(payload, dict) and "records" in payload and isinstance(payload["records"], list):
        items = payload["records"]
    elif isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = [payload]
    else:
        _deny(ValueError, "webhook_invalid_root")
        return ()

    if len(items) > 1000:
        _deny(ValueError, "webhook_batch_too_large")
    signals: list[WafSignal] = []
    for item in items:
        try:
            signals.append(parse_aws_waf_log_record(item, source_kind="aws_waf_webhook"))
        except ValueError as exc:
            _deny(ValueError, f"webhook_record_invalid:{exc}")
    return tuple(signals)


def parse_trusted_proxy_waf_headers(
    headers: Iterable[tuple[str, str]] | dict[str, str],
    *,
    peer_ip: str,
    now: int,
    trusted_proxy_cidrs: tuple[str, ...] = (),
    trusted_edge: bool = False,
    header_hmac: str | None = None,
    hmac_key: bytes | None = None,
) -> tuple[WafSignal | None, bool]:
    """Extract AWS WAF proxy headers ONLY from explicitly trusted peers.
    Disabled by default: any x-amzn-waf-* header from an untrusted peer (or failing HMAC)
    is stripped/ignored and returned as a WAF_HEADER_SPOOF_ATTEMPT signal!
    """
    hdr_list = list(headers.items()) if isinstance(headers, dict) else list(headers)
    waf_hdrs = {
        str(k).strip().lower(): str(v).strip()
        for k, v in hdr_list
        if str(k).strip().lower().startswith("x-amzn-waf-")
    }
    if not waf_hdrs:
        return None, False

    canon_peer, _ = aof_guard.canonical_ip_and_cidr(peer_ip)
    peer_ip_obj = network_guard._parse_ip_safe(peer_ip) if type(peer_ip) is str else None
    peer_trusted = False
    if peer_ip_obj is not None and trusted_proxy_cidrs:
        for cidr in trusted_proxy_cidrs:
            try:
                if peer_ip_obj in ipaddress.ip_network(cidr, strict=False):
                    peer_trusted = True
                    break
            except ValueError:
                continue
    elif trusted_edge and peer_ip_obj is not None:
        peer_trusted = True

    hmac_ok = True
    if hmac_key is not None:
        canonical_hdr_payload = json.dumps(waf_hdrs, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected = hmac.new(hmac_key, canonical_hdr_payload, hashlib.sha256).hexdigest()
        hmac_ok = (
            type(header_hmac) is str
            and len(header_hmac.strip()) == 64
            and hmac.compare_digest(expected, header_hmac.strip().lower())
        )

    if not peer_trusted or not hmac_ok:
        spoof_ip = canon_peer or "0.0.0.0"
        digest = hashlib.sha256(
            json.dumps({"peer": spoof_ip, "waf_hdrs": waf_hdrs}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        spoof_signal = WafSignal(
            source_kind="aws_waf_header_envelope",
            ts=now if type(now) is int and now >= 0 else 0,
            client_ip=spoof_ip,
            action="BLOCK",
            terminating_rule_id="WAF_HEADER_SPOOF_ATTEMPT",
            rule_group_list=(),
            labels=("karak:waf_header_spoof_attempt",),
            categories=frozenset({"waf_header_spoof_attempt"}),
            http_method="GET",
            uri="/",
            user_agent="",
            raw_digest=digest,
        )
        return spoof_signal, True

    # Trusted proxy header envelope.
    client_ip_hdr = waf_hdrs.get("x-amzn-waf-client-ip") or (canon_peer or "0.0.0.0")
    canon_client, _ = aof_guard.canonical_ip_and_cidr(client_ip_hdr)
    if canon_client is None:
        canon_client = canon_peer or "0.0.0.0"
    raw_action = waf_hdrs.get("x-amzn-waf-action", "COUNT").upper()
    action = raw_action if raw_action in VALID_WAF_ACTIONS else "COUNT"
    raw_labels = [
        rag_guard.sanitize_for_model_context(lbl.strip())[:160]
        for lbl in waf_hdrs.get("x-amzn-waf-labels", "").split(",")
        if lbl.strip()
    ][:MAX_LABELS_PER_SIGNAL]
    rule_id = rag_guard.sanitize_for_model_context(
        waf_hdrs.get("x-amzn-waf-terminating-rule", "TrustedProxyWAF")
    )[:128]
    labels_t = tuple(dict.fromkeys(raw_labels))
    cats = _classify_aws_waf_labels(labels_t, (), rule_id)
    digest = hashlib.sha256(
        json.dumps({"client": canon_client, "waf_hdrs": waf_hdrs}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return (
        WafSignal(
            source_kind="aws_waf_header_envelope",
            ts=now if type(now) is int and now >= 0 else 0,
            client_ip=canon_client,
            action=action,
            terminating_rule_id=rule_id,
            rule_group_list=(),
            labels=labels_t,
            categories=cats,
            http_method="GET",
            uri="/",
            user_agent="",
            raw_digest=digest,
        ),
        False,
    )


def check_waf_feed_status(
    last_event_ts: int | None,
    now: int,
    *,
    ttl_seconds: int = 300,
    configured: bool = True,
    ingested_count: int = 0,
) -> WafFeedStatus:
    """Evaluate optional AWS WAF feed freshness; staleness triggers OBSERVATION_GAP."""
    if not configured:
        return WafFeedStatus(False, True, False, None, 0, "")
    if type(now) is not int or now < 0 or type(ttl_seconds) is not int or ttl_seconds <= 0:
        return WafFeedStatus(True, False, True, last_event_ts, ingested_count, "invalid_clock_or_ttl")
    if last_event_ts is None or type(last_event_ts) is not int:
        return WafFeedStatus(True, False, True, None, ingested_count, "waf_feed_missing")
    if now < last_event_ts or (now - last_event_ts) > ttl_seconds:
        return WafFeedStatus(True, False, True, last_event_ts, ingested_count, "waf_feed_stale")
    return WafFeedStatus(True, True, False, last_event_ts, ingested_count, "")


def _validate_public_export_ip_or_cidr(raw: str) -> tuple[str | None, int | None]:
    """Validate an IP or CIDR for public AWS WAF IPSet export.
    Single IPs pass through AssetGate; CIDRs pass explicit ip_network global/non-IMDS/non-CGNAT checks.
    Returns (canonical_cidr, ip_version) or (None, None) if disallowed.
    """
    pat = raw.strip()
    if not pat:
        return None, None
    gate = network_guard.AssetGate()
    if "/" in pat:
        try:
            net = ipaddress.ip_network(pat, strict=False)
        except ValueError:
            return None, None
        if isinstance(net, ipaddress.IPv6Network):
            # Reject or unwrap IPv4-mapped, NAT64, 6to4, and Teredo prefixes that embed IPv4 targets.
            if any(net.overlaps(emb) for emb in _IPV4_EMBEDDED_V6_NETS):
                if net.prefixlen == 128:
                    unwrapped = network_guard._unwrap_ip(net.network_address)
                    if isinstance(unwrapped, ipaddress.IPv6Address):
                        # Teredo (2001::/32) client IPv4 is inverted last 32 bits; reject embedded tunnels safely.
                        return None, None
                    ok_u, _ = gate.evaluate(unwrapped.compressed)
                    if not ok_u:
                        return None, None
                    return f"{unwrapped.compressed}/32", 4
                return None, None
        if (
            not net.is_global
            or net.is_private
            or net.is_loopback
            or net.is_link_local
            or net.is_multicast
            or net.is_reserved
            or net.is_unspecified
        ):
            return None, None
        if isinstance(net, ipaddress.IPv4Network):
            if net.overlaps(_CGNAT_NET) or net.overlaps(_IMDS_V4_NET):
                return None, None
            return str(net), 4
        if net.overlaps(_IMDS_V6_NET):
            return None, None
        return str(net), 6

    ip_obj = network_guard._parse_ip_safe(pat)
    if ip_obj is None:
        return None, None
    if isinstance(ip_obj, ipaddress.IPv6Address) and any(ip_obj in emb for emb in _IPV4_EMBEDDED_V6_NETS):
        return None, None
    ok, _ = gate.evaluate(ip_obj.compressed)
    if not ok:
        return None, None
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return f"{ip_obj.compressed}/32", 4
    return f"{ip_obj.compressed}/128", 6


def export_aws_waf_rules(
    indicators: Iterable[aof_guard.AofIndicatorRule | str],
    *,
    fmt: str = "json",
    rate_limit: int = 1000,
    ip_set_name: str = "karak-aof-blocklist",
    web_acl_name: str = "karak-aof-layered-acl",
    output_path: Path | str | None = None,
) -> str:
    """Export read-only AWS WAFv2 layered Web ACL + IPSet templates (JSON or Terraform HCL).
    Strictly filters out RFC1918, loopback, link-local, IMDS, CGNAT, multicast, and reserved IPs/CIDRs,
    and rejects private/ output paths.
    """
    if fmt not in {"json", "terraform"}:
        raise ValueError("fmt must be 'json' or 'terraform'")
    if type(rate_limit) is not int or not (100 <= rate_limit <= 2_000_000_000):
        raise ValueError("invalid rate_limit")
    if output_path is not None and surface.is_private_path(output_path):
        raise PermissionError("private_path_forbidden")

    v4_cidrs: list[str] = []
    v6_cidrs: list[str] = []
    for item in indicators:
        if isinstance(item, aof_guard.AofIndicatorRule):
            if not item.enabled or item.kind not in {"ip", "cidr"}:
                continue
            raw_pat = item.pattern
        elif isinstance(item, str):
            raw_pat = item
        else:
            continue
        cidr_str, version = _validate_public_export_ip_or_cidr(raw_pat)
        if cidr_str is None:
            continue
        if version == 4 and cidr_str not in v4_cidrs:
            v4_cidrs.append(cidr_str)
        elif version == 6 and cidr_str not in v6_cidrs:
            v6_cidrs.append(cidr_str)

    v4_cidrs.sort()
    v6_cidrs.sort()
    safe_acl = re.sub(r"[^a-zA-Z0-9_-]", "-", web_acl_name)[:64] or "karak-aof-acl"
    safe_ipset = re.sub(r"[^a-zA-Z0-9_-]", "-", ip_set_name)[:64] or "karak-aof-ipset"

    if fmt == "json":
        doc = {
            "WebACL": {
                "Name": safe_acl,
                "Scope": "REGIONAL",
                "DefaultAction": {"Allow": {}},
                "Rules": [
                    {
                        "Name": "AWS-AWSManagedRulesAmazonIpReputationList",
                        "Priority": 10,
                        "OverrideAction": {"None": {}},
                        "Statement": {
                            "ManagedRuleGroupStatement": {
                                "VendorName": "AWS",
                                "Name": "AWSManagedRulesAmazonIpReputationList",
                            }
                        },
                    },
                    {
                        "Name": "AWS-AWSManagedRulesAnonymousIpList",
                        "Priority": 20,
                        "OverrideAction": {"None": {}},
                        "Statement": {
                            "ManagedRuleGroupStatement": {
                                "VendorName": "AWS",
                                "Name": "AWSManagedRulesAnonymousIpList",
                            }
                        },
                    },
                    {
                        "Name": "AWS-AWSManagedRulesBotControlRuleSet",
                        "Priority": 30,
                        "OverrideAction": {"None": {}},
                        "Statement": {
                            "ManagedRuleGroupStatement": {
                                "VendorName": "AWS",
                                "Name": "AWSManagedRulesBotControlRuleSet",
                            }
                        },
                    },
                    {
                        "Name": "Karak-AOF-RateLimit",
                        "Priority": 40,
                        "Action": {"Block": {}},
                        "Statement": {
                            "RateBasedStatement": {
                                "Limit": rate_limit,
                                "AggregateKeyType": "IP",
                            }
                        },
                    },
                    {
                        "Name": "Karak-AOF-Confirmed-IPSet-V4",
                        "Priority": 50,
                        "Action": {"Block": {}},
                        "Statement": {
                            "IPSetReferenceStatement": {
                                "ARN": f"arn:aws:wafv2:REGION:ACCOUNT:regional/ipset/{safe_ipset}-v4/PLACEHOLDER"
                            }
                        },
                    },
                ],
            },
            "IPSets": {
                f"{safe_ipset}-v4": {"IPAddressVersion": "IPV4", "Addresses": v4_cidrs},
                f"{safe_ipset}-v6": {"IPAddressVersion": "IPV6", "Addresses": v6_cidrs},
            },
        }
        rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    else:
        v4_hcl = ", ".join(json.dumps(c) for c in v4_cidrs)
        v6_hcl = ", ".join(json.dumps(c) for c in v6_cidrs)
        rendered = (
            f'resource "aws_wafv2_ip_set" "{safe_ipset.replace("-", "_")}_v4" {{\n'
            f'  name               = "{safe_ipset}-v4"\n'
            '  scope              = "REGIONAL"\n'
            '  ip_address_version = "IPV4"\n'
            f"  addresses          = [{v4_hcl}]\n"
            "}\n\n"
            f'resource "aws_wafv2_ip_set" "{safe_ipset.replace("-", "_")}_v6" {{\n'
            f'  name               = "{safe_ipset}-v6"\n'
            '  scope              = "REGIONAL"\n'
            '  ip_address_version = "IPV6"\n'
            f"  addresses          = [{v6_hcl}]\n"
            "}\n\n"
            f'resource "aws_wafv2_web_acl" "{safe_acl.replace("-", "_")}" {{\n'
            f'  name  = "{safe_acl}"\n'
            '  scope = "REGIONAL"\n'
            "  default_action { allow {} }\n"
            "  # Layer 1: AWSManagedRulesAmazonIpReputationList (includes AWSManagedIPReputationList AOF coverage)\n"
            "  # Layer 2: AWSManagedRulesAnonymousIpList (VPN/TOR/hosting proxies)\n"
            "  # Layer 3: AWSManagedRulesBotControlRuleSet\n"
            f"  # Layer 4: RateBasedStatement (limit = {rate_limit})\n"
            f'  # Layer 5: IPSetReferenceStatement ({safe_ipset}-v4 / {safe_ipset}-v6)\n'
            "}\n"
        )

    if output_path is not None:
        out_p = Path(output_path)
        if surface.is_private_path(out_p) or out_p.is_symlink() or surface.is_private_path(out_p.resolve(strict=False)):
            raise PermissionError("private_path_forbidden")
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.karak_tmp_{uuid4().hex[:10]}")
        fd = os.open(
            str(tmp_p),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
            0o600,
        )
        try:
            encoded = rendered.encode("utf-8")
            view = memoryview(encoded)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short_write_failed")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_p, out_p)
        except Exception:
            if fd >= 0:
                os.close(fd)
            tmp_p.unlink(missing_ok=True)
            raise

    return rendered
