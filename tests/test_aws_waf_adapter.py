"""Comprehensive unit & integration tests for M2 & M4: karak/adapters/aws_waf.py,
GuardDaemon offline/stale-feed/waf_feed integration, and CLI waf commands.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from karak import aof_guard, cli, guard_loop, ledger, llm_pool, model_assurance
from karak.adapters import aws_waf


def _sample_waf_record(
    *,
    ts_ms: int = 1_798_320_000_000,
    client_ip: str = "203.0.113.55",
    action: str = "COUNT",
    labels: list[str] | None = None,
    uri: str = "/api/v1/users",
    user_agent: str = "python-httpx/0.28",
) -> dict[str, Any]:
    return {
        "timestamp": ts_ms,
        "action": action,
        "terminatingRuleId": "Default_Action",
        "ruleGroupList": [{"ruleGroupId": "AWS#AWSManagedRulesAmazonIpReputationList"}],
        "labels": [{"name": lbl} for lbl in (labels or [])],
        "httpRequest": {
            "clientIp": client_ip,
            "httpMethod": "GET",
            "uri": uri,
            "headers": [
                {"name": "User-Agent", "value": user_agent},
                {"name": "Authorization", "value": "Bearer " + "example-tok-" + "0" * 12},
            ],
        },
    }


def test_aws_waf_log_and_eve_parsing_redaction_and_batch_ingest(tmp_path: Path) -> None:
    rec = _sample_waf_record(
        labels=[
            "awswaf:managed:aws:amazon-ip-list:AWSManagedIPReputationList",
            "awswaf:managed:aws:anonymous-ip-list:AnonymousIPList",
            "awswaf:managed:aws:bot-control:bot:category:scraping_framework",
        ],
        uri="/api/v1/items?path=/Users/dev/private/secret.txt",
    )
    sig = aws_waf.parse_aws_waf_log_record(rec)
    assert sig.ts == 1_798_320_000
    assert sig.client_ip == "203.0.113.55"
    assert {"aof_ip_reputation", "anonymous_ip", "bot_control"} <= sig.categories
    assert "/private/" not in sig.uri

    # AWS Network Firewall EVE JSON alert compatibility.
    eve_sig = aws_waf.parse_aws_waf_log_record(
        {
            "event_type": "alert",
            "ts": 1_798_320_001,
            "src_ip": "198.51.100.44",
            "alert": {"signature": "AOF Recon Sweep", "category": "Attempted Info Leak", "action": "blocked"},
            "http": {"http_method": "GET", "url": "/.env", "http_user_agent": "Strix/1.0"},
        }
    )
    assert eve_sig.source_kind == "aws_network_firewall_eve"
    assert "network_firewall_threat" in eve_sig.categories

    # NDJSON file ingestion + CLI waf ingest + private/ rejection.
    log_file = tmp_path / "waf.ndjson"
    log_file.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    with closing(ledger.open_db()) as db:
        sigs, assessments = aws_waf.ingest_aws_waf_log_file(log_file, db=db)
    assert len(sigs) == 1 and len(assessments) == 1
    assert assessments[0].verdict == aof_guard.AofVerdict.BLOCK

    with pytest.raises(PermissionError, match="private_path_forbidden"):
        aws_waf.ingest_aws_waf_log_file(tmp_path / "private" / "waf.ndjson")
    assert cli.main(["waf", "ingest", str(log_file)]) == 2
    assert cli.main(["waf", "ingest", str(tmp_path / "private" / "waf.ndjson")]) == 1


def test_aws_waf_webhook_anti_replay_duplicate_key_and_header_spoofing() -> None:
    key = b"karak-waf-webhook-secret-32bytes"
    rec = _sample_waf_record(
        ts_ms=1_000_000,
        labels=["awswaf:managed:aws:amazon-ip-list:AWSManagedIPReputationList"],
    )
    body = json.dumps(rec).encode("utf-8")
    sig_hex = hmac.new(key, b"1000." + body, hashlib.sha256).hexdigest()

    with closing(ledger.open_db()) as db:
        parsed = aws_waf.verify_and_parse_waf_webhook(
            body, signature_hex=sig_hex, signed_ts=1000, hmac_key=key, now=1020, db=db
        )
        assert len(parsed) == 1 and "aof_ip_reputation" in parsed[0].categories

        # Bad HMAC rejected.
        with pytest.raises(PermissionError, match="webhook_hmac_mismatch"):
            aws_waf.verify_and_parse_waf_webhook(
                body, signature_hex="a" * 64, signed_ts=1000, hmac_key=key, now=1020, db=db
            )

        # Stale timestamp (replay) rejected.
        with pytest.raises(PermissionError, match="webhook_timestamp_replay_skew"):
            aws_waf.verify_and_parse_waf_webhook(
                body, signature_hex=sig_hex, signed_ts=1000, hmac_key=key, now=1200, db=db
            )

        # Duplicate JSON key rejected.
        dup_body = b'{"action":"ALLOW","action":"BLOCK","timestamp":1000,"httpRequest":{"clientIp":"203.0.113.1"}}'
        dup_sig = hmac.new(key, b"1000." + dup_body, hashlib.sha256).hexdigest()
        with pytest.raises(ValueError, match="duplicate_json_key"):
            aws_waf.verify_and_parse_waf_webhook(
                dup_body, signature_hex=dup_sig, signed_ts=1000, hmac_key=key, now=1000, db=db
            )

        # Oversize body rejected.
        big_body = b"{" + b" " * (aws_waf.MAX_WEBHOOK_BYTES + 10) + b"}"
        with pytest.raises(ValueError, match="invalid_webhook_body_size"):
            aws_waf.verify_and_parse_waf_webhook(
                big_body, signature_hex=sig_hex, signed_ts=1000, hmac_key=key, now=1000, db=db
            )

        # Untrusted peer spoofing X-Amzn-Waf-Action: ALLOW is flagged as WAF_HEADER_SPOOF_ATTEMPT!
        spoof_sig, is_spoof = aws_waf.parse_trusted_proxy_waf_headers(
            [("X-Amzn-Waf-Action", "ALLOW"), ("X-Amzn-Waf-Labels", "awswaf:clean")],
            peer_ip="203.0.113.99",
            now=1000,
            trusted_proxy_cidrs=("10.0.0.0/8",),
        )
        assert is_spoof is True and spoof_sig is not None
        assert "waf_header_spoof_attempt" in spoof_sig.categories
        ass = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(ts=1000, source_ip="203.0.113.99", path="/summary", waf_signals=(spoof_sig,)),
        )
        assert ass.hold_triggered and "SIGNATURE_INDICATOR:WAF_HEADER_SPOOF_ATTEMPT" in ass.matched_signals

        # Trusted proxy peer with valid HMAC passes cleanly.
        trusted_hdrs = {
            "x-amzn-waf-action": "COUNT",
            "x-amzn-waf-client-ip": "198.51.100.77",
            "x-amzn-waf-labels": "awswaf:managed:aws:amazon-ip-list:AWSManagedIPReputationList",
        }
        hdr_mac = hmac.new(key, json.dumps(trusted_hdrs, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()
        ok_sig, ok_spoof = aws_waf.parse_trusted_proxy_waf_headers(
            trusted_hdrs,
            peer_ip="10.0.1.5",
            now=1000,
            trusted_proxy_cidrs=("10.0.0.0/8",),
            header_hmac=hdr_mac,
            hmac_key=key,
        )
        assert not ok_spoof and ok_sig is not None
        assert ok_sig.client_ip == "198.51.100.77" and "aof_ip_reputation" in ok_sig.categories


def test_guard_daemon_offline_parity_waf_feed_staleness_and_clean_recovery(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "m.py").write_text("X = 1\n", encoding="utf-8")

    # 1. Standalone offline (waf_feed=None): clean idle with 0 model calls.
    model_calls = 0

    def _llm(_req: dict[str, Any]) -> dict[str, Any]:
        nonlocal model_calls
        model_calls += 1
        return {"action": "HOLD", "confidence": 0.9, "rationale": "ok"}

    gw = model_assurance.AssuranceGateway(
        llm_pool.ModelPool([llm_pool.ModelProfile("p1", "p", "m", 1, 4096, _llm)]),
        timeout=0.5,
    )

    feed_state: dict[str, Any] = {"ts": 100, "items": ()}

    def _feed() -> tuple[int | None, tuple[Any, ...]]:
        return feed_state["ts"], feed_state["items"]

    waf_file = tmp_path / "edge_waf.ndjson"
    waf_file.write_text("", encoding="utf-8")

    with closing(ledger.open_db()) as db:
        daemon = guard_loop.GuardDaemon(
            db,
            repo_root=tmp_path,
            integrity_root=pkg,
            assurance_gateway=gw,
            aof_policy=aof_guard.AofPolicy(),
            waf_feed=_feed,
            waf_feed_ttl_seconds=60,
        )
        # Register file-backed waf_feed target: must NOT crash create_snapshot()!
        daemon.register_target(guard_loop.GuardTarget(target_id="waf-file", kind="waf_feed", path=waf_file))

        # Fresh empty feed -> idle, 0 model calls.
        r0 = daemon.run_cycle(now=120)
        assert r0.idle is True and r0.model_calls == 0 and model_calls == 0

        # Stale WAF feed -> OBSERVATION_GAP + HOLD:__aws_waf__ with 0 model calls!
        r_stale = daemon.run_cycle(now=500)
        assert "OBSERVATION_GAP" in r_stale.anomalies
        assert "HOLD:__aws_waf__" in r_stale.holds_triggered
        assert r_stale.model_calls == 0 and model_calls == 0

        # Feed recovers -> stale hold clears automatically on clean cycle!
        feed_state["ts"] = 510
        r_rec = daemon.run_cycle(now=520)
        assert r_rec.idle is True and daemon.active_holds() == ()


def test_export_aws_waf_rules_json_terraform_filters_internal_and_cli(tmp_path: Path) -> None:
    mixed = [
        "93.184.216.25",
        "93.184.217.0/24",
        "2001:4860:4860::8888",
        "10.0.0.1",
        "10.0.0.0/8",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "169.254.0.0/16",
        "100.64.0.1",
        "100.64.0.0/10",
        "224.0.0.1",
        "fd00:ec2::254",
    ]
    out_json = tmp_path / "waf_acl.json"
    rendered_json = aws_waf.export_aws_waf_rules(mixed, fmt="json", rate_limit=500, output_path=out_json)
    doc = json.loads(rendered_json)
    assert doc["IPSets"]["karak-aof-blocklist-v4"]["Addresses"] == ["93.184.216.25/32", "93.184.217.0/24"]
    assert doc["IPSets"]["karak-aof-blocklist-v6"]["Addresses"] == ["2001:4860:4860::8888/128"]
    rule_names = {r["Name"] for r in doc["WebACL"]["Rules"]}
    assert "AWS-AWSManagedRulesAmazonIpReputationList" in rule_names
    assert "AWS-AWSManagedRulesAnonymousIpList" in rule_names
    assert "AWS-AWSManagedRulesBotControlRuleSet" in rule_names
    assert out_json.is_file()

    tf = aws_waf.export_aws_waf_rules(mixed, fmt="terraform", rate_limit=750)
    assert 'resource "aws_wafv2_ip_set"' in tf and "93.184.217.0/24" in tf
    assert "169.254.169.254" not in tf and "10.0.0.1" not in tf and "100.64.0.1" not in tf

    # Private output path rejected in both library & CLI.
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        aws_waf.export_aws_waf_rules(mixed, output_path=tmp_path / "private" / "acl.json")
    assert cli.main(["waf", "export-rules", "--format", "json", "--out", str(tmp_path / "private" / "acl.json")]) == 1
    assert cli.main(["waf", "export-rules", "--format", "terraform", "--out", str(tmp_path / "out.tf")]) == 0
