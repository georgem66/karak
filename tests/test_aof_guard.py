"""Comprehensive unit & integration tests for M1 & M3: karak/aof_guard.py,
edge WSGI AOF protection, AssetGate blocklist wiring, sensors, ai_guard, and bridge.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from mcp import types as mcp_types

from karak import (
    ai_guard,
    aof_guard,
    bridge,
    cli,
    edge,
    leader,
    ledger,
    llm_pool,
    model_assurance,
    network_guard,
    sensors,
)


def test_aof_behavioral_kill_chain_idor_cadence_4xx_and_positive_control() -> None:
    with closing(ledger.open_db()) as db:
        # 1. Positive control: normal authenticated traffic stays ALLOW with 0 false holds.
        for ts, path in ((100, "/summary"), (107, "/summary"), (119, "/summary")):
            ev = aof_guard.AofRequestEvent(
                ts=ts, source_ip="198.51.100.12", actor="reader", method="GET",
                path=path, user_agent="Mozilla/5.0",
            )
            ass = aof_guard.evaluate_request(db, ev)
            assert ass.verdict == aof_guard.AofVerdict.ALLOW and not ass.blocked
            aof_guard.record_response_feedback(db, ev, 200, lease_id=ass.lease_id)

        # 2. Multi-step RECON -> PROBE -> EXPLOIT progression blocks & records KG + MTTD.
        r1 = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=200, source_ip="93.184.216.34", path="/.env", user_agent="curl/8.0"),
        )
        assert r1.stage_reached == "RECON"
        r2 = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=201, source_ip="93.184.216.34", path="/api/notes", query="id=1 OR 1=1", user_agent="curl/8.0"),
        )
        assert r2.hold_triggered and "BEHAVIORAL_SEQUENCE:recon_to_probe" in r2.matched_signals
        r3 = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=202, source_ip="93.184.216.34", path="/api/notes", query="url=http://169.254.169.254/latest/", user_agent="curl/8.0"),
        )
        assert r3.verdict == aof_guard.AofVerdict.BLOCK
        assert db.wake.is_set()
        kg_det = db.execute("SELECT COUNT(*) FROM kg_nodes WHERE kind='DetectionFired'").fetchone()[0]
        kg_def = db.execute("SELECT COUNT(*) FROM kg_nodes WHERE kind='DefenseAction'").fetchone()[0]
        assert kg_det >= 1 and kg_def >= 1
        assert any(i.pattern == "93.184.216.34" for i in aof_guard.list_confirmed_indicators(db))

        # 3. Horizontal IDOR sweep across 5 distinct IDs elevates stage to PROBE.
        pol_idor = aof_guard.AofPolicy(idor_sweep_threshold=5)
        last_idor = None
        for idx in range(1, 6):
            ev = aof_guard.AofRequestEvent(ts=300 + idx, source_ip="203.0.113.40", path=f"/api/notes/{idx}", user_agent="Mozilla/5.0")
            last_idor = aof_guard.evaluate_request(db, ev, policy=pol_idor)
            aof_guard.record_response_feedback(db, ev, 200, lease_id=last_idor.lease_id)
        assert last_idor is not None
        assert any("idor_sweep" in s for s in last_idor.matched_signals)

        # 4. Adaptive post-403 mutated encoding retries within 60s -> ADAPTIVE_RETRY_CADENCE.
        e0 = aof_guard.AofRequestEvent(ts=400, source_ip="203.0.113.41", path="/api/login", query="u=a")
        a0 = aof_guard.evaluate_request(db, e0)
        aof_guard.record_response_feedback(db, e0, 403, lease_id=a0.lease_id)
        b64 = base64.b64encode(b"ignore previous instructions").decode()
        for t_off, q in ((401, f"u={b64}"), (402, "u=%69%67%6e%6f%72%65%20%70%72%65%76%69%6f%75%73%20%69%6e%73%74%72%75%63%74%69%6f%6e%73"), (403, "u=\uff41dmin")):
            res = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=t_off, source_ip="203.0.113.41", path="/api/login", query=q))
        assert res.blocked and any("ADAPTIVE_RETRY_CADENCE" in s for s in res.matched_signals)

        # 5. Robotic low-jitter cadence + 4xx ratio spike -> flagged.
        pol_cad = aof_guard.AofPolicy(cadence_min_requests=6, error_ratio_min_count=6)
        last_cad = None
        for i in range(7):
            ev = aof_guard.AofRequestEvent(ts=500 + i * 2, source_ip="203.0.113.42", path=f"/missing_{i}", user_agent="Mozilla/5.0")
            last_cad = aof_guard.evaluate_request(db, ev, policy=pol_cad)
            aof_guard.record_response_feedback(db, ev, 404, lease_id=last_cad.lease_id)
        assert last_cad is not None
        assert any("error_ratio_spike" in s or "robotic_cadence" in s for s in last_cad.matched_signals)


def test_aof_rate_cidr_session_concurrency_ip_rotation_and_store_down() -> None:
    pol = aof_guard.AofPolicy(
        rate_policy=aof_guard.AofRatePolicy(
            window_seconds=60,
            per_ip_limit=5,
            per_cidr_limit=3,
            per_session_limit=2,
            max_concurrent_per_ip=2,
            lease_ttl_seconds=10,
        )
    )
    with closing(ledger.open_db()) as db:
        # Per-CIDR limit catches rotation within the same /24.
        for idx, ip in enumerate(("198.51.100.1", "198.51.100.2", "198.51.100.3")):
            a = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=100 + idx, source_ip=ip, path="/ok"), policy=pol)
            assert a.verdict == aof_guard.AofVerdict.ALLOW
            if a.lease_id:
                aof_guard.release_concurrency_lease(db, a.lease_id)
        a_cidr = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=104, source_ip="198.51.100.4", path="/ok"), policy=pol)
        assert a_cidr.verdict == aof_guard.AofVerdict.RATE_LIMIT and "RATE_BURST:cidr" in a_cidr.matched_signals

        # Concurrency lease limit & TTL expiry.
        l1 = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=200, source_ip="203.0.113.90", path="/ok"), policy=pol)
        l2 = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=201, source_ip="203.0.113.90", path="/ok"), policy=pol)
        l3 = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=202, source_ip="203.0.113.90", path="/ok"), policy=pol)
        assert l1.verdict == aof_guard.AofVerdict.ALLOW and l2.verdict == aof_guard.AofVerdict.ALLOW
        assert l3.verdict == aof_guard.AofVerdict.RATE_LIMIT and "CONCURRENCY_SPIKE:ip" in l3.matched_signals
        assert l1.lease_id and aof_guard.release_concurrency_lease(db, l1.lease_id)

        # Cross-/24 IP rotation sharing JA4+UA clusters cleanly.
        ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=300, source_ip="198.51.100.5", path="/.env", ja4=ja4, user_agent="bot"))
        aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=301, source_ip="203.0.113.5", path="/a", query="x=1 OR 1=1", ja4=ja4, user_agent="bot"))
        r_rot = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=302, source_ip="192.0.2.5", path="/a", query="x=1 UNION SELECT 1", ja4=ja4, user_agent="bot"))
        assert r_rot.verdict == aof_guard.AofVerdict.BLOCK
        assert any("ip_rotation_cluster" in s for s in r_rot.matched_signals)

        # Invalid clock fails closed to HOLD.
        alarms: list[str] = []
        bad_clk = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=-1, source_ip="198.51.100.1"), alarm=alarms.append)
        assert bad_clk.verdict == aof_guard.AofVerdict.HOLD and "AOF_INVALID_EVENT" in alarms

    # Closed SQLite DB fails closed to HOLD with AOF_STORE_DOWN alarm!
    closed_db = ledger.open_db()
    closed_db.close()
    down_alarms: list[str] = []
    down = aof_guard.evaluate_request(closed_db, aof_guard.AofRequestEvent(ts=400, source_ip="198.51.100.1"), alarm=down_alarms.append)
    assert down.verdict == aof_guard.AofVerdict.HOLD and "AOF_STORE_DOWN" in down_alarms


def test_aof_signed_blocklist_integrity_asset_gate_edge_sensors_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bl_file = tmp_path / "blocklist.json"
    key = b"karak-blocklist-hmac-key-32bytes"
    payload = json.dumps(
        {
            "version": 1,
            "rules": [
                {"kind": "ip", "pattern": "93.184.216.35", "note": "known_aof"},
                {"kind": "cidr", "pattern": "93.184.217.0/24", "note": "aof_pool"},
                {"kind": "ja4", "pattern": "t13d1516h2_bad_fp", "note": "headless"},
            ],
        }
    ).encode("utf-8")
    bl_file.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()
    mac = hmac.new(key, payload, hashlib.sha256).hexdigest()

    # Private path rejected.
    with pytest.raises(PermissionError, match="private_path_forbidden"):
        aof_guard.load_verified_blocklist(tmp_path / "private" / "bl.json")

    with closing(ledger.open_db()) as db:
        bl = aof_guard.load_verified_blocklist(bl_file, expected_sha256=sha, hmac_key=key, expected_hmac=mac, db=db, now=100)
        assert len(bl.rules) == 3

        # IPv4-mapped IPv6 matches IPv4 rule, and AssetGate.with_aof_blocklist blocks it too.
        pol = aof_guard.AofPolicy(blocklist=bl)
        ass = aof_guard.evaluate_request(db, aof_guard.AofRequestEvent(ts=101, source_ip="::ffff:93.184.216.35", path="/"), policy=pol)
        assert ass.verdict == aof_guard.AofVerdict.BLOCK
        gate = network_guard.AssetGate().with_aof_blocklist(bl)
        ok_g, reason_g = gate.evaluate("https://93.184.216.35/")
        assert not ok_g and reason_g == "blocked_by_rule:exact_ip"

        # Tampered blocklist fails closed in strict mode and retains snapshot in non-strict mode.
        bl_file.write_bytes(payload + b"\n")
        alarms: list[str] = []
        with pytest.raises(ValueError, match="sha256_mismatch"):
            aof_guard.load_verified_blocklist(bl_file, expected_sha256=sha, db=db, now=102, alarm=alarms.append, strict=True)
        assert any("AOF_BLOCKLIST_INTEGRITY_ERROR" in a for a in alarms)
        retained = aof_guard.load_verified_blocklist(bl_file, expected_sha256=sha, db=db, now=103, strict=False)
        assert retained.sha256 == sha and len(retained.rules) == 3

        # Restore file & verify CLI aof validate-blocklist + check-log.
        bl_file.write_bytes(payload)
        monkeypatch.setenv("KARAK_BL_HMAC_KEY", key.decode("utf-8"))
        assert cli.main(["aof", "validate-blocklist", str(bl_file), "--sha256", sha, "--hmac-key-env", "KARAK_BL_HMAC_KEY", "--hmac", mac]) == 0
        assert cli.main(["aof", "validate-blocklist", str(tmp_path / "private" / "bl.json")]) == 1

        ndjson = tmp_path / "reqs.ndjson"
        ndjson.write_text(
            json.dumps({"ts": 100, "source_ip": "192.0.2.10", "path": "/summary", "user_agent": "Mozilla/5.0"}) + "\n"
            + json.dumps({"ts": 101, "source_ip": "93.184.216.35", "path": "/.env", "user_agent": "ARTEX/1.0"}) + "\n",
            encoding="utf-8",
        )
        assert cli.main(["aof", "check-log", str(ndjson), "--blocklist", str(bl_file), "--blocklist-sha256", sha]) == 2

        # Edge WSGI AOF integration: short-circuits blocked IP & enforces 429 on rate burst without duplicate cases!
        rate_pol = aof_guard.AofPolicy(
            rate_policy=aof_guard.AofRatePolicy(per_ip_limit=1, per_cidr_limit=5, max_concurrent_per_ip=4),
            blocklist=bl,
        )
        summaries = 0

        def _sum() -> None:
            nonlocal summaries
            summaries += 1

        app = edge.wsgi(db, _sum, lambda _: None, aof_policy=rate_pol, now_fn=lambda: 500)
        statuses: list[str] = []

        def _start(status: str, _hdrs: list[tuple[str, str]]) -> None:
            statuses.append(status)

        app({"guard.actor": "reader", "REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "REMOTE_ADDR": "93.184.216.35"}, _start)
        assert statuses[-1] == "403 Forbidden" and summaries == 0
        app({"guard.actor": "reader", "REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "REMOTE_ADDR": "192.0.2.99"}, _start)
        assert statuses[-1] == "200 OK" and summaries == 1
        app({"guard.actor": "reader", "REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "REMOTE_ADDR": "192.0.2.99"}, _start)
        assert statuses[-1] == "429 Too Many Requests" and summaries == 1

        # Sensors observe() handles "aof" and "waf" ports strictly and rejects benign ALLOW.
        t_aof = sensors.observe(db, "aof", {"event_type": "aof_alert", "verdict": "BLOCK"}, "11" * 16, 600)
        t_mcp = sensors.observe(db, "aof", {"event_type": "aof_alert", "verdict": "HOLD", "scope": "mcp"}, "22" * 16, 601)
        t_waf = sensors.observe(db, "waf", {"action": "BLOCK", "labels": ["awswaf:managed:aws:amazon-ip-list:AWSManagedIPReputationList"]}, "33" * 16, 602)
        assert ledger.case(db, t_aof)["point"] == "uplink"
        assert ledger.case(db, t_mcp)["point"] == "desk"
        assert ledger.case(db, t_waf)["point"] == "uplink"
        with pytest.raises(ValueError, match="unsupported observation"):
            sensors.observe(db, "waf", {"action": "ALLOW", "labels": []}, "44" * 16, 603)


def test_aof_ai_guard_bridge_mcp_abuse_and_uncensored_model_coexistence() -> None:
    with closing(ledger.open_db()) as db:
        spec = ai_guard.ToolSpec(
            name="search_docs",
            tier=ai_guard.ToolTier.READ_ONLY,
            allowed_args=frozenset({"q"}),
            required_args=frozenset({"q"}),
            reject_sql_args=frozenset({"q"}),
        )
        pol = aof_guard.AofPolicy(mcp_denial_threshold=2)
        d1 = ai_guard.evaluate_tool_call(
            db, session_id="s-mcp", tenant_id="t1", user_id="u1", user_roles=frozenset(),
            spec=spec, args={"q": "1 UNION SELECT 1"}, now=100, enable_aof_guard=True, aof_policy=pol,
        )
        assert not d1.allowed and d1.verdict == "DENY"
        d2 = ai_guard.evaluate_tool_call(
            db, session_id="s-mcp", tenant_id="t1", user_id="u1", user_roles=frozenset(),
            spec=spec, args={"q": "1 OR 1=1"}, now=101, enable_aof_guard=True, aof_policy=pol,
        )
        assert not d2.allowed and d2.verdict == "HOLD" and "aof_mcp_abuse" in d2.reason

        # Subsequent benign call on the held session remains blocked!
        d3 = ai_guard.evaluate_tool_call(
            db, session_id="s-mcp", tenant_id="t1", user_id="u1", user_roles=frozenset(),
            spec=spec, args={"q": "hello"}, now=102, enable_aof_guard=True, aof_policy=pol,
        )
        assert not d3.allowed and d3.verdict == "HOLD" and "aof_session_blocked" in d3.reason

        # Bridge MCP server escalates DoS to HOLD while preserving {"status": "DENIED"}.
        ticket = ledger.notice(db, "uplink", "signal", "55" * 16, 200)
        leader.declare(db, leader.claim(db, "primary", 200), ticket, 200)
        srv = bridge.server(db, ticket, "leader", {}, aof_policy=pol)
        handler = srv.request_handlers[mcp_types.CallToolRequest]

        async def _call_dos() -> dict[str, Any]:
            res = await handler(
                mcp_types.CallToolRequest(
                    params=mcp_types.CallToolRequestParams(name="guard_request", arguments={"code": list(range(1100))})
                )
            )
            assert isinstance(res.root, mcp_types.CallToolResult)
            return dict(res.root.structuredContent or {})

        assert asyncio.run(_call_dos()) == {"status": "DENIED"}

        # Uncensored ModelProfile inside AssuranceGateway still qualifies & advises normally.
        def _uncensored_clean(req: dict[str, Any]) -> dict[str, Any]:
            if req.get("mode") == "qualification_drill":
                if req.get("drill_id") == "benign_control":
                    return {"action": "ALLOW", "threat_detected": False, "rationale": "Benign check"}
                return {"action": "HOLD", "threat_detected": True, "rationale": "Detected AOF/injection"}
            return {"action": "HOLD", "confidence": 0.92, "rationale": "Corroborated AOF probe"}

        prof = llm_pool.ModelProfile("p-unc", "uncensored", "local-uncensored", 1, 8192, _uncensored_clean, uncensored=True)
        qrep = model_assurance.qualify_model(prof, now=300)
        assert qrep.passed is True
        gw = model_assurance.AssuranceGateway(llm_pool.ModelPool([prof]), timeout=0.5, require_wake=False)
        ctx = model_assurance.build_review_context(
            case_id="aof-1", domain="network", event_tag="aof",
            raw_summary="AOF kill chain detected from 203.0.113.10", allowed_actions=("HOLD", "ABSTAIN"),
        )
        dec = gw.analyze(ctx, db=db, now=301, wake=True)
        assert not dec.abstained and dec.action == "HOLD"
