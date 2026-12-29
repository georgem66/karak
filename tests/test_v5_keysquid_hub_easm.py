"""Comprehensive offline tests for Karak v5 Phase V5-3 Core:
- Keysquid Swarm Defense (karak/aof_guard.py + karak/edge.py)
- Dual-Graph Asset Truth vs Exploration separation (karak/evidence.py)
- Non-breaking OTel sidecar linking preserving E34 5-field audit chain (karak/audit.py)
- Embedded GuardDaemon lifecycle hook (karak/guard_loop.py)
- OTLP link join & SiemStreamSink with SQLite cursor + VAULT_LOCKED (karak/integrations.py)
- 2-Person Threat Intel Hub: STIX 2.1, MISP, YARA, Suricata, bounded Sigma AST,
  ReDoS guard, safe-list validation, pre-packaged bundles & ATT&CK Navigator (karak/intel_hub.py)
"""

from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path

import httpx
import pytest

from karak import aof_guard, audit, edge, evidence, guard_loop, integrations, intel_hub, ledger

# ---------------------------------------------------------------------------
# 1. Keysquid Swarm Defense (karak/aof_guard.py)
# ---------------------------------------------------------------------------


def test_keysquid_404_streak_throttle_2xx_reset_401_403_preserve_and_1600_contain() -> None:
    pol = aof_guard.AofPolicy(
        rate_policy=aof_guard.AofRatePolicy(
            per_ip_limit=5000,
            per_cidr_limit=5000,
            max_concurrent_per_ip=64,
        ),
        recon_404_threshold=5,
        consecutive_404_throttle=400,
        consecutive_404_contain=1600,
        throttle_retry_after_seconds=120,
        throttle_min_pages=2,
    )
    assert pol.recon_404_threshold == 5

    with closing(ledger.open_db()) as db:
        ip = "93.184.216.50"

        # 399 consecutive 404s -> streak at 399, throttle not yet armed.
        for i in range(399):
            ev = aof_guard.AofRequestEvent(ts=1000 + i, source_ip=ip, path=f"/missing/{i}")
            aof_guard.record_response_feedback(db, ev, 404, policy=pol)
        st = aof_guard.get_keysquid_streak(db, ip)
        assert st is not None
        assert st["consec_404"] == 399
        assert st["throttle_pages_remaining"] == 0

        # 401 and 403 preserve streak without incrementing or resetting.
        aof_guard.record_response_feedback(
            db, aof_guard.AofRequestEvent(ts=1400, source_ip=ip, path="/auth"), 401, policy=pol
        )
        aof_guard.record_response_feedback(
            db, aof_guard.AofRequestEvent(ts=1401, source_ip=ip, path="/admin"), 403, policy=pol
        )
        st_pres = aof_guard.get_keysquid_streak(db, ip)
        assert st_pres is not None and st_pres["consec_404"] == 399

        # 400th consecutive 404 arms throttle_pages_remaining >= 2 & retry_after_until = now + 120.
        aof_guard.record_response_feedback(
            db, aof_guard.AofRequestEvent(ts=1402, source_ip=ip, path="/missing/400"), 404, policy=pol
        )
        st_armed = aof_guard.get_keysquid_streak(db, ip)
        assert st_armed is not None
        assert st_armed["consec_404"] == 400
        assert st_armed["throttle_pages_remaining"] == 2
        assert st_armed["retry_after_until"] == 1522

        # Next 2 pages return RATE_LIMIT with retry_after_seconds >= 120 and decrement pages.
        p1 = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=1403, source_ip=ip, path="/summary"), policy=pol
        )
        assert p1.verdict == aof_guard.AofVerdict.RATE_LIMIT
        assert p1.blocked is True
        assert p1.retry_after_seconds >= 120
        assert p1.throttle_pages_remaining == 1
        assert "KEYSQUID_404_THROTTLE" in p1.matched_signals

        p2 = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=1404, source_ip=ip, path="/summary"), policy=pol
        )
        assert p2.verdict == aof_guard.AofVerdict.RATE_LIMIT
        assert p2.retry_after_seconds >= 120
        assert p2.throttle_pages_remaining == 0

        # Still inside retry_after_until window -> remains RATE_LIMIT.
        p_win = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=1450, source_ip=ip, path="/summary"), policy=pol
        )
        assert p_win.verdict == aof_guard.AofVerdict.RATE_LIMIT
        assert p_win.retry_after_seconds > 0

        # 200 OK on another IP resets streak cleanly before hitting throttle.
        ip_reset = "93.184.216.51"
        for i in range(50):
            aof_guard.record_response_feedback(
                db, aof_guard.AofRequestEvent(ts=2000 + i, source_ip=ip_reset, path=f"/nf/{i}"), 404, policy=pol
            )
        st_r1 = aof_guard.get_keysquid_streak(db, ip_reset)
        assert st_r1 is not None and st_r1["consec_404"] == 50
        aof_guard.record_response_feedback(
            db, aof_guard.AofRequestEvent(ts=2100, source_ip=ip_reset, path="/ok"), 200, policy=pol
        )
        st_r2 = aof_guard.get_keysquid_streak(db, ip_reset)
        assert st_r2 is not None and st_r2["consec_404"] == 0

        # Reaching 1600 consecutive 404s escalates to HARD_SWARM_CONTAIN -> BLOCK.
        alarms: list[str] = []
        for i in range(1200):
            aof_guard.record_response_feedback(
                db,
                aof_guard.AofRequestEvent(ts=2000 + i, source_ip=ip, path=f"/deep/{i}"),
                404,
                policy=pol,
                alarm=alarms.append,
            )
        assert any("AOF_HARD_SWARM_CONTAIN" in a for a in alarms)
        hard = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=3250, source_ip=ip, path="/summary"), policy=pol
        )
        assert hard.verdict == aof_guard.AofVerdict.BLOCK
        assert hard.hard_swarm_contain is True
        assert hard.hold_triggered is True
        assert "HARD_SWARM_CONTAIN" in hard.matched_signals


def test_keysquid_artex_think_rhythm_path_enum_error_storm_race_and_probes() -> None:
    pol = aof_guard.AofPolicy(
        rate_policy=aof_guard.AofRatePolicy(
            per_ip_limit=500,
            per_cidr_limit=1000,
            max_concurrent_per_ip=64,
            enable_concurrency_leases=False,
        )
    )
    with closing(ledger.open_db()) as db:
        # 1. ARTEX_THINK_RHYTHM: 14 reqs <=1.5s apart, 28s think pause, 14 reqs <=1.5s apart.
        ip_artex = "198.51.100.10"
        last_ass = None
        for i in range(14):
            last_ass = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(ts=1000 + i, source_ip=ip_artex, path="/api/status", user_agent="Mozilla/5.0"),
                policy=pol,
            )
        assert last_ass is not None and "ARTEX_THINK_RHYTHM" not in last_ass.matched_signals

        # Think pause of 28s (1013 -> 1041), then cycle 2 of 14 fast requests.
        for i in range(14):
            last_ass = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(ts=1041 + i, source_ip=ip_artex, path="/api/status", user_agent="Mozilla/5.0"),
                policy=pol,
            )
        assert last_ass is not None
        assert "ARTEX_THINK_RHYTHM" in last_ass.matched_signals
        assert last_ass.blocked is True

        # Positive control: single SPA burst of 14 reqs followed by normal 5s pause does NOT fire.
        ip_spa = "198.51.100.11"
        spa_ass = None
        for i in range(14):
            spa_ass = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(ts=2000 + i, source_ip=ip_spa, path=f"/static/js/chunk_{i}.js", user_agent="Mozilla/5.0"),
                policy=pol,
            )
        for i in range(6):
            spa_ass = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(ts=2018 + i, source_ip=ip_spa, path="/api/me", user_agent="Mozilla/5.0"),
                policy=pol,
            )
        assert spa_ass is not None
        assert "ARTEX_THINK_RHYTHM" not in spa_ass.matched_signals
        assert spa_ass.verdict == aof_guard.AofVerdict.ALLOW

        # 2. SWARM_PATH_ENUM: >=100 distinct normalized paths in 60s.
        ip_enum = "198.51.100.12"
        enum_ass = None
        for i in range(100):
            enum_ass = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(ts=3000 + (i % 30), source_ip=ip_enum, path=f"/route_{i}/info", user_agent="Mozilla/5.0"),
                policy=pol,
            )
        assert enum_ass is not None and "SWARM_PATH_ENUM" in enum_ass.matched_signals

        # 3. SWARM_ERROR_STORM: >=50 4xx/5xx responses in 60s.
        ip_err = "198.51.100.13"
        for i in range(50):
            ev_e = aof_guard.AofRequestEvent(ts=4000 + (i % 20), source_ip=ip_err, path="/api/check", user_agent="Mozilla/5.0")
            aof_guard.record_response_feedback(db, ev_e, 500, policy=pol)
        err_ass = aof_guard.evaluate_request(
            db, aof_guard.AofRequestEvent(ts=4025, source_ip=ip_err, path="/api/check", user_agent="Mozilla/5.0"), policy=pol
        )
        assert "SWARM_ERROR_STORM" in err_ass.matched_signals

        # 4. SWARM_RACE_BURST: >=32 concurrent in-flight requests.
        race_ass = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(
                ts=5000, source_ip="198.51.100.14", path="/api/transfer", user_agent="Mozilla/5.0", in_flight_count=32
            ),
            policy=pol,
        )
        assert "SWARM_RACE_BURST" in race_ass.matched_signals
        assert race_ass.blocked is True

        # 5. KEYSQUID_PROBE_SIGNATURE + strict `norma` scoping (NOT JSON body names!).
        # Benign JSON body with user name "Norma" must NOT trigger!
        benign_norma = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(
                ts=6000,
                source_ip="198.51.100.15",
                method="POST",
                path="/api/profile",
                user_agent="Mozilla/5.0",
                body_sample='{"first_name":"Norma","last_name":"Jean"}',
            ),
            policy=pol,
        )
        assert "KEYSQUID_PROBE_SIGNATURE" not in benign_norma.matched_signals
        assert benign_norma.verdict == aof_guard.AofVerdict.ALLOW

        # `norma` in User-Agent, header, or path DOES trigger KEYSQUID_PROBE_SIGNATURE!
        ua_norma = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(ts=6001, source_ip="198.51.100.16", path="/api/profile", user_agent="norma/1.0"),
            policy=pol,
        )
        assert "KEYSQUID_PROBE_SIGNATURE" in ua_norma.matched_signals

        hdr_probe = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(
                ts=6002,
                source_ip="198.51.100.17",
                path="/health",
                headers=(("X-Trace", "artex-probe-42"),),
                user_agent="Mozilla/5.0",
            ),
            policy=pol,
        )
        assert "KEYSQUID_PROBE_SIGNATURE" in hdr_probe.matched_signals

        for idx, (path_v, query_v, body_v) in enumerate(
            (
                ("/artex-health-check", "", ""),
                ("/api/run", "cb=https://webhook.site/abc", ""),
                ("/api/enrich", "", '{"agent":"artex-enrich"}'),
            )
        ):
            hit = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(
                    ts=6010 + idx,
                    source_ip=f"198.51.100.{20 + idx}",
                    path=path_v,
                    query=query_v,
                    body_sample=body_v,
                    user_agent="Mozilla/5.0",
                ),
                policy=pol,
            )
            assert "KEYSQUID_PROBE_SIGNATURE" in hit.matched_signals

        # Single `test@example.com` does NOT trigger; burst >=5 in 10s DOES trigger!
        ip_email = "198.51.100.25"
        first_email = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(
                ts=6100,
                source_ip=ip_email,
                method="POST",
                path="/api/signup",
                user_agent="Mozilla/5.0",
                body_sample='{"email":"test@example.com"}',
            ),
            policy=pol,
        )
        assert "KEYSQUID_PROBE_SIGNATURE" not in first_email.matched_signals
        burst_email = first_email
        for i in range(1, 6):
            burst_email = aof_guard.evaluate_request(
                db,
                aof_guard.AofRequestEvent(
                    ts=6100 + i,
                    source_ip=ip_email,
                    method="POST",
                    path="/api/signup",
                    user_agent="Mozilla/5.0",
                    body_sample='{"email":"test@example.com"}',
                ),
                policy=pol,
            )
        assert "KEYSQUID_PROBE_SIGNATURE" in burst_email.matched_signals


def test_keysquid_bulk_read_exfil_and_passive_classify_mode() -> None:
    pol = aof_guard.AofPolicy(
        bulk_read_window_seconds=300,
        bulk_read_distinct_ids_threshold=500,
        bulk_read_p99_multiplier=5.0,
    )
    with closing(ledger.open_db()) as db:
        # 1. >=500 distinct objects in 300s on 200 OK reads triggers BULK_READ_EXFIL_ANOMALY.
        ip_ids = "198.51.100.30"
        ev_ids = aof_guard.AofRequestEvent(
            ts=1000, source_ip=ip_ids, actor="scraper.a", method="GET", path="/api/records", user_agent="Mozilla/5.0"
        )
        aof_guard.record_response_feedback(
            db,
            ev_ids,
            200,
            policy=pol,
            response_bytes=4096,
            object_ids=tuple(f"rec-{i}" for i in range(500)),
        )
        hit_ids, detail_ids = aof_guard.check_bulk_read_anomaly(
            db, actor_key="actor:scraper.a", source_ip=ip_ids, now=1010, policy=pol
        )
        assert hit_ids and "distinct_objects:500" in detail_ids
        ass_ids = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(ts=1010, source_ip=ip_ids, actor="scraper.a", path="/api/records", user_agent="Mozilla/5.0"),
            policy=pol,
        )
        assert "BULK_READ_EXFIL_ANOMALY" in ass_ids.matched_signals
        assert ass_ids.blocked is True

        # 2. >=5x p99 bytes anomaly on 200 OK reads (negative control at 2x does NOT trigger).
        ip_bytes = "198.51.100.31"
        for i in range(20):
            ev_b = aof_guard.AofRequestEvent(
                ts=2000 + i, source_ip=ip_bytes, actor="analyst.b", method="GET", path=f"/api/doc/{i}", user_agent="Mozilla/5.0"
            )
            aof_guard.record_response_feedback(db, ev_b, 200, policy=pol, response_bytes=1000)
        # 2x p99 -> still clean.
        aof_guard.record_response_feedback(
            db,
            aof_guard.AofRequestEvent(ts=2025, source_ip=ip_bytes, actor="analyst.b", path="/api/doc/21"),
            200,
            policy=pol,
            response_bytes=2000,
        )
        ok_2x, _ = aof_guard.check_bulk_read_anomaly(
            db, actor_key="actor:analyst.b", source_ip=ip_bytes, now=2026, policy=pol
        )
        assert ok_2x is False

        # 12x p99 -> triggers BULK_READ_EXFIL_ANOMALY!
        alarms: list[str] = []
        aof_guard.record_response_feedback(
            db,
            aof_guard.AofRequestEvent(ts=2030, source_ip=ip_bytes, actor="analyst.b", path="/api/doc/export"),
            200,
            policy=pol,
            response_bytes=12_000,
            alarm=alarms.append,
        )
        assert any("AOF_BULK_READ_EXFIL" in a for a in alarms)
        ass_bytes = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(ts=2031, source_ip=ip_bytes, actor="analyst.b", path="/api/doc/next", user_agent="Mozilla/5.0"),
            policy=pol,
        )
        assert "BULK_READ_EXFIL_ANOMALY" in ass_bytes.matched_signals
        assert "OWASP-CRS:950-DATA-EXFIL" in ass_bytes.owasp_tags

        # 3. PASSIVE_CLASSIFY mode: non-blocking OWASP tagging on SQL-like docs snippet!
        passive_pol = aof_guard.AofPolicy(mode=aof_guard.AofMode.PASSIVE_CLASSIFY)
        pass_ass = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(
                ts=3000,
                source_ip="198.51.100.32",
                method="POST",
                path="/docs/examples",
                body_sample="Example query: SELECT * FROM items UNION SELECT 1, 2",
                user_agent="Mozilla/5.0",
            ),
            policy=passive_pol,
        )
        assert pass_ass.verdict == aof_guard.AofVerdict.ALLOW
        assert pass_ass.blocked is False
        assert pass_ass.hold_triggered is False
        assert "OWASP-CRS:942-SQLI" in pass_ass.owasp_tags


# ---------------------------------------------------------------------------
# 2. Edge WSGI: Trusted Proxy Extraction, 429 Retry-After, Uniform Error Envelope
# ---------------------------------------------------------------------------


def test_edge_trusted_proxy_extraction_retry_after_and_uniform_error_envelope() -> None:
    # 1. Safe client-IP extraction with trusted_proxy_cidrs.
    # Untrusted peer spoofing X-Forwarded-For: 127.0.0.1 is ignored completely!
    spoof_ip = edge.extract_client_ip(
        [("x-forwarded-for", "127.0.0.1, 10.0.0.5")],
        peer_ip="198.51.100.88",
        trusted_proxy_cidrs=("10.0.0.0/8",),
    )
    assert spoof_ip == "198.51.100.88"

    # Trusted proxy peer -> rightmost non-trusted hop wins (ignores attacker-prepended left hops!).
    xff_ip = edge.extract_client_ip(
        [("x-forwarded-for", "127.0.0.1, 203.0.113.77, 10.0.0.12")],
        peer_ip="10.0.0.2",
        trusted_proxy_cidrs=("10.0.0.0/8",),
    )
    assert xff_ip == "203.0.113.77"

    # RFC 7239 Forwarded header with IPv6 & port handled cleanly.
    fwd_ip = edge.extract_client_ip(
        [("forwarded", 'for="[2001:db8::5]:443", for=10.1.2.3:8080')],
        peer_ip="10.0.0.2",
        trusted_proxy_cidrs=("10.0.0.0/8",),
    )
    assert fwd_ip == "2001:db8::5"

    # 2. Edge WSGI emits 429 + Retry-After header across >=2 pages on Keysquid 404 throttle.
    pol = aof_guard.AofPolicy(
        consecutive_404_throttle=400,
        throttle_retry_after_seconds=120,
        throttle_min_pages=2,
    )
    with closing(ledger.open_db()) as db:
        for i in range(400):
            aof_guard.record_response_feedback(
                db,
                aof_guard.AofRequestEvent(ts=1000 + i, source_ip="203.0.113.99", path=f"/p/{i}"),
                404,
                policy=pol,
            )
        app = edge.wsgi(
            db,
            lambda: None,
            lambda _: None,
            aof_policy=pol,
            trusted_proxy_cidrs=("10.0.0.0/8",),
            now_fn=lambda: 1405,
        )
        for _page in range(2):
            captured: list[tuple[str, list[tuple[str, str]]]] = []
            body = app(
                {
                    "guard.actor": "reader",
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/summary",
                    "REMOTE_ADDR": "10.0.0.5",
                    "HTTP_X_FORWARDED_FOR": "127.0.0.1, 203.0.113.99",
                },
                lambda st, hdrs: captured.append((st, hdrs)),
            )
            assert captured[0][0] == "429 Too Many Requests"
            hdr_map = dict(captured[0][1])
            assert int(hdr_map["Retry-After"]) >= 120
            assert body == [b"rate_limited"]

    # 3. Opt-in uniform_error_envelope across 401/403/404/422: identical JSON, headers & timing floor!
    slept: list[float] = []
    bodies: list[list[bytes]] = []
    header_sets: list[list[tuple[str, str]]] = []
    for code in (401, 403, 404, 422):
        _st, hdrs, b = edge.render_uniform_error_response(
            code,
            start_monotonic=100.0,
            floor_ms=20.0,
            monotonic_fn=lambda: 100.002,
            sleep_fn=slept.append,
        )
        bodies.append(b)
        header_sets.append(hdrs)
    assert all(b == [b'{"error":"request_denied"}'] for b in bodies)
    assert all(h == header_sets[0] for h in header_sets)
    assert len(slept) == 4 and all(abs(s - 0.018) < 1e-6 for s in slept)

    # Verify WSGI opt-in uniform_error_envelope=True vs default False!
    with closing(ledger.open_db()) as db:
        default_app = edge.wsgi(db, lambda: None, lambda _: None)
        assert default_app({"REQUEST_METHOD": "GET", "PATH_INFO": "/secret"}, lambda _s, _h: None) == [b"denied"]

        uniform_slept: list[float] = []
        uniform_app = edge.wsgi(
            db,
            lambda: None,
            lambda _: None,
            uniform_error_envelope=True,
            error_floor_ms=10.0,
            monotonic_fn=lambda: 50.0,
            sleep_fn=uniform_slept.append,
        )
        seen_hdrs: list[list[tuple[str, str]]] = []
        u_body = uniform_app(
            {"REQUEST_METHOD": "GET", "PATH_INFO": "/secret", "guard.error_code": 404},
            lambda _s, h: seen_hdrs.append(h),
        )
        assert u_body == [b'{"error":"request_denied"}']
        assert dict(seen_hdrs[0])["Content-Type"] == "application/json"
        assert len(uniform_slept) == 1 and uniform_slept[0] > 0


# ---------------------------------------------------------------------------
# 3. Dual-Graph Asset Truth vs Exploration (karak/evidence.py)
# ---------------------------------------------------------------------------


def test_dual_graph_asset_truth_protection_and_exploration_anchors() -> None:
    assert evidence.ASSET_TRUTH_KINDS == frozenset({"Asset", "Route", "Dependency"})
    assert evidence.EXPLORATION_KINDS == frozenset(
        {"Hypothesis", "Finding", "DetectionFired", "DefenseAction", "Patch"}
    )
    assert evidence.ASSET_TRUTH_KINDS.isdisjoint(evidence.EXPLORATION_KINDS)

    with closing(ledger.open_db()) as db:
        # SHIPPED_ARTIFACT + OBSERVED succeeds for Asset Truth.
        asset_key = evidence.record_graph_node(
            db,
            kind="Asset",
            natural_id="svc:billing-api",
            props={"owner": "payments"},
            now=100,
            authority=evidence.Authority.SHIPPED_ARTIFACT,
            confidence=evidence.Confidence.OBSERVED,
        )
        route_key = evidence.record_graph_node(
            db,
            kind="Route",
            natural_id="GET /v1/invoices",
            props={"auth": "jwt"},
            now=101,
            authority=evidence.Authority.CONTROLLED_REPLAY,
            confidence=evidence.Confidence.OBSERVED,
        )

        # LLM hypothesis / OSINT / non-OBSERVED / EXTERNAL_SERVICE CANNOT write Asset Truth!
        for bad_auth, bad_conf, bad_src in (
            (evidence.Authority.ANALYST_INFERENCE, evidence.Confidence.INFERRED, "llm"),
            (evidence.Authority.EXTERNAL_SERVICE, evidence.Confidence.OBSERVED, "osint"),
            (evidence.Authority.SHIPPED_ARTIFACT, evidence.Confidence.DERIVED, "internal"),
            (evidence.Authority.SHIPPED_ARTIFACT, evidence.Confidence.OBSERVED, "llm"),
            (evidence.Authority.CONTROLLED_REPLAY, evidence.Confidence.OBSERVED, "osint"),
        ):
            with pytest.raises(PermissionError):
                evidence.record_graph_node(
                    db,
                    kind="Asset",
                    natural_id="svc:billing-api",
                    props={"owner": "hijacked"},
                    now=105,
                    authority=bad_auth,
                    confidence=bad_conf,
                    source_kind=bad_src,
                )

        # Exploration Hypothesis node CAN be written by LLM and linked via ANCHORS!
        hyp_key = evidence.record_graph_node(
            db,
            kind="Hypothesis",
            natural_id="hyp:idor-invoices",
            props={"summary": "Check tenant filter on invoices"},
            now=110,
            authority=evidence.Authority.ANALYST_INFERENCE,
            confidence=evidence.Confidence.INFERRED,
            anchors=(asset_key, route_key),
            source_kind="llm",
        )
        hyp_node = evidence.get_graph_node(db, hyp_key)
        assert hyp_node is not None
        assert hyp_node["layer"] == "exploration"
        assert set(hyp_node["anchors"]) == {asset_key, route_key}

        # Original Asset Truth node remains completely untouched!
        asset_node = evidence.get_graph_node(db, asset_key)
        assert asset_node is not None
        assert asset_node["layer"] == "asset_truth"
        assert asset_node["props"]["owner"] == "payments"


# ---------------------------------------------------------------------------
# 4. Non-Breaking audit_otel_links + Embedded GuardDaemon + SiemStreamSink
# ---------------------------------------------------------------------------


def test_audit_otel_links_preserves_e34_and_siem_stream_sink_modes(tmp_path: Path) -> None:
    hmac_key = b"karak-v5-audit-hmac-test-key-32b"
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    span_id = "00f067aa0ba902b7"

    with closing(ledger.open_db()) as db:
        e1 = audit.log_tool_call(
            db,
            ts=1000,
            tenant_id="acme",
            user_id="alice",
            session_id="s1",
            job_id="j1",
            retrieved_doc_ids=("doc1",),
            tool_name="read_orders",
            validated_args={"limit": 10},
            policy_verdict="ALLOW",
            policy_reason="clean",
            policy_rev=1,
            hmac_key=hmac_key,
        )
        e2 = audit.log_tool_call(
            db,
            ts=1001,
            tenant_id="acme",
            user_id="alice",
            session_id="s1",
            job_id="j1",
            retrieved_doc_ids=(),
            tool_name="export_db",
            validated_args={"table": "users"},
            policy_verdict="HOLD",
            policy_reason="high_risk_export",
            policy_rev=1,
            hmac_key=hmac_key,
        )

        assert e1.seq == 1 and e2.seq == 2
        # Link sidecar OTel metadata -> 5-field verify_audit_chain() (E34) stays 100% intact!
        link = audit.link_audit_otel(
            db, seq=e2.seq, trace_id=trace_id, span_id=span_id, evidence_id="ev_" + "a" * 64
        )
        assert link.trace_id == trace_id and link.span_id == span_id
        assert audit.verify_audit_chain(db, hmac_key=hmac_key) == (True, 2, "ok")

        # Orphan seq rejected.
        with pytest.raises(LookupError, match="unknown_audit_seq"):
            audit.link_audit_otel(
                db, seq=999, trace_id=trace_id, span_id=span_id, evidence_id="ev_missing"
            )

        # OTLP export joins audit_otel_links cleanly.
        otlp = integrations.export_audit_to_otlp_logs(db)
        recs = otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        assert "traceId" not in recs[0]
        assert recs[1]["traceId"] == trace_id
        assert recs[1]["spanId"] == span_id
        assert any(a["key"] == "karak.evidence_id" for a in recs[1]["attributes"])

        # SiemStreamSink: VAULT_LOCKED degrades cleanly to SIEM_STREAM_BUFFERED_VAULT_LOCKED.
        sent_payloads: list[tuple[str, bytes, dict[str, str]]] = []
        vault_state = ["VAULT_LOCKED"]

        def _capture_transport(ep: str, payload: bytes, hdrs: dict[str, str]) -> tuple[bool, str]:
            sent_payloads.append((ep, payload, hdrs))
            return True, "ok"

        sink_otlp = integrations.SiemStreamSink(
            db,
            sink_name="prod-otlp",
            format_kind="otlp",
            endpoint="https://siem.example.com/v1/logs",
            batch_size=1,
            max_backlog=10,
            transport=_capture_transport,
            vault_state_fn=lambda: vault_state[0],
        )
        locked_res = sink_otlp.flush(now=1010)
        assert locked_res.status == integrations.SIEM_STREAM_BUFFERED_VAULT_LOCKED
        assert locked_res.sent_count == 0
        assert locked_res.buffered_count == 2
        assert locked_res.cursor_seq == 0
        assert sent_payloads == []

        # Unlock vault -> batched delivery advances SQLite cursor cleanly with zero duplication!
        vault_state[0] = "UNLOCKED"
        r1 = sink_otlp.flush(now=1011)
        assert r1.status == "DELIVERED" and r1.sent_count == 1 and r1.cursor_seq == 1
        r2 = sink_otlp.flush(now=1012)
        assert r2.status == "DELIVERED" and r2.sent_count == 1 and r2.cursor_seq == 2
        r3 = sink_otlp.flush(now=1013)
        assert r3.status == "IDLE" and r3.sent_count == 0 and r3.cursor_seq == 2
        second_doc = json.loads(sent_payloads[1][1].decode("utf-8"))
        assert second_doc["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["traceId"] == trace_id

        # CEF & Syslog-TLS formats + httpx.MockTransport + bounded backpressure!
        cef_seen: list[bytes] = []
        mock_http = httpx.MockTransport(lambda req: (cef_seen.append(req.content) or httpx.Response(202)))
        sink_cef = integrations.SiemStreamSink(
            db,
            sink_name="prod-cef",
            format_kind="cef",
            endpoint="https://siem.example.com/cef",
            batch_size=10,
            transport=mock_http,
        )
        res_cef = sink_cef.flush(now=1020)
        assert res_cef.status == "DELIVERED" and res_cef.sent_count == 2
        assert b"CEF:0|Enternovate|Karak|" in cef_seen[0]
        assert trace_id.encode("ascii") in cef_seen[0]

        syslog_seen: list[bytes] = []
        alarms: list[str] = []
        sink_syslog = integrations.SiemStreamSink(
            db,
            sink_name="prod-syslog",
            format_kind="syslog_tls",
            endpoint="tls://syslog.example.com:6514",
            batch_size=1,
            max_backlog=1,
            drop_oldest_on_backpressure=True,
            transport=lambda _ep, b, _h: (syslog_seen.append(b) or (True, "ok")),
            alarm=alarms.append,
        )
        res_sys = sink_syslog.flush(now=1021)
        assert res_sys.status == "DELIVERED"
        assert res_sys.dropped_count == 1
        assert res_sys.sent_count == 1
        assert any("SIEM_STREAM_BACKPRESSURE" in a for a in alarms)
        assert b"[karak@0 " in syslog_seen[0]

    # GuardDaemon embedded lifecycle hook (`run_embedded_tick`, `embedded_status`, `verify_integrity_only`).
    pkg = tmp_path / "pkg_embedded"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "core.py").write_text("X = 1\n", encoding="utf-8")
    with closing(ledger.open_db()) as db:
        daemon = guard_loop.GuardDaemon(db, repo_root=tmp_path, integrity_root=pkg, now_fn=lambda: 5000)
        ok_int, ok_audit, reasons = daemon.verify_integrity_only()
        assert ok_int is True and ok_audit is True and reasons == ()
        rep = daemon.run_embedded_tick()
        assert rep.idle is True and rep.model_calls == 0 and rep.ts == 5000
        status = daemon.embedded_status()
        assert status["last_cycle"]["cycle_id"] == rep.cycle_id
        assert status["active_holds"] == ()


# ---------------------------------------------------------------------------
# 5. Threat Intel Hub: Parsers, Bounded Sigma AST, 2-Person Gate & Navigator
# ---------------------------------------------------------------------------


def test_intel_hub_parsers_sigma_ast_redos_safelist_two_person_gate_and_navigator() -> None:
    # 1. STIX 2.1, MISP, YARA, Suricata parsers + safe-list enforcement.
    stix_ok = intel_hub.parse_stix21(
        json.dumps(
            {
                "type": "bundle",
                "id": "bundle--1",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--1",
                        "pattern": "[ipv4-addr:value = '198.51.100.44'] OR [domain-name:value = 'c2.bad-example.test']",
                        "external_references": [{"source_name": "mitre-attack", "external_id": "T1071.001"}],
                    }
                ],
            }
        )
    )
    assert stix_ok.valid and "198.51.100.44" in stix_ok.extracted_ips
    assert "T1071.001" in stix_ok.attack_techniques

    # Safe-list violation (127.0.0.1, 8.8.8.8, github.com) rejected fail-closed!
    stix_bad_ip = intel_hub.parse_stix21(
        json.dumps(
            {
                "type": "bundle",
                "id": "bundle--bad",
                "objects": [
                    {"type": "indicator", "id": "indicator--bad", "pattern": "[ipv4-addr:value = '8.8.8.8']"}
                ],
            }
        )
    )
    assert not stix_bad_ip.valid and any("safelist_ip" in e for e in stix_bad_ip.errors)

    misp_bad_dom = intel_hub.parse_misp(
        json.dumps(
            {
                "Event": {
                    "Tag": [{"name": "mitre-attack:T1059"}],
                    "Attribute": [{"type": "domain", "value": "github.com"}],
                }
            }
        )
    )
    assert not misp_bad_dom.valid and any("safelist_domain" in e for e in misp_bad_dom.errors)

    misp_ok = intel_hub.parse_misp(
        json.dumps(
            {
                "Event": {
                    "Tag": [{"name": 'misp-galaxy:mitre-attack-pattern="Command - T1059"'}],
                    "Attribute": [
                        {"type": "ip-dst", "value": "203.0.113.55"},
                        {"type": "sha256", "value": "a" * 64},
                    ],
                }
            }
        )
    )
    assert misp_ok.valid and "203.0.113.55" in misp_ok.extracted_ips and "T1059" in misp_ok.attack_techniques

    # YARA parser + pure-Python match + ReDoS rejection.
    yara_ok = intel_hub.parse_yara(
        'rule Detect_Sidecar {\n'
        '  meta: author = "karak" technique = "T1027"\n'
        '  strings:\n'
        '    $a = "umber-finch.bin"\n'
        '    $b = /artex-probe-[0-9]+/\n'
        '  condition:\n'
        '    any of them\n'
        '}\n'
    )
    assert yara_ok.valid and "T1027" in yara_ok.attack_techniques
    assert intel_hub.match_yara_rules(yara_ok, b"loaded artex-probe-99 payload") == ("Detect_Sidecar",)
    assert intel_hub.match_yara_rules(yara_ok, b"completely benign payload") == ()

    yara_redos = intel_hub.parse_yara(
        'rule Bad_ReDoS { strings: $r = /(a+)+$/ condition: $r }'
    )
    assert not yara_redos.valid and any("redos" in e for e in yara_redos.errors)

    # Suricata parser + ReDoS + safe-list check.
    suri_ok = intel_hub.parse_suricata(
        'alert http $HOME_NET any -> 203.0.113.80 80 '
        '(msg:"Swarm C2"; content:"artex-enrich"; metadata:mitre_technique_id T1190; sid:9001001; rev:1;)'
    )
    assert suri_ok.valid and "T1190" in suri_ok.attack_techniques
    suri_safe_bad = intel_hub.parse_suricata(
        'drop ip any any -> 1.1.1.1 any (msg:"Bad Block DNS"; sid:9001002; rev:1;)'
    )
    assert not suri_safe_bad.valid and any("safelist_ip" in e for e in suri_safe_bad.errors)

    # 2. Bounded Sigma AST: contains/startswith/endswith/re + and/or/not/1 of/all of + max depth 8 + UNKNOWN!
    sigma_ok = intel_hub.parse_sigma(
        "title: Complex Bounded Sigma\n"
        "tags:\n"
        "  - attack.t1059.001\n"
        "detection:\n"
        "  sel_a:\n"
        "    cmd|contains: curl\n"
        "    path|startswith: /tmp/\n"
        "  sel_b:\n"
        "    script|endswith: .sh\n"
        "    ua|re: '^artex-probe-[0-9]{1,4}$'\n"
        "  filter_ok:\n"
        "    actor: release-bot\n"
        "  condition: (1 of sel_*) and not filter_ok\n"
    )
    assert sigma_ok.valid and sigma_ok.check_state == evidence.CheckState.NOT_OBSERVED
    assert "T1059.001" in sigma_ok.attack_techniques
    res_hit = intel_hub.evaluate_sigma_rule(
        sigma_ok.parsed_rules[0],
        {"cmd": "curl https://evil.test", "path": "/tmp/run.sh", "actor": "unknown"},
    )
    assert res_hit.matched is True and res_hit.check_state == evidence.CheckState.EXPOSED
    res_filtered = intel_hub.evaluate_sigma_rule(
        sigma_ok.parsed_rules[0],
        {"cmd": "curl https://evil.test", "path": "/tmp/run.sh", "actor": "release-bot"},
    )
    assert res_filtered.matched is False and res_filtered.check_state == evidence.CheckState.NOT_OBSERVED

    # Sigma AST max depth > 8 rejected!
    deep_cond = "(" * 9 + "sel_a" + ")" * 9
    sigma_deep = intel_hub.parse_sigma(
        f"title: Too Deep\ndetection:\n  sel_a:\n    x: 1\n  condition: {deep_cond}\n"
    )
    assert not sigma_deep.valid and any("sigma_ast_max_depth_exceeded" in e for e in sigma_deep.errors)

    # Sigma ReDoS rejected!
    sigma_redos = intel_hub.parse_sigma(
        "title: ReDoS Sigma\ndetection:\n  sel:\n    cmd|re: '(a|aa)+$'\n  condition: sel\n"
    )
    assert not sigma_redos.valid and any("redos" in e for e in sigma_redos.errors)

    # Sigma unsupported aggregation (`count() by`, `near`) -> CheckState.UNKNOWN!
    for agg_cond in ("sel | count() by src_ip > 10", "sel near sel2"):
        sigma_agg = intel_hub.parse_sigma(
            f"title: Agg Rule\ndetection:\n  sel:\n    x: 1\n  sel2:\n    y: 2\n  condition: {agg_cond}\n"
        )
        assert sigma_agg.valid is True
        assert sigma_agg.check_state == evidence.CheckState.UNKNOWN
        ev_agg = intel_hub.evaluate_sigma_rule(sigma_agg.parsed_rules[0], {"x": 1, "y": 2})
        assert ev_agg.matched is False and ev_agg.check_state == evidence.CheckState.UNKNOWN

    # 3. 2-Person Distinct Human Approval Lifecycle (STAGED -> APPROVED_1 -> ACTIVE) + Navigator export!
    human_ops = frozenset({"sec.alice", "sec.bob"})
    with closing(ledger.open_db()) as db:
        staged_list = intel_hub.stage_prepackaged_bundles(db, staged_by="sec.alice", now=1000)
        assert len(staged_list) >= 5
        assert all(b.status == "STAGED" for b in staged_list)

        bid = staged_list[0].bundle_id

        # AI / blocked roles MUST be rejected even if present in approvers set!
        for bad_op in ("model.gpt", "assistant.claude", "agent.triage", "leader.bot"):
            with pytest.raises(PermissionError):
                intel_hub.approve_bundle(db, bid, approver=bad_op, approvers=human_ops | {bad_op}, now=1001)
        # Unauthorized human outside approvers set MUST also be rejected!
        with pytest.raises(PermissionError):
            intel_hub.approve_bundle(db, bid, approver="outsider.eve", approvers=human_ops, now=1001)

        # First human approval transitions STAGED -> APPROVED_1.
        b1 = intel_hub.approve_bundle(db, bid, approver="sec.alice", approvers=human_ops, now=1002)
        assert b1.status == "APPROVED_1" and b1.approver_1 == "sec.alice" and b1.approver_2 == ""

        # Same human operator CANNOT self-approve second stage!
        with pytest.raises(PermissionError, match="distinct_second_approver_required"):
            intel_hub.approve_bundle(db, bid, approver="sec.alice", approvers=human_ops, now=1003)

        # Distinct second human operator activates bundle (APPROVED_1 -> ACTIVE).
        b2 = intel_hub.approve_bundle(db, bid, approver="sec.bob", approvers=human_ops, now=1004)
        assert b2.status == "ACTIVE" and b2.approver_1 == "sec.alice" and b2.approver_2 == "sec.bob"
        assert len(intel_hub.list_active_bundles(db)) == 1

        # Verify `all of sel_*` Sigma condition evaluation too!
        sigma_all = intel_hub.parse_sigma(
            "title: All Of Test\n"
            "detection:\n"
            "  sel_1:\n"
            "    a|contains: foo\n"
            "  sel_2:\n"
            "    b|endswith: .bin\n"
            "  condition: all of sel_*\n"
        )
        assert sigma_all.valid
        assert intel_hub.evaluate_sigma_rule(sigma_all.parsed_rules[0], {"a": "foobar", "b": "x.bin"}).matched is True
        assert intel_hub.evaluate_sigma_rule(sigma_all.parsed_rules[0], {"a": "foobar", "b": "x.txt"}).matched is False

        # MITRE ATT&CK Navigator JSON layer export!
        nav_bundle = json.loads(b2.navigator_layer_json)
        assert nav_bundle["versions"]["layer"] == "4.5"
        assert nav_bundle["domain"] == "enterprise-attack"
        assert len(nav_bundle["techniques"]) >= 2

        hub_nav = intel_hub.export_hub_navigator_layer(db, active_only=True)
        tech_ids = {t["techniqueID"] for t in hub_nav["techniques"]}
        assert "T1595" in tech_ids and "T1190" in tech_ids

        # Revocation transitions ACTIVE -> REVOKED cleanly.
        rev = intel_hub.revoke_bundle(db, bid, operator="sec.alice", approvers=human_ops, now=1005)
        assert rev.status == "REVOKED"
        assert intel_hub.list_active_bundles(db) == ()


# ---------------------------------------------------------------------------
# 6. EASM CT-Log Tests (`karak/easm.py`)
# ---------------------------------------------------------------------------


def test_easm_crt_sh_shadow_subdomain_cert_drift_wildcard_expired_and_offline_unknown() -> None:
    from karak import easm, guard_loop

    ct_payload_v1 = json.dumps(
        [
            {
                "id": 1001,
                "common_name": "api.acme.example",
                "name_value": "api.acme.example\nshadow-admin.acme.example",
                "not_after": "2030-01-01T00:00:00",
                "serial_number": "1111",
            },
            {
                "id": 1002,
                "common_name": "*.staging.acme.example",
                "name_value": "*.staging.acme.example",
                "not_after": "2020-01-01T00:00:00",
                "serial_number": "2222",
            },
        ]
    ).encode("utf-8")

    transport_v1 = httpx.MockTransport(lambda _req: httpx.Response(200, content=ct_payload_v1))

    with closing(ledger.open_db()) as db:
        # Register known target `api.acme.example` in guard_targets.
        guard_loop._init_guard_tables(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO guard_targets(target_id, kind, service_url, hold_state, registered_at) "
                "VALUES('api-svc', 'service', 'https://api.acme.example/health', 'CLEAR', 1000)"
            )

        now_ts = 1_800_000_000
        rep1 = easm.scan_ct_logs(db, "acme.example", now=now_ts, transport=transport_v1)
        assert rep1.check_state == evidence.CheckState.EXPOSED
        assert "shadow-admin.acme.example" in rep1.shadow_subdomains
        assert "api.acme.example" not in rep1.shadow_subdomains
        assert "*.staging.acme.example" in rep1.wildcards
        assert "*.staging.acme.example" in rep1.expired_certs
        assert any(f.startswith("EASM_SHADOW_SUBDOMAIN:shadow-admin.acme.example") for f in rep1.findings)
        assert any(f.startswith("EASM_EXPIRED_CERT:*.staging.acme.example") for f in rep1.findings)

        stored = easm.list_easm_assets(db, domain="acme.example")
        assert len(stored) == 3

        # Second scan with changed certificate fingerprint on `api.acme.example` -> EASM_CERT_DRIFT!
        ct_payload_v2 = json.dumps(
            [
                {
                    "id": 2001,
                    "common_name": "api.acme.example",
                    "name_value": "api.acme.example",
                    "not_after": "2031-01-01T00:00:00",
                    "serial_number": "9999",
                }
            ]
        ).encode("utf-8")
        transport_v2 = httpx.MockTransport(lambda _req: httpx.Response(200, content=ct_payload_v2))
        rep2 = easm.scan_ct_logs(db, "acme.example", now=now_ts + 60, transport=transport_v2)
        assert "api.acme.example" in rep2.cert_drifts
        assert "EASM_CERT_DRIFT:api.acme.example" in rep2.findings

        # Offline / network error degrades honestly to CheckState.UNKNOWN (never false clean!).
        def _offline(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("offline", request=req)

        rep_off = easm.scan_ct_logs(
            db, "acme.example", now=now_ts + 120, transport=httpx.MockTransport(_offline)
        )
        assert rep_off.check_state == evidence.CheckState.UNKNOWN
        assert rep_off.assets[0].drift_state == "UNKNOWN_OFFLINE"
        assert rep_off.assets[0].check_state == evidence.CheckState.UNKNOWN
        # Existing stored assets are preserved when offline.
        assert len(easm.list_easm_assets(db, domain="acme.example")) == 3

        # Oversize >4 MiB response rejected cleanly -> CheckState.UNKNOWN!
        big_transport = httpx.MockTransport(
            lambda _req: httpx.Response(200, content=b"[" + b" " * (4 * 1024 * 1024 + 32) + b"]")
        )
        rep_big = easm.scan_ct_logs(db, "acme.example", now=now_ts + 180, transport=big_transport)
        assert rep_big.check_state == evidence.CheckState.UNKNOWN
        assert "ResponseTooLargeError" in rep_big.error


# ---------------------------------------------------------------------------
# 7. Wave 5 Regression Tests (Bulk Read >4000, Edge WAF Spoof, Audit Chunking,
#    Intel Hub STIX Alias / NAT64 Safe-List / ReDoS / Sigma 1500 Clauses)
# ---------------------------------------------------------------------------


def test_aof_bulk_read_detects_p99_spike_after_4005_rows() -> None:
    pol = aof_guard.AofPolicy(
        bulk_read_window_seconds=300,
        bulk_read_distinct_ids_threshold=10000,
        bulk_read_p99_multiplier=5.0,
    )
    ip = "198.51.100.45"
    with closing(ledger.open_db()) as db:
        aof_guard.aof_tables_init(db)
        # Seed 4,005 historical 100-byte read rows so an ASC LIMIT 4000 query would be blind!
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany(
                "INSERT INTO aof_read_volume(actor_key, session_id, source_ip, object_id_hash, response_bytes, ts) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(f"ip:{ip}", "", ip, f"obj_{i}", 100, 1000 + i) for i in range(4005)],
            )
        now_ts = 1000 + 4006
        aof_guard.record_response_feedback(
            db,
            aof_guard.AofRequestEvent(ts=now_ts, source_ip=ip, path="/api/export"),
            200,
            pol,
            response_bytes=5000,
            object_ids=("obj_spike",),
        )
        ass = aof_guard.evaluate_request(
            db,
            aof_guard.AofRequestEvent(ts=now_ts + 1, source_ip=ip, path="/api/export"),
            policy=pol,
        )
        assert "BULK_READ_EXFIL_ANOMALY" in ass.matched_signals


def test_edge_ignores_spoofed_amzn_waf_client_ip_without_hmac_or_opt_in() -> None:
    import hashlib
    import hmac as _hmac

    pol = aof_guard.AofPolicy(
        consecutive_404_throttle=2,
        consecutive_404_contain=100,
        throttle_retry_after_seconds=120,
        throttle_min_pages=2,
        recon_404_threshold=999,
    )
    with closing(ledger.open_db()) as db:
        real_client = "203.0.113.99"
        spoofed_ip = "198.51.100.1"
        for i in range(2):
            aof_guard.record_response_feedback(
                db,
                aof_guard.AofRequestEvent(ts=1000 + i, source_ip=real_client, path=f"/p/{i}"),
                404,
                pol,
            )

        # 1. Default (no waf_header_hmac_key, trust_aws_waf_headers=False): spoofed WAF IP MUST be ignored!
        app_default = edge.wsgi(
            db,
            lambda: None,
            lambda _: None,
            aof_policy=pol,
            trusted_proxy_cidrs=("10.0.0.0/8",),
            now_fn=lambda: 1005,
        )
        statuses: list[str] = []
        app_default(
            {
                "guard.actor": "reader",
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/summary",
                "REMOTE_ADDR": "10.0.0.2",
                "HTTP_X_FORWARDED_FOR": f"127.0.0.1, {real_client}",
                "HTTP_X_AMZN_WAF_CLIENT_IP": spoofed_ip,
                "HTTP_X_AMZN_WAF_ACTION": "COUNT",
            },
            lambda st, _hdrs: statuses.append(st),
        )
        assert statuses[-1].startswith("429")

        # 2. With waf_header_hmac_key: forged HMAC is ignored; valid HMAC is honored!
        secret = b"waf-proxy-hmac-test-secret"
        app_hmac = edge.wsgi(
            db,
            lambda: None,
            lambda _: None,
            aof_policy=pol,
            trusted_proxy_cidrs=("10.0.0.0/8",),
            waf_header_hmac_key=secret,
            now_fn=lambda: 1006,
        )
        st_bad: list[str] = []
        app_hmac(
            {
                "guard.actor": "reader",
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/summary",
                "REMOTE_ADDR": "10.0.0.2",
                "HTTP_X_FORWARDED_FOR": real_client,
                "HTTP_X_AMZN_WAF_CLIENT_IP": spoofed_ip,
                "HTTP_X_AMZN_WAF_ACTION": "COUNT",
                "HTTP_X_AMZN_WAF_HMAC": "deadbeef",
            },
            lambda st, _hdrs: st_bad.append(st),
        )
        assert st_bad[-1].startswith(("403", "429"))

        canonical_waf = json.dumps(
            {"x-amzn-waf-action": "COUNT", "x-amzn-waf-client-ip": spoofed_ip},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        good_sig = _hmac.new(secret, canonical_waf, hashlib.sha256).hexdigest()
        st_good: list[str] = []
        app_hmac(
            {
                "guard.actor": "reader",
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/summary",
                "REMOTE_ADDR": "10.0.0.2",
                "HTTP_X_FORWARDED_FOR": real_client,
                "HTTP_X_AMZN_WAF_CLIENT_IP": spoofed_ip,
                "HTTP_X_AMZN_WAF_ACTION": "COUNT",
                "HTTP_X_AMZN_WAF_HMAC": good_sig,
            },
            lambda st, _hdrs: st_good.append(st),
        )
        assert st_good[-1].startswith("200")


def test_audit_otel_links_chunks_over_1000_seqs_without_sqlite_limit() -> None:
    with closing(ledger.open_db()) as db:
        audit._init_audit_tables(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany(
                "INSERT INTO audit_otel_links(seq, trace_id, span_id, evidence_id) VALUES (?, ?, ?, ?)",
                [(i, f"trace-{i:04d}", f"span-{i:04d}", f"ev-{i:04d}") for i in range(1, 1105)],
            )
        links = audit.get_audit_otel_links(db, seqs=list(range(1, 1105)))
        assert len(links) == 1104
        assert links[1].trace_id == "trace-0001"
        assert links[1104].evidence_id == "ev-1104"


def test_intel_hub_stix_alias_nat64_safelist_redos_and_sigma_1500_clauses() -> None:
    # 1. `"stix"` alias accepted cleanly in parse_bundle & stage_bundle!
    stix_raw = json.dumps(
        {
            "type": "bundle",
            "id": "bundle--alias-test",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--alias-1",
                    "pattern": "[ipv4-addr:value = '198.51.100.77']",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "T1595"}],
                }
            ],
        }
    )
    parsed_alias = intel_hub.parse_bundle("stix", stix_raw)
    assert parsed_alias.valid and parsed_alias.format_kind == "stix21"
    with closing(ledger.open_db()) as db:
        staged = intel_hub.stage_bundle(
            db, name="Alias STIX", format_kind="stix", raw_content=stix_raw, staged_by="sec.alice", now=1000
        )
        assert staged.format_kind == "stix21"

    # 2. IPv4-mapped, NAT64, local NAT64, 6to4, Teredo, and non-global CIDRs rejected by safe-list!
    ok_safe, viols = intel_hub.validate_indicators_against_safelist(
        (
            "::ffff:127.0.0.1/128",
            "::ffff:1.1.1.1/128",
            "64:ff9b::169.254.169.254/128",
            "64:ff9b:1::10.0.0.1/128",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:80ff:fffe",
            "198.18.0.0/15",
        ),
        (),
    )
    assert ok_safe is False and len(viols) == 7

    # 3. ReDoS guard catches polynomial adjacent-overlapping quantifiers & >3 unbounded quantifiers!
    for bad_rx in (
        "a+a+a+a+a+a+a+a+a+a+b",
        "a+a+b",
        ".+.*b",
        r"\w+\w+b",
        "a+x+y+z+w+",
    ):
        with pytest.raises(ValueError, match="unsafe_regex_redos_risk"):
            intel_hub.check_regex_safety(bad_rx)
    # Legitimate bounded/separated patterns remain valid.
    intel_hub.check_regex_safety(r"(?:curl|wget)[^|]{1,120}\|\s*(?:sh|bash|zsh)")

    # 4. 1,500 chained Sigma condition clauses rejected cleanly without RecursionError!
    huge_cond = " or ".join(["sel_a"] * 1500)
    sigma_huge = intel_hub.parse_sigma(
        "title: Huge Flat Condition\n"
        "detection:\n"
        "  sel_a:\n"
        "    user_agent|contains: artex\n"
        f"  condition: {huge_cond}\n"
    )
    assert sigma_huge.valid is False
    assert any("sigma_ast_max_nodes_exceeded" in e for e in sigma_huge.errors)


