"""Comprehensive tests for M4: GuardDaemon, GuardTarget, GuardCycleReport,
idle fast-path, private/ rejection, self-integrity tamper detection,
OBSERVATION_GAP fail-closed behavior, anomaly cooldown watermarking,
AssuranceGateway + AutoPatch integration, and async serve().
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest

from karak import audit, ledger, network_guard, ports
from karak.guard_loop import GuardCycleReport, GuardDaemon, GuardTarget
from karak.llm_pool import ModelPool, ModelProfile
from karak.model_assurance import AssuranceGateway
from karak.site import approvals


def _binding(*, port: int = 8080, interface: str = "127.0.0.1") -> ports.Binding:
    return ports.Binding(
        site="local",
        asset="workstation",
        space="dev",
        protocol="TCP",
        family="IPv4",
        interface=interface,
        port=port,
        service="api",
        build="b1",
        audience="local",
        route="loopback",
        policy="v1",
    )


def _snapshot(*, port: int = 8080, interface: str = "127.0.0.1") -> network_guard.ListenerSnapshot:
    return network_guard.ListenerSnapshot(
        protocol="TCP",
        family="IPv4",
        interface=interface,
        port=port,
        process="python3",
    )


def _make_gateway(
    call_log: list[dict[str, Any]],
    *,
    action: str = "AUTO_PATCH",
    rationale: str = "Containment and verified patching recommended.",
) -> AssuranceGateway:
    def provider(req: dict[str, Any]) -> dict[str, Any]:
        call_log.append(dict(req))
        return {
            "action": action,
            "confidence": 0.92,
            "rationale": rationale,
            "input_tokens": 50,
            "output_tokens": 20,
        }

    profile = ModelProfile(
        profile_id="guard-m1",
        name="guard-model",
        model="karak-assurance-v1",
        priority=1,
        window_tokens=16_384,
        provider_fn=provider,
    )
    pool = ModelPool([profile])
    return AssuranceGateway(pool, timeout=1.0, require_wake=True)


def _make_integrity_copy(tmp_path: Path) -> Path:
    pkg = tmp_path / "pkg_integrity"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    return pkg


def test_idle_watch_zero_model_calls_across_many_cycles(tmp_path: Path) -> None:
    ws = tmp_path / "clean_app"
    ws.mkdir()
    (ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    pkg = _make_integrity_copy(tmp_path)

    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))

    now_box = [1000]
    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            listener_collector=lambda: (_snapshot(port=8080),),
            service_transport=transport,
            assurance_gateway=gw,
            sensor_feed=lambda: (
                {"uplink": "block"},
                {"uplink": now_box[0] - 5},
                {"uplink": now_box[0] - 10},
            ),
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(GuardTarget("ws", "workspace", path=ws))
        daemon.register_target(
            GuardTarget("svc", "service", service_url="http://127.0.0.1:8080/health")
        )
        daemon.register_target(
            GuardTarget("host", "listeners", expected_listeners={"api": _binding(port=8080)})
        )

        for idx in range(12):
            now_box[0] = 1000 + idx
            rep = daemon.run_cycle(now_box[0])
            assert isinstance(rep, GuardCycleReport)
            assert rep.cycle_id == idx + 1
            assert rep.idle is True
            assert rep.model_calls == 0
            assert rep.anomalies == ()
            assert rep.holds_triggered == ()
            assert rep.assurance_actions == ()
            assert rep.patches_staged == 0
            assert rep.audit_chain_valid is True
            assert not db.wake.is_set()

    assert model_calls == []


def test_rejects_private_path_target_registration_and_scanning(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(db, repo_root=tmp_path, integrity_root=pkg)

        for bad_path in (
            tmp_path / "private",
            tmp_path / "nested" / "PRIVATE" / "project",
            Path(__file__).resolve().parent.parent / "private" / "notes",
        ):
            target = GuardTarget("priv-target", "workspace", path=bad_path)
            with pytest.raises(PermissionError, match="private_path_forbidden"):
                daemon.register_target(target)

        # Even if a private path row is injected directly into SQLite, both init and run_cycle refuse it.
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO guard_targets(target_id, kind, path, hold_state, registered_at) "
                "VALUES(?,?,?,?,?)",
                ("tampered-priv", "workspace", str(tmp_path / "private"), "CLEAR", 100),
            )
        with pytest.raises(PermissionError, match="private_path_forbidden"):
            GuardDaemon(db, repo_root=tmp_path, integrity_root=pkg)

        # If a private path target is injected in memory before scanning, run_cycle refuses it.
        daemon._targets["mem-priv"] = GuardTarget(
            "mem-priv", "workspace", path=tmp_path / "private"
        )
        with pytest.raises(PermissionError, match="private_path_forbidden"):
            daemon.run_cycle(101)


def test_non_git_workspace_and_git_private_tracking_check(tmp_path: Path) -> None:
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    (non_git / "ok.py").write_text("X = 1\n", encoding="utf-8")
    pkg = _make_integrity_copy(tmp_path)

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(db, repo_root=non_git, integrity_root=pkg)
        daemon.register_target(GuardTarget("ws", "workspace", path=non_git))
        rep = daemon.run_cycle(100)
        assert rep.idle is True
        assert "TAMPER_DETECTED" not in rep.anomalies

    # Temp git repo where private/ is forcibly tracked triggers TAMPER_DETECTED.
    if shutil.which("git"):
        git_repo = tmp_path / "git_repo"
        git_repo.mkdir()
        subprocess.run(["git", "-C", str(git_repo), "init"], check=True, capture_output=True)
        priv_sub = git_repo / "private"
        priv_sub.mkdir()
        (priv_sub / "dummy.txt").write_text("placeholder\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(git_repo), "add", "-f", "private/dummy.txt"],
            check=True,
            capture_output=True,
        )
        with closing(ledger.open_db()) as db2:
            daemon2 = GuardDaemon(db2, repo_root=git_repo, integrity_root=pkg)
            rep2 = daemon2.run_cycle(200)
            assert rep2.idle is False
            assert rep2.model_calls == 0
            assert "TAMPER_DETECTED" in rep2.anomalies
            assert any(h.startswith("HOLD:") for h in rep2.holds_triggered)


def test_self_integrity_audit_chain_and_baseline_tamper_fail_closed(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls)

    # 1. Audit chain tamper -> audit_chain_valid=False, HOLD, TAMPER_DETECTED, 0 model calls.
    with closing(ledger.open_db()) as db:
        audit.log_tool_call(
            db,
            ts=10,
            tenant_id="t1",
            user_id="u1",
            session_id="s1",
            job_id="j1",
            retrieved_doc_ids=(),
            tool_name="read",
            validated_args={"item": "ok"},
            policy_verdict="ALLOW",
            policy_reason="clean",
            policy_rev=1,
        )
        daemon = GuardDaemon(
            db, assurance_gateway=gw, repo_root=tmp_path, integrity_root=pkg
        )
        clean_rep = daemon.run_cycle(11)
        assert clean_rep.idle is True
        assert clean_rep.audit_chain_valid is True

        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE ai_audit_log SET policy_reason='TAMPERED' WHERE seq=1")

        tamper_rep = daemon.run_cycle(12)
        assert tamper_rep.idle is False
        assert tamper_rep.audit_chain_valid is False
        assert tamper_rep.model_calls == 0
        assert "TAMPER_DETECTED" in tamper_rep.anomalies
        assert any(h.startswith("HOLD:") for h in tamper_rep.holds_triggered)
        assert db.wake.is_set()

    # 2. Karak baseline file digest tamper -> HOLD + TAMPER_DETECTED, 0 model calls.
    with closing(ledger.open_db()) as db2:
        daemon2 = GuardDaemon(
            db2, assurance_gateway=gw, repo_root=tmp_path, integrity_root=pkg
        )
        assert daemon2.run_cycle(20).idle is True
        (pkg / "mod.py").write_text("VALUE = 999  # tampered\n", encoding="utf-8")
        rep2 = daemon2.run_cycle(21)
        assert rep2.idle is False
        assert rep2.model_calls == 0
        assert "TAMPER_DETECTED" in rep2.anomalies
        assert any(h.startswith("HOLD:") for h in rep2.holds_triggered)

    assert model_calls == []


def test_observation_gap_retains_holds_and_zero_model_calls(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="HOLD")

    listener_mode = ["drift"]
    probe_ok = [True]
    sensor_fresh = [True]

    def collect_listeners() -> tuple[network_guard.ListenerSnapshot, ...]:
        if listener_mode[0] == "drift":
            return (_snapshot(port=8080, interface="0.0.0.0"),)
        if listener_mode[0] == "fail":
            raise TimeoutError("lsof timed out")
        return (_snapshot(port=8080, interface="127.0.0.1"),)

    def handle_http(req: httpx.Request) -> httpx.Response:
        if not probe_ok[0]:
            raise httpx.ConnectTimeout("probe timed out", request=req)
        return httpx.Response(200, text="ok")

    now_box = [100]

    def sensor_feed() -> tuple[dict[str, str], dict[str, int], dict[str, int]]:
        beat = now_box[0] - 5 if sensor_fresh[0] else now_box[0] - 120
        return {"uplink": "observe"}, {"uplink": beat}, {}

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            listener_collector=collect_listeners,
            service_transport=httpx.MockTransport(handle_http),
            assurance_gateway=gw,
            sensor_feed=sensor_feed,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(
            GuardTarget("host", "listeners", expected_listeners={"api": _binding(port=8080)})
        )
        daemon.register_target(
            GuardTarget("svc", "service", service_url="http://127.0.0.1:8080/health")
        )

        # Cycle 1: wildcard bind places HOLD on "host".
        r1 = daemon.run_cycle(now_box[0])
        assert r1.idle is False
        assert r1.model_calls == 1
        assert "HOLD:host" in r1.holds_triggered
        assert "host" in daemon.active_holds()

        # Cycle 2: listener collection fails while listeners were the anomalous target -> OBSERVATION_GAP.
        listener_mode[0] = "fail"
        now_box[0] = 110
        r2 = daemon.run_cycle(now_box[0])
        assert r2.idle is False
        assert r2.model_calls == 0
        assert "OBSERVATION_GAP" in r2.anomalies
        # Existing hold on "host" is retained!
        assert "HOLD:host" in r2.holds_triggered
        assert "host" in daemon.active_holds()
        gap_rows = db.execute("SELECT count(*) FROM cases WHERE tag='gap'").fetchone()[0]
        assert int(gap_rows) >= 1

        # Cycle 3: listeners recover, service probe times out -> OBSERVATION_GAP, 0 model calls.
        listener_mode[0] = "ok"
        probe_ok[0] = False
        now_box[0] = 120
        r3 = daemon.run_cycle(now_box[0])
        assert r3.idle is False
        assert r3.model_calls == 0
        assert "OBSERVATION_GAP" in r3.anomalies
        assert "host" in daemon.active_holds()

        # Cycle 4: probe recovers, sensor heartbeat goes stale -> OBSERVATION_GAP, 0 model calls.
        probe_ok[0] = True
        sensor_fresh[0] = False
        now_box[0] = 130
        r4 = daemon.run_cycle(now_box[0])
        assert r4.idle is False
        assert r4.model_calls == 0
        assert "OBSERVATION_GAP" in r4.anomalies
        assert "host" in daemon.active_holds()

    assert len(model_calls) == 1


def test_service_gate_blocks_imds_cgnat_reserved_tlds_and_block_rules(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    outbound_attempted: list[str] = []

    def transport_fn(req: httpx.Request) -> httpx.Response:
        outbound_attempted.append(str(req.url))
        return httpx.Response(200, text="ok")

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            service_transport=httpx.MockTransport(transport_fn),
            block_rules=(
                network_guard.AssetRule("exact_domain", "blocked.example.com", action="block"),
            ),
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(
            GuardTarget("imds", "service", service_url="http://169.254.169.254/latest/meta-data/")
        )
        daemon.register_target(
            GuardTarget("cgnat", "service", service_url="https://100.64.0.1/status")
        )
        daemon.register_target(
            GuardTarget("gov", "service", service_url="https://portal.agency.gov/api")
        )
        daemon.register_target(
            GuardTarget("rule", "service", service_url="https://blocked.example.com/api")
        )

        rep = daemon.run_cycle(100)
        assert rep.idle is False
        assert rep.model_calls == 0
        assert outbound_attempted == []
        for tid in ("imds", "cgnat", "gov", "rule"):
            assert f"HOLD:{tid}" in rep.holds_triggered
            assert any(a.startswith(f"{tid}:SERVICE_GATE_DENIED:") for a in rep.anomalies)


def test_injected_vuln_wakes_autopatches_gates_high_impact_and_redacts_alerts(tmp_path: Path) -> None:
    ws = tmp_path / "project"
    ws.mkdir()
    (ws / "app.py").write_text(
        "def get_note(db, note_id):\n"
        '    return db.execute("SELECT body FROM notes WHERE id=?", (note_id,)).fetchall()\n',
        encoding="utf-8",
    )
    pkg = _make_integrity_copy(tmp_path)

    model_calls: list[dict[str, Any]] = []
    synthetic_secret = "sk-" + "live-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    gw = _make_gateway(
        model_calls,
        action="AUTO_PATCH",
        rationale=f"Patch SQLi; leaked path /Users/dev/private/keys.pem and {synthetic_secret}",
    )
    emitted_alerts: list[str] = []

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            assurance_gateway=gw,
            auto_patch_enabled=True,
            anomaly_cooldown_seconds=300,
            alarm=emitted_alerts.append,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(GuardTarget("ws", "workspace", path=ws))

        # Cycle 1: clean baseline -> idle, 0 model calls.
        r1 = daemon.run_cycle(100)
        assert r1.idle is True
        assert r1.model_calls == 0

        # Inject SQLi (safe auto-patch) + CORS wildcard (high-impact gated) + private/ path marker.
        (ws / "app.py").write_text(
            "def get_note(db, note_id):\n"
            "    # source ref: /app/private/internal_notes.txt\n"
            '    return db.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n',
            encoding="utf-8",
        )
        (ws / "cors_cfg.py").write_text(
            "class App:\n"
            "    def configure(self, add_mw):\n"
            '        add_mw(allow_origins=["*"], allow_credentials=True)\n',
            encoding="utf-8",
        )

        # Cycle 2: wakes from idle, places HOLD, calls AssuranceGateway once,
        # auto-patches SQLi while gating CORS wildcard behind approvals!
        r2 = daemon.run_cycle(200)
        assert r2.idle is False
        assert "HOLD:ws" in r2.holds_triggered
        assert r2.model_calls == 1
        assert r2.assurance_actions == ("ws:AUTO_PATCH",)
        assert r2.patches_staged == 2
        assert db.wake.is_set()

        # Verify SQLi was patched on disk while high-impact CORS stayed untouched awaiting approval!
        app_after = (ws / "app.py").read_text(encoding="utf-8")
        assert "SELECT body FROM notes WHERE id=?" in app_after
        assert 'allow_origins=["*"]' in (ws / "cors_cfg.py").read_text(encoding="utf-8")

        # Verify pending approval exists in SQLite and target hold is active.
        assert "ws" in daemon.active_holds()
        pending = db.execute(
            "SELECT req_id, action, decision FROM approvals"
        ).fetchall()
        assert len(pending) == 1
        req_id = str(pending[0]["req_id"])
        assert pending[0]["decision"] is None
        assert approvals.status(db, req_id, 200) == "PENDING"

        # Verify private/ path and synthetic secret never leaked into alerts, model context, or audit logs!
        assert emitted_alerts
        for alert_msg in emitted_alerts:
            assert "/private/" not in alert_msg
            assert synthetic_secret not in alert_msg
        for req in model_calls:
            req_dump = json.dumps(req)
            assert "/private/" not in req_dump
            assert synthetic_secret not in req_dump
        audit_rows = db.execute("SELECT policy_reason FROM ai_audit_log").fetchall()
        for arow in audit_rows:
            assert "/private/" not in str(arow[0])
            assert synthetic_secret not in str(arow[0])

        # Cycles 3 & 4: unresolved AWAITING_APPROVAL anomaly persists -> cooldown keeps HOLD with 0 model calls!
        r3 = daemon.run_cycle(210)
        assert r3.idle is False
        assert "HOLD:ws" in r3.holds_triggered
        assert r3.model_calls == 0
        assert r3.patches_staged == 0

        r4 = daemon.run_cycle(250)
        assert r4.idle is False
        assert "HOLD:ws" in r4.holds_triggered
        assert r4.model_calls == 0

        # Distinct human operator approves the gated high-impact CORS patch.
        approvals.decide(
            db,
            req_id,
            "sec.lead",
            "APPROVE",
            260,
            frozenset({"sec.lead"}),
            lambda _m: None,
        )
        r5 = daemon.run_cycle(270)
        assert r5.model_calls == 0
        assert r5.patches_staged == 1
        assert 'allow_origins=["https://app.example.com"]' in (ws / "cors_cfg.py").read_text(encoding="utf-8")
        assert daemon.active_holds() == ()

        # Next cycle is completely clean and returns to idle fast-path!
        r6 = daemon.run_cycle(280)
        assert r6.idle is True
        assert r6.model_calls == 0
        assert daemon.active_holds() == ()


def test_cooldown_watermark_zero_repeated_calls_until_state_changes(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="HOLD")

    observed_box: list[tuple[network_guard.ListenerSnapshot, ...]] = [
        (_snapshot(port=8080, interface="0.0.0.0"),)
    ]

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            listener_collector=lambda: observed_box[0],
            assurance_gateway=gw,
            auto_patch_enabled=False,
            anomaly_cooldown_seconds=300,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(
            GuardTarget("host", "listeners", expected_listeners={"api": _binding(port=8080)})
        )

        # Cycle 1: new anomaly wakes and invokes model once.
        r1 = daemon.run_cycle(100)
        assert r1.model_calls == 1
        assert "HOLD:host" in r1.holds_triggered

        # Cycles 2..4 (even across cooldown window while HELD & unchanged) -> 0 repeated model calls!
        for ts in (150, 250, 500):
            rep = daemon.run_cycle(ts)
            assert rep.idle is False
            assert rep.model_calls == 0
            assert "HOLD:host" in rep.holds_triggered

        # Underlying state changes (new unapproved listener appears) -> wakes again!
        observed_box[0] = (
            _snapshot(port=8080, interface="0.0.0.0"),
            _snapshot(port=9999, interface="0.0.0.0"),
        )
        r_changed = daemon.run_cycle(510)
        assert r_changed.model_calls == 1
        assert "HOLD:host" in r_changed.holds_triggered

        # Operator resolves watermark and restores baseline -> returns to idle.
        resolved_count = daemon.resolve_watermark("host", now=520)
        assert resolved_count >= 1
        observed_box[0] = (_snapshot(port=8080, interface="127.0.0.1"),)
        r_clean = daemon.run_cycle(530)
        assert r_clean.idle is True
        assert r_clean.model_calls == 0
        assert daemon.active_holds() == ()

    assert len(model_calls) == 2


def test_async_serve_wakes_and_stops_cleanly(tmp_path: Path) -> None:
    ws = tmp_path / "async_ws"
    ws.mkdir()
    (ws / "app.py").write_text("X = 1\n", encoding="utf-8")
    pkg = _make_integrity_copy(tmp_path)

    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="HOLD")

    async def scenario() -> list[GuardCycleReport]:
        stop_event = asyncio.Event()
        reports: list[GuardCycleReport] = []
        tick = [100]

        def next_now() -> int:
            tick[0] += 1
            return tick[0]

        with closing(ledger.open_db()) as db:
            daemon = GuardDaemon(
                db,
                assurance_gateway=gw,
                auto_patch_enabled=False,
                repo_root=tmp_path,
                integrity_root=pkg,
                now_fn=next_now,
            )
            daemon.register_target(GuardTarget("ws", "workspace", path=ws))

            task = asyncio.create_task(
                daemon.serve(stop_event, interval=0.05, on_cycle=reports.append)
            )
            try:
                # Wait for at least 3 idle cycles.
                for _ in range(50):
                    if len(reports) >= 3:
                        break
                    await asyncio.sleep(0.02)
                assert len(reports) >= 3
                assert all(r.idle and r.model_calls == 0 for r in reports)
                assert model_calls == []

                # Inject drift and trigger external wake.
                (ws / "app.py").write_text("X = 2\n", encoding="utf-8")
                before_wake = len(reports)
                db.wake.set()

                for _ in range(50):
                    if len(reports) > before_wake and any(not r.idle for r in reports[before_wake:]):
                        break
                    await asyncio.sleep(0.02)

                woke_reports = [r for r in reports[before_wake:] if not r.idle]
                assert woke_reports
                assert woke_reports[0].model_calls == 1
                assert "HOLD:ws" in woke_reports[0].holds_triggered

                # Subsequent cycles stay cooled down with 0 extra model calls.
                await asyncio.sleep(0.12)
                assert len(model_calls) == 1
            finally:
                stop_event.set()
                await asyncio.wait_for(task, timeout=2.0)

        return reports

    all_reports = asyncio.run(scenario())
    assert len(all_reports) >= 4


def test_active_holds_clears_after_single_pass_autopatch_and_wakes_on_reintroduction(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "single_pass_ws"
    ws.mkdir()
    clean_code = (
        "def get_note(db, note_id):\n"
        '    return db.execute("SELECT body FROM notes WHERE id=?", (note_id,)).fetchall()\n'
    )
    vuln_code = (
        "def get_note(db, note_id):\n"
        '    return db.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n'
    )
    (ws / "app.py").write_text(clean_code, encoding="utf-8")
    pkg = _make_integrity_copy(tmp_path)

    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="AUTO_PATCH")

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            assurance_gateway=gw,
            auto_patch_enabled=True,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(GuardTarget("ws", "workspace", path=ws))

        # Cycle 1: clean baseline.
        r1 = daemon.run_cycle(100)
        assert r1.idle is True
        assert daemon.active_holds() == ()

        # Inject SQLi -> single-pass auto-patch remediates cleanly and clears hold immediately.
        (ws / "app.py").write_text(vuln_code, encoding="utf-8")
        r2 = daemon.run_cycle(200)
        assert r2.idle is False
        assert r2.model_calls == 1
        assert r2.patches_staged == 1
        assert "SELECT body FROM notes WHERE id=?" in (ws / "app.py").read_text(encoding="utf-8")
        assert daemon.active_holds() == ()
        stuck_wms = db.execute(
            "SELECT count(*) FROM guard_anomaly_watermarks "
            "WHERE target_id='ws' AND state IN ('HELD', 'AWAITING_APPROVAL')"
        ).fetchone()[0]
        assert int(stuck_wms) == 0

        # Cycle 3: clean idle.
        r3 = daemon.run_cycle(210)
        assert r3.idle is True
        assert r3.model_calls == 0
        assert daemon.active_holds() == ()

        # Re-introduce the exact same SQLi -> daemon wakes, catches, and patches it again.
        (ws / "app.py").write_text(vuln_code, encoding="utf-8")
        r4 = daemon.run_cycle(220)
        assert r4.idle is False
        assert r4.model_calls == 1
        assert r4.patches_staged == 1
        assert "SELECT body FROM notes WHERE id=?" in (ws / "app.py").read_text(encoding="utf-8")
        assert daemon.active_holds() == ()

    assert len(model_calls) == 2


def test_active_holds_clears_after_gated_approval_and_wakes_on_reintroduction(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "gated_ws"
    ws.mkdir()
    clean_app = (
        "def get_note(db, note_id):\n"
        '    return db.execute("SELECT body FROM notes WHERE id=?", (note_id,)).fetchall()\n'
    )
    vuln_app = (
        "def get_note(db, note_id):\n"
        '    return db.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n'
    )
    clean_cors = (
        "class App:\n"
        "    def configure(self, add_mw):\n"
        '        add_mw(allow_origins=["https://app.example.com"], allow_credentials=True)\n'
    )
    vuln_cors = (
        "class App:\n"
        "    def configure(self, add_mw):\n"
        '        add_mw(allow_origins=["*"], allow_credentials=True)\n'
    )
    (ws / "app.py").write_text(clean_app, encoding="utf-8")
    (ws / "cors_cfg.py").write_text(clean_cors, encoding="utf-8")
    pkg = _make_integrity_copy(tmp_path)

    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="AUTO_PATCH")

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            assurance_gateway=gw,
            auto_patch_enabled=True,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(GuardTarget("ws", "workspace", path=ws))
        assert daemon.run_cycle(100).idle is True

        # Cycle 2: SQLi auto-patches while high-impact CORS is gated AWAITING_APPROVAL.
        (ws / "app.py").write_text(vuln_app, encoding="utf-8")
        (ws / "cors_cfg.py").write_text(vuln_cors, encoding="utf-8")
        r2 = daemon.run_cycle(200)
        assert r2.model_calls == 1
        assert r2.patches_staged == 2
        assert daemon.active_holds() == ("ws",)

        req_id = str(db.execute("SELECT req_id FROM approvals").fetchone()["req_id"])
        approvals.decide(
            db, req_id, "sec.lead", "APPROVE", 210, frozenset({"sec.lead"}), lambda _m: None
        )

        # Cycle 3: operator approval completes remediation -> ALL watermarks (pre-patch & post-patch) resolve.
        r3 = daemon.run_cycle(220)
        assert r3.model_calls == 0
        assert r3.patches_staged == 1
        assert daemon.active_holds() == ()
        unresolved = db.execute(
            "SELECT count(*) FROM guard_anomaly_watermarks "
            "WHERE target_id='ws' AND state != 'RESOLVED'"
        ).fetchone()[0]
        assert int(unresolved) == 0

        # Re-introduce the exact pre-patch vulnerable state -> daemon MUST wake and not suppress behind stale watermark!
        (ws / "app.py").write_text(vuln_app, encoding="utf-8")
        (ws / "cors_cfg.py").write_text(vuln_cors, encoding="utf-8")
        r4 = daemon.run_cycle(230)
        assert r4.idle is False
        assert r4.model_calls == 1
        assert "SELECT body FROM notes WHERE id=?" in (ws / "app.py").read_text(encoding="utf-8")
        assert "HOLD:ws" in r4.holds_triggered

    assert len(model_calls) == 2


def test_active_holds_clears_approvals_target_when_stall_clears(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    model_calls: list[dict[str, Any]] = []
    gw = _make_gateway(model_calls, action="HOLD")

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            assurance_gateway=gw,
            approval_deadline_seconds=50,
            repo_root=tmp_path,
            integrity_root=pkg,
        )

        approvals.request(
            db, "req-stall-1", "autopatch", "patch.cors", 1, "autopatch.worker", 100, 1000
        )

        # Not overdue yet at t=120.
        r1 = daemon.run_cycle(120)
        assert r1.idle is True
        assert daemon.active_holds() == ()

        # Overdue at t=160 -> APPROVAL_QUEUE_STALLED places hold on "__approvals__".
        r2 = daemon.run_cycle(160)
        assert r2.idle is False
        assert r2.model_calls == 1
        assert "HOLD:__approvals__" in r2.holds_triggered
        assert "__approvals__" in daemon.active_holds()

        # Still overdue at t=170 -> cooldown keeps hold with 0 extra model calls.
        r3 = daemon.run_cycle(170)
        assert r3.model_calls == 0
        assert "__approvals__" in daemon.active_holds()

        # Operator decides pending approval -> stall clears on next cycle.
        approvals.decide(
            db, "req-stall-1", "sec.lead", "APPROVE", 180, frozenset({"sec.lead"}), lambda _m: None
        )
        r4 = daemon.run_cycle(190)
        assert r4.idle is True
        assert r4.model_calls == 0
        assert "__approvals__" not in daemon.active_holds()
        assert daemon.active_holds() == ()

        # A new stalled approval later wakes and holds "__approvals__" again.
        approvals.request(
            db, "req-stall-2", "autopatch", "patch.rls", 1, "autopatch.worker", 200, 1000
        )
        r5 = daemon.run_cycle(260)
        assert r5.idle is False
        assert r5.model_calls == 1
        assert "__approvals__" in daemon.active_holds()

    assert len(model_calls) == 2


def test_fail_closed_retains_hold_on_rejected_patch_and_observation_gap(tmp_path: Path) -> None:
    ws = tmp_path / "fail_closed_ws"
    ws.mkdir()
    (ws / "app.py").write_text(
        "def get_note(db, note_id):\n"
        '    return db.execute("SELECT body FROM notes WHERE id=?", (note_id,)).fetchall()\n',
        encoding="utf-8",
    )
    pkg = _make_integrity_copy(tmp_path)

    sensor_ok = [True]
    now_box = [100]

    def sensor_feed() -> tuple[dict[str, str], dict[str, int], dict[str, int]]:
        beat = now_box[0] - 5 if sensor_ok[0] else now_box[0] - 200
        return {"uplink": "observe"}, {"uplink": beat}, {}

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            auto_patch_enabled=True,
            auto_patch_stability_check=lambda _p: False,
            sensor_feed=sensor_feed,
            repo_root=tmp_path,
            integrity_root=pkg,
        )
        daemon.register_target(GuardTarget("ws", "workspace", path=ws))
        assert daemon.run_cycle(now_box[0]).idle is True

        # Inject SQLi while stability_check fails -> patch rolls back (rejected_count=1), hold MUST remain!
        (ws / "app.py").write_text(
            "def get_note(db, note_id):\n"
            '    return db.execute(f"SELECT body FROM notes WHERE id=\'{note_id}\'").fetchall()\n',
            encoding="utf-8",
        )
        now_box[0] = 200
        r2 = daemon.run_cycle(now_box[0])
        assert r2.idle is False
        assert "ws" in daemon.active_holds()

        # Even if a pending approval stall is cleared during an OBSERVATION_GAP, holds MUST remain while gap is open.
        approvals.request(
            db, "req-gap-1", "autopatch", "patch.cors", 1, "autopatch.worker", 100, 1000
        )
        daemon.approval_deadline_seconds = 50
        now_box[0] = 210
        r3 = daemon.run_cycle(now_box[0])
        assert r3.idle is False
        assert "__approvals__" in daemon.active_holds()

        approvals.decide(
            db, "req-gap-1", "sec.lead", "APPROVE", 220, frozenset({"sec.lead"}), lambda _m: None
        )
        sensor_ok[0] = False
        now_box[0] = 300
        r4 = daemon.run_cycle(now_box[0])
        assert "OBSERVATION_GAP" in r4.anomalies
        assert "__approvals__" in daemon.active_holds()
        assert "ws" in daemon.active_holds()

        # Once sensor recovers, "__approvals__" clears while unpatched "ws" stays held.
        sensor_ok[0] = True
        now_box[0] = 305
        r5 = daemon.run_cycle(now_box[0])
        assert r5.idle is False
        assert "__approvals__" not in daemon.active_holds()
        assert "ws" in daemon.active_holds()


def test_synthetic_gap_holds_clear_on_feed_recovery(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    now_box = [100]
    sensor_ok = [False]
    listeners_ok = [True]

    def sensor_feed() -> tuple[dict[str, str], dict[str, int], dict[str, int]]:
        beat = now_box[0] - 5 if sensor_ok[0] else now_box[0] - 200
        return {"uplink": "observe"}, {"uplink": beat}, {}

    def collect_listeners() -> tuple[network_guard.ListenerSnapshot, ...]:
        if not listeners_ok[0]:
            raise TimeoutError("lsof timed out")
        return (_snapshot(port=8080, interface="127.0.0.1"),)

    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(
            db,
            listener_collector=collect_listeners,
            sensor_feed=sensor_feed,
            repo_root=tmp_path,
            integrity_root=pkg,
        )

        # 1. Sensor gap places synthetic hold on "__sensors__".
        r1 = daemon.run_cycle(now_box[0])
        assert "OBSERVATION_GAP" in r1.anomalies
        assert "__sensors__" in daemon.active_holds()

        # Sensor feed recovers -> "__sensors__" hold clears and cycle returns idle.
        sensor_ok[0] = True
        now_box[0] = 110
        r2 = daemon.run_cycle(now_box[0])
        assert r2.idle is True
        assert "__sensors__" not in daemon.active_holds()
        assert daemon.active_holds() == ()

        # 2. Listener collection gap (with listener_collector and no listener targets) holds "__host_listeners__".
        listeners_ok[0] = False
        now_box[0] = 120
        r3 = daemon.run_cycle(now_box[0])
        assert "OBSERVATION_GAP" in r3.anomalies
        assert "__host_listeners__" in daemon.active_holds()

        # Listener feed recovers -> "__host_listeners__" hold clears and cycle returns idle.
        listeners_ok[0] = True
        now_box[0] = 130
        r4 = daemon.run_cycle(now_box[0])
        assert r4.idle is True
        assert "__host_listeners__" not in daemon.active_holds()
        assert daemon.active_holds() == ()


def test_serve_rejects_non_finite_and_non_positive_intervals(tmp_path: Path) -> None:
    pkg = _make_integrity_copy(tmp_path)
    with closing(ledger.open_db()) as db:
        daemon = GuardDaemon(db, repo_root=tmp_path, integrity_root=pkg)
        stop_event = asyncio.Event()
        for bad_interval in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0):
            with pytest.raises(ValueError, match="interval must be positive"):
                asyncio.run(daemon.serve(stop_event, interval=bad_interval))
