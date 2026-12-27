"""Regression tests verifying all Karak v1 security, concurrency, and typing fixes."""

import socket
import threading
from contextlib import closing
from pathlib import Path

import pytest

from karak import (
    continuity,
    edge,
    fleet,
    leader,
    ledger,
    relay,
    research,
    response,
    sensors,
    verify,
)
from karak.adapters import host
from karak.site import approvals

OWNER = "owner.andile"
APPROVERS = frozenset({OWNER})


def test_host_action_path_collision_and_special_chars(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.txt").write_text("slash\n")
    (tmp_path / "a.b.txt").write_text("dot\n")
    (tmp_path / "my-file with spaces.txt").write_text("spaces\n")

    assert host.approval_action("write", "a/b.txt") != host.approval_action("write", "a.b.txt")
    assert host.approval_action("write", "Protected.txt") != host.approval_action(
        "write", "protected.txt"
    )

    with closing(ledger.open_db()) as db:
        effects, alarms = [], []
        c_slash = host.Call("job.pilot", "write", str(tmp_path / "a" / "b.txt"))
        c_dot = host.Call("job.pilot", "write", str(tmp_path / "a.b.txt"))
        c_space = host.Call("job.pilot", "write", str(tmp_path / "my-file with spaces.txt"))

        assert host.protect(db, tmp_path, c_slash, 100, lambda: effects.append("slash"), alarms.append) == 403
        assert host.protect(db, tmp_path, c_dot, 100, lambda: effects.append("dot"), alarms.append) == 403
        assert host.protect(db, tmp_path, c_space, 100, lambda: effects.append("space"), alarms.append) == 403
        assert not effects and not alarms

        # Approving a/b.txt must NOT authorize a.b.txt and is single-use.
        code_slash = host.approval_action("write", "a/b.txt")
        req_slash = host.request_id(code_slash, "job.pilot")
        assert approvals.decide(db, req_slash, OWNER, "APPROVE", 105, APPROVERS, alarms.append) == "APPROVED"

        assert host.protect(db, tmp_path, c_dot, 106, lambda: effects.append("dot"), alarms.append) == 403
        assert host.protect(db, tmp_path, c_slash, 107, lambda: effects.append("slash"), alarms.append) == 200
        # Replay of same single-use approval must be held again and create a new generation.
        assert host.protect(db, tmp_path, c_slash, 108, lambda: effects.append("slash2"), alarms.append) == 403
        assert effects == ["slash"]


def test_host_rerequest_after_deny_and_root_blocked(tmp_path: Path) -> None:
    (tmp_path / "protected.txt").write_text("secret\n")
    with closing(ledger.open_db()) as db:
        effects, alarms = [], []
        call = host.Call("job.pilot", "write", str(tmp_path / "protected.txt"))
        assert host.protect(db, tmp_path, call, 100, lambda: effects.append("w"), alarms.append) == 403
        code = host.approval_action("write", "protected.txt")
        req0 = host.request_id(code, "job.pilot", 0)
        assert approvals.decide(db, req0, OWNER, "DENY", 105, APPROVERS, alarms.append) == "DENIED"
        assert alarms == ["APPROVAL_DENIED"]

        # Subsequent call creates generation 1 instead of deadlocking forever.
        assert host.protect(db, tmp_path, call, 110, lambda: effects.append("w"), alarms.append) == 403
        req1 = host.request_id(code, "job.pilot", 1)
        assert approvals.status(db, req1, 111) == "PENDING"
        assert approvals.decide(db, req1, OWNER, "APPROVE", 112, APPROVERS, alarms.append) == "APPROVED"
        assert host.protect(db, tmp_path, call, 113, lambda: effects.append("w"), alarms.append) == 200
        assert effects == ["w"]

        # Root directory itself cannot be accessed as a target.
        with pytest.raises(ValueError):
            host.protect(db, tmp_path, host.Call("job.pilot", "delete", str(tmp_path)), 120,
                         lambda: None, alarms.append)

        # Closed DB fails closed with LOCAL_STORE_DOWN alarm.
        db.close()
        assert host.protect(db, tmp_path, call, 130, lambda: effects.append("bad"), alarms.append) == 403
        assert "LOCAL_STORE_DOWN" in alarms


def test_approvals_revision_site_clock_and_tx_safety() -> None:
    with closing(ledger.open_db()) as db:
        approvals.request(db, "req-rev", "prod", "reports.export", 5, "worker.a", 100, 200)
        approvals.decide(db, "req-rev", OWNER, "APPROVE", 110, APPROVERS, lambda _: None)
        assert approvals.allowed(db, "req-rev", "reports.export", 120, site="prod", revision=5) is True
        assert approvals.allowed(db, "req-rev", "reports.export", 120, site="staging", revision=5) is False
        assert approvals.allowed(db, "req-rev", "reports.export", 120, site="prod", revision=6) is False
        assert approvals.allowed(db, "req-rev", "reports.export", 99, site="prod", revision=5) is False
        # Outer transaction must remain intact (no executescript implicit commit).
        with db:
            db.execute("BEGIN IMMEDIATE")
            assert approvals.status(db, "req-rev", 120) == "APPROVED"
            assert db.in_transaction is True


def test_verify_prevention_checks_live_config() -> None:
    with closing(ledger.open_db()) as db:
        response.baseline(db)
        ticket = ledger.notice(db, "reports", "export", "a" * 32, 10)
        term = leader.claim(db, "primary", 10)
        assert leader.declare(db, term, ticket, 10)
        response.scope(db, ticket, 11)
        response.contain(db, ticket, 12)
        response.repair(db, ticket, 13, None)
        with db:
            db.execute("UPDATE alerts SET state='ACK'")
        response.seal(db, ticket, 15)
        assert verify.prevention(db, ticket, 1, 20) is True
        # Flipping config.enabled=1 must make prevention() FAIL!
        with db:
            db.execute("UPDATE config SET enabled=1 WHERE feature='export'")
        assert verify.prevention(db, ticket, 1, 21) is False


def test_response_complete_counts_per_actor() -> None:
    with closing(ledger.open_db()) as db:
        ticket = ledger.notice(db, "reports", "export", "b" * 32, 10)
        with db:
            ledger.record(db, ticket, 11, "triage", "ASSIGNED")
            ledger.record(db, ticket, 12, "triage", "RETURNED")
            assert response.complete(db, ticket) is True
            # Second assignment without second return must NOT be complete!
            ledger.record(db, ticket, 13, "triage", "ASSIGNED")
            assert response.complete(db, ticket) is False


def test_edge_wsgi_blocks_side_effect_when_egress_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    from karak import boundary

    with closing(ledger.open_db()) as db:
        effects, alarms = [], []
        monkeypatch.setattr(boundary, "egress", lambda actor, channel, write: False)
        app = edge.wsgi(db, lambda: effects.append("ran"), alarms.append)
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "guard.actor": "reader"}
        out = app(env, lambda s, h: None)
        assert out == [b"denied"]
        assert effects == []
        assert alarms == ["OUTPUT_DENIED"]


def test_research_spdx_allowlist_blocks_proprietary_and_agpl() -> None:
    for bad in ("PROPRIETARY", "UNLICENSED", "AGPL-3.0-only", "Elastic-2.0", "NONE", "NOASSERTION"):
        with pytest.raises(ValueError):
            research.card("OISF/suricata", "a" * 40, b"readme", bad)
    ok = research.card("aquasecurity/trivy", "a" * 40, b"readme", "Apache-2.0")
    assert ok.license_id == "Apache-2.0"


def test_type_hygiene_in_continuity_fleet_sensors_ledger(tmp_path: Path) -> None:
    trial = continuity.Trial(100, 95, 130, 30, 5, True, True, True, True)
    assert continuity.reconnect(trial, 1, ("malformed", "row", "shape"), "w1", True) == "HOLD"
    assert fleet.evidence({("web", "a"): "v1"}, {("web", "a"): "not-a-proof"}, 100, 60) == {
        ("web", "a")
    }
    with pytest.raises(ValueError):
        sensors.gaps({"uplink": "observe"}, {"uplink": 10}, {}, True)
    # Disk DB enables WAL mode.
    db_path = tmp_path / "wal.sqlite"
    with closing(ledger.open_db(db_path)) as db:
        mode = db.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"


def test_relay_does_not_freeze_on_stalled_tcp_client(tmp_path: Path) -> None:
    from test_relay import MESSAGE, certificates

    certificates(tmp_path)
    site, client = relay.contexts(tmp_path)
    inbox = tmp_path / "inbox.sqlite"
    server = relay.listener(site, "soc", inbox)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stalled = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
    try:
        # While a malicious client holds open TCP with 0 TLS bytes, a legitimate mTLS alert still delivers!
        receipt = relay.send_local(server.server_port, client, "soc", dict(MESSAGE))
        assert receipt == MESSAGE["id"]
    finally:
        stalled.close()
        server.shutdown()
        server.server_close()
        thread.join(2)
