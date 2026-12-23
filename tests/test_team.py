from contextlib import closing
from pathlib import Path

import pytest

from sguard import bridge, edge, leader, team
from sguard import ledger as log
from sguard import response as crew
from test_response import acknowledge, attempt, admit


def test_reserve(tmp_path: Path) -> None:
    path = tmp_path / "team.sqlite"
    with closing(log.open_db(path)) as db:
        ticket = log.notice(db, "reports", "export", "a" * 32, 10)
        with pytest.raises(PermissionError):
            team.reserve(db, ticket, "leader", 10)
        admit(db, ticket, leader.claim(db, "primary", 10), 10)
        with pytest.raises(PermissionError):
            team.reserve(db, ticket, "integrity", 11)
        assert team.reserve(db, ticket, "leader", 11)
    with closing(log.open_db(path)) as db:
        assert not team.reserve(db, ticket, "leader", 12)
        assert log.feed(db, ticket)[-1][2:] == ("leader", "ASSIGNED")


def test_assign() -> None:
    with closing(log.open_db()) as db:
        ticket = attempt(db)
        frames, alarms = [], []
        def local(frame: dict) -> str:
            frames.append(frame)
            return "DELIVERY" if frame["role"] == "leader" else "PRIVATE"
        send = team.assign(db, {}, local, alarms.append)(ticket, 11)
        send("leader")
        send("leader")
        send("triage")
        assert len(frames) == 2
        assert set(frames[0]) == {"role", "tag", "choices", "answers", "suggestion"}
        assert frames[1]["answers"] == ["DELIVERY_UNCONFIRMED"]
        assert alarms == ["ADVISORY_FAILED"]
        assert "PRIVATE" not in "".join(db.iterdump())
        assert log.case(db, ticket)["phase"] == "OPEN"


def test_step() -> None:
    with closing(log.open_db()) as db:
        crew.baseline(db)
        frames = []
        def local(frame: dict) -> str:
            frames.append(frame)
            return team.select(frame)
        model = {("triage", "export"): "SCOPE"}
        def tick(ts: int) -> dict:
            return team.step(db, ts, {}, True, lambda: 200, pytest.fail, model, local)
        assert tick(1) == {}
        assert edge.protect(db, edge.Call("reader", "GET", "/summary"), 2,
                            lambda: None, pytest.fail) == 200
        assert edge.protect(db, edge.Call("reader", "POST", "/export"), 3,
                            pytest.fail, pytest.fail) == 403
        assert db.wake.is_set() and not frames
        assert tick(3) == {1: "APPLIED"}
        assert tick(4) == {1: "APPLIED"}
        assert [f["role"] for f in frames] == ["leader", "triage", "watch", "control", "repair"]
        assert "SCOPE_PRESENT" in frames[3]["answers"]
        acknowledge(db, 7)
        for ts in range(10, 71, 5):
            tick(ts)
        assert [f["role"] for f in frames[5:]] == ["integrity", "prevention", "stability"]
        assert log.case(db, 1)["phase"] == "WATCH"
        acknowledge(db, 71)
        proof = leader.Release(1, 1, 71, "service-owner", "NO_LOSS")
        next_term = leader.current(db, 71)
        assert leader.close(db, next_term, 1, 71, proof, True)
        assert tick(72) == {} and len(frames) == 8
        with pytest.raises(PermissionError):
            bridge.brief(db, 1, "leader", {})
        again = log.notice(db, "reports", "export", "f" * 32, 73)
        assert tick(73) == {again: "APPLIED"}
        assert len(frames) == 13 and frames[8]["role"] == "leader"
        assert log.case(db, 1)["phase"] == "CLOSED"
        assert log.case(db, again)["phase"] == "APPLIED"
        assert not any(r[-1] == "PASS" for r in log.feed(db, again))


def test_listen() -> None:
    import asyncio

    async def exercise() -> None:
        with closing(log.open_db()) as db:
            crew.baseline(db)
            stopped, ready, notified = asyncio.Event(), asyncio.Event(), asyncio.Event()
            roles = []
            def local(frame: dict) -> str:
                roles.append(frame["role"])
                return team.select(frame)
            listener = asyncio.create_task(team.listen(db, ready, stopped, lambda: 10,
                                                       lambda: True, lambda: 200, pytest.fail, local,
                                                       settled=notified))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                assert not roles
                assert edge.protect(db, edge.Call(None, "POST", "/export"), 10,
                                    pytest.fail, pytest.fail) == 403
                await asyncio.wait_for(notified.wait(), 1)
                assert roles[0] == "leader" and roles.count("leader") == 1
                assert log.case(db, 1)["phase"] == "APPLIED"
                assert not listener.done()
            finally:
                stopped.set()
                db.wake.set()
                await asyncio.wait_for(listener, 1)
    asyncio.run(exercise())


def test_resume_pending(tmp_path: Path) -> None:
    path = tmp_path / "restart.sqlite"
    owner = []
    with closing(log.open_db(path)) as db:
        log.notice(db, "uplink", "signal", "8" * 32, 1)
    with closing(log.open_db(path)) as db, closing(log.open_db(path)) as other:
        def local(frame: dict) -> str:
            owner.append(frame["role"])
            return team.select(frame)
        assert not db.wake.is_set()
        assert team.resume_pending(db, 2, local, pytest.fail) == {1: "OPERATOR"}
        assert owner == ["leader", "triage", "watch"]
        assert team.resume_pending(db, 3, local, pytest.fail) == {}
        leader.claim(other, "standby", 32)
        log.notice(db, "desk", "gap", "9" * 32, 33)
        alarms = []
        assert team.resume_pending(db, 33, local, alarms.append) == {2: "UNKNOWN"}
        assert alarms == ["STEP_FAILED"]
        assert team.resume_pending(other, 33, local, pytest.fail) == {2: "OPERATOR"}
        assert owner.count("leader") == 2
