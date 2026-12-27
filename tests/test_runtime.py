from contextlib import closing

import pytest

from karak import leader
from karak import ledger as log
from karak import response as crew
from karak import runtime
from test_response import acknowledge, attempt


def test_respond() -> None:
    with closing(log.open_db()) as db:
        crew.baseline(db)
        with db:
            db.execute("UPDATE config SET enabled=1,rev=2 WHERE feature='export'")
        ticket = attempt(db)
        seen = []
        assert runtime.respond(db, ticket, 11, None, seen.append) == "HELD"
        assert seen == ["leader", "triage", "watch", "control", "repair"]
        assert runtime.respond(db, ticket, 12, crew.Grant(ticket, 2, 20)) == "APPLIED"
        acknowledge(db)
        assert runtime.respond(db, ticket, 15, None) == "VERIFY"
        assert crew.setting(db) == (0, 3)


def test_follow() -> None:
    with closing(log.open_db()) as db:
        crew.baseline(db)
        ticket = attempt(db)
        assert runtime.follow(db, ticket, 11, True, pytest.fail) == "OPEN"
        acknowledge(db)
        runtime.respond(db, ticket, 15, None)
        later = []
        for ts in range(15, 75, 10):
            assert runtime.follow(db, ticket, ts, True, lambda: 200, later.append) == "VERIFY"
        assert later == ["integrity", "prevention"]
        assert runtime.follow(db, ticket, 75, True, lambda: 200) == "WATCH"
        assert runtime.follow(db, ticket, 76, False, pytest.fail) == "OPERATOR"


def test_tick() -> None:
    with closing(log.open_db()) as db:
        crew.baseline(db)
        notices = []
        assert runtime.tick(db, 0, {}, True, pytest.fail, notices.append) == {}
        gap = log.notice(db, "desk", "gap", "f" * 32, 5)
        seen = []
        assert runtime.tick(db, 5, {}, True, pytest.fail, notices.append,
                            lambda key, at: seen.append) == {gap: "OPERATOR"}
        assert seen == ["leader", "triage", "watch"]
        assert isinstance(db.local_term, leader.Term)
        ticket = attempt(db, 10, db.local_term)
        assert runtime.tick(db, 11, {}, True, pytest.fail, notices.append) == {ticket: "APPLIED"}
        assert runtime.tick(db, 131, {}, True, pytest.fail, notices.append) == {ticket: "OPERATOR"}
        assert notices == ["RESPONSE_LATE"]
    with closing(log.open_db()) as db:
        from test_response import held
        ticket = held(db, True)
        notices = []
        grants = {ticket: crew.Grant(ticket, 2, 200)}
        status = runtime.tick(db, 131, grants, True, pytest.fail, notices.append, pytest.fail)
        assert status == {ticket: "OPERATOR"}
        assert notices == ["RESPONSE_LATE"] and crew.setting(db) == (1, 2)


def test_serve() -> None:
    import asyncio
    async def exercise() -> None:
        wake = asyncio.Event()
        stopped = asyncio.Event()
        seen = []
        def step() -> None:
            seen.append(1)
            if len(seen) == 2:
                stopped.set()
        task = asyncio.create_task(runtime.serve(wake, stopped, step))
        await asyncio.sleep(0)
        assert seen == [1]
        wake.set()
        await asyncio.wait_for(task, timeout=1)
        assert seen == [1, 1]
    asyncio.run(exercise())


def test_drill() -> None:
    from karak import drill
    assert drill.run() == {
        "denied": 403, "effects": 0, "revision": 3, "receipts": 12,
        "reviews": ["integrity", "prevention", "stability"], "phase": "CLOSED",
    }


def test_supervise() -> None:
    with closing(log.open_db()) as db:
        required = {"reports": "block", "desk": "observe"}
        keys = {"desk": "d" * 32}
        for now in (40, 45):
            gaps = runtime.supervise(db, required, {"reports": now}, {"reports": now}, keys, now)
            assert gaps == {"desk": "missing"}
        assert log.case(db, 1)["tag"] == "gap"
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 1
        assert runtime.supervise(db, required, {"desk": 46, "reports": 46},
                                 {"reports": 46}, {}, 46) == {}
        assert log.case(db, 1)["phase"] == "NOTICE"
