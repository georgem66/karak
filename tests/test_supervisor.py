import asyncio
import threading
from contextlib import closing
from dataclasses import replace

import pytest

from sguard import incident, leader, ledger, mandate, team
from sguard.supervisor import Supervisor


async def wait_until(condition):
    async with asyncio.timeout(2):
        while not condition():
            await asyncio.sleep(0.001)


def test_second_case_during_slow_advice():
    async def exercise():
        with closing(ledger.open_db()) as db:
            ready, stop = asyncio.Event(), asyncio.Event()
            started, release, returned = threading.Event(), threading.Event(), threading.Event()
            calls, alarms = [], []

            def worker(frame):
                calls.append(frame["role"])
                if len(calls) == 1:
                    started.set()
                    release.wait(1)
                    returned.set()
                return team.select(frame)

            listener = asyncio.create_task(team.listen(
                db, ready, stop, lambda: 10, lambda: True, lambda: 200, alarms.append, worker))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                assert not calls
                first = ledger.notice(db, "desk", "signal", "a" * 32, 10)
                await wait_until(started.is_set)
                second = ledger.notice(db, "uplink", "gap", "b" * 32, 10)
                await wait_until(lambda: ledger.case(db, second)["phase"] != "NOTICE")
                assert not returned.is_set(), "The worker delayed the second case."
                assert ledger.case(db, first)["phase"] == "OPEN"
                assert ledger.case(db, second)["phase"] == "OPEN"
                assert ledger.notice(db, "uplink", "gap", "b" * 32, 10) == second
                assert calls == ["leader"]
                release.set()
                await wait_until(lambda: ledger.case(db, second)["phase"] == "OPERATOR")
                assert ledger.case(db, first)["phase"] == "OPERATOR"
                assert calls == ["leader", "triage", "watch"] * 2
                assert not alarms
            finally:
                release.set()
                stop.set()
                db.wake.set()
                await asyncio.wait_for(listener, 1)

    asyncio.run(exercise())


def test_timeout_rejects_the_late_reply():
    async def exercise():
        with closing(ledger.open_db()) as db:
            ready, stop, settled = asyncio.Event(), asyncio.Event(), asyncio.Event()
            release, returned = threading.Event(), threading.Event()
            alarms, calls, effects = [], [], []

            def slow(frame):
                calls.append(frame["role"])
                release.wait(2)
                returned.set()
                return team.select(frame)

            op = mandate.Operation("a", "job", "agent", "read", "summary", "desk", "review", 10)
            grant = mandate.Permit(op, 20)

            def request(action, permit, key):
                return incident.request(db, action, permit, 10, key * 32,
                                        effects.append, alarms.append)

            task = asyncio.create_task(team.listen(
                db, ready, stop, lambda: 10, lambda: True, lambda: 200, alarms.append, slow,
                settled=settled, timeout=0.05))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                assert request(replace(op, destination="other"), grant, "1") == "HOLD"
                await wait_until(lambda: bool(calls))
                assert request(op, grant, "2") == "HOLD"
                other = replace(op, job="other")
                assert request(other, mandate.Permit(other, 20), "3") == "ALLOW"
                await asyncio.wait_for(settled.wait(), 1)
                assert not returned.is_set()
                assert calls == ["leader"]
                assert alarms == ["ADVISORY_FAILED"]
                assert effects == ["summary"]
                for ticket in (1, 2):
                    assert ledger.case(db, ticket)["phase"] == "OPERATOR"
                before = ledger.feed(db, 1)
                assert [r[3] for r in before].count("ASSIGNED") == 1
                assert not any(r[3].startswith(("ASK_", "RETURNED")) for r in before)
                release.set()
                await wait_until(returned.is_set)
                settled.clear()
                assert request(op, grant, "4") == "HOLD"
                await asyncio.wait_for(settled.wait(), 1)
                assert ledger.case(db, 3)["phase"] == "OPERATOR"
                assert ledger.feed(db, 1) == before
                assert calls == ["leader"] and alarms == ["ADVISORY_FAILED"]
                assert effects == ["summary"]
            finally:
                release.set()
                stop.set()
                db.wake.set()
                await asyncio.wait_for(task, 1)

    asyncio.run(exercise())


def test_takeover_invalidates_a_pending_reply():
    async def exercise():
        with closing(ledger.open_db()) as db:
            ready, stop, settled = asyncio.Event(), asyncio.Event(), asyncio.Event()
            started, release = threading.Event(), threading.Event()
            now, alarms = 10, []

            def worker(frame):
                started.set()
                release.wait(1)
                return team.select(frame)

            task = asyncio.create_task(team.listen(
                db, ready, stop, lambda: now, lambda: True, lambda: 200,
                alarms.append, worker, settled=settled))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                ticket = ledger.notice(db, "desk", "signal", "e" * 32, now)
                await wait_until(started.is_set)
                now = 40
                leader.claim(db, "standby", now)
                release.set()
                await asyncio.wait_for(settled.wait(), 1)
                assert ledger.case(db, ticket)["phase"] == "OPERATOR"
                codes = [row[3] for row in ledger.feed(db, ticket)]
                assert "RETURNED" not in codes, "The previous leader kept its authority."
                assert not any(code.startswith("ASK_") for code in codes)
                assert "VETO" in codes and alarms == ["ADVISORY_STALE"]
            finally:
                release.set()
                stop.set()
                db.wake.set()
                await asyncio.wait_for(task, 1)

    asyncio.run(exercise())


def test_revision_change_invalidates_a_pending_reply():
    async def exercise():
        with closing(ledger.open_db()) as db:
            ready, stop, settled = asyncio.Event(), asyncio.Event(), asyncio.Event()
            started, release = threading.Event(), threading.Event()
            alarms = []

            def worker(frame):
                started.set()
                release.wait(1)
                return team.select(frame)

            task = asyncio.create_task(team.listen(
                db, ready, stop, lambda: 10, lambda: True, lambda: 200,
                alarms.append, worker, settled=settled))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                ticket = ledger.notice(db, "desk", "signal", "f" * 32, 10)
                await wait_until(started.is_set)
                with db:
                    db.execute("UPDATE cases SET rev=2 WHERE id=?", (ticket,))
                release.set()
                await asyncio.wait_for(settled.wait(), 1)
                codes = [r[3] for r in ledger.feed(db, ticket)]
                assert "ASK_DELIVERY" not in codes, "A new revision accepted an old reply."
                assert "VETO" in codes and "RETURNED" not in codes
                assert alarms == ["ADVISORY_STALE"]
            finally:
                release.set()
                stop.set()
                db.wake.set()
                await asyncio.wait_for(task, 1)

    asyncio.run(exercise())


def test_stop_does_not_wait_for_worker():
    async def exercise():
        with closing(ledger.open_db()) as db:
            ready, stop = asyncio.Event(), asyncio.Event()
            started, release, returned = threading.Event(), threading.Event(), threading.Event()
            alarms = []

            def slow(frame):
                started.set()
                release.wait(2)
                returned.set()
                return team.select(frame)

            task = asyncio.create_task(team.listen(
                db, ready, stop, lambda: 10, lambda: True, lambda: 200, alarms.append, slow))
            try:
                await asyncio.wait_for(ready.wait(), 1)
                ticket = ledger.notice(db, "desk", "denial", "5" * 32, 10)
                await wait_until(started.is_set)
                stop.set()
                done, _ = await asyncio.wait({task}, timeout=0.5)
                assert task in done, "Shutdown still needs an extra wake event."
                assert not returned.is_set()
                before = ledger.feed(db, ticket)
                assert before[-1][3] == "ASSIGNED"
                release.set()
                await wait_until(returned.is_set)
                await asyncio.sleep(0)
                assert ledger.feed(db, ticket) == before and not alarms
            finally:
                release.set()
                stop.set()
                db.wake.set()
                await asyncio.wait_for(task, 1)

    asyncio.run(exercise())


def test_worker_rejects_overlap_and_reuse_after_timeout():
    async def exercise():
        started, release, returned = threading.Event(), threading.Event(), threading.Event()
        replies = []

        def slow(frame):
            started.set()
            release.wait(2)
            returned.set()
            return team.select(frame)

        frame = {"choices": ["DELIVERY"], "suggestion": "ABSTAIN"}
        guard = Supervisor(slow, 0.1)
        try:
            guard.submit(frame, replies.append)
            await wait_until(started.is_set)
            with pytest.raises(RuntimeError, match="unavailable"):
                guard.submit(frame, replies.append)
            await wait_until(lambda: bool(replies))
            assert replies == [None] and guard.failed
            with pytest.raises(RuntimeError, match="unavailable"):
                guard.submit(frame, replies.append)
            release.set()
            await wait_until(returned.is_set)
            assert replies == [None]
        finally:
            release.set()
            guard.close()

    asyncio.run(exercise())
