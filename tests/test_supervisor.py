import asyncio
import threading
from contextlib import closing

from sguard import ledger, team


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
