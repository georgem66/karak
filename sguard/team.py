from sguard import bridge
from sguard import ledger as log


def reserve(db: log.DB, ticket: int, role: str, now: int) -> bool:
    with db:
        db.execute("BEGIN IMMEDIATE")
        bridge.brief(db, ticket, role, {})
        prior = db.execute("SELECT code FROM facts WHERE ticket=? AND actor=? "
                           "AND code IN ('ASSIGNED','RETURNED') ORDER BY seq DESC LIMIT 1",
                           (ticket, role)).fetchone()
        if prior:
            return False
        log.record(db, ticket, now, role, "ASSIGNED")
        return True


from collections.abc import Callable


def _frame(db: log.DB, ticket: int, role: str, model: dict) -> dict:
    brief = bridge.brief(db, ticket, role, model)
    frame = {k: brief[k] for k in ("role", "tag", "choices", "suggestion")}
    frame["answers"] = bridge.answers(db, ticket, role)
    return frame


def _record(db: log.DB, ticket: int, role: str, choice: str, now: int) -> None:
    if type(choice) is not str or choice not in bridge.REQUESTS[role]:
        raise ValueError("unapproved response")
    bridge.offer(db, ticket, role, choice, now)
    with db:
        log.record(db, ticket, now, role, "RETURNED")


def assign(db: log.DB, model: dict, local: Callable, alarm: Callable) -> Callable:
    def bind(ticket: int, now: int) -> Callable:
        def send(role: str) -> None:
            if not reserve(db, ticket, role, now):
                return
            frame = _frame(db, ticket, role, model)
            try:
                _record(db, ticket, role, local(frame), now)
            except (OSError, ValueError, PermissionError, RuntimeError):
                alarm("ADVISORY_FAILED")
        return send
    return bind


from sguard import runtime


def select(frame: dict) -> str:
    hint = frame["suggestion"]
    return hint if hint in frame["choices"] else frame["choices"][0]


def step(db: log.DB, now: int, grants: dict, fresh: bool, probe: Callable,
         alarm: Callable, model: dict, local: Callable = select) -> dict:
    return runtime.tick(db, now, grants, fresh, probe, alarm, assign(db, model, local, alarm))


import asyncio
import sqlite3
from sguard import leader, response
from sguard.supervisor import Supervisor


async def listen(db: log.DB, ready: asyncio.Event, stop: asyncio.Event,
                 clock: Callable, fresh: Callable, probe: Callable, alarm: Callable,
                 local: Callable, *, settled: asyncio.Event | None = None,
                 timeout: float = 1.0) -> None:
    worker = Supervisor(local, timeout)

    def bind(ticket: int, now: int) -> Callable:
        def send(role: str) -> None:
            if worker.pending is not None:
                raise runtime.Deferred
            if worker.failed or not response.complete(db, ticket):
                phase = log.case(db, ticket)["phase"]
                with db:
                    response.move(db, ticket, phase, "OPERATOR", "watch", "VETO", now, page=True)
                raise runtime.Deferred
            if not reserve(db, ticket, role, now):
                return

            term = leader.current(db, now)
            snapshot = log.case(db, ticket)

            def deliver(choice):
                if stop.is_set():
                    return
                try:
                    if choice is None:
                        raise ValueError("no reply")
                    at = clock()
                    leader.check(db, term, at)
                    if at < now or log.case(db, ticket) != snapshot:
                        raise PermissionError("stale assignment")
                    _record(db, ticket, role, choice, at)
                except PermissionError:
                    alarm("ADVISORY_STALE")
                except (LookupError, ValueError, sqlite3.Error):
                    worker.failed = True
                    alarm("ADVISORY_FAILED")
                finally:
                    db.wake.set()

            worker.submit(_frame(db, ticket, role, {}), deliver)
            raise runtime.Deferred
        return send

    def pump() -> None:
        states = runtime.tick(db, clock(), {}, fresh(), probe, alarm, bind)
        ready.set()
        if settled is not None and states and worker.pending is None:
            settled.set()

    try:
        await runtime.serve(db.wake, stop, pump)
    finally:
        worker.close()


def resume_pending(db: log.DB, now: int, local: Callable, alarm: Callable) -> dict:
    return step(db, now, {}, False, lambda: 503, alarm, {}, local)
