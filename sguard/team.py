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


def assign(db: log.DB, model: dict, local: Callable, alarm: Callable) -> Callable:
    def bind(ticket: int, now: int) -> Callable:
        def send(role: str) -> None:
            if not reserve(db, ticket, role, now):
                return
            brief = bridge.brief(db, ticket, role, model)
            frame = {k: brief[k] for k in ("role", "tag", "choices", "suggestion")}
            frame["answers"] = bridge.answers(db, ticket, role)
            try:
                choice = local(frame)
                if type(choice) is not str or choice not in bridge.REQUESTS[role]:
                    raise ValueError("unapproved response")
                bridge.offer(db, ticket, role, choice, now)
            except (OSError, ValueError, PermissionError, RuntimeError):
                alarm("ADVISORY_FAILED")
                return
            with db:
                log.record(db, ticket, now, role, "RETURNED")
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


async def listen(db: log.DB, ready: asyncio.Event, stop: asyncio.Event,
                 clock: Callable, fresh: Callable, probe: Callable, alarm: Callable,
                 local: Callable) -> None:
    def pump() -> None:
        step(db, clock(), {}, fresh(), probe, alarm, {}, local)
        ready.set()
    await runtime.serve(db.wake, stop, pump)


def resume_pending(db: log.DB, now: int, local: Callable, alarm: Callable) -> dict:
    return step(db, now, {}, False, lambda: 503, alarm, {}, local)
