from collections.abc import Callable
from sguard import alerts, response as crew
from sguard import ledger as log


def respond(db: log.DB, ticket: int, now: int, grant: crew.Grant | None,
            dispatch: Callable[[str], None] | None = None) -> str:
    phase = log.case(db, ticket)["phase"]
    if phase == "OPEN":
        if dispatch:
            for role in ("leader", "triage", "watch"):
                dispatch(role)
        phase = crew.scope(db, ticket, now)
    if phase == "SCOPED":
        if dispatch:
            dispatch("control")
        phase = crew.contain(db, ticket, now)
    if phase == "HELD":
        if dispatch:
            dispatch("repair")
        try:
            if not crew.complete(db, ticket):
                with db:
                    return crew.move(db, ticket, "HELD", "OPERATOR", "watch", "VETO", now, page=True)
            phase = crew.repair(db, ticket, now, grant)
        except PermissionError:
            return "HELD"
    if (phase == "APPLIED" and alerts.notified(db, ticket)
            and alerts.notified(db, ticket, "OPEN")):
        phase = crew.seal(db, ticket, now)
    return phase


from sguard import verify as audit


def follow(db: log.DB, ticket: int, now: int, fresh: bool, probe: Callable,
           dispatch: Callable[[str], None] | None = None) -> str:
    phase = audit.patrol(db, ticket, now, fresh)
    if phase != "VERIFY":
        return phase
    row = log.case(db, ticket)
    rev = row["rev"]
    last = db.execute("SELECT max(ts) FROM facts WHERE ticket=? AND actor='monitor'",
                      (ticket,)).fetchone()[0]
    if last is None or now - last >= 5:
        audit.sample(db, ticket, rev, now, probe)
    for role in audit.assignments(db, ticket):
        if role == "stability" and now - row["sealed"] < 60:
            continue
        if dispatch:
            dispatch(role)
        phase = audit.review(db, ticket, rev, now, role)
        if phase != "VERIFY":
            break
    return phase


import sqlite3
from sguard import leader


class Deferred(Exception):
    """Pause this case without delaying the next case."""


def tick(db: log.DB, now: int, grants: dict, fresh: bool,
         probe: Callable, alarm: Callable, assign: Callable | None = None) -> dict[int, str]:
    active = db.execute("SELECT id,opened FROM cases WHERE phase IN "
                        "('NOTICE','OPEN','SCOPED','HELD','APPLIED','VERIFY','WATCH') ORDER BY id").fetchall()
    states = {}
    for ticket, opened in active:
        try:
            term = leader.current(db, now)
            if log.case(db, ticket)["phase"] == "NOTICE":
                if not leader.declare(db, term, ticket, now):
                    raise ValueError("invalid intake")
            state = log.case(db, ticket)["phase"]
            if state in {"OPEN", "SCOPED", "HELD", "APPLIED"} and now - opened > 120:
                with db:
                    states[ticket] = crew.move(db, ticket, state, "OPERATOR", "watch", "LATE", now, page=True)
                alarm("RESPONSE_LATE")
                continue
            dispatch = assign(ticket, now) if assign and state != "WATCH" else None
            respond(db, ticket, now, grants.get(ticket), dispatch)
            states[ticket] = follow(db, ticket, now, fresh, probe, dispatch)
        except Deferred:
            states[ticket] = log.case(db, ticket)["phase"]
        except (ValueError, LookupError, PermissionError, sqlite3.Error):
            alarm("STEP_FAILED")
            states[ticket] = "UNKNOWN"
    return states


import asyncio


async def serve(wake: asyncio.Event, stopped: asyncio.Event, step: Callable) -> None:
    while not stopped.is_set():
        wake.clear()
        step()
        if stopped.is_set():
            break
        async with asyncio.TaskGroup() as group:
            signals = {group.create_task(event.wait()) for event in (wake, stopped)}
            _, pending = await asyncio.wait(signals, timeout=5, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()


from sguard import sensors


def supervise(db: log.DB, required: dict, beats: dict, proofs: dict,
              outage_ids: dict, now: int) -> dict:
    missing = sensors.gaps(required, beats, proofs, now)
    sensors.raise_gaps(db, missing, outage_ids, now)
    return missing
