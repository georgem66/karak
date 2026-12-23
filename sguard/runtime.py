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
