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
