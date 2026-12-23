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
