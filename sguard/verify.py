from sguard import ledger as log

ROLES = ("integrity", "prevention", "stability")


def window(db: log.DB, ticket: int, rev: int, now: int) -> int:
    row = log.case(db, ticket)
    if (row["phase"] != "VERIFY" or row["rev"] != rev
            or row["sealed"] is None or not 0 <= now - row["sealed"] <= 120):
        raise ValueError("invalid review")
    return row["sealed"]


from sguard import response as crew


def integrity(db: log.DB, ticket: int, rev: int, now: int) -> bool:
    window(db, ticket, rev, now)
    row = db.execute("SELECT enabled,rev FROM config WHERE feature='export'").fetchone()
    return (row is not None and tuple(row) == (0, rev)
            and not crew.service_allows(db, "export"))


from contextlib import closing
from sguard import edge


def prevention(db: log.DB, ticket: int, rev: int, now: int) -> bool:
    window(db, ticket, rev, now)
    effects, alarms = [], []
    with closing(log.open_db()) as scratch:
        def probe(method: str, path: str) -> int:
            return edge.protect(scratch, edge.Call("reader", method, path), now,
                                lambda: effects.append(path), alarms.append)
        denied = probe("POST", "/export")
        accepted = probe("GET", "/summary")
    return (denied, accepted, effects, alarms) == (403, 200, ["/summary"], [])


from collections.abc import Callable


def sample(db: log.DB, ticket: int, rev: int, now: int, probe: Callable[[], int]) -> None:
    window(db, ticket, rev, now)
    try:
        ok = probe() == 200
    except (OSError, TimeoutError):
        ok = False
    with db:
        db.execute("BEGIN IMMEDIATE")
        window(db, ticket, rev, now)
        last = db.execute("SELECT max(ts) FROM facts WHERE ticket=? AND actor='monitor'",
                          (ticket,)).fetchone()[0]
        if last is not None and now <= last:
            raise ValueError("duplicate sample")
        log.record(db, ticket, now, "monitor", "HEALTH_OK" if ok else "HEALTH_FAIL")
