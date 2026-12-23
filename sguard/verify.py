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
