from sguard import ledger as log

ROLES = ("integrity", "prevention", "stability")


def window(db: log.DB, ticket: int, rev: int, now: int) -> int:
    row = log.case(db, ticket)
    if (row["phase"] != "VERIFY" or row["rev"] != rev
            or row["sealed"] is None or not 0 <= now - row["sealed"] <= 120):
        raise ValueError("invalid review")
    return row["sealed"]
