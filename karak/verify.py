from collections.abc import Callable
from contextlib import closing

from karak import edge
from karak import ledger as log
from karak import response as crew

ROLES = ("integrity", "prevention", "stability")


def window(db: log.DB, ticket: int, rev: int, now: int) -> int:
    row = log.case(db, ticket)
    if (row["phase"] != "VERIFY" or row["rev"] != rev
            or row["sealed"] is None or not 0 <= now - row["sealed"] <= 120):
        raise ValueError("invalid review")
    return row["sealed"]


def integrity(db: log.DB, ticket: int, rev: int, now: int) -> bool:
    window(db, ticket, rev, now)
    row = db.execute("SELECT enabled,rev FROM config WHERE feature='export'").fetchone()
    return (row is not None and tuple(row) == (0, rev)
            and not crew.service_allows(db, "export"))


def prevention(db: log.DB, ticket: int, rev: int, now: int) -> bool:
    window(db, ticket, rev, now)
    if crew.service_allows(db, "export"):
        return False
    effects, alarms = [], []
    with closing(log.open_db()) as scratch:
        def probe(method: str, path: str) -> int:
            return edge.protect(scratch, edge.Call("reader", method, path), now,
                                lambda: effects.append(path), alarms.append)
        denied = probe("POST", "/export")
        accepted = probe("GET", "/summary")
    return (denied, accepted, effects, alarms) == (403, 200, ["/summary"], [])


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


def stability(db: log.DB, ticket: int, rev: int, now: int) -> bool:
    start = window(db, ticket, rev, now)
    rows = db.execute("SELECT ts,code FROM facts WHERE ticket=? AND actor='monitor' "
                      "ORDER BY seq", (ticket,)).fetchall()
    if not rows or any(r[1] != "HEALTH_OK" for r in rows):
        return False
    times = [r[0] for r in rows]
    return (times[-1] - times[0] >= 60 and 0 <= times[0] - start <= 10
            and 0 <= now - times[-1] <= 10
            and all(0 < b - a <= 10 for a, b in zip(times, times[1:])))


def review(db: log.DB, ticket: int, rev: int, now: int, role: str) -> str:
    tests = {"integrity": integrity, "prevention": prevention, "stability": stability}
    if role not in tests:
        raise PermissionError("role")
    with db:
        db.execute("BEGIN IMMEDIATE")
        window(db, ticket, rev, now)
        prior = {r[0] for r in db.execute(
            "SELECT actor FROM facts WHERE ticket=? AND code='PASS'", (ticket,))}
        if role in prior:
            raise ValueError("duplicate role")
        if not crew.complete(db, ticket):
            return crew.move(db, ticket, "VERIFY", "OPERATOR", "coordinator", "VETO", now, page=True)
        ok = tests[role](db, ticket, rev, now)
        log.record(db, ticket, now, role, "PASS" if ok else "FAIL")
        if ok and (prior | {role}) != set(ROLES):
            return "VERIFY"
        if ok and all(fn(db, ticket, rev, now) for fn in tests.values()):
            return crew.move(db, ticket, "VERIFY", "WATCH", "coordinator", "VERIFIED", now, page=True)
        return crew.move(db, ticket, "VERIFY", "OPERATOR", "coordinator", "VETO", now, page=True)


def patrol(db: log.DB, ticket: int, now: int, fresh: bool) -> str:
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = log.case(db, ticket)
        phase = row["phase"]
        if phase not in {"VERIFY", "WATCH"}:
            return phase
        late = phase == "VERIFY" and now - row["sealed"] > 120
        if phase == "WATCH":
            last = db.execute("SELECT max(ts) FROM facts WHERE ticket=? AND code='HEALTH_OK'",
                              (ticket,)).fetchone()[0]
            late = last is None or not 0 <= now - last <= 10
        try:
            intact = crew.setting(db) == (0, row["rev"])
        except ValueError:
            intact = False
        if fresh is True and intact and not late:
            return phase
        return crew.move(db, ticket, phase, "OPERATOR", "watch", "REOPEN", now, page=True)


def assignments(db: log.DB, ticket: int) -> tuple[str, ...]:
    if log.case(db, ticket)["phase"] != "VERIFY":
        return ()
    done = {r[0] for r in db.execute(
        "SELECT actor FROM facts WHERE ticket=? AND code='PASS'", (ticket,))}
    return tuple(role for role in ROLES if role not in done)
