from dataclasses import dataclass


@dataclass(frozen=True)
class Call:
    actor: str | None
    method: str
    path: str
    query: str = ""
    size: int = 0


def permit(req: Call) -> bool:
    return (type(req.size) is int and req == Call("reader", "GET", "/summary"))


import sqlite3
from collections.abc import Callable
from uuid import uuid4

from sguard import ledger as log


def protect(db: log.DB, req: Call, now: int, summary: Callable[[], None],
            alarm: Callable[[str], None]) -> int:
    if permit(req):
        summary()
        return 200
    tag = "export" if (req.method, req.path) == ("POST", "/export") else "denial"
    try:
        log.notice(db, "reports", tag, uuid4().hex, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
    return 403
