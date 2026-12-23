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


import time


from sguard import boundary


def wsgi(db: log.DB, summary: Callable[[], None], alarm: Callable[[str], None]) -> Callable:
    def app(env: dict, start: Callable) -> list[bytes]:
        empty = (env.get("CONTENT_LENGTH", "") in ("", "0")
                 and "HTTP_TRANSFER_ENCODING" not in env and not env.get("SCRIPT_NAME"))
        req = Call(env.get("guard.actor"), env.get("REQUEST_METHOD", ""),
                   env.get("PATH_INFO", ""), env.get("QUERY_STRING", ""), 0 if empty else 1)
        code = protect(db, req, int(time.time()), summary, alarm)
        out = []
        if code == 200 and not boundary.egress("service", "status", out.append):
            alarm("OUTPUT_DENIED")
            code = 403
        start("200 OK" if code == 200 else "403 Forbidden", [("Content-Type", "text/plain")])
        return out if code == 200 else [b"denied"]
    return app
