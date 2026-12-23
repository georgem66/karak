from sguard import ledger as log
from sguard.research import REQUESTS
from sguard.verify import ROLES, assignments

ACTIVE = {"leader": {"OPEN", "SCOPED", "HELD", "APPLIED"},
          "triage": {"OPEN", "SCOPED"}, "control": {"SCOPED", "HELD"},
          "repair": {"HELD", "APPLIED"},
          "watch": {"OPEN", "SCOPED", "HELD", "APPLIED", "VERIFY"}}


def brief(db: log.DB, ticket: int, role: str, model: dict) -> dict:
    row = log.case(db, ticket)
    allowed = (role in assignments(db, ticket) if role in ROLES
               else row["phase"] in ACTIVE.get(role, ()))
    if not allowed:
        raise PermissionError("not assigned")
    if row["point"] not in log.TARGETS or row["tag"] not in {"export", "signal", "denial", "gap"}:
        raise PermissionError("scope")
    hint = model.get((role, row["tag"]))
    return dict(ticket=ticket, point=row["point"], tag=row["tag"], phase=row["phase"],
                revision=row["rev"], seal=row["sealed"], role=role,
                choices=list(REQUESTS[role]),
                suggestion=hint if hint in REQUESTS[role] else "ABSTAIN")


from sguard import alerts


def answer(db: log.DB, ticket: int, code: str) -> str:
    row = log.case(db, ticket)
    if code == "DELIVERY":
        present = all(alerts.notified(db, ticket, c) for c in ("NOTICE", "OPEN"))
    elif code in {"OWNER", "SCOPE", "ROUTE"}:
        present = row["point"] in log.TARGETS and row["point"] != "unknown"
    elif code in {"VERSION", "LOCATION"}:
        present = row["sealed"] is not None and row["rev"] is not None
    else:
        links = {"ASSIGNMENTS": "OPEN", "DENY_PROOF": "DENY_ACTIVE", "ERRORS": "HEALTH_FAIL"}
        present = code in links and bool(db.execute(
            "SELECT 1 FROM facts WHERE ticket=? AND code=?", (ticket, links[code])).fetchone())
    return code + ("_PRESENT" if present else "_UNCONFIRMED")


def offer(db: log.DB, ticket: int, role: str, code: str, now: int) -> None:
    with db:
        db.execute("BEGIN IMMEDIATE")
        if type(code) is not str or code not in brief(db, ticket, role, {})["choices"]:
            raise PermissionError("invalid request")
        value = "ASK_" + code
        if not db.execute("SELECT 1 FROM facts WHERE ticket=? AND actor=? AND code=?",
                          (ticket, role, value)).fetchone():
            log.record(db, ticket, now, role, value)
            log.record(db, ticket, now, "collector:" + role, answer(db, ticket, code))


def requests(db: log.DB, ticket: int, role: str) -> list[str]:
    brief(db, ticket, role, {})
    rows = db.execute("SELECT actor,code FROM facts WHERE ticket=? AND code GLOB 'ASK_*' "
                      "ORDER BY seq", (ticket,))
    return [code for actor, code in rows
            if code[4:] in REQUESTS.get(actor, ()) and (role not in ROLES or actor not in ROLES)]


def answers(db: log.DB, ticket: int, role: str) -> list[str]:
    brief(db, ticket, role, {})
    rows = db.execute("SELECT actor,code FROM facts WHERE ticket=? AND actor GLOB 'collector:*' "
                      "ORDER BY seq", (ticket,))
    visible = []
    for actor, code in rows:
        origin = actor.split(":", 1)[1]
        allowed = {q + suffix for q in REQUESTS.get(origin, ())
                   for suffix in ("_PRESENT", "_UNCONFIRMED")}
        if code in allowed and (role not in ROLES or origin not in ROLES or origin == role):
            visible.append(code)
    return visible


import sqlite3
import time
from mcp import types
from mcp.server.lowlevel import Server


def server(db: log.DB, ticket: int, role: str, model: dict) -> Server:
    ctx = brief(db, ticket, role, model)
    app = Server("guard-swarm")
    base = {"type": "object", "additionalProperties": False}

    @app.list_tools()
    async def tools() -> list[types.Tool]:
        request = dict(base, properties={"code": {"enum": ctx["choices"]}}, required=["code"])
        return [types.Tool(name="guard_brief", inputSchema=dict(base, properties={})),
                types.Tool(name="guard_request", inputSchema=request)]

    @app.call_tool(validate_input=False)
    async def call(name: str, args: dict) -> dict:
        try:
            if name == "guard_brief" and not args:
                return dict(brief(db, ticket, role, model), requests=requests(db, ticket, role),
                            answers=answers(db, ticket, role))
            if name == "guard_request" and set(args) == {"code"} and type(args["code"]) is str:
                offer(db, ticket, role, args["code"], int(time.time()))
                return {"status": "RECORDED"}
        except (PermissionError, LookupError, ValueError, sqlite3.Error):
            return {"status": "DENIED"}
        return {"status": "DENIED"}
    return app


import asyncio
import sys
from contextlib import closing
from pathlib import Path
from mcp.server.stdio import stdio_server


async def main(path: Path, ticket: int, role: str) -> None:
    if path.name != "lab.sqlite" or path.is_symlink() or not path.is_file():
        raise ValueError("invalid lab file")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True,
                                 isolation_level="IMMEDIATE")) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        app = server(db, ticket, role, {})
        async with stdio_server() as (read, write):
            await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]))
