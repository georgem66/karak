import asyncio
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from karak import alerts, audit, mcp_guard, rag_guard
from karak import ledger as log
from karak.research import REQUESTS
from karak.verify import ROLES, assignments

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
    suggestion = hint if hint in REQUESTS[role] else "ABSTAIN"
    return dict(
        ticket=ticket,
        point=rag_guard.sanitize_for_model_context(str(row["point"])),
        tag=rag_guard.sanitize_for_model_context(str(row["tag"])),
        phase=rag_guard.sanitize_for_model_context(str(row["phase"])),
        revision=row["rev"],
        seal=row["sealed"],
        role=rag_guard.sanitize_for_model_context(str(role)),
        choices=[rag_guard.sanitize_for_model_context(str(c)) for c in REQUESTS[role]],
        suggestion=rag_guard.sanitize_for_model_context(str(suggestion)),
    )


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


def server(
    db: log.DB,
    ticket: int,
    role: str,
    model: dict,
    *,
    aof_policy: Any | None = None,
    include_governance_notice: bool = False,
    alarm: Any | None = None,
) -> Server:
    ctx = brief(db, ticket, role, model)
    app = Server("karak")
    base = {"type": "object", "additionalProperties": False}

    @app.list_tools()
    async def tools() -> list[types.Tool]:
        request = dict(base, properties={"code": {"enum": ctx["choices"]}}, required=["code"])
        return [types.Tool(name="guard_brief", inputSchema=dict(base, properties={})),
                types.Tool(name="guard_request", inputSchema=request)]

    @app.call_tool(validate_input=False)
    async def call(name: str, args: dict) -> dict:
        now = int(time.time())
        rev = int(ctx["revision"]) if ctx.get("revision") is not None else 0
        verdict = "DENY"
        reason = "denied"
        response: dict[str, Any] = {"status": "DENIED"}
        safe_args: dict[str, Any] = {}
        session_id = f"bridge:{ticket}:{role}"
        governance_notice = ""

        if aof_policy is not None:
            from karak import aof_guard

            sess_res = aof_guard.evaluate_ai_session(
                db,
                session_id=session_id,
                tenant_id="karak",
                user_id=role,
                now=now,
                policy=aof_policy,
            )
            if sess_res.blocked:
                verdict = "HOLD"
                reason = f"aof_session_blocked:{sess_res.reason}"
                governance_notice = sess_res.governance_notice

        if verdict != "HOLD":
            _, within_budget = mcp_guard.count_json_elements(args)
            if not within_budget:
                reason = "dos_rejected"
                safe_args = {"_dos_rejected": True}
            elif type(args) is not dict:
                reason = "invalid_args_type"
            else:
                safe_args = args
                try:
                    if name == "guard_brief" and not args:
                        response = dict(
                            brief(db, ticket, role, model),
                            requests=requests(db, ticket, role),
                            answers=answers(db, ticket, role),
                        )
                        verdict = "ALLOW"
                        reason = "ok"
                    elif name == "guard_request" and set(args) == {"code"} and type(args["code"]) is str:
                        offer(db, ticket, role, args["code"], now)
                        response = {"status": "RECORDED"}
                        verdict = "ALLOW"
                        reason = "recorded"
                    else:
                        reason = "invalid_tool_or_args"
                except PermissionError:
                    reason = "permission_denied"
                except LookupError:
                    reason = "lookup_error"
                except ValueError:
                    reason = "value_error"
                except sqlite3.Error:
                    reason = "sqlite_error"

            if aof_policy is not None and verdict != "ALLOW":
                from karak import aof_guard

                probe_res = aof_guard.record_mcp_probe(
                    db,
                    session_id=session_id,
                    tenant_id="karak",
                    user_id=role,
                    tool_name=str(name),
                    outcome=reason,
                    now=now,
                    policy=aof_policy,
                    alarm=alarm,
                )
                if probe_res.blocked:
                    verdict = "HOLD"
                    reason = f"aof_mcp_abuse:{probe_res.reason}"
                    governance_notice = probe_res.governance_notice

        audit_reason = governance_notice or reason
        try:
            audit.log_tool_call(
                db,
                ts=now,
                tenant_id="karak",
                user_id=role,
                session_id=session_id,
                job_id=f"ticket:{ticket}",
                retrieved_doc_ids=(),
                tool_name=str(name),
                validated_args=safe_args,
                policy_verdict=verdict,
                policy_reason=audit_reason,
                policy_rev=rev,
            )
        except sqlite3.Error:
            return {"status": "DENIED"}

        if include_governance_notice and governance_notice and response.get("status") == "DENIED":
            return {"status": "DENIED", "governance_notice": governance_notice}
        return response
    return app


async def main(path: Path, ticket: int, role: str) -> None:
    from karak import surface

    if path.name != "lab.sqlite" or path.is_symlink() or not path.is_file() or surface.is_private_path(path):
        raise ValueError("invalid lab file")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True,
                                 isolation_level="IMMEDIATE", factory=log.DB)) as db:
        db.wake = asyncio.Event()
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        app = server(db, ticket, role, {})
        async with stdio_server() as (read, write):
            await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]))
