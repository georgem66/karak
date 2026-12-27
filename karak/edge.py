import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from karak import boundary
from karak import ledger as log


@dataclass(frozen=True)
class Call:
    actor: str | None
    method: str
    path: str
    query: str = ""
    size: int = 0


def permit(req: Call) -> bool:
    return (type(req.size) is int and req == Call("reader", "GET", "/summary"))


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


def _wsgi_headers(env: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    hdrs: list[tuple[str, str]] = []
    for k, v in env.items():
        if type(k) is str and k.startswith("HTTP_") and type(v) is str:
            name = k[5:].replace("_", "-").lower()
            hdrs.append((name, v))
    return tuple(hdrs)


def wsgi(
    db: log.DB,
    summary: Callable[[], None],
    alarm: Callable[[str], None],
    *,
    aof_policy: Any | None = None,
    trusted_proxy_cidrs: tuple[str, ...] = (),
    now_fn: Callable[[], int] | None = None,
) -> Callable:
    def app(env: dict, start: Callable) -> list[bytes]:
        empty = (env.get("CONTENT_LENGTH", "") in ("", "0")
                 and "HTTP_TRANSFER_ENCODING" not in env and not env.get("SCRIPT_NAME"))
        req = Call(env.get("guard.actor"), env.get("REQUEST_METHOD", ""),
                   env.get("PATH_INFO", ""), env.get("QUERY_STRING", ""), 0 if empty else 1)
        now = now_fn() if now_fn is not None else int(time.time())
        aof_event = None
        aof_lease_id: str | None = None

        if aof_policy is not None:
            from karak import aof_guard
            from karak.adapters import aws_waf

            peer_ip = str(env.get("REMOTE_ADDR") or "127.0.0.1")
            hdrs = _wsgi_headers(env)
            waf_sig, _spoofed = aws_waf.parse_trusted_proxy_waf_headers(
                hdrs,
                peer_ip=peer_ip,
                now=now,
                trusted_proxy_cidrs=trusted_proxy_cidrs,
            )
            aof_event = aof_guard.AofRequestEvent(
                ts=now,
                source_ip=waf_sig.client_ip if (waf_sig is not None and not _spoofed) else peer_ip,
                actor=req.actor,
                session_id=str(env.get("guard.session_id") or ""),
                tenant_id=str(env.get("guard.tenant_id") or ""),
                method=req.method or "GET",
                path=req.path or "/",
                query=req.query or "",
                user_agent=str(env.get("HTTP_USER_AGENT") or ""),
                headers=hdrs,
                ja3=str(env.get("guard.ja3") or ""),
                ja4=str(env.get("guard.ja4") or ""),
                waf_signals=(waf_sig,) if waf_sig is not None else (),
            )
            assessment = aof_guard.evaluate_request(db, aof_event, policy=aof_policy, alarm=alarm)
            if assessment.blocked:
                code = 429 if assessment.verdict == aof_guard.AofVerdict.RATE_LIMIT else 403
                status_line = "429 Too Many Requests" if code == 429 else "403 Forbidden"
                start(status_line, [("Content-Type", "text/plain")])
                return [b"rate_limited" if code == 429 else b"denied"]
            aof_lease_id = assessment.lease_id

        out: list[bytes] = []
        if permit(req):
            if not boundary.egress("service", "status", out.append):
                alarm("OUTPUT_DENIED")
                code = 403
            else:
                code = protect(db, req, now, summary, alarm)
        else:
            code = protect(db, req, now, summary, alarm)

        if aof_policy is not None and aof_event is not None:
            from karak import aof_guard

            aof_guard.record_response_feedback(
                db, aof_event, code, policy=aof_policy, lease_id=aof_lease_id, alarm=alarm
            )

        status_line = (
            "200 OK"
            if code == 200
            else "429 Too Many Requests"
            if code == 429
            else "403 Forbidden"
        )
        start(status_line, [("Content-Type", "text/plain")])
        return out if code == 200 else [b"denied"]
    return app
