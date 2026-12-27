"""Host file-access adapter for the guardsvc pilot. Lab scope only."""

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from karak import ledger as log
from karak.site import approvals

SITE = "pilot"
REVISION = 1
TTL = 120
PUBLIC = "public.txt"
ACTIONS = {"read", "write", "delete"}


@dataclass(frozen=True)
class Call:
    actor: str
    action: str
    path: str


def approval_action(action: str, relative: str) -> str:
    """Collision-free canonical action code bound to exact relative path bytes."""
    digest = hashlib.sha256(f"{action}\0{relative}".encode()).hexdigest()[:16]
    return f"host.{action}.{digest}"


def request_id(code: str, actor: str, generation: int = 0) -> str:
    suffix = f"|{generation}" if generation else ""
    digest = hashlib.sha256(f"{actor}|{code}{suffix}".encode()).hexdigest()[:24]
    return "host-" + digest


def protect(db: log.DB, root: Path | str, call: Call, now: int,
            effect: Callable[[], None], alarm: Callable[[str], None], *,
            revision: int = REVISION, single_use: bool = True) -> int:
    if type(call) is not Call:
        raise ValueError("invalid call")
    for value in (call.actor, call.action, call.path):
        if type(value) is not str or not value:
            raise ValueError("invalid call")
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    if call.action not in ACTIONS:
        raise ValueError("unknown action")
    root_path = Path(root).resolve()
    target = Path(call.path)
    if not target.is_absolute():
        raise ValueError("absolute path required")
    resolved = target.resolve()
    from karak import surface

    if surface.is_private_path(root_path) or surface.is_private_path(resolved):
        raise ValueError("private path forbidden")
    if resolved == root_path or root_path not in resolved.parents:
        raise ValueError("outside the protected root")
    relative = resolved.relative_to(root_path).as_posix()
    if call.action == "read" and relative == PUBLIC:
        effect()
        return 200
    code = approval_action(call.action, relative)
    try:
        gen = 0
        req = request_id(code, call.actor, gen)
        while True:
            try:
                state = approvals.status(db, req, now)
            except LookupError:
                approvals.request(db, req, SITE, code, revision, call.actor, now, now + TTL)
                break
            if state in {"PENDING", "APPROVED"}:
                break
            gen += 1
            req = request_id(code, call.actor, gen)
        permitted = (
            approvals.consume(db, req, code, call.actor, now, site=SITE, revision=revision)
            if single_use
            else approvals.allowed(db, req, code, now, site=SITE, revision=revision)
        )
        if permitted:
            effect()
            return 200
        log.notice(db, "desk", "denial", uuid4().hex, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
    return 403
