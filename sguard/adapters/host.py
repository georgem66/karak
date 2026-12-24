"""Host file-access adapter for the guardsvc pilot. Lab scope only."""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sguard import ledger as log
from sguard.site import approvals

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
    return f"host.{action}.{relative.replace('/', '.')}".lower()


def request_id(code: str, actor: str) -> str:
    digest = hashlib.sha256(f"{actor}|{code}".encode()).hexdigest()[:24]
    return "host-" + digest


def protect(db: log.DB, root: Path | str, call: Call, now: int,
            effect: Callable[[], None], alarm: Callable[[str], None]) -> int:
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
    if resolved != root_path and root_path not in resolved.parents:
        raise ValueError("outside the protected root")
    relative = resolved.relative_to(root_path).as_posix()
    if call.action == "read" and relative == PUBLIC:
        effect()
        return 200
    code = approval_action(call.action, relative)
    req = request_id(code, call.actor)
    try:
        approvals.status(db, req, now)
    except LookupError:
        approvals.request(db, req, SITE, code, REVISION, call.actor, now, now + TTL)
    if approvals.allowed(db, req, code, now):
        effect()
        return 200
    return 403
