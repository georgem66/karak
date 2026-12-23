import re

from sguard import ledger as log

CODES = {"NOTICE", "OPEN", "CLOSED", "NO_RUNBOOK", "UNPROVEN", "VERIFIED", "VETO", "REOPEN", "LATE"}


def clean(dest: str, data: dict) -> dict:
    if type(data) is not dict or any(type(k) is not str for k in data):
        raise ValueError("schema")
    data = data.copy()
    if set(data) != {
        "id", "ticket", "point", "tag", "code", "at"
    }:
        raise ValueError("envelope")
    if any(type(data[k]) is not str for k in ("id", "point", "tag", "code")):
        raise ValueError("text")
    if any(type(data[k]) is not int or not 0 <= data[k] < 2**63 for k in ("ticket", "at")):
        raise ValueError("number")
    if (not data["ticket"] or data["point"] not in log.TARGETS
            or dest not in log.routes(data["point"]) or data["code"] not in CODES
            or data["tag"] not in {"denial", "export", "signal", "gap"}
            or not re.fullmatch(r"lab:[1-9][0-9]{0,18}:" + re.escape(dest), data["id"])):
        raise ValueError("scope")
    return data


from collections.abc import Callable


def egress(actor: str | None, channel: str, write: Callable[[bytes], None]) -> bool:
    if (type(actor) is not str or type(channel) is not str
            or (actor, channel) != ("service", "status")):
        return False
    write(b"ok")
    return True
