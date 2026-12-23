import re
from dataclasses import dataclass

DRILLS = {("supply", "release"): "HOLD_BUILD", ("agent", "scope"): "DENY_TOOL",
          ("identity", "session"): "REVOKE", ("data", "export"): "DENY_EXPORT",
          ("recovery", "restore"): "ISOLATED_RESTORE"}


@dataclass(frozen=True)
class Lesson:
    scope: str
    check: str
    result: str
    digest: str
    author: str
    review: str
    issued: int
    expires: int


def eligible(item: Lesson, now: int) -> bool:
    if not all(type(v) is str and v.strip() for v in (
            item.scope, item.check, item.result, item.digest, item.author, item.review)):
        return False
    return (item.author != item.review and re.fullmatch("[0-9a-f]{64}", item.digest) is not None
            and all(type(v) is int for v in (item.issued, item.expires, now))
            and 0 <= item.issued <= now < item.expires
            and DRILLS.get((item.scope, item.check)) == item.result)


@dataclass(frozen=True)
class Observation:
    digest: str
    outcome: str
    effects: int
    normal: bool
    witness: str


def trial(item: Lesson, proof: Observation, now: int) -> str:
    valid = (eligible(item, now) and proof.digest == item.digest
             and proof.outcome == item.result and type(proof.effects) is int
             and proof.effects == 0 and proof.normal is True
             and type(proof.witness) is str and bool(proof.witness.strip())
             and proof.witness not in (item.author, item.review))
    return "CANDIDATE" if valid else "HOLD"
