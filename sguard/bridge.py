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
