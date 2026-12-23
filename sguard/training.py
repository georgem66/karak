from collections import Counter

from sguard import ledger as log
from sguard.research import REQUESTS
from sguard.verify import ROLES


def grade(db: log.DB, ticket: int) -> bool:
    if log.case(db, ticket)["phase"] != "CLOSED":
        return False
    history = db.execute("SELECT seq,actor,code FROM facts WHERE ticket=? ORDER BY seq",
                         (ticket,)).fetchall()
    codes = [code for _, _, code in history]
    if any(codes.count(c) != 1 for c in ("NOTICE", "OPEN", "SEALED", "VERIFIED", "CLOSED")):
        return False
    start, seal, verified, stop = [codes.index(c) for c in ("OPEN","SEALED","VERIFIED","CLOSED")]
    if not (0 < start < seal < verified < stop == len(codes) - 1):
        return False
    first, second = history[start+1:seal], history[seal+1:verified]
    for group, roles in ((first, set(REQUESTS) - set(ROLES)), (second, set(ROLES))):
        for code in ("ASSIGNED", "RETURNED"):
            if Counter(r[1] for r in group if r[2] == code) != Counter(roles):
                return False
        for role in roles:
            if [r[2] for r in group if r[1] == role and r[2] in ("ASSIGNED","RETURNED")] != ["ASSIGNED","RETURNED"]:
                return False
    return Counter(r[1] for r in second if r[2] == "PASS") == Counter(ROLES)
