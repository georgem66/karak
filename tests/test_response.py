from contextlib import closing
from typing import Any, cast

import pytest

from karak import alerts, edge, leader
from karak import ledger as log
from karak import response as crew


def admit(db: log.DB, ticket: int, term: leader.Term, now: int) -> None:
    assert leader.declare(db, term, ticket, now)


def attempt(db: log.DB, now: int = 10, term: leader.Term | None = None) -> int:
    status = edge.protect(db, edge.Call("reader", "POST", "/export"), now,
                          lambda: pytest.fail("service ran"), pytest.fail)
    assert status == 403
    ticket = db.execute("SELECT max(id) FROM cases").fetchone()[0]
    admit(db, ticket, term or leader.claim(db, "primary", now), now)
    return ticket


def test_scope() -> None:
    with closing(log.open_db()) as db:
        ticket = attempt(db)
        assert crew.scope(db, ticket, 11) == "SCOPED"
        assert log.feed(db, ticket)[-1][2:] == ("triage", "EXPORT_RULE")
        with pytest.raises(ValueError):
            crew.scope(db, ticket, 12)
        passive = log.notice(db, "uplink", "signal", "e" * 32, 12)
        with pytest.raises(ValueError):
            crew.scope(db, passive, 12)
        admit(db, passive, leader.Term("primary", 1), 12)
        assert crew.scope(db, passive, 13) == "OPERATOR"


def test_contain() -> None:
    with closing(log.open_db()) as db:
        ticket = attempt(db)
        with pytest.raises(ValueError):
            crew.contain(db, ticket, 11)
        crew.scope(db, ticket, 11)
        assert crew.contain(db, ticket, 12) == "HELD"
        assert log.feed(db, ticket)[-1][2:] == ("control", "DENY_ACTIVE")


def test_baseline() -> None:
    with closing(log.open_db()) as db:
        crew.baseline(db)
        assert crew.setting(db) == (0, 1)
        assert not crew.service_allows(db, "export")
        assert crew.service_allows(db, "summary")
        assert not crew.service_allows(db, "other")
        with db:
            db.execute("UPDATE config SET enabled=1, rev=2 WHERE feature='export'")
        crew.baseline(db)
        assert crew.service_allows(db, "export")


def held(db: log.DB, drift: bool) -> int:
    crew.baseline(db)
    if drift:
        with db:
            db.execute("UPDATE config SET enabled=1,rev=2 WHERE feature='export'")
    ticket = attempt(db)
    crew.scope(db, ticket, 11)
    crew.contain(db, ticket, 12)
    return ticket


def test_repair() -> None:
    with closing(log.open_db()) as db:
        ticket = held(db, True)
        for grant in (None, crew.Grant(ticket, 1, 20), crew.Grant(ticket, 2, 13),
                      crew.Grant(ticket, 2, cast(Any, float("nan"))),
                      crew.Grant(ticket + 1, 2, 20)):
            with pytest.raises(PermissionError):
                crew.repair(db, ticket, 13, grant)
            assert crew.setting(db) == (1, 2)
        with pytest.raises(ValueError):
            crew.repair(db, ticket, 131, crew.Grant(ticket, 2, 200))
        assert crew.setting(db) == (1, 2)
        grant = crew.Grant(ticket, 2, 20)
        assert crew.repair(db, ticket, 13, grant) == "APPLIED"
        assert crew.setting(db) == (0, 3)
        with pytest.raises(ValueError):
            crew.repair(db, ticket, 14, grant)
    with closing(log.open_db()) as db:
        assert crew.repair(db, held(db, False), 13, None) == "APPLIED"
        assert crew.setting(db) == (0, 1)
        assert log.feed(db, 1)[-1][-1] == "NO_CHANGE"
    with closing(log.open_db()) as db:
        ticket = held(db, True)
        log.notice(db, "reports", "export", "f" * 32, 13)
        with pytest.raises(ValueError, match="newer event"):
            crew.repair(db, ticket, 13, crew.Grant(ticket, 2, 20))
        assert crew.setting(db) == (1, 2)


def acknowledge(db: log.DB, now: int = 14) -> None:
    def inbox(dest: str, msg: dict) -> str:
        return msg["id"]
    while alerts.deliver(db, now, inbox, pytest.fail):
        pass


def test_seal() -> None:
    with closing(log.open_db()) as db:
        ticket = held(db, False)
        with pytest.raises(ValueError):
            crew.seal(db, ticket, 13)
        crew.repair(db, ticket, 13, None)
        with pytest.raises(ValueError):
            crew.seal(db, ticket, 14)
        acknowledge(db)
        with db:
            log.record(db, ticket, 14, "triage", "ASSIGNED")
        with pytest.raises(ValueError):
            crew.seal(db, ticket, 15)
        with db:
            log.record(db, ticket, 15, "triage", "RETURNED")
        assert crew.seal(db, ticket, 15) == "VERIFY"
        assert log.case(db, ticket)["sealed"] == 15
        assert [row[-1] for row in log.feed(db, ticket)] == [
            "NOTICE", "OPEN", "EXPORT_RULE", "DENY_ACTIVE", "NO_CHANGE",
            "ASSIGNED", "RETURNED", "SEALED"]
