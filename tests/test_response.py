from contextlib import closing

import pytest

from sguard import alerts, edge, leader
from sguard import ledger as log
from sguard import response as crew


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
