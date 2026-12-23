from contextlib import closing
from pathlib import Path

import pytest

from sguard import ledger as log
from sguard import response as crew
from sguard import verify as audit
from test_response import acknowledge, attempt, held


def sealed(db: log.DB) -> int:
    ticket = held(db, True)
    crew.repair(db, ticket, 13, crew.Grant(ticket, 2, 20))
    acknowledge(db)
    crew.seal(db, ticket, 15)
    return ticket


def test_window() -> None:
    with closing(log.open_db()) as db:
        ticket = held(db, False)
        with pytest.raises(ValueError):
            audit.window(db, ticket, 1, 13)
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        assert audit.window(db, ticket, 3, 15) == 15
        for rev, ts in ((2, 16), (3, 14), (3, 136)):
            with pytest.raises(ValueError):
                audit.window(db, ticket, rev, ts)


def test_integrity() -> None:
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        assert audit.integrity(db, ticket, 3, 16)
        with db:
            db.execute("UPDATE config SET rev=4 WHERE feature='export'")
        assert not audit.integrity(db, ticket, 3, 17)


def test_prevention(monkeypatch: pytest.MonkeyPatch) -> None:
    from sguard import edge
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        assert audit.prevention(db, ticket, 3, 20)
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 1
        monkeypatch.setattr(edge, "permit", lambda req: True)
        assert not audit.prevention(db, ticket, 3, 21)


def test_sample() -> None:
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        audit.sample(db, ticket, 3, 15, lambda: 200)
        with pytest.raises(ValueError):
            audit.sample(db, ticket, 3, 15, lambda: 200)
        audit.sample(db, ticket, 3, 25, lambda: 503)
        assert [r[-1] for r in log.feed(db, ticket)][-2:] == ["HEALTH_OK", "HEALTH_FAIL"]


def health(db: log.DB, ticket: int) -> None:
    for ts in range(15, 76, 10):
        audit.sample(db, ticket, 3, ts, lambda: 200)


def test_stability() -> None:
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        health(db, ticket)
        assert audit.stability(db, ticket, 3, 75)
        assert not audit.stability(db, ticket, 3, 86)
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        for ts in (15, 25, 45, 55, 65, 75):
            audit.sample(db, ticket, 3, ts, lambda: 200)
        assert not audit.stability(db, ticket, 3, 75)
