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
