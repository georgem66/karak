from contextlib import closing
from pathlib import Path

import pytest

from sguard import bridge, edge, leader, team
from sguard import ledger as log
from sguard import response as crew
from test_response import acknowledge, attempt, admit


def test_reserve(tmp_path: Path) -> None:
    path = tmp_path / "team.sqlite"
    with closing(log.open_db(path)) as db:
        ticket = log.notice(db, "reports", "export", "a" * 32, 10)
        with pytest.raises(PermissionError):
            team.reserve(db, ticket, "leader", 10)
        admit(db, ticket, leader.claim(db, "primary", 10), 10)
        with pytest.raises(PermissionError):
            team.reserve(db, ticket, "integrity", 11)
        assert team.reserve(db, ticket, "leader", 11)
    with closing(log.open_db(path)) as db:
        assert not team.reserve(db, ticket, "leader", 12)
        assert log.feed(db, ticket)[-1][2:] == ("leader", "ASSIGNED")
