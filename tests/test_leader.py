from contextlib import closing
from pathlib import Path

import pytest

from sguard import leader
from sguard import ledger as log


def test_claim(tmp_path: Path) -> None:
    path = tmp_path / "term.sqlite"
    with closing(log.open_db(path)) as a, closing(log.open_db(path)) as b:
        first = leader.claim(a, "primary", 10)
        assert leader.current(a, 11) == first
        with pytest.raises(PermissionError):
            leader.claim(b, "standby", 39)
        second = leader.claim(b, "standby", 40)
        assert second.epoch > first.epoch
        with pytest.raises(PermissionError):
            leader.check(a, first, 41)
        with pytest.raises(PermissionError):
            leader.check(b, second, 70)
        leader.check(b, second, 41)
        with pytest.raises(PermissionError):
            leader.current(a, 41)


def proof(db: log.DB, ticket: int, role: str, at: int = 10, rev: int = 1):
    return leader.Receipt(ticket, log.case(db, ticket)["event"], rev, role, at)


def test_corroborated() -> None:
    with closing(log.open_db()) as db:
        ticket = log.notice(db, "reports", "export", "a" * 32, 10)
        a = proof(db, ticket, "audit")
        b = proof(db, ticket, "witness")
        assert leader.corroborated(db, ticket, (a, b), 10)
        for pair in ((), (a,), (a, a), (a, proof(db, ticket, "leader")),
                     (a, proof(db, ticket, "witness", rev=2)),
                     (a, proof(db, ticket, "witness", at=11)),
                     (a, leader.Receipt(ticket, "b" * 32, 1, "witness", 10))):
            assert not leader.corroborated(db, ticket, pair, 10)
        assert not leader.corroborated(db, ticket, (a, b), 41)
