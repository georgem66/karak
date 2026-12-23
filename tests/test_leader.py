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


def test_declare() -> None:
    with closing(log.open_db()) as db:
        term = leader.claim(db, "primary", 10)
        ticket = log.notice(db, "reports", "export", "a" * 32, 10)
        assert db.wake.is_set()
        assert leader.declare(db, term, ticket, 10)
        assert not leader.declare(db, term, ticket, 10)
        assert log.case(db, ticket)["phase"] == "OPEN"
        assert [r[-1] for r in log.feed(db, ticket)] == ["NOTICE", "OPEN"]
        other = log.notice(db, "desk", "gap", "b" * 32, 12)
        with pytest.raises(PermissionError):
            leader.declare(db, term, other, 40)
        assert log.case(db, other)["phase"] == "NOTICE"
        assert leader.declare(db, leader.current(db, 40), other, 40)
        assert log.case(db, ticket)["phase"] == "OPEN"
        repeat = log.notice(db, "reports", "export", "f" * 32, 41)
        assert leader.declare(db, leader.current(db, 41), repeat, 41)
        assert log.case(db, ticket)["phase"] == "SUPERSEDED"
        assert log.case(db, other)["phase"] == "OPEN"
