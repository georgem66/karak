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


def reviewed(db: log.DB) -> int:
    from test_verify import sealed, health
    from sguard import verify
    ticket = sealed(db)
    health(db, ticket)
    for role in verify.ROLES:
        verify.review(db, ticket, 3, 75, role)
    return ticket


def test_ready() -> None:
    from test_response import acknowledge
    from dataclasses import replace
    with closing(log.open_db()) as db:
        ticket = reviewed(db)
        proof = leader.Release(ticket, 3, 76, "service-owner", "NO_LOSS")
        assert not leader.ready(db, ticket, 76, proof)
        acknowledge(db, 76)
        assert leader.ready(db, ticket, 76, proof)
        for bad in (replace(proof, revision=4), replace(proof, outcome="UNKNOWN"),
                    replace(proof, by="primary"), replace(proof, at=74),
                    replace(proof, ticket=9), replace(proof, at=77)):
            assert not leader.ready(db, ticket, 76, bad)
        assert not leader.ready(db, ticket, 87, proof)


def test_close() -> None:
    from test_response import acknowledge
    from sguard import edge
    with closing(log.open_db()) as db:
        ticket = reviewed(db)
        proof = leader.Release(ticket, 3, 76, "service-owner", "NO_LOSS")
        term = leader.claim(db, "standby", 76)
        with pytest.raises(PermissionError):
            leader.close(db, leader.Term("primary", 1), ticket, 76, proof, True)
        assert not leader.close(db, term, ticket, 76, proof, True)
        acknowledge(db, 76)
        assert not leader.close(db, term, ticket, 76, proof, False)
        assert leader.close(db, term, ticket, 76, proof, True)
        assert not leader.close(db, term, ticket, 77, proof, True)
        assert log.case(db, ticket)["phase"] == "CLOSED"
        assert sum(f[3] == "CLOSED" for f in log.feed(db, ticket)) == 1
        assert not edge.permit(edge.Call("reader", "POST", "/export"))
    with closing(log.open_db()) as db:
        ticket = reviewed(db)
        acknowledge(db, 76)
        term = leader.claim(db, "standby", 76)
        proof = leader.Release(ticket, 3, 76, "service-owner", "NO_LOSS")
        log.notice(db, "reports", "export", "d" * 32, 76)
        assert not leader.close(db, term, ticket, 76, proof, True)
