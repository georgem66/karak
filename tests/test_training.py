from contextlib import closing

import pytest

from sguard import ledger as log
from sguard import leader, team, training
from test_response import acknowledge, attempt


def test_grade() -> None:
    with closing(log.open_db()) as db:
        from sguard import response as crew
        crew.baseline(db)
        ticket = attempt(db)
        assert not training.grade(db, ticket)
        acknowledge(db)
        for ts in range(15, 76, 5):
            team.step(db, ts, {}, True, lambda: 200, pytest.fail, {})
        assert not training.grade(db, ticket)
        acknowledge(db, 76)
        proof = leader.Release(ticket, 1, 76, "service-owner", "NO_LOSS")
        assert leader.close(db, leader.current(db, 76), ticket, 76, proof, True)
        assert training.grade(db, ticket)
        with db:
            log.record(db, ticket, 77, "repair", "ASSIGNED")
        assert not training.grade(db, ticket)


def test_outages() -> None:
    from sguard.research import REQUESTS
    for role in REQUESTS:
        result = training.outage(role)
        assert result["phase"] == "OPERATOR" and result["alarms"] == ["ADVISORY_FAILED"]
        assert result["closed"] == 0 and result["calls"] == 1
        assert result["export_allowed"] is False
        assert result["leaked"] is False
