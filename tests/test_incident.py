from contextlib import closing
from dataclasses import replace

import pytest

from sguard import incident, ledger, mandate


def operation(job="root7", principal="agent"):
    return mandate.Operation("a", job, principal, "read", "summary", "desk", "review", 10)


def test_request(tmp_path) -> None:
    file = tmp_path / "cases.sqlite"
    parent = operation()
    issued = mandate.Permit(parent, 50)
    seen = []
    with closing(ledger.open_db(file)) as db:
        assert incident.request(db, parent, issued, 1, "1" * 32, seen.append, pytest.fail) == "ALLOW"
        bad = replace(parent, destination="outside", job="spoofed")
        assert incident.request(db, bad, issued, 2, "2" * 32, seen.append, pytest.fail) == "HOLD"
    with closing(ledger.open_db(file)) as db:
        for index, op, expected in ((3, operation(principal="child"), "HOLD"),
                                    (4, operation("unrelated"), "ALLOW")):
            result = incident.request(db, op, mandate.Permit(op, 50), index,
                                      str(index) * 32, seen.append, pytest.fail)
            assert result == expected
        assert seen == ["summary", "summary"]


def test_first_signal() -> None:
    import asyncio
    with closing(ledger.open_db()) as db:
        output = []
        result = asyncio.run(incident.first_signal(db, output.append, pytest.fail))
        assert result == ("ALLOW", "HOLD", "HOLD", "ALLOW")
        assert output == ["summary", "summary"]
        assert ledger.case(db, 1)["tag"] == "signal"
        assert ledger.case(db, 1)["phase"] == "OPERATOR"
        assert ledger.case(db, 2)["phase"] == "OPERATOR"


def test_offline() -> None:
    with closing(ledger.open_db()) as db:
        output, alerts = [], []
        result = incident.offline(db, output.append, alerts.append)
        assert result == ("HOLD", "HOLD", "ALLOW")
        assert output == ["summary"]
        assert alerts == ["ADVISORY_FAILED"]
        assert ledger.case(db, 1)["phase"] == "OPERATOR"
        assert db.execute("SELECT count(*) FROM alerts WHERE state='PENDING'").fetchone()[0] >= 3
        assert "private-model-error" not in "".join(db.iterdump())


def test_demonstrate() -> None:
    assert incident.demonstrate() == {
        "first_signal": ["ALLOW", "HOLD", "HOLD", "ALLOW"],
        "model_timeout": ["HOLD", "HOLD", "ALLOW"],
        "allowed_summaries": 3,
        "alarms": ["ADVISORY_FAILED"],
    }
