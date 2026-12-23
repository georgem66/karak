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
