from contextlib import closing

import pytest

from sguard import bridge
from sguard import ledger as log
from test_response import attempt
from test_verify import sealed


def test_brief() -> None:
    with closing(log.open_db()) as db:
        quiet = log.notice(db, "desk", "gap", "d" * 32, 9)
        for role in ("leader", "watch", "triage", "integrity"):
            with pytest.raises(PermissionError):
                bridge.brief(db, quiet, role, {})
        ticket = attempt(db)
        assert bridge.brief(db, ticket, "leader", {})["choices"] == ["DELIVERY", "ASSIGNMENTS"]
        with pytest.raises(PermissionError):
            bridge.brief(db, ticket, "stability", {})
        assert bridge.brief(db, ticket, "triage", {})["suggestion"] == "ABSTAIN"
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        model = {("integrity", "export"): "VERSION"}
        result = bridge.brief(db, ticket, "integrity", model)
        assert result["suggestion"] == "VERSION" and result["revision"] == 3
        assert "votes" not in result and "event" not in result
        with pytest.raises(PermissionError):
            bridge.brief(db, ticket, "repair", {})


def test_offer() -> None:
    with closing(log.open_db()) as db:
        ticket = attempt(db)
        for _ in range(2):
            bridge.offer(db, ticket, "triage", "SCOPE", 11)
        with pytest.raises(PermissionError):
            bridge.offer(db, ticket, "triage", "PASS", 12)
        assert log.feed(db, ticket)[-2][2:] == ("triage", "ASK_SCOPE")
        assert len(log.feed(db, ticket)) == 4
        with db:
            log.record(db, ticket, 12, "collector:triage", "PRIVATE")
            log.record(db, ticket, 12, "triage", "ASK_PRIVATE")
        assert bridge.answers(db, ticket, "watch") == ["SCOPE_PRESENT"]
        with pytest.raises(PermissionError):
            bridge.offer(db, ticket, "triage", "EXPORT PRIVATE", 12)
        assert bridge.requests(db, ticket, "watch") == ["ASK_SCOPE"]
        assert log.case(db, ticket)["phase"] == "OPEN"
