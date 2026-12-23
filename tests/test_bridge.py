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
