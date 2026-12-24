from contextlib import closing
from dataclasses import replace

import pytest

from sguard import alerts, bridge, incident, leader, ledger, mandate

MARKER = "lab-credential-MARKER-7f3a"


def test_credential_marker_never_reaches_the_guard(tmp_path):
    path = tmp_path / "cases.sqlite"
    op = mandate.Operation("a", "job1", "agent", "read", "summary", "desk", "review", 10)
    grant = mandate.Permit(op, 100)
    effects, alarms = [], []
    with closing(ledger.open_db(path)) as db:
        assert incident.request(db, replace(op, destination=MARKER), grant, 10,
                                "1" * 32, effects.append, alarms.append) == "HOLD"
        with pytest.raises(ValueError):
            ledger.notice(db, "desk", "denial", MARKER, 11)
        normal = replace(op, job="job2")
        assert incident.request(db, normal, mandate.Permit(normal, 100), 12,
                                "2" * 32, effects.append, alarms.append) == "ALLOW"
        assert effects == ["summary"] and not alarms
        assert MARKER not in "\n".join(db.iterdump())
        term = leader.claim(db, "primary", 13)
        assert leader.declare(db, term, 1, 13)
        frame = bridge.brief(db, 1, "leader", {})
        assert set(frame) == {"ticket", "point", "tag", "phase", "revision", "seal",
                              "role", "choices", "suggestion"}
        assert bridge.brief(db, 1, "leader", {("leader", "denial"): MARKER})["suggestion"] == "ABSTAIN"
        sent = []

        def send(dest, data):
            sent.append((dest, dict(data)))
            return data["id"]

        while alerts.deliver(db, 20, send, alarms.append):
            pass
        assert sent and all(type(v) in (str, int) for _, data in sent for v in data.values())
        assert MARKER not in repr(sent)
        assert MARKER not in repr(frame)
