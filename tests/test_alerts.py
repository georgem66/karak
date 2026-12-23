from contextlib import closing
from pathlib import Path

import pytest

from sguard import alerts
from sguard import ledger as log


def test_deliver(tmp_path: Path) -> None:
    path = tmp_path / "queue.sqlite"
    with closing(log.open_db(path)) as db:
        key = log.notice(db, "reports", "export", "e" * 32, 5)
    sent = {}
    def receive(dest: str, data: dict) -> str:
        sent[dest] = data
        return data["id"]
    with closing(log.open_db(path)) as db:
        for _ in range(3):
            assert alerts.deliver(db, 6, receive, pytest.fail)
        assert not alerts.deliver(db, 7, receive, pytest.fail)
        assert set(sent) == set(log.routes("reports"))
        assert sent["soc"] == {"id": "lab:1:soc", "ticket": key, "point": "reports",
                               "tag": "export", "code": "NOTICE", "at": 5}
        assert alerts.notified(db, key)


def test_retry() -> None:
    failures = []
    ids = []
    def send(dest: str, msg: dict) -> str:
        if dest != "soc":
            return msg["id"]
        ids.append(msg["id"])
        if len(ids) == 1:
            return "wrong"
        raise OSError("offline")
    with closing(log.open_db()) as db:
        key = log.notice(db, "desk", "signal", "c" * 32, 0)
        for t in (0, 0, 0, 1, 6, 26):
            assert alerts.deliver(db, t, send, failures.append)
        assert not alerts.deliver(db, 200, send, failures.append)
        assert ids == ["lab:1:soc"] * 4
        assert failures == ["ALERT_DEAD:soc"]
        assert not alerts.notified(db, key)
        assert log.case(db, key)["phase"] == "NOTICE"
        with db:
            log.record(db, key, 201, "invalid", "PRIVATE", True)
        assert alerts.deliver(db, 201, pytest.fail, failures.append)
