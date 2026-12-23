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
