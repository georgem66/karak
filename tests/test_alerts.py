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


def test_sender() -> None:
    import httpx
    calls = []
    def reply(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        return httpx.Response(200, json={"receipt": req.headers["Idempotency-Key"]})
    safe = dict(id="lab:1:soc", ticket=1, point="reports", tag="export", code="NOTICE", at=5)
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        send = alerts.sender({"soc": ("https://127.0.0.1:9443/inbox", client)})
        for bad in (dict(safe, data="PRIVATE"), dict(safe, code="PRIVATE"),
                    dict(safe, ticket=True), dict(safe, id="lab:1:peer")):
            with pytest.raises(ValueError):
                send("soc", bad)
        with pytest.raises(ValueError):
            alerts.sender({"soc": ("https://public.invalid/inbox", client)})
        assert not calls
        assert send("soc", safe) == "lab:1:soc"
        with pytest.raises(ValueError):
            send("outside", {"id": "other"})
        with pytest.raises(ValueError):
            alerts.sender({"soc": ("http://soc.invalid/inbox", client)})
        assert calls == ["https://127.0.0.1:9443/inbox"]
