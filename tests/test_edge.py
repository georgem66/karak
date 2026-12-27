from contextlib import closing

import pytest

from karak import edge
from karak import ledger as log


def test_permit() -> None:
    good = edge.Call("reader", "GET", "/summary")
    assert edge.permit(good)
    assert not edge.permit(edge.Call(None, "GET", "/summary"))
    assert not edge.permit(edge.Call("reader", "POST", "/export"))
    assert not edge.permit(edge.Call("reader", "GET", "/summary", "mode=all"))
    assert not edge.permit(edge.Call("reader", "GET", "/summary", size=1))


def test_protect() -> None:
    calls = []
    alarms = []
    with closing(log.open_db()) as db:
        def send(req: edge.Call) -> int:
            return edge.protect(db, req, 10, lambda: calls.append(1), alarms.append)
        assert send(edge.Call("reader", "POST", "/export")) == 403
        assert not calls and log.case(db, 1)["tag"] == "export"
        assert send(edge.Call(None, "GET", "/private")) == 403
        assert log.case(db, 2)["tag"] == "denial"
        assert send(edge.Call("reader", "GET", "/summary")) == 200
        assert calls == [1]
        db.close()
        assert send(edge.Call(None, "GET", "/private")) == 403
        assert alarms == ["LOCAL_STORE_DOWN"] and calls == [1]


def test_wsgi() -> None:
    codes, calls = [], []
    with closing(log.open_db()) as db:
        app = edge.wsgi(db, lambda: calls.append(1), pytest.fail)
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "HTTP_X_USER": "reader"}
        for request in (env, {**env, "guard.actor": "reader"},
                        {**env, "guard.actor": "reader", "HTTP_TRANSFER_ENCODING": "chunked"}):
            list(app(request, lambda status, headers: codes.append(status)))
        assert codes == ["403 Forbidden", "200 OK", "403 Forbidden"]
        assert len(calls) == 1


def test_status_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    from karak import boundary
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/summary", "guard.actor": "reader"}
    results = []
    with closing(log.open_db()) as db:
        alarms = []
        app = edge.wsgi(db, lambda: b"PRIVATE", alarms.append)

        def status(code: str, headers: list[tuple[str, str]]) -> None:
            results.append(code)

        assert app(env, status) == [b"ok"]
        monkeypatch.setattr(boundary, "egress", lambda actor, channel, write: False)
        assert app(env, status) == [b"denied"]
        assert results == ["200 OK", "403 Forbidden"]
        assert alarms == ["OUTPUT_DENIED"]
