from pathlib import Path

import pytest

from sguard import relay


MESSAGE = dict(id="lab:1:soc", ticket=1, point="reports", tag="export", code="NOTICE", at=10)


def test_envelope() -> None:
    assert relay.envelope("lab", "soc", MESSAGE) == "lab:1:soc"
    for peer, dest, data in (("unknown", "soc", MESSAGE), ("lab", "zone-web", MESSAGE),
                             ("lab", "soc", dict(MESSAGE, body="raw")),
                             ("lab", "soc", dict(MESSAGE, code="GRANT")),
                             ("lab", "soc", dict(MESSAGE, ticket=True))):
        with pytest.raises(ValueError):
            relay.envelope(peer, dest, data)


def test_accept(tmp_path: Path) -> None:
    import json
    import sqlite3
    from contextlib import closing
    path = tmp_path / "inbox.sqlite"
    body = json.dumps(MESSAGE).encode()
    for _ in range(2):
        assert relay.accept(path, "lab", "soc", body, MESSAGE["id"]) == MESSAGE["id"]
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM inbox").fetchone()[0] == 1
    for wrong in (json.dumps(dict(MESSAGE, ticket=2)).encode(), b"x" * 2049,
                  b'{"id":"lab:1:soc",' + body[1:]):
        with pytest.raises(ValueError):
            relay.accept(path, "lab", "soc", wrong, MESSAGE["id"])
