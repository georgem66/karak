import ssl
import subprocess
from pathlib import Path
from typing import Any

import pytest

from karak import relay


MESSAGE: dict[str, Any] = dict(id="lab:1:soc", ticket=1, point="reports", tag="export", code="NOTICE", at=10)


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


def certificates(folder: Path) -> None:
    config = folder / "test.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\nCN=lab\n", encoding="utf-8")
    def issue(name: str, *flags: str) -> None:
        subprocess.run(["/opt/homebrew/opt/openssl@3/bin/openssl", "req", "-new",
                        "-newkey", "rsa:2048", "-noenc", "-batch", "-days", "1",
                        "-config", str(config), "-subj", f"/CN={name}", "-keyout",
                        f"{name}.key", "-out", f"{name}.pem", *flags], cwd=folder,
                       check=True, capture_output=True, timeout=15)
    issue("ca", "-x509", "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    for name, san, use in (("site", "IP:127.0.0.1", "serverAuth"),
                           ("lab", "DNS:lab.invalid", "clientAuth")):
        issue(name, "-CA", "ca.pem", "-CAkey", "ca.key", "-addext", f"subjectAltName={san}",
              "-addext", f"extendedKeyUsage={use}", "-addext", "basicConstraints=critical,CA:FALSE",
              "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
              "-addext", "authorityKeyIdentifier=keyid:always")


def test_contexts(tmp_path: Path) -> None:
    certificates(tmp_path)
    site, client = relay.contexts(tmp_path)
    assert site.verify_mode == client.verify_mode == ssl.CERT_REQUIRED
    assert client.check_hostname and site.minimum_version == ssl.TLSVersion.TLSv1_3


def test_listener(tmp_path: Path) -> None:
    certificates(tmp_path)
    site, _ = relay.contexts(tmp_path)
    with relay.listener(site, "soc", tmp_path / "inbox.sqlite") as server:
        assert server.server_address[0] == "127.0.0.1"
        assert server.server_address[1] > 0


def test_roundtrip(tmp_path: Path) -> None:
    from threading import Thread
    certificates(tmp_path)
    site, client = relay.contexts(tmp_path)
    path = tmp_path / "inbox.sqlite"
    with relay.listener(site, "soc", path) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            port = server.server_address[1]
            guest = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
            with pytest.raises(OSError):
                relay.send_local(port, guest, "soc", MESSAGE)
            assert not path.exists()
            assert relay.send_local(port, client, "soc", MESSAGE) == "lab:1:soc"
            assert path.exists()
        finally:
            server.shutdown()
            worker.join(3)
            assert not worker.is_alive()


def test_fanout(tmp_path: Path) -> None:
    import sqlite3
    from contextlib import ExitStack, closing
    from threading import Thread
    from karak import alerts, edge, ledger
    certificates(tmp_path)
    site, client = relay.contexts(tmp_path)
    ports = {}
    with ExitStack() as stack:
        db = stack.enter_context(closing(ledger.open_db()))
        for dest in ledger.routes("reports"):
            receiver = relay.listener(site, dest, tmp_path / (dest + ".sqlite"))
            stack.enter_context(receiver)
            worker = Thread(target=receiver.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join, 3)
            stack.callback(receiver.shutdown)
            ports[dest] = receiver.server_address[1]
        request = edge.Call("reader", "POST", "/export")
        assert edge.protect(db, request, 10, pytest.fail, pytest.fail) == 403
        assert relay.fanout(db, ports, client, 10, pytest.fail) == 3
        assert alerts.notified(db, 1)
        for dest in ports:
            with closing(sqlite3.connect(tmp_path / (dest + ".sqlite"))) as inbox:
                assert inbox.execute("SELECT id FROM inbox").fetchall() == [(f"lab:1:{dest}",)]
