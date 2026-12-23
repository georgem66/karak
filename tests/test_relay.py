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
