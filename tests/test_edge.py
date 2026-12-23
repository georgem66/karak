from contextlib import closing

import pytest

from sguard import edge
from sguard import ledger as log


def test_permit() -> None:
    good = edge.Call("reader", "GET", "/summary")
    assert edge.permit(good)
    assert not edge.permit(edge.Call(None, "GET", "/summary"))
    assert not edge.permit(edge.Call("reader", "POST", "/export"))
    assert not edge.permit(edge.Call("reader", "GET", "/summary", "mode=all"))
    assert not edge.permit(edge.Call("reader", "GET", "/summary", size=1))
