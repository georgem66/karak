from contextlib import closing

from sguard import ledger, watch


def test_unusual() -> None:
    known = frozenset({("START", "read"), ("read", "read"), ("START", "print")})
    assert not watch.unusual("START", "print", known)
    assert not watch.unusual("read", "read", known)
    assert watch.unusual("read", "print", known)
    assert watch.unusual("START", "new_operation", known)
    assert watch.unusual("START", "read", frozenset())
