from contextlib import closing
from pathlib import Path

import pytest

from sguard import leader
from sguard import ledger as log


def test_claim(tmp_path: Path) -> None:
    path = tmp_path / "term.sqlite"
    with closing(log.open_db(path)) as a, closing(log.open_db(path)) as b:
        first = leader.claim(a, "primary", 10)
        assert leader.current(a, 11) == first
        with pytest.raises(PermissionError):
            leader.claim(b, "standby", 39)
        second = leader.claim(b, "standby", 40)
        assert second.epoch > first.epoch
        with pytest.raises(PermissionError):
            leader.check(a, first, 41)
        with pytest.raises(PermissionError):
            leader.check(b, second, 70)
        leader.check(b, second, 41)
        with pytest.raises(PermissionError):
            leader.current(a, 41)
