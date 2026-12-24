from contextlib import closing

import pytest

from sguard import ledger
from sguard.adapters import host
from sguard.site import approvals

OWNER = "owner.andile"
APPROVERS = frozenset({OWNER})


def root_with_fixtures(tmp_path):
    (tmp_path / "public.txt").write_text("public fixture\n")
    (tmp_path / "protected.txt").write_text("protected fixture\n")
    return tmp_path


def test_public_read_is_allowed(tmp_path):
    root = root_with_fixtures(tmp_path)
    with closing(ledger.open_db()) as db:
        effects = []
        call = host.Call("job.pilot", "read", str(root / "public.txt"))
        assert host.protect(db, root, call, 100, lambda: effects.append("read"),
                            lambda m: pytest.fail(m)) == 200
        assert effects == ["read"]


def test_protected_read_is_held(tmp_path):
    root = root_with_fixtures(tmp_path)
    with closing(ledger.open_db()) as db:
        effects = []
        call = host.Call("job.pilot", "read", str(root / "protected.txt"))
        assert host.protect(db, root, call, 100, lambda: effects.append("read"),
                            lambda m: pytest.fail(m)) == 403
        assert effects == []
        code = host.approval_action("read", "protected.txt")
        assert approvals.status(db, host.request_id(code, "job.pilot"), 110) == "PENDING"


def test_protected_write_is_held(tmp_path):
    root = root_with_fixtures(tmp_path)
    with closing(ledger.open_db()) as db:
        effects = []
        call = host.Call("job.pilot", "write", str(root / "protected.txt"))
        assert host.protect(db, root, call, 100, lambda: effects.append("write"),
                            lambda m: pytest.fail(m)) == 403
        assert effects == []
        code = host.approval_action("write", "protected.txt")
        assert approvals.status(db, host.request_id(code, "job.pilot"), 110) == "PENDING"


def test_approval_releases_only_the_named_action(tmp_path):
    root = root_with_fixtures(tmp_path)
    with closing(ledger.open_db()) as db:
        effects, alarms = [], []
        write = host.Call("job.pilot", "write", str(root / "protected.txt"))
        delete = host.Call("job.pilot", "delete", str(root / "protected.txt"))
        assert host.protect(db, root, write, 100, lambda: effects.append("write"),
                            alarms.append) == 403
        code = host.approval_action("write", "protected.txt")
        assert approvals.decide(db, host.request_id(code, "job.pilot"), OWNER, "APPROVE",
                                110, APPROVERS, alarms.append) == "APPROVED"
        assert host.protect(db, root, write, 120, lambda: effects.append("write"),
                            alarms.append) == 200
        assert host.protect(db, root, delete, 121, lambda: effects.append("delete"),
                            alarms.append) == 403
        assert effects == ["write"] and not alarms


def test_outside_root_is_refused(tmp_path):
    root = root_with_fixtures(tmp_path)
    outside = tmp_path.parent / "outside.txt"
    with closing(ledger.open_db()) as db:
        for path in (str(outside), "relative.txt"):
            with pytest.raises(ValueError):
                host.protect(db, root, host.Call("job.pilot", "read", path), 100,
                             lambda: None, lambda m: None)


def test_symlink_escape_is_refused(tmp_path):
    root = root_with_fixtures(tmp_path)
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("outside\n")
    link = root / "link.txt"
    link.symlink_to(outside)
    with closing(ledger.open_db()) as db:
        with pytest.raises(ValueError):
            host.protect(db, root, host.Call("job.pilot", "read", str(link)), 100,
                         lambda: None, lambda m: None)
