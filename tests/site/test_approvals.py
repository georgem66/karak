from contextlib import closing

import pytest

from karak import ledger
from karak.site import approvals

SITE = "lab"
ACTION = "reports.export"
REV = 4
REQUESTER = "worker.reader"
OWNER = "owner.andile"
OPERATOR = "operator.duty"
APPROVERS = frozenset({OWNER, OPERATOR})
MARKER = "lab-credential-MARKER-7f3a"


def ask(db, req_id: str = "req-1", site: str = SITE, action: str = ACTION,
        revision: int = REV, requester: str = REQUESTER, now: int = 100,
        expires: int = 200, **extra):
    return approvals.request(db, req_id, site, action, revision, requester,
                             now, expires, **extra)


def test_hold_without_an_answer():
    with closing(ledger.open_db()) as db:
        ask(db)
        assert approvals.status(db, "req-1", 150) == "PENDING"
        assert approvals.allowed(db, "req-1", ACTION, 150) is False
        assert approvals.allowed(db, "req-1", "reports.summary", 150) is False


def test_deny_keeps_the_hold_and_alerts():
    with closing(ledger.open_db()) as db:
        ask(db)
        alarms = []
        assert approvals.decide(db, "req-1", OWNER, "DENY", 120, APPROVERS, alarms.append) == "DENIED"
        assert approvals.status(db, "req-1", 130) == "DENIED"
        assert approvals.allowed(db, "req-1", ACTION, 130) is False
        assert alarms == ["APPROVAL_DENIED"]


def test_approve_releases_only_the_named_action():
    with closing(ledger.open_db()) as db:
        ask(db, "req-1")
        ask(db, "req-2")
        alarms = []
        assert approvals.decide(db, "req-1", OWNER, "APPROVE", 120, APPROVERS, alarms.append) == "APPROVED"
        assert approvals.allowed(db, "req-1", ACTION, 130) is True
        assert approvals.allowed(db, "req-1", "reports.summary", 130) is False
        assert approvals.allowed(db, "req-2", ACTION, 130) is False
        assert approvals.status(db, "req-2", 130) == "PENDING"
        assert approvals.allowed(db, "req-1", ACTION, 200) is False
        assert alarms == []


def test_expiry_is_a_denial():
    with closing(ledger.open_db()) as db:
        ask(db)
        assert approvals.status(db, "req-1", 200) == "EXPIRED"
        assert approvals.allowed(db, "req-1", ACTION, 200) is False
        with pytest.raises(ValueError):
            approvals.decide(db, "req-1", OWNER, "APPROVE", 200, APPROVERS, lambda _: None)


def test_requester_and_model_cannot_approve():
    with closing(ledger.open_db()) as db:
        ask(db)
        for approver, allowed in ((REQUESTER, APPROVERS | {REQUESTER}),
                                  ("model.guard", APPROVERS | {"model.guard"}),
                                  ("leader.core", APPROVERS | {"leader.core"}),
                                  ("stranger", APPROVERS)):
            with pytest.raises(PermissionError):
                approvals.decide(db, "req-1", approver, "APPROVE", 120, allowed, lambda _: None)
        assert approvals.status(db, "req-1", 121) == "PENDING"


def test_audit_log_and_no_credentials():
    with closing(ledger.open_db()) as db:
        ask(db)
        approvals.decide(db, "req-1", OWNER, "APPROVE", 120, APPROVERS, lambda _: None)
        rows = db.execute("SELECT actor,event,ts FROM approval_log ORDER BY seq").fetchall()
        assert [tuple(r) for r in rows] == [(REQUESTER, "REQUESTED", 100), (OWNER, "APPROVED", 120)]
        assert approvals.allowed(db, "req-1", ACTION, 130) is True
        with pytest.raises(ValueError):
            ask(db, "req-2", action=MARKER)
        with pytest.raises(TypeError):
            ask(db, "req-3", payload=MARKER)
        assert MARKER not in "\n".join(db.iterdump())


def test_queue_stalled_raises_alarm():
    with closing(ledger.open_db()) as db:
        ask(db, expires=400)
        alarms = []
        assert approvals.overdue(db, 120, 30) == 0
        assert approvals.overdue(db, 131, 30) == 1
        assert approvals.watch_queue(db, 131, 30, alarms.append) == 1
        assert alarms == ["APPROVAL_QUEUE_STALLED"]
        # Expired approvals must not keep the queue permanently stalled.
        assert approvals.overdue(db, 401, 30) == 0
        approvals.decide(db, "req-1", OWNER, "DENY", 161, APPROVERS, lambda _: None)
        assert approvals.overdue(db, 170, 30) == 0


def test_request_identity_is_stable():
    with closing(ledger.open_db()) as db:
        ask(db)
        ask(db)
        assert db.execute("SELECT count(*) FROM approvals").fetchone()[0] == 1
        with pytest.raises(ValueError):
            ask(db, action="reports.summary")
