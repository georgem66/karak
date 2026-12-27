"""Tests for content-addressed evidence, residual unknowns, CVSS 3.1, KG, and remediation DAG."""

from contextlib import closing

import pytest

from karak import evidence as ev
from karak import ledger


def test_content_addressed_evidence_ignores_local_path_and_degrades_on_budget() -> None:
    e1 = ev.make_evidence(
        subject_sha256="a" * 64, tool="scanner", operation="scan",
        parameters={"pass": 1}, normalized_result={"issues": 0},
        confidence=ev.Confidence.OBSERVED, authority=ev.Authority.SHIPPED_ARTIFACT,
        display_path="/tmp/copy1/app.py",
    )
    e2 = ev.make_evidence(
        subject_sha256="a" * 64, tool="scanner", operation="scan",
        parameters={"pass": 1}, normalized_result={"issues": 0},
        confidence=ev.Confidence.OBSERVED, authority=ev.Authority.SHIPPED_ARTIFACT,
        display_path="/var/build/app.py",
    )
    assert e1.evidence_id == e2.evidence_id and e1.evidence_id.startswith("ev_")
    assert ev.degrade_check_state(ev.CheckState.NOT_OBSERVED, omitted=0) == ev.CheckState.NOT_OBSERVED
    assert ev.degrade_check_state(ev.CheckState.NOT_OBSERVED, omitted=3) == ev.CheckState.UNKNOWN
    assert ev.degrade_check_state(ev.CheckState.EXPOSED, omitted=3) == ev.CheckState.EXPOSED


def test_residual_unknowns_anti_hallucination_resolution_and_cycle_guard() -> None:
    ul = ev.UnknownLedger()
    weak = ev.make_evidence(
        subject_sha256="b" * 64, tool="llm", operation="guess",
        parameters={}, normalized_result={"ok": True},
        confidence=ev.Confidence.INFERRED, authority=ev.Authority.ANALYST_INFERENCE,
    )
    strong = ev.make_evidence(
        subject_sha256="b" * 64, tool="replay", operation="idor_check",
        parameters={}, normalized_result={"blocked": True},
        confidence=ev.Confidence.OBSERVED, authority=ev.Authority.CONTROLLED_REPLAY,
    )
    ul.add_evidence(weak)
    ul.add_evidence(strong)

    u1 = ul.record_unknown(
        domain="auth", question="Does /orders/:id enforce tenant ownership?",
        scope_digest="c" * 64,
    )
    # Weak LLM inference cannot verify resolution!
    with pytest.raises(ValueError, match="insufficient evidence"):
        ul.update_unknown(u1.unknown_id, expected_revision=1, status="resolved",
                          supporting_evidence_ids=(weak.evidence_id,))
    # Active contradiction blocks resolution!
    with pytest.raises(ValueError, match="contradictions"):
        ul.update_unknown(u1.unknown_id, expected_revision=1, status="resolved",
                          supporting_evidence_ids=(strong.evidence_id,),
                          contradicting_evidence_ids=(weak.evidence_id,))
    # Strong observed controlled replay resolves cleanly and hash-chains revision 2!
    u2 = ul.update_unknown(u1.unknown_id, expected_revision=1, status="resolved",
                           supporting_evidence_ids=(strong.evidence_id,))
    assert u2.status == "resolved" and u2.revision == 2
    assert u2.previous_revision_digest == u1.revision_digest


def test_deterministic_cvss31_reachability_cap_kg_mttd_and_dag_invalidation() -> None:
    score, band = ev.compute_cvss31(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H")
    assert score == 9.8 and band == "critical"
    assert ev.cap_severity_by_reachability("critical", ev.Reachability.DECLARED) == "low"
    assert ev.cap_severity_by_reachability("critical", ev.Reachability.SYMBOL_MATCHED) == "high"
    assert ev.cap_severity_by_reachability("medium", ev.Reachability.RUNTIME_OBSERVED) == "medium"

    with closing(ledger.open_db()) as db:
        fk = ev.kg_upsert_node(db, "Finding", "sqli:/login", {"cwe": "CWE-89"}, 100)
        dk = ev.kg_upsert_node(db, "DefenseAction", "rule:sqli-param", {}, 105)
        ev.kg_upsert_edge(db, dk, "DETECTED", fk, {"ok": True}, 105)
        # Write-once MTTD stays 5 seconds even on later rescans!
        assert ev.kg_record_detection_mttd(db, finding_key=fk, finding_ts=100, detected_ts=105, rule_key=dk) == 5
        assert ev.kg_record_detection_mttd(db, finding_key=fk, finding_ts=100, detected_ts=500, rule_key=dk) == 5

    # Remediation DAG transitive invalidation when a fact is revoked!
    dag = ev.RemediationDAG()
    dag.add_task(ev.PlanTask("patch", "Apply fix", produces_facts=("patch_applied",)))
    dag.add_task(ev.PlanTask("verify", "Run attack vs control", blocked_by=("patch",),
                             required_facts=("patch_applied",), produces_facts=("verified",)))
    dag.add_task(ev.PlanTask("rollout", "Promote fix", blocked_by=("verify",), required_facts=("verified",)))
    assert dag.ready_tasks() == ["patch"]
    dag.complete_task("patch", dag.revision)
    dag.complete_task("verify", dag.revision)
    assert dag.ready_tasks() == ["rollout"]
    invalidated = dag.revoke_fact("patch_applied")
    assert invalidated == ["rollout", "verify"]
    assert dag.tasks["verify"].status == "INVALIDATED"
    assert dag.tasks["rollout"].status == "INVALIDATED"
