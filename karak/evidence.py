"""Content-addressed Evidence (ev_<sha256>), hash-chained ResidualUnknowns (unk_<sha256>),
4-state check algebra with budget degradation, deterministic CVSS 3.1 epistemics,
SQLite Security Knowledge Graph (reachability-capped severity + write-once MTTD),
and versioned Remediation DAG with PlanFact transitive invalidation.
"""

from __future__ import annotations

import enum
import graphlib
import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any

from karak import ledger as log


class Confidence(str, enum.Enum):
    OBSERVED = "observed"
    DERIVED = "derived"
    INFERRED = "inferred"


class Authority(str, enum.Enum):
    SHIPPED_ARTIFACT = "shipped_artifact"
    CONTROLLED_REPLAY = "controlled_replay"
    HISTORICAL_REFERENCE = "historical_reference"
    EXTERNAL_SERVICE = "external_service"
    ANALYST_INFERENCE = "analyst_inference"


class CheckState(str, enum.Enum):
    EXPOSED = "exposed"
    NOT_OBSERVED = "not_observed"
    UNKNOWN = "unknown"
    NOT_ASSESSED = "not_assessed"


class Reachability(str, enum.Enum):
    DECLARED = "declared"
    RESOLVED = "resolved"
    SYMBOL_MATCHED = "symbol_matched"
    RUNTIME_OBSERVED = "runtime_observed"


_REACHABILITY_WEIGHT: dict[Reachability, float] = {
    Reachability.DECLARED: 0.4,
    Reachability.RESOLVED: 0.65,
    Reachability.SYMBOL_MATCHED: 0.85,
    Reachability.RUNTIME_OBSERVED: 1.0,
}


def compute_ctem_priority(
    asset_criticality: float,
    *,
    in_cisa_kev: bool,
    epss_score: float,
    reachability: Reachability,
) -> tuple[float, str]:
    """Compute bounded CTEM risk priority (0..100) combining criticality, KEV, EPSS, and reachability."""
    if not math.isfinite(asset_criticality) or not (0.1 <= asset_criticality <= 10.0):
        raise ValueError("asset_criticality must be finite in [0.1, 10.0]")
    if not math.isfinite(epss_score) or not (0.0 <= epss_score <= 1.0):
        raise ValueError("epss_score must be finite in [0.0, 1.0]")
    kev_mult = 3.0 if in_cisa_kev else 1.0
    reach_w = _REACHABILITY_WEIGHT[reachability]
    raw = asset_criticality * kev_mult * (0.5 + epss_score) * reach_w * (100.0 / 45.0)
    score = round(max(0.0, min(100.0, raw)), 2)
    if score >= 70.0:
        tier = "P0_IMMEDIATE"
    elif score >= 45.0:
        tier = "P1_URGENT"
    elif score >= 20.0:
        tier = "P2_ELEVATED"
    else:
        tier = "P3_NORMAL"
    return score, tier


_CONFIDENCE_RANK = {
    Confidence.INFERRED: 1,
    Confidence.DERIVED: 2,
    Confidence.OBSERVED: 3,
}
_AUTHORITY_RANK = {
    Authority.ANALYST_INFERENCE: 1,
    Authority.EXTERNAL_SERVICE: 2,
    Authority.HISTORICAL_REFERENCE: 3,
    Authority.CONTROLLED_REPLAY: 4,
    Authority.SHIPPED_ARTIFACT: 5,
}
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_REACHABILITY_CAP = {
    Reachability.DECLARED: "low",
    Reachability.RESOLVED: "medium",
    Reachability.SYMBOL_MATCHED: "high",
    Reachability.RUNTIME_OBSERVED: "critical",
}


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_digest(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    subject_sha256: str
    tool: str
    operation: str
    parameters: dict[str, Any]
    normalized_result: dict[str, Any]
    confidence: Confidence
    authority: Authority
    coverage: str  # complete | partial | unknown
    limitations: tuple[str, ...] = ()
    evidence_links: tuple[str, ...] = ()
    display_path: str = ""  # excluded from semantic identity!


def make_evidence(
    *,
    subject_sha256: str,
    tool: str,
    operation: str,
    parameters: dict[str, Any],
    normalized_result: dict[str, Any],
    confidence: Confidence,
    authority: Authority,
    coverage: str = "complete",
    limitations: tuple[str, ...] = (),
    evidence_links: tuple[str, ...] = (),
    display_path: str = "",
) -> EvidenceRecord:
    """Create an immutable content-addressed ev_<sha256> record (display_path excluded from ID)."""
    if coverage not in {"complete", "partial", "unknown"}:
        raise ValueError("invalid coverage")
    semantic = {
        "subject_sha256": subject_sha256,
        "tool": tool,
        "operation": operation,
        "parameters": parameters,
        "normalized_result": normalized_result,
        "confidence": confidence.value,
        "authority": authority.value,
        "coverage": coverage,
        "limitations": sorted(set(limitations)),
        "evidence_links": sorted(set(evidence_links)),
    }
    ev_id = "ev_" + canonical_digest(semantic)
    return EvidenceRecord(
        evidence_id=ev_id,
        subject_sha256=subject_sha256,
        tool=tool,
        operation=operation,
        parameters=parameters,
        normalized_result=normalized_result,
        confidence=confidence,
        authority=authority,
        coverage=coverage,
        limitations=tuple(sorted(set(limitations))),
        evidence_links=tuple(sorted(set(evidence_links))),
        display_path=display_path,
    )


def degrade_check_state(raw_state: CheckState, *, omitted: int) -> CheckState:
    """Anti-false-clean rule (REA): budget truncation degrades NOT_OBSERVED -> UNKNOWN."""
    if type(omitted) is not int or omitted < 0:
        raise ValueError("invalid omitted count")
    if omitted > 0 and raw_state == CheckState.NOT_OBSERVED:
        return CheckState.UNKNOWN
    return raw_state


def cap_severity_by_reachability(raw_severity: str, reachability: Reachability) -> str:
    """Cap dependency/CVE severity deterministically by verified reachability evidence."""
    sev = raw_severity.lower()
    if sev not in _SEVERITY_ORDER:
        raise ValueError("invalid severity")
    cap = _REACHABILITY_CAP[reachability]
    return _SEVERITY_ORDER[min(_SEVERITY_ORDER.index(sev), _SEVERITY_ORDER.index(cap))]


# --- Deterministic CVSS 3.1 Base Score Calculator (models cannot inflate severity!) ---
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup_cvss(value: float) -> float:
    return math.ceil(round(value * 100000.0) / 10000.0) / 10.0


def compute_cvss31(
    *,
    av: str,
    ac: str,
    pr: str,
    ui: str,
    scope: str,
    c: str,
    i: str,
    a: str,
) -> tuple[float, str]:
    """Deterministically compute CVSS 3.1 base score and severity band from 8 metrics."""
    if scope not in {"U", "C"}:
        raise ValueError("invalid CVSS scope")
    pr_map = _CVSS_PR_U if scope == "U" else _CVSS_PR_C
    try:
        iss = 1.0 - (1.0 - _CVSS_CIA[c]) * (1.0 - _CVSS_CIA[i]) * (1.0 - _CVSS_CIA[a])
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploitability = 8.22 * _CVSS_AV[av] * _CVSS_AC[ac] * pr_map[pr] * _CVSS_UI[ui]
    except KeyError as exc:
        raise ValueError(f"invalid CVSS metric: {exc}") from exc

    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup_cvss(min(impact + exploitability, 10.0))
    else:
        score = _roundup_cvss(min(1.08 * (impact + exploitability), 10.0))

    if score == 0.0:
        band = "info"
    elif score < 4.0:
        band = "low"
    elif score < 7.0:
        band = "medium"
    elif score < 9.0:
        band = "high"
    else:
        band = "critical"
    return score, band


# --- Hash-Chained ResidualUnknown Ledger with Anti-Hallucination Resolution Gate ---
@dataclass(frozen=True)
class ResidualUnknown:
    unknown_id: str
    domain: str
    question: str
    scope_digest: str
    status: str  # open | investigating | blocked | contradicted | resolved
    severity: str
    required_authority: Authority
    required_confidence: Confidence
    revision: int
    previous_revision_digest: str
    revision_digest: str
    supporting_evidence_ids: tuple[str, ...] = ()
    contradicting_evidence_ids: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()


class UnknownLedger:
    """In-memory / serializable hash-chained residual-unknown graph with resolution proofs."""

    def __init__(self) -> None:
        self.evidence: dict[str, EvidenceRecord] = {}
        self.unknowns: dict[str, ResidualUnknown] = {}

    def add_evidence(self, record: EvidenceRecord) -> None:
        self.evidence[record.evidence_id] = record

    def _check_acyclic(self, unknown_id: str, deps: tuple[str, ...]) -> None:
        graph: dict[str, set[str]] = {
            uid: set(u.depends_on) for uid, u in self.unknowns.items()
        }
        graph[unknown_id] = set(deps)
        sorter = graphlib.TopologicalSorter(graph)
        try:
            list(sorter.static_order())
        except graphlib.CycleError as exc:
            raise ValueError("cyclic unknown dependency") from exc

    def record_unknown(
        self,
        *,
        domain: str,
        question: str,
        scope_digest: str,
        severity: str = "high",
        required_authority: Authority = Authority.CONTROLLED_REPLAY,
        required_confidence: Confidence = Confidence.OBSERVED,
        depends_on: tuple[str, ...] = (),
    ) -> ResidualUnknown:
        norm_q = " ".join(question.strip().split())
        uid = "unk_" + canonical_digest({"domain": domain, "question": norm_q, "scope": scope_digest})
        if uid in self.unknowns:
            raise ValueError("unknown already exists")
        self._check_acyclic(uid, depends_on)
        rev_digest = canonical_digest({
            "unknown_id": uid, "revision": 1, "previous": "", "status": "open",
            "supporting": [], "contradicting": [], "depends_on": sorted(depends_on),
        })
        item = ResidualUnknown(
            unknown_id=uid, domain=domain, question=norm_q, scope_digest=scope_digest,
            status="open", severity=severity, required_authority=required_authority,
            required_confidence=required_confidence, revision=1,
            previous_revision_digest="", revision_digest=rev_digest,
            depends_on=tuple(sorted(set(depends_on))),
        )
        self.unknowns[uid] = item
        return item

    def update_unknown(
        self,
        unknown_id: str,
        *,
        expected_revision: int,
        status: str,
        supporting_evidence_ids: tuple[str, ...] = (),
        contradicting_evidence_ids: tuple[str, ...] = (),
    ) -> ResidualUnknown:
        """Advance an unknown with optimistic concurrency & REA's anti-hallucination gate."""
        if unknown_id not in self.unknowns:
            raise LookupError("unknown not found")
        cur = self.unknowns[unknown_id]
        if cur.revision != expected_revision:
            raise ValueError("stale unknown revision")
        if status not in {"open", "investigating", "blocked", "contradicted", "resolved"}:
            raise ValueError("invalid status")
        sup = tuple(sorted(set(supporting_evidence_ids)))
        con = tuple(sorted(set(contradicting_evidence_ids)))
        if set(sup) & set(con):
            raise ValueError("supporting and contradicting evidence must be disjoint")

        # Anti-hallucination verified resolution proof gate!
        if status == "resolved":
            if con:
                raise ValueError("cannot resolve unknown with active contradictions")
            qualifying = False
            for ev_id in sup:
                ev = self.evidence.get(ev_id)
                if ev is None:
                    raise ValueError(f"missing supporting evidence: {ev_id}")
                if (
                    ev.coverage == "complete"
                    and _AUTHORITY_RANK[ev.authority] >= _AUTHORITY_RANK[cur.required_authority]
                    and _CONFIDENCE_RANK[ev.confidence] >= _CONFIDENCE_RANK[cur.required_confidence]
                ):
                    qualifying = True
            if not qualifying:
                raise ValueError("insufficient evidence authority/confidence to resolve unknown")

        next_rev = cur.revision + 1
        rev_digest = canonical_digest({
            "unknown_id": cur.unknown_id, "revision": next_rev,
            "previous": cur.revision_digest, "status": status,
            "supporting": list(sup), "contradicting": list(con),
            "depends_on": list(cur.depends_on),
        })
        updated = ResidualUnknown(
            unknown_id=cur.unknown_id, domain=cur.domain, question=cur.question,
            scope_digest=cur.scope_digest, status=status, severity=cur.severity,
            required_authority=cur.required_authority,
            required_confidence=cur.required_confidence,
            revision=next_rev, previous_revision_digest=cur.revision_digest,
            revision_digest=rev_digest, supporting_evidence_ids=sup,
            contradicting_evidence_ids=con, depends_on=cur.depends_on,
        )
        self.unknowns[unknown_id] = updated
        return updated


# --- SQLite Typed Security Knowledge Graph + Write-Once MTTD ---
KG_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS kg_nodes(
 node_key TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 props_json TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS kg_edges(
 src_key TEXT NOT NULL,
 rel TEXT NOT NULL,
 dst_key TEXT NOT NULL,
 props_json TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 PRIMARY KEY(src_key, rel, dst_key)
)""",
    """CREATE TABLE IF NOT EXISTS kg_mttd(
 finding_key TEXT PRIMARY KEY,
 finding_ts INTEGER NOT NULL,
 first_detection_ts INTEGER NOT NULL,
 mttd_seconds INTEGER NOT NULL,
 rule_key TEXT NOT NULL
)""",
)

ASSET_TRUTH_KINDS = frozenset({"Asset", "Route", "Dependency"})
EXPLORATION_KINDS = frozenset({
    "Hypothesis", "Finding", "DetectionFired", "DefenseAction", "Patch",
})
ASSET_TRUTH_ALLOWED_AUTHORITIES = frozenset({
    Authority.SHIPPED_ARTIFACT,
    Authority.CONTROLLED_REPLAY,
})
_UNTRUSTED_TRUTH_SOURCES = frozenset({
    "llm", "model", "assistant", "agent", "hypothesis", "osint", "untrusted",
})

KG_NODE_KINDS = ASSET_TRUTH_KINDS | EXPLORATION_KINDS
KG_EDGE_KINDS = frozenset({
    "EXPOSES", "DEPENDS_ON", "AFFECTS", "VALIDATES", "PATCHES",
    "DETECTED", "USES_RULE", "REGRESSES", "ANCHORS",
})


def _init_kg(db: log.DB) -> None:
    for stmt in KG_SCHEMA:
        db.execute(stmt)


def graph_layer_for_kind(kind: str) -> str:
    """Return the Dual-Graph layer ('asset_truth' or 'exploration') for a KG node kind."""
    if kind in ASSET_TRUTH_KINDS:
        return "asset_truth"
    if kind in EXPLORATION_KINDS:
        return "exploration"
    raise ValueError(f"invalid node kind: {kind!r}")


def _enforce_dual_graph_write(
    *,
    kind: str,
    authority: Authority,
    confidence: Confidence,
    source_kind: str = "internal",
) -> None:
    if not isinstance(authority, Authority) or not isinstance(confidence, Confidence):
        raise ValueError("invalid authority or confidence")
    if kind in ASSET_TRUTH_KINDS:
        src_norm = str(source_kind or "").strip().lower()
        if src_norm in _UNTRUSTED_TRUTH_SOURCES:
            raise PermissionError("asset_truth_cannot_be_mutated_by_untrusted_source")
        if authority not in ASSET_TRUTH_ALLOWED_AUTHORITIES or confidence != Confidence.OBSERVED:
            raise PermissionError(
                "asset_truth_requires_shipped_artifact_or_controlled_replay_and_observed_confidence"
            )


def kg_upsert_node(
    db: log.DB,
    kind: str,
    natural_id: str,
    props: dict[str, Any],
    now: int,
    *,
    authority: Authority | None = None,
    confidence: Confidence | None = None,
    source_kind: str = "internal",
) -> str:
    if kind not in KG_NODE_KINDS or not natural_id:
        raise ValueError("invalid node")
    if authority is not None or confidence is not None:
        if authority is None or confidence is None:
            raise ValueError("both authority and confidence are required when enforcing graph provenance")
        _enforce_dual_graph_write(
            kind=kind,
            authority=authority,
            confidence=confidence,
            source_kind=source_kind,
        )
    node_key = f"{kind}::{hashlib.sha256(natural_id.encode('utf-8')).hexdigest()[:24]}"
    payload = json.dumps(props, sort_keys=True, separators=(",", ":"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_kg(db)
        db.execute(
            "INSERT INTO kg_nodes(node_key, kind, props_json, created_at, updated_at) "
            "VALUES(?,?,?,?,?) "
            "ON CONFLICT(node_key) DO UPDATE SET props_json=excluded.props_json, updated_at=excluded.updated_at",
            (node_key, kind, payload, now, now),
        )
    return node_key


def record_graph_node(
    db: log.DB,
    *,
    kind: str,
    natural_id: str,
    props: dict[str, Any],
    now: int,
    authority: Authority,
    confidence: Confidence,
    anchors: tuple[str, ...] = (),
    source_kind: str = "internal",
) -> str:
    """Dual-Graph provenance-enforced node writer.

    - ASSET_TRUTH_KINDS (Asset, Route, Dependency) may ONLY be created/updated with
      Authority.SHIPPED_ARTIFACT or Authority.CONTROLLED_REPLAY and Confidence.OBSERVED
      (never by LLM hypotheses or OSINT).
    - EXPLORATION_KINDS (Hypothesis, Finding, DetectionFired, DefenseAction, Patch) may
      record exploration state and link to Asset Truth nodes via ANCHORS edges.
    """
    if kind not in KG_NODE_KINDS or type(natural_id) is not str or not natural_id.strip():
        raise ValueError("invalid node")
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid clock")
    if not isinstance(props, dict):
        raise ValueError("props must be dict")
    _enforce_dual_graph_write(
        kind=kind,
        authority=authority,
        confidence=confidence,
        source_kind=source_kind,
    )
    clean_anchors = tuple(sorted({a.strip() for a in anchors if type(a) is str and a.strip()}))
    layer = graph_layer_for_kind(kind)
    enriched_props = dict(props)
    enriched_props["_graph_layer"] = layer
    enriched_props["_authority"] = authority.value
    enriched_props["_confidence"] = confidence.value
    enriched_props["_source_kind"] = str(source_kind or "internal").strip().lower()
    if clean_anchors:
        enriched_props["_anchors"] = list(clean_anchors)

    node_key = f"{kind}::{hashlib.sha256(natural_id.encode('utf-8')).hexdigest()[:24]}"
    payload = json.dumps(enriched_props, sort_keys=True, separators=(",", ":"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_kg(db)
        db.execute(
            "INSERT INTO kg_nodes(node_key, kind, props_json, created_at, updated_at) "
            "VALUES(?,?,?,?,?) "
            "ON CONFLICT(node_key) DO UPDATE SET props_json=excluded.props_json, updated_at=excluded.updated_at",
            (node_key, kind, payload, now, now),
        )
        if layer == "exploration" and clean_anchors:
            edge_payload = json.dumps(
                {"authority": authority.value, "confidence": confidence.value, "ts": now},
                sort_keys=True,
                separators=(",", ":"),
            )
            for anchor_key in clean_anchors:
                db.execute(
                    "INSERT INTO kg_edges(src_key, rel, dst_key, props_json, created_at) "
                    "VALUES(?,?,?,?,?) "
                    "ON CONFLICT(src_key, rel, dst_key) DO UPDATE SET props_json=excluded.props_json",
                    (node_key, "ANCHORS", anchor_key, edge_payload, now),
                )
    return node_key


def get_graph_node(db: log.DB, node_key: str) -> dict[str, Any] | None:
    """Fetch a stored KG node along with its graph layer and outgoing ANCHORS targets."""
    has_nodes = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='kg_nodes'"
    ).fetchone()
    if has_nodes is None:
        return None
    row = db.execute(
        "SELECT node_key, kind, props_json, created_at, updated_at FROM kg_nodes WHERE node_key=?",
        (node_key,),
    ).fetchone()
    if row is None:
        return None
    anchor_rows = db.execute(
        "SELECT dst_key FROM kg_edges WHERE src_key=? AND rel='ANCHORS' ORDER BY dst_key ASC",
        (node_key,),
    ).fetchall()
    kind = str(row[1])
    return {
        "node_key": str(row[0]),
        "kind": kind,
        "layer": graph_layer_for_kind(kind),
        "props": json.loads(str(row[2])),
        "created_at": int(row[3]),
        "updated_at": int(row[4]),
        "anchors": tuple(str(r[0]) for r in anchor_rows),
    }


def kg_upsert_edge(
    db: log.DB, src_key: str, rel: str, dst_key: str, props: dict[str, Any], now: int
) -> None:
    if rel not in KG_EDGE_KINDS:
        raise ValueError("invalid edge")
    payload = json.dumps(props, sort_keys=True, separators=(",", ":"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_kg(db)
        db.execute(
            "INSERT INTO kg_edges(src_key, rel, dst_key, props_json, created_at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(src_key, rel, dst_key) DO UPDATE SET props_json=excluded.props_json",
            (src_key, rel, dst_key, payload, now),
        )


def kg_record_detection_mttd(
    db: log.DB,
    *,
    finding_key: str,
    finding_ts: int,
    detected_ts: int,
    rule_key: str,
) -> int:
    """Write-once MTTD recording: re-scans never overwrite the original detection time."""
    if detected_ts < finding_ts:
        raise ValueError("detection precedes finding")
    mttd = detected_ts - finding_ts
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init_kg(db)
        db.execute(
            "INSERT OR IGNORE INTO kg_mttd(finding_key, finding_ts, first_detection_ts, "
            "mttd_seconds, rule_key) VALUES(?,?,?,?,?)",
            (finding_key, finding_ts, detected_ts, mttd, rule_key),
        )
        row = db.execute(
            "SELECT mttd_seconds FROM kg_mttd WHERE finding_key=?", (finding_key,)
        ).fetchone()
        return int(row[0])


# --- Versioned Remediation DAG with PlanFact Transitive Invalidation ---
@dataclass
class PlanTask:
    task_id: str
    title: str
    blocked_by: tuple[str, ...] = ()
    required_facts: tuple[str, ...] = ()
    produces_facts: tuple[str, ...] = ()
    status: str = "PENDING"  # PENDING | RUNNING | DONE | BLOCKED | INVALIDATED


@dataclass
class RemediationDAG:
    revision: int = 1
    tasks: dict[str, PlanTask] = field(default_factory=dict)
    valid_facts: set[str] = field(default_factory=set)

    def add_task(self, task: PlanTask) -> None:
        had_prev = task.task_id in self.tasks
        prev = self.tasks.get(task.task_id)
        self.tasks[task.task_id] = task
        try:
            self._assert_acyclic()
        except ValueError:
            if had_prev and prev is not None:
                self.tasks[task.task_id] = prev
            else:
                self.tasks.pop(task.task_id, None)
            raise
        self.revision += 1

    def _assert_acyclic(self) -> None:
        graph = {tid: set(t.blocked_by) for tid, t in self.tasks.items()}
        try:
            list(graphlib.TopologicalSorter(graph).static_order())
        except graphlib.CycleError as exc:
            raise ValueError("cyclic remediation plan") from exc

    def ready_tasks(self) -> list[str]:
        ready: list[str] = []
        for tid, task in sorted(self.tasks.items()):
            if task.status not in {"PENDING", "BLOCKED", "INVALIDATED"}:
                continue
            deps_done = all(
                dep in self.tasks and self.tasks[dep].status == "DONE" for dep in task.blocked_by
            )
            facts_ok = all(f in self.valid_facts for f in task.required_facts)
            if deps_done and facts_ok:
                ready.append(tid)
        return ready

    def complete_task(self, task_id: str, expected_revision: int) -> None:
        if expected_revision != self.revision:
            raise ValueError("stale plan revision")
        task = self.tasks[task_id]
        if task_id not in self.ready_tasks():
            raise ValueError("task prerequisites not satisfied")
        task.status = "DONE"
        self.valid_facts.update(task.produces_facts)
        self.revision += 1

    def revoke_fact(self, fact_id: str) -> list[str]:
        """Transitively invalidate all tasks depending on a revoked fact or its downstream facts."""
        self.valid_facts.discard(fact_id)
        invalidated: set[str] = set()
        revoked_facts: set[str] = {fact_id}
        changed = True
        while changed:
            changed = False
            for tid, task in self.tasks.items():
                if tid in invalidated:
                    continue
                fact_broken = bool(set(task.required_facts) & revoked_facts)
                dep_broken = bool(set(task.blocked_by) & invalidated)
                if fact_broken or dep_broken:
                    if task.status in {"RUNNING", "DONE", "PENDING"}:
                        task.status = "INVALIDATED"
                    invalidated.add(tid)
                    revoked_facts.update(task.produces_facts)
                    self.valid_facts.difference_update(task.produces_facts)
                    changed = True
        self.revision += 1
        return sorted(invalidated)
