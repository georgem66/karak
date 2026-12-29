"""Clean-Room Deterministic DFIR, Threat-Hunting, Forensics & Risk Playbooks (0 LLM Tokens).

Implements 10 deterministic playbooks mapped across MITRE ATT&CK, MITRE D3FEND,
MITRE ATLAS, MITRE F3, NIST CSF 2.0, and NIST AI RMF, emitting content-addressed
`ev_<sha256>` evidence records via `karak.evidence.make_evidence()`.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from karak import risk_engine
from karak.evidence import (
    Authority,
    CheckState,
    Confidence,
    Reachability,
    canonical_digest,
    make_evidence,
)


@dataclass(frozen=True)
class PlaybookStepResult:
    step_id: str
    name: str
    status: str  # PASS | ALERT | UNKNOWN
    check_state: CheckState
    findings: tuple[dict[str, Any], ...]
    evidence_id: str


@dataclass(frozen=True)
class PlaybookRunResult:
    playbook_id: str
    status: str  # COMPLETED | ALERT_TRIGGERED | DEGRADED_UNKNOWN
    steps_executed: tuple[PlaybookStepResult, ...]
    mitre_attack: tuple[str, ...]
    mitre_d3fend: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    mitre_f3: tuple[str, ...]
    nist_csf2: tuple[str, ...]
    nist_ai_rmf: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    llm_tokens_used: int = 0
    summary: str = ""
    recommendations: tuple[str, ...] = ()
    risk_assessment: dict[str, Any] | None = None


@dataclass(frozen=True)
class PlaybookSpec:
    playbook_id: str
    category: str  # dfir | hunt | forensics | risk
    title: str
    mitre_attack: tuple[str, ...]
    mitre_d3fend: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    mitre_f3: tuple[str, ...]
    nist_csf2: tuple[str, ...]
    nist_ai_rmf: tuple[str, ...]
    recommendations: tuple[str, ...]


def _make_step_evidence(
    playbook_id: str,
    step_id: str,
    params: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    complete: bool,
) -> str:
    subject_hash = canonical_digest({"playbook_id": playbook_id, "step_id": step_id, "params": dict(params)})
    ev = make_evidence(
        subject_sha256=subject_hash,
        tool=f"karak.playbooks.{playbook_id}",
        operation=step_id,
        parameters=dict(params),
        normalized_result=dict(result),
        confidence=Confidence.OBSERVED if complete else Confidence.DERIVED,
        authority=Authority.CONTROLLED_REPLAY,
        coverage="complete" if complete else "unknown",
        limitations=() if complete else ("missing_telemetry_input",),
    )
    return ev.evidence_id


def _build_step(
    playbook_id: str,
    step_id: str,
    name: str,
    *,
    telemetry_present: bool,
    findings: list[dict[str, Any]],
    params: Mapping[str, Any] | None = None,
) -> PlaybookStepResult:
    if not telemetry_present:
        status = "UNKNOWN"
        state = CheckState.UNKNOWN
    elif findings:
        status = "ALERT"
        state = CheckState.EXPOSED
    else:
        status = "PASS"
        state = CheckState.NOT_OBSERVED
    ev_id = _make_step_evidence(
        playbook_id,
        step_id,
        params or {},
        {"status": status, "finding_count": len(findings), "findings": findings},
        complete=telemetry_present,
    )
    return PlaybookStepResult(
        step_id=step_id,
        name=name,
        status=status,
        check_state=state,
        findings=tuple(findings),
        evidence_id=ev_id,
    )


def _overall_status(steps: tuple[PlaybookStepResult, ...]) -> str:
    if any(s.status == "ALERT" for s in steps):
        return "ALERT_TRIGGERED"
    if any(s.status == "UNKNOWN" for s in steps):
        return "DEGRADED_UNKNOWN"
    return "COMPLETED"


# --- Playbook Implementations (All 10 Deterministic, 0 LLM Tokens) ---
def _run_dfir_ransomware_triage(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "dfir.ransomware_triage"
    # Step 1: Mass encryption / high-entropy write burst
    file_events = ctx.get("file_events")
    f1: list[dict[str, Any]] = []
    if isinstance(file_events, list):
        renames = [e for e in file_events if isinstance(e, Mapping) and (e.get("entropy", 0.0) >= 7.5 or e.get("op") in {"rename_encrypted", "mass_encrypt"})]
        if len(renames) >= 5 or any(e.get("op") == "mass_encrypt" for e in renames):
            f1.append({"rule": "RANSOMWARE_ENCRYPTION_BURST", "count": len(renames)})
    s1 = _build_step(pid, "step_1_encryption_burst", "Detect mass encryption or high-entropy write bursts", telemetry_present=isinstance(file_events, list), findings=f1)

    # Step 2: Shadow copy / backup inhibition
    commands = ctx.get("commands")
    f2: list[dict[str, Any]] = []
    if isinstance(commands, list):
        inhib_tokens = ("vssadmin delete shadows", "wbadmin delete", "bcdedit /set", "tmutil deletelocalsnapshots", "rm -rf /var/backups")
        for cmd in commands:
            low = str(cmd).lower()
            if any(tok in low for tok in inhib_tokens):
                f2.append({"rule": "BACKUP_INHIBITION_COMMAND", "command_hash": hashlib.sha256(low.encode()).hexdigest()[:16]})
    s2 = _build_step(pid, "step_2_backup_inhibition", "Detect shadow-copy / Time Machine / backup deletion", telemetry_present=isinstance(commands, list), findings=f2)

    # Step 3: Ransom note / containment readiness
    notes = ctx.get("ransom_notes")
    f3 = [{"rule": "RANSOM_NOTE_ARTIFACT", "path": str(n)} for n in notes] if isinstance(notes, list) else []
    s3 = _build_step(pid, "step_3_ransom_note_triage", "Inspect ransom note artifacts and isolate host", telemetry_present=isinstance(notes, list), findings=f3)
    return (s1, s2, s3), None


def _run_dfir_infostealer_sweep(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "dfir.infostealer_sweep"
    stores = ctx.get("credential_store_accesses")
    f1: list[dict[str, Any]] = []
    if isinstance(stores, list):
        by_proc: dict[str, set[str]] = {}
        for item in stores:
            if isinstance(item, Mapping):
                proc = str(item.get("process", "unknown"))
                store = str(item.get("store", ""))
                if store:
                    by_proc.setdefault(proc, set()).add(store)
        for proc, touched in sorted(by_proc.items()):
            if len(touched) >= 2:
                f1.append({"rule": "INFOSTEALER_MULTI_STORE_SWEEP", "process": proc, "stores": sorted(touched)})
    s1 = _build_step(pid, "step_1_multi_store_access", "Check multi-store credential harvesting", telemetry_present=isinstance(stores, list), findings=f1)

    lures = ctx.get("process_tree")
    f2: list[dict[str, Any]] = []
    if isinstance(lures, list):
        markers = ("osascript", "curl ", "wget ", "xattr -d com.apple.quarantine", "dyld_insert_libraries", "ld_preload")
        for p in lures:
            cmd = str(p.get("cmdline", "") if isinstance(p, Mapping) else p).lower()
            if any(m in cmd for m in markers) and ("| sh" in cmd or "| bash" in cmd or "password" in cmd or "quarantine" in cmd or "preload" in cmd or "dyld_insert" in cmd):
                f2.append({"rule": "CLICKFIX_OR_INJECTION_LURE", "indicator_hash": hashlib.sha256(cmd.encode()).hexdigest()[:16]})
    s2 = _build_step(pid, "step_2_lure_and_injection", "Detect ClickFix / JXA / linker injection", telemetry_present=isinstance(lures, list), findings=f2)
    return (s1, s2), None


def _run_dfir_agent_swarm_breach(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "dfir.agent_swarm_breach"
    edge_metrics = ctx.get("edge_metrics")
    f1: list[dict[str, Any]] = []
    if isinstance(edge_metrics, Mapping):
        if int(edge_metrics.get("consecutive_404", 0)) >= 400:
            f1.append({"rule": "KEYSQUID_CONSECUTIVE_404_SWARM", "consecutive_404": int(edge_metrics["consecutive_404"])})
        if int(edge_metrics.get("distinct_paths_60s", 0)) >= 100:
            f1.append({"rule": "SWARM_PATH_ENUM", "distinct_paths_60s": int(edge_metrics["distinct_paths_60s"])})
        if int(edge_metrics.get("concurrent_inflight", 0)) >= 32:
            f1.append({"rule": "SWARM_RACE_BURST", "concurrent_inflight": int(edge_metrics["concurrent_inflight"])})
        if int(edge_metrics.get("distinct_read_objects_300s", 0)) >= 500:
            f1.append({"rule": "BULK_READ_EXFIL_ANOMALY", "distinct_read_objects_300s": int(edge_metrics["distinct_read_objects_300s"])})
    s1 = _build_step(pid, "step_1_keysquid_telemetry", "Evaluate Keysquid swarm & bulk read exfiltration metrics", telemetry_present=isinstance(edge_metrics, Mapping), findings=f1)

    mcp_events = ctx.get("mcp_a2a_events")
    f2: list[dict[str, Any]] = []
    if isinstance(mcp_events, list):
        for ev in mcp_events:
            if isinstance(ev, Mapping) and ev.get("verdict") in {"DENY", "HOLD", "RUG_PULL", "PROMPT_INJECTION"}:
                f2.append({"rule": "AGENT_CONTROL_PLANE_VIOLATION", "verdict": str(ev.get("verdict")), "tool": str(ev.get("tool", ""))})
    s2 = _build_step(pid, "step_2_agent_plane_triage", "Audit MCP/A2A agent-plane violations", telemetry_present=isinstance(mcp_events, list), findings=f2)
    return (s1, s2), None


def _run_dfir_spyware_sidecar(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "dfir.spyware_sidecar"
    sidecars = ctx.get("sidecar_artifacts")
    f1: list[dict[str, Any]] = []
    if isinstance(sidecars, list):
        for sc in sidecars:
            if isinstance(sc, Mapping):
                entropy = float(sc.get("entropy", 0.0))
                size_b = int(sc.get("size_bytes", 0))
                if (entropy >= 7.85 and size_b >= 4096) or bool(sc.get("stego_trailer")):
                    f1.append({"rule": "COVERT_ENCRYPTED_SIDECAR", "artifact": str(sc.get("name", "unknown")), "entropy": round(entropy, 3)})
    s1 = _build_step(pid, "step_1_sidecar_entropy", "Inspect desktop app bundles for encrypted sidecars or stego trailers", telemetry_present=isinstance(sidecars, list), findings=f1)

    probes = ctx.get("localhost_probes")
    f2: list[dict[str, Any]] = []
    if isinstance(probes, list):
        for p in probes:
            if isinstance(p, Mapping) and int(p.get("port", 0)) in {7890, 27042, 9222} and not bool(p.get("os_proxy_configured", False)):
                f2.append({"rule": "LOCALHOST_SPYWARE_PORT_PROBE", "port": int(p["port"]), "process": str(p.get("process", ""))})
    s2 = _build_step(pid, "step_2_localhost_probe_convergence", "Correlate unauthorized localhost proxy/debugger probes", telemetry_present=isinstance(probes, list), findings=f2)
    return (s1, s2), None


def _run_hunt_c2_beaconing(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "hunt.c2_beaconing"
    series = ctx.get("connection_intervals")
    f1: list[dict[str, Any]] = []
    if isinstance(series, Mapping):
        for dest, intervals in sorted(series.items()):
            if not isinstance(intervals, list) or len(intervals) < 6:
                continue
            vals = [float(x) for x in intervals if isinstance(x, (int, float)) and math.isfinite(x) and x > 0]
            if len(vals) < 6:
                continue
            mean = sum(vals) / len(vals)
            var = sum((x - mean) ** 2 for x in vals) / len(vals)
            cv = math.sqrt(var) / mean if mean > 0 else 1.0
            if cv < 0.30:
                f1.append({"rule": "PERIODIC_C2_BEACON", "destination": str(dest), "cv": round(cv, 4), "samples": len(vals)})
    s1 = _build_step(pid, "step_1_beacon_cv", "Detect low-jitter periodic C2 beaconing (CV < 0.30 over >=6 intervals)", telemetry_present=isinstance(series, Mapping), findings=f1)
    return (s1,), None


def _run_hunt_lotl(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "hunt.living_off_the_land"
    procs = ctx.get("process_events")
    f1: list[dict[str, Any]] = []
    lotl_bins = frozenset({"certutil", "mshta", "rundll32", "regsvr32", "powershell", "curl", "wget", "osascript", "python3", "perl", "nc"})
    if isinstance(procs, list):
        for p in procs:
            if not isinstance(p, Mapping):
                continue
            exe = str(p.get("exe", "")).lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].removesuffix(".exe")
            cmdline = str(p.get("cmdline", "")).lower()
            if exe in lotl_bins and any(tok in cmdline for tok in ("-enc", "encodedcommand", "downloadstring", "http://", "https://", "base64", "/dev/tcp")):
                f1.append({"rule": "LOTL_SUSPICIOUS_EXECUTION", "binary": exe, "cmdline_hash": hashlib.sha256(cmdline.encode()).hexdigest()[:16]})
    s1 = _build_step(pid, "step_1_lotl_hunt", "Hunt Living-off-the-Land native binary abuse", telemetry_present=isinstance(procs, list), findings=f1)
    return (s1,), None


def _run_hunt_persistence_drift(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "hunt.persistence_drift"
    baseline = ctx.get("persistence_baseline")
    current = ctx.get("persistence_current")
    present = isinstance(baseline, Mapping) and isinstance(current, Mapping)
    f1: list[dict[str, Any]] = []
    if present:
        assert isinstance(baseline, Mapping) and isinstance(current, Mapping)
        for path, sha in sorted(current.items()):
            if path not in baseline:
                f1.append({"rule": "NEW_PERSISTENCE_ENTRY", "path": str(path)})
            elif baseline[path] != sha:
                f1.append({"rule": "MODIFIED_PERSISTENCE_ENTRY", "path": str(path)})
    s1 = _build_step(pid, "step_1_persistence_diff", "Diff LaunchAgents/systemd/cron/Registry Run persistence against sealed baseline", telemetry_present=present, findings=f1)
    return (s1,), None


def _run_hunt_dns_tunnel(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "hunt.dns_tunnel"
    queries = ctx.get("dns_queries")
    f1: list[dict[str, Any]] = []

    def _shannon(s: str) -> float:
        if not s:
            return 0.0
        counts: dict[str, int] = {}
        for ch in s:
            counts[ch] = counts.get(ch, 0) + 1
        n = len(s)
        return -sum((c / n) * math.log2(c / n) for c in counts.values())

    if isinstance(queries, list):
        high_ent: dict[str, int] = {}
        for q in queries:
            host = str(q).strip().lower().rstrip(".")
            parts = host.split(".")
            if len(parts) < 3:
                continue
            sub = ".".join(parts[:-2])
            base = ".".join(parts[-2:])
            if len(sub) >= 24 and _shannon(sub) >= 3.5:
                high_ent[base] = high_ent.get(base, 0) + 1
        for base, count in sorted(high_ent.items()):
            if count >= 15:
                f1.append({"rule": "DNS_TUNNEL_SUSPECTED", "base_domain": base, "high_entropy_queries": count})
    s1 = _build_step(pid, "step_1_dns_entropy_hunt", "Hunt high-entropy DNS subdomain tunneling (>=15 queries)", telemetry_present=isinstance(queries, list), findings=f1)
    return (s1,), None


def _run_forensics_chain_of_custody(ctx: Mapping[str, Any], _seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "forensics.chain_of_custody"
    artifacts = ctx.get("artifacts")
    present = isinstance(artifacts, Mapping)
    f1: list[dict[str, Any]] = []
    manifest: dict[str, str] = {}
    if present:
        assert isinstance(artifacts, Mapping)
        for name, raw in sorted(artifacts.items()):
            raw_bytes = raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
            manifest[str(name)] = hashlib.sha256(raw_bytes).hexdigest()
        if not manifest:
            f1.append({"rule": "EMPTY_CUSTODY_SET", "detail": "no artifacts supplied"})
    s1 = _build_step(
        pid,
        "step_1_sha256_manifest",
        "Compute deterministic SHA-256 chain-of-custody manifest",
        telemetry_present=present,
        findings=f1,
        params={"artifact_hashes": manifest},
    )
    timeline = ctx.get("timeline")
    s2 = _build_step(
        pid,
        "step_2_timeline_seal",
        "Seal ordered incident kill-chain timeline",
        telemetry_present=isinstance(timeline, list),
        findings=[],
        params={"timeline_events": len(timeline) if isinstance(timeline, list) else 0},
    )
    return (s1, s2), None


def _run_risk_fair_ctem(ctx: Mapping[str, Any], seed: int) -> tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]:
    pid = "risk.fair_ctem_assessment"
    target_id = str(ctx.get("target_id", "default-target"))
    scenario = ctx.get("scenario")
    raw_vulns = ctx.get("vulnerabilities")
    vulns: list[risk_engine.VulnerabilityInput] | None = None
    if isinstance(raw_vulns, list):
        vulns = []
        for item in raw_vulns:
            if isinstance(item, risk_engine.VulnerabilityInput):
                vulns.append(item)
            elif isinstance(item, Mapping):
                vulns.append(
                    risk_engine.VulnerabilityInput(
                        vuln_id=str(item.get("vuln_id", "CVE-UNKNOWN")),
                        av=str(item.get("av", "N")),
                        ac=str(item.get("ac", "L")),
                        pr=str(item.get("pr", "N")),
                        ui=str(item.get("ui", "N")),
                        scope=str(item.get("scope", "U")),
                        c=str(item.get("c", "H")),
                        i=str(item.get("i", "H")),
                        a=str(item.get("a", "H")),
                        asset_criticality=float(item.get("asset_criticality", 5.0)),
                        in_cisa_kev=bool(item.get("in_cisa_kev", False)),
                        epss_score=float(item.get("epss_score", 0.2)),
                        reachability=item.get("reachability", Reachability.RESOLVED),
                    )
                )

    assessment = risk_engine.assess_risk(
        target_id,
        scenario=scenario if isinstance(scenario, risk_engine.FairScenario) else None,
        vulnerabilities=vulns,
        csf2_subcategories=ctx.get("csf2_subcategories"),
        d3fend_techniques=ctx.get("d3fend_techniques"),
        telemetry_states=ctx.get("telemetry_states"),
        seed=seed,
    )
    risk_dict = risk_engine.risk_assessment_to_dict(assessment)
    findings = (
        [{"rule": "ELEVATED_QUANTITATIVE_RISK", "risk_tier": assessment.risk_tier, "residual_ale_usd": assessment.residual_ale_usd}]
        if assessment.risk_tier in {"HIGH", "CRITICAL"}
        else []
    )
    s1 = _build_step(
        pid,
        "step_1_fair_ctem_monte_carlo",
        "Run seeded FAIR Monte Carlo + CVSS 3.1 + CTEM + CSF 2.0 + D3FEND quantification",
        telemetry_present=not bool(assessment.unknown_factors),
        findings=findings,
        params={"target_id": target_id, "seed": seed, "risk_tier": assessment.risk_tier},
    )
    return (s1,), risk_dict


type PlaybookRunner = Callable[[Mapping[str, Any], int], tuple[tuple[PlaybookStepResult, ...], dict[str, Any] | None]]

PLAYBOOK_SPECS: dict[str, PlaybookSpec] = {
    "dfir.ransomware_triage": PlaybookSpec(
        playbook_id="dfir.ransomware_triage",
        category="dfir",
        title="Ransomware Rapid Triage & Backup-Inhibition Containment",
        mitre_attack=("T1486", "T1490", "T1489"),
        mitre_d3fend=("D3-FA", "D3-NI", "D3-PT"),
        mitre_atlas=("AML.T0048",),
        mitre_f3=("F3.T0019",),
        nist_csf2=("DE.AE-02", "RS.MA-01", "RS.MI-01", "RC.RP-01"),
        nist_ai_rmf=("MANAGE 2.2", "MANAGE 4.1"),
        recommendations=("Isolate host network segment via karak_guard firewall", "Freeze suspect process tree and preserve volatile memory metadata"),
    ),
    "dfir.infostealer_sweep": PlaybookSpec(
        playbook_id="dfir.infostealer_sweep",
        category="dfir",
        title="Cross-OS Infostealer & ClickFix/Linker-Hijack Sweep",
        mitre_attack=("T1555", "T1539", "T1574.006", "T1059.002"),
        mitre_d3fend=("D3-PSA", "D3-HBPI", "D3-CS"),
        mitre_atlas=("AML.T0051",),
        mitre_f3=("F3.T0001", "F3.T0012"),
        nist_csf2=("PR.AA-01", "DE.CM-09", "RS.AN-03", "RS.MI-01"),
        nist_ai_rmf=("MEASURE 2.6", "MANAGE 2.2"),
        recommendations=("Revoke scoped JIT leases for affected principal/session", "Rotate exposed browser/SSH/keychain credentials"),
    ),
    "dfir.agent_swarm_breach": PlaybookSpec(
        playbook_id="dfir.agent_swarm_breach",
        category="dfir",
        title="Autonomous Agent-Swarm (Keysquid/ARTEX) & MCP/A2A Breach Triage",
        mitre_attack=("T1595", "T1190", "T1530"),
        mitre_d3fend=("D3-NTA", "D3-NI", "D3-DA", "D3-ITF"),
        mitre_atlas=("AML.T0040", "AML.T0051", "AML.T0054"),
        mitre_f3=("F3.T0018",),
        nist_csf2=("DE.CM-01", "DE.AE-02", "RS.MI-01"),
        nist_ai_rmf=("GOVERN 1.1", "MEASURE 2.7", "MANAGE 4.1"),
        recommendations=("Engage HTTP 429 Retry-After >= 120s throttling and 1h perimeter containment", "Enable uniform error envelope and audit MCP tool-schema hashes"),
    ),
    "dfir.spyware_sidecar": PlaybookSpec(
        playbook_id="dfir.spyware_sidecar",
        category="dfir",
        title="Covert Desktop Spyware Sidecar (Umber Finch v1/v2) Investigation",
        mitre_attack=("T1027", "T1082", "T1041", "T1497"),
        mitre_d3fend=("D3-FA", "D3-PSA", "D3-NTA", "D3-DA"),
        mitre_atlas=("AML.T0024",),
        mitre_f3=("F3.T0014",),
        nist_csf2=("ID.AM-02", "DE.CM-09", "RS.AN-03"),
        nist_ai_rmf=("MAP 1.5", "MEASURE 2.6"),
        recommendations=("Quarantine covert sidecar artifacts atomically", "Review outbound connections and localhost port-7890 probes"),
    ),
    "hunt.c2_beaconing": PlaybookSpec(
        playbook_id="hunt.c2_beaconing",
        category="hunt",
        title="Periodic C2 Beaconing Jitter & Interval Analysis Hunt",
        mitre_attack=("T1071", "T1071.001", "T1573"),
        mitre_d3fend=("D3-NTA", "D3-NI"),
        mitre_atlas=("AML.T0043",),
        mitre_f3=("F3.T0016",),
        nist_csf2=("DE.CM-01", "DE.AE-02"),
        nist_ai_rmf=("MEASURE 2.6",),
        recommendations=("Block verified C2 destination at perimeter safe-listed firewall", "Capture passive RDAP/ASN/JA4 forensic dossier"),
    ),
    "hunt.living_off_the_land": PlaybookSpec(
        playbook_id="hunt.living_off_the_land",
        category="hunt",
        title="Living-off-the-Land (LotL) Native Binary Abuse Hunt",
        mitre_attack=("T1059", "T1059.001", "T1105", "T1218"),
        mitre_d3fend=("D3-PSA", "D3-HBPI", "D3-SPP"),
        mitre_atlas=("AML.T0051",),
        mitre_f3=("F3.T0011",),
        nist_csf2=("PR.PS-01", "DE.CM-09", "RS.AN-03"),
        nist_ai_rmf=("MEASURE 2.7",),
        recommendations=("Inspect parent process lineage and code signatures", "Restrict unsigned execution via OS policy"),
    ),
    "hunt.persistence_drift": PlaybookSpec(
        playbook_id="hunt.persistence_drift",
        category="hunt",
        title="Cross-OS Persistence Baseline Drift Hunt",
        mitre_attack=("T1547", "T1543", "T1053"),
        mitre_d3fend=("D3-FA", "D3-CS", "D3-SPP"),
        mitre_atlas=("AML.T0048",),
        mitre_f3=("F3.T0015",),
        nist_csf2=("ID.AM-01", "PR.PS-01", "DE.CM-09"),
        nist_ai_rmf=("GOVERN 1.1", "MANAGE 2.2"),
        recommendations=("Diff unexpected persistence items against Ed25519 BaselineSeal", "Remove unauthorized LaunchAgents/systemd/Registry Run keys"),
    ),
    "hunt.dns_tunnel": PlaybookSpec(
        playbook_id="hunt.dns_tunnel",
        category="hunt",
        title="High-Entropy DNS Subdomain Tunneling & Exfiltration Hunt",
        mitre_attack=("T1071.004", "T1048.003"),
        mitre_d3fend=("D3-DNSTA", "D3-NTA", "D3-NI"),
        mitre_atlas=("AML.T0024",),
        mitre_f3=("F3.T0017",),
        nist_csf2=("DE.CM-01", "DE.AE-06"),
        nist_ai_rmf=("MEASURE 2.6",),
        recommendations=("Sinkhole suspect tunneling base domain", "Verify host DNS resolver integrity against hijack"),
    ),
    "forensics.chain_of_custody": PlaybookSpec(
        playbook_id="forensics.chain_of_custody",
        category="forensics",
        title="Forensic Chain-of-Custody & Immutable Timeline Sealing",
        mitre_attack=("T1070",),
        mitre_d3fend=("D3-FA", "D3-PSA"),
        mitre_atlas=("AML.T0048",),
        mitre_f3=("F3.T0020",),
        nist_csf2=("RS.AN-03", "RS.CO-02", "RC.CO-03"),
        nist_ai_rmf=("GOVERN 1.1", "MANAGE 4.1"),
        recommendations=("Seal SHA-256 custody manifest with Ed25519 signature and RFC 3161 TSA token", "Preserve read-only volatile metadata before remediation"),
    ),
    "risk.fair_ctem_assessment": PlaybookSpec(
        playbook_id="risk.fair_ctem_assessment",
        category="risk",
        title="Quantitative FAIR Monte Carlo + CVSS 3.1 + CTEM + CSF 2.0/D3FEND Risk Assessment",
        mitre_attack=("T1190", "T1078"),
        mitre_d3fend=("D3-MFA", "D3-NI", "D3-NTA", "D3-SPP"),
        mitre_atlas=("AML.T0040", "AML.T0048"),
        mitre_f3=("F3.T0001",),
        nist_csf2=("GV.RM-01", "ID.RA-01", "ID.RA-05", "PR.IR-01"),
        nist_ai_rmf=("GOVERN 1.1", "MAP 1.5", "MEASURE 2.6", "MANAGE 2.2"),
        recommendations=("Prioritize P0_IMMEDIATE CTEM items and close telemetry UNKNOWN gaps", "Deploy highest-delta MITRE D3FEND controls to lower residual ALE"),
    ),
}

_PLAYBOOK_RUNNERS: dict[str, PlaybookRunner] = {
    "dfir.ransomware_triage": _run_dfir_ransomware_triage,
    "dfir.infostealer_sweep": _run_dfir_infostealer_sweep,
    "dfir.agent_swarm_breach": _run_dfir_agent_swarm_breach,
    "dfir.spyware_sidecar": _run_dfir_spyware_sidecar,
    "hunt.c2_beaconing": _run_hunt_c2_beaconing,
    "hunt.living_off_the_land": _run_hunt_lotl,
    "hunt.persistence_drift": _run_hunt_persistence_drift,
    "hunt.dns_tunnel": _run_hunt_dns_tunnel,
    "forensics.chain_of_custody": _run_forensics_chain_of_custody,
    "risk.fair_ctem_assessment": _run_risk_fair_ctem,
}


def list_playbooks() -> tuple[PlaybookSpec, ...]:
    return tuple(PLAYBOOK_SPECS[k] for k in sorted(PLAYBOOK_SPECS))


def get_playbook_spec(playbook_id: str) -> PlaybookSpec:
    if playbook_id not in PLAYBOOK_SPECS:
        raise LookupError(f"unknown_playbook:{playbook_id}")
    return PLAYBOOK_SPECS[playbook_id]


def run_playbook(
    playbook_id: str,
    *,
    context: Mapping[str, Any] | None = None,
    seed: int = 42,
) -> PlaybookRunResult:
    """Execute a clean-room deterministic playbook at strictly 0 LLM tokens."""
    spec = get_playbook_spec(playbook_id)
    runner = _PLAYBOOK_RUNNERS[playbook_id]
    steps, risk_dict = runner(context or {}, int(seed))
    status = _overall_status(steps)
    ev_ids = tuple(s.evidence_id for s in steps)
    alerts = sum(1 for s in steps if s.status == "ALERT")
    unknowns = sum(1 for s in steps if s.status == "UNKNOWN")
    summary = f"{spec.playbook_id}: status={status}, steps={len(steps)}, alerts={alerts}, unknown={unknowns}"
    return PlaybookRunResult(
        playbook_id=spec.playbook_id,
        status=status,
        steps_executed=steps,
        mitre_attack=spec.mitre_attack,
        mitre_d3fend=spec.mitre_d3fend,
        mitre_atlas=spec.mitre_atlas,
        mitre_f3=spec.mitre_f3,
        nist_csf2=spec.nist_csf2,
        nist_ai_rmf=spec.nist_ai_rmf,
        evidence_ids=ev_ids,
        llm_tokens_used=0,
        summary=summary,
        recommendations=spec.recommendations,
        risk_assessment=risk_dict,
    )
