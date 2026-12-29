"""Quantitative Risk Engine: Seeded FAIR Monte Carlo (PERT/Triangular, n=2000),
CVSS 3.1 + CTEM integration, NIST CSF 2.0 subcategory coverage, and MITRE D3FEND
residual-risk delta with strict finite-math invariants and CheckState.UNKNOWN widening.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from karak.evidence import (
    CheckState,
    Reachability,
    compute_ctem_priority,
    compute_cvss31,
)

DEFAULT_MONTE_CARLO_ITERATIONS = 2000
MIN_MONTE_CARLO_ITERATIONS = 100
MAX_MONTE_CARLO_ITERATIONS = 50_000

CSF2_SUBCATEGORIES: dict[str, tuple[str, ...]] = {
    "GV": ("GV.OC-01", "GV.RM-01", "GV.RR-01", "GV.PO-01"),
    "ID": ("ID.AM-01", "ID.AM-02", "ID.RA-01", "ID.RA-05"),
    "PR": ("PR.AA-01", "PR.AA-03", "PR.DS-01", "PR.PS-01", "PR.IR-01"),
    "DE": ("DE.CM-01", "DE.CM-09", "DE.AE-02", "DE.AE-06"),
    "RS": ("RS.MA-01", "RS.AN-03", "RS.MI-01", "RS.CO-02"),
    "RC": ("RC.RP-01", "RC.RP-05", "RC.CO-03"),
}

# MITRE D3FEND defensive techniques -> (tactic, bounded risk-reduction weight)
D3FEND_CATALOG: dict[str, tuple[str, float]] = {
    "D3-MFA": ("Harden", 0.14),
    "D3-HBPI": ("Harden", 0.10),
    "D3-SPP": ("Harden", 0.08),
    "D3-CS": ("Harden", 0.07),
    "D3-NTA": ("Detect", 0.12),
    "D3-PSA": ("Detect", 0.11),
    "D3-FA": ("Detect", 0.09),
    "D3-DNSTA": ("Detect", 0.08),
    "D3-NI": ("Isolate", 0.15),
    "D3-ITF": ("Isolate", 0.11),
    "D3-DA": ("Deceive", 0.09),
    "D3-PT": ("Evict", 0.10),
}
D3FEND_TACTICS: tuple[str, ...] = ("Harden", "Detect", "Isolate", "Deceive", "Evict")


@dataclass(frozen=True)
class PertEstimate:
    low: float
    mode: float
    high: float

    def __post_init__(self) -> None:
        for name, val in (("low", self.low), ("mode", self.mode), ("high", self.high)):
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
                raise ValueError(f"non_finite_pert_{name}")
        if self.low < 0.0 or self.high < 0.0 or self.mode < 0.0:
            raise ValueError("negative_pert_bound")
        if not (self.low <= self.mode <= self.high):
            raise ValueError("pert_requires_low_le_mode_le_high")


@dataclass(frozen=True)
class VulnerabilityInput:
    vuln_id: str
    av: str = "N"
    ac: str = "L"
    pr: str = "N"
    ui: str = "N"
    scope: str = "U"
    c: str = "H"
    i: str = "H"
    a: str = "H"
    asset_criticality: float = 5.0
    in_cisa_kev: bool = False
    epss_score: float = 0.25
    reachability: Reachability = Reachability.RESOLVED


@dataclass(frozen=True)
class FairScenario:
    tef: PertEstimate | None = None  # Threat Event Frequency (events / year)
    vulnerability: PertEstimate | None = None  # Probability in [0.0, 1.0]
    primary_loss_usd: PertEstimate | None = None
    secondary_loss_freq: PertEstimate | None = None  # Probability in [0.0, 1.0]
    secondary_loss_usd: PertEstimate | None = None
    distribution: str = "pert"  # "pert" | "triangular"


@dataclass(frozen=True)
class RiskAssessment:
    target_id: str
    seed: int
    ale_p10: float
    ale_p50: float
    ale_p90: float
    expected_ale_usd: float
    residual_ale_usd: float
    risk_tier: str
    csf2_coverage: dict[str, float]
    d3fend_coverage: dict[str, float]
    unknown_factors: tuple[str, ...]
    iterations: int = DEFAULT_MONTE_CARLO_ITERATIONS
    cvss_max_score: float = 0.0
    ctem_priority_score: float = 0.0
    ctem_tier: str = "P3_NORMAL"
    d3fend_risk_reduction_usd: float = 0.0
    check_state: CheckState = CheckState.NOT_OBSERVED


def _require_finite(val: float, name: str) -> float:
    if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
        raise ValueError(f"non_finite_value:{name}")
    return float(val)


def _clamp(val: float, lo: float, hi: float) -> float:
    v = _require_finite(val, "clamp")
    return max(lo, min(hi, v))


def _widen_pert(est: PertEstimate, *, factor: float, upper_cap: float | None = None) -> PertEstimate:
    f = _clamp(factor, 1.0, 5.0)
    span_lo = max(est.mode - est.low, est.mode * 0.25, 1e-6)
    span_hi = max(est.high - est.mode, est.mode * 0.35, 1e-6)
    new_low = max(0.0, est.low - span_lo * (f - 1.0) * 0.5)
    new_high = est.high + span_hi * (f - 1.0)
    if upper_cap is not None:
        new_high = min(upper_cap, new_high)
        new_low = min(new_low, est.mode)
    new_mode = _clamp(est.mode, new_low, new_high)
    return PertEstimate(low=new_low, mode=new_mode, high=new_high)


def sample_distribution(
    rng: random.Random,
    est: PertEstimate,
    *,
    distribution: str = "pert",
    lambd: float = 4.0,
) -> float:
    """Sample a single finite value from a PERT-Beta or triangular distribution."""
    if est.high <= est.low:
        return est.low
    if distribution == "triangular":
        val = rng.triangular(est.low, est.high, est.mode)
    elif distribution == "pert":
        span = est.high - est.low
        alpha = 1.0 + lambd * (est.mode - est.low) / span
        beta = 1.0 + lambd * (est.high - est.mode) / span
        alpha = max(1.0, alpha)
        beta = max(1.0, beta)
        val = est.low + span * rng.betavariate(alpha, beta)
    else:
        raise ValueError(f"unsupported_distribution:{distribution}")
    return _clamp(val, est.low, est.high)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def compute_csf2_coverage(active_subcategories: Sequence[str] | None) -> tuple[dict[str, float], bool]:
    """Compute NIST CSF 2.0 per-function & overall coverage ratios in [0.0, 1.0]."""
    if active_subcategories is None:
        return {fn: 0.0 for fn in (*CSF2_SUBCATEGORIES, "overall")}, True
    active = {s.strip().upper() for s in active_subcategories if isinstance(s, str) and s.strip()}
    cov: dict[str, float] = {}
    total_cats = 0
    total_hit = 0
    for fn, subs in CSF2_SUBCATEGORIES.items():
        hit = sum(1 for sub in subs if sub in active)
        cov[fn] = round(hit / len(subs), 4)
        total_cats += len(subs)
        total_hit += hit
    cov["overall"] = round(total_hit / max(1, total_cats), 4)
    return cov, False


def compute_d3fend_coverage(
    active_techniques: Sequence[str] | None,
) -> tuple[dict[str, float], float, bool]:
    """Compute MITRE D3FEND per-tactic coverage and bounded multiplicative risk reduction factor."""
    if active_techniques is None:
        return {t: 0.0 for t in (*D3FEND_TACTICS, "overall")}, 0.0, True
    active = {t.strip().upper() for t in active_techniques if isinstance(t, str) and t.strip()}
    tactic_totals: dict[str, int] = {t: 0 for t in D3FEND_TACTICS}
    tactic_hits: dict[str, int] = {t: 0 for t in D3FEND_TACTICS}
    surviving_risk = 1.0

    for tech_id, (tactic, weight) in sorted(D3FEND_CATALOG.items()):
        tactic_totals[tactic] += 1
        if tech_id in active:
            tactic_hits[tactic] += 1
            surviving_risk *= max(0.0, 1.0 - weight)

    cov: dict[str, float] = {}
    for tactic in D3FEND_TACTICS:
        cov[tactic] = round(tactic_hits[tactic] / max(1, tactic_totals[tactic]), 4)
    total_hits = sum(tactic_hits.values())
    cov["overall"] = round(total_hits / len(D3FEND_CATALOG), 4)
    # Cap total D3FEND reduction at 85% to reflect realistic residual risk (never 0% risk).
    reduction = _clamp(1.0 - surviving_risk, 0.0, 0.85)
    return cov, reduction, False


def _classify_risk_tier(residual_ale_usd: float, ctem_score: float) -> str:
    if residual_ale_usd >= 250_000.0 or ctem_score >= 70.0:
        return "CRITICAL"
    if residual_ale_usd >= 75_000.0 or ctem_score >= 45.0:
        return "HIGH"
    if residual_ale_usd >= 15_000.0 or ctem_score >= 20.0:
        return "MODERATE"
    return "LOW"


def assess_risk(
    target_id: str,
    *,
    scenario: FairScenario | None = None,
    vulnerabilities: Sequence[VulnerabilityInput] | None = None,
    csf2_subcategories: Sequence[str] | None = None,
    d3fend_techniques: Sequence[str] | None = None,
    telemetry_states: Mapping[str, CheckState] | None = None,
    seed: int = 42,
    iterations: int = DEFAULT_MONTE_CARLO_ITERATIONS,
) -> RiskAssessment:
    """Run seeded deterministic FAIR Monte Carlo + CVSS 3.1 + CTEM + CSF 2.0 + D3FEND assessment."""
    clean_target = target_id.strip()
    if not clean_target:
        raise ValueError("target_id_required")
    if type(iterations) is not int or not (MIN_MONTE_CARLO_ITERATIONS <= iterations <= MAX_MONTE_CARLO_ITERATIONS):
        raise ValueError(f"invalid_iterations:{iterations}")

    scen = scenario or FairScenario()
    if scen.distribution not in {"pert", "triangular"}:
        raise ValueError(f"unsupported_distribution:{scen.distribution}")

    unknown_factors: list[str] = []

    # Check incoming sensor/telemetry CheckState.UNKNOWN entries.
    if telemetry_states:
        for sensor_name, state in sorted(telemetry_states.items()):
            if state == CheckState.UNKNOWN:
                unknown_factors.append(f"TELEMETRY_UNKNOWN:{sensor_name}")
            elif state == CheckState.NOT_ASSESSED:
                unknown_factors.append(f"TELEMETRY_NOT_ASSESSED:{sensor_name}")

    # Default FAIR priors if telemetry is missing -> record UNKNOWN factors & widen intervals!
    tef_est = scen.tef
    if tef_est is None:
        tef_est = PertEstimate(low=0.5, mode=2.0, high=8.0)
        unknown_factors.append("MISSING_TEF_TELEMETRY:UNKNOWN")

    vuln_est = scen.vulnerability
    if vuln_est is None:
        vuln_est = PertEstimate(low=0.10, mode=0.35, high=0.75)
        unknown_factors.append("MISSING_VULN_TELEMETRY:UNKNOWN")
    else:
        if vuln_est.high > 1.0:
            raise ValueError("vulnerability_probability_exceeds_1")

    plm_est = scen.primary_loss_usd
    if plm_est is None:
        plm_est = PertEstimate(low=10_000.0, mode=50_000.0, high=250_000.0)
        unknown_factors.append("MISSING_PRIMARY_LOSS_TELEMETRY:UNKNOWN")

    slef_est = scen.secondary_loss_freq
    if slef_est is None:
        slef_est = PertEstimate(low=0.05, mode=0.20, high=0.60)
        unknown_factors.append("MISSING_SECONDARY_FREQ_TELEMETRY:UNKNOWN")
    else:
        if slef_est.high > 1.0:
            raise ValueError("secondary_loss_freq_exceeds_1")

    slm_est = scen.secondary_loss_usd
    if slm_est is None:
        slm_est = PertEstimate(low=5_000.0, mode=35_000.0, high=180_000.0)
        unknown_factors.append("MISSING_SECONDARY_LOSS_TELEMETRY:UNKNOWN")

    # CVSS 3.1 + CTEM evaluation
    cvss_max = 0.0
    ctem_max = 0.0
    ctem_tier = "P3_NORMAL"
    if vulnerabilities is None:
        unknown_factors.append("MISSING_VULN_SCAN_TELEMETRY:UNKNOWN")
    else:
        for v in vulnerabilities:
            cvss_score, _ = compute_cvss31(
                av=v.av,
                ac=v.ac,
                pr=v.pr,
                ui=v.ui,
                scope=v.scope,
                c=v.c,
                i=v.i,
                a=v.a,
            )
            ctem_score, tier = compute_ctem_priority(
                v.asset_criticality,
                in_cisa_kev=v.in_cisa_kev,
                epss_score=v.epss_score,
                reachability=v.reachability,
            )
            if cvss_score > cvss_max:
                cvss_max = cvss_score
            if ctem_score > ctem_max:
                ctem_max = ctem_score
                ctem_tier = tier

    # NIST CSF 2.0 & MITRE D3FEND coverage
    csf2_cov, csf2_missing = compute_csf2_coverage(csf2_subcategories)
    if csf2_missing:
        unknown_factors.append("MISSING_CSF2_TELEMETRY:UNKNOWN")

    d3fend_cov, d3fend_reduction, d3fend_missing = compute_d3fend_coverage(d3fend_techniques)
    if d3fend_missing:
        unknown_factors.append("MISSING_D3FEND_TELEMETRY:UNKNOWN")

    # Widen uncertainty bands proportionally when telemetry is missing / UNKNOWN.
    if unknown_factors:
        widen_factor = min(2.6, 1.0 + 0.18 * len(unknown_factors))
        tef_est = _widen_pert(tef_est, factor=widen_factor)
        vuln_est = _widen_pert(vuln_est, factor=widen_factor, upper_cap=1.0)
        plm_est = _widen_pert(plm_est, factor=widen_factor)
        slm_est = _widen_pert(slm_est, factor=widen_factor)

    # CVSS/CTEM severity pressure scales inherent vulnerability smoothly within [1.0, 1.5].
    vuln_pressure = 1.0 + 0.30 * (cvss_max / 10.0) + 0.20 * (ctem_max / 100.0)

    # CSF 2.0 overall maturity provides up to an additional 20% secondary reduction alongside D3FEND.
    csf2_reduction = _clamp(csf2_cov["overall"] * 0.20, 0.0, 0.20)
    combined_reduction = _clamp(1.0 - (1.0 - d3fend_reduction) * (1.0 - csf2_reduction), 0.0, 0.90)

    rng = random.Random(int(seed))
    inherent_samples: list[float] = []
    residual_samples: list[float] = []

    for _ in range(iterations):
        tef = sample_distribution(rng, tef_est, distribution=scen.distribution)
        vuln = _clamp(sample_distribution(rng, vuln_est, distribution=scen.distribution) * vuln_pressure, 0.0, 1.0)
        plm = sample_distribution(rng, plm_est, distribution=scen.distribution)
        slef = _clamp(sample_distribution(rng, slef_est, distribution=scen.distribution), 0.0, 1.0)
        slm = sample_distribution(rng, slm_est, distribution=scen.distribution)

        inherent = _require_finite(tef * vuln * (plm + slef * slm), "inherent_ale")
        residual = _require_finite(inherent * (1.0 - combined_reduction), "residual_ale")
        inherent_samples.append(inherent)
        residual_samples.append(residual)

    inherent_samples.sort()
    residual_samples.sort()

    ale_p10 = round(_percentile(inherent_samples, 10.0), 2)
    ale_p50 = round(_percentile(inherent_samples, 50.0), 2)
    ale_p90 = round(_percentile(inherent_samples, 90.0), 2)
    expected_ale = round(sum(inherent_samples) / len(inherent_samples), 2)
    residual_ale = round(sum(residual_samples) / len(residual_samples), 2)
    residual_ale = min(residual_ale, expected_ale)
    d3fend_delta = round(max(0.0, expected_ale - residual_ale), 2)

    # Strict finite-math post-condition invariant.
    for metric_name, metric_val in (
        ("ale_p10", ale_p10),
        ("ale_p50", ale_p50),
        ("ale_p90", ale_p90),
        ("expected_ale_usd", expected_ale),
        ("residual_ale_usd", residual_ale),
    ):
        _require_finite(metric_val, metric_name)
        if metric_val < 0.0:
            raise ValueError(f"negative_risk_metric:{metric_name}")

    risk_tier = _classify_risk_tier(residual_ale, ctem_max)
    dedup_unknowns = tuple(dict.fromkeys(unknown_factors))
    if dedup_unknowns:
        check_state = CheckState.UNKNOWN
    elif risk_tier in {"HIGH", "CRITICAL"}:
        check_state = CheckState.EXPOSED
    else:
        check_state = CheckState.NOT_OBSERVED

    return RiskAssessment(
        target_id=clean_target,
        seed=int(seed),
        ale_p10=ale_p10,
        ale_p50=ale_p50,
        ale_p90=ale_p90,
        expected_ale_usd=expected_ale,
        residual_ale_usd=residual_ale,
        risk_tier=risk_tier,
        csf2_coverage=csf2_cov,
        d3fend_coverage=d3fend_cov,
        unknown_factors=dedup_unknowns,
        iterations=iterations,
        cvss_max_score=round(cvss_max, 2),
        ctem_priority_score=round(ctem_max, 2),
        ctem_tier=ctem_tier,
        d3fend_risk_reduction_usd=d3fend_delta,
        check_state=check_state,
    )


def risk_assessment_to_dict(assessment: RiskAssessment) -> dict[str, Any]:
    return {
        "target_id": assessment.target_id,
        "seed": assessment.seed,
        "ale_p10": assessment.ale_p10,
        "ale_p50": assessment.ale_p50,
        "ale_p90": assessment.ale_p90,
        "expected_ale_usd": assessment.expected_ale_usd,
        "residual_ale_usd": assessment.residual_ale_usd,
        "risk_tier": assessment.risk_tier,
        "csf2_coverage": dict(assessment.csf2_coverage),
        "d3fend_coverage": dict(assessment.d3fend_coverage),
        "unknown_factors": list(assessment.unknown_factors),
        "iterations": assessment.iterations,
        "cvss_max_score": assessment.cvss_max_score,
        "ctem_priority_score": assessment.ctem_priority_score,
        "ctem_tier": assessment.ctem_tier,
        "d3fend_risk_reduction_usd": assessment.d3fend_risk_reduction_usd,
        "check_state": assessment.check_state.value,
    }
