"""Karak Source-Available License Enforcement & Optional Ed25519 Support Entitlements.

Karak is licensed under the Karak Source-Available License (MIT-Derived with
Entity Exclusion — see repository root ``LICENSE``). Everyone worldwide receives
permissive MIT-style rights EXCEPT explicitly excluded entities (Anthropic and
OpenAI, including their parents, subsidiaries, affiliates, and contractors
acting on their behalf).

This module enforces that entity exclusion for support entitlement verification
and provides offline Ed25519 verification for optional commercial SLA / fleet
support entitlement tokens (``SupportEntitlementPayload``) without phone-home
telemetry.
"""

from __future__ import annotations

import base64
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

OSS_LICENSE = "Karak-Source-Available-1.0"
EXCLUDED_ENTITIES = frozenset({"anthropic", "openai"})
EXCLUDED_ENTITY_RE = re.compile(r"\b(?:anthropic|openai)\b", re.IGNORECASE)
SUPPORT_TOKEN_PREFIX = "KARAK-SUP1"
LICENSE_PREFIX = "KARAK1"
VALID_SUPPORT_TIERS = frozenset({"community", "pro", "enterprise", "sla"})
VALID_TIERS = VALID_SUPPORT_TIERS

COMMUNITY_FEATURES = frozenset({
    "local_guard",
    "scanner",
    "autopatch",
    "local_aof",
    "local_gateway",
    "local_console",
})
ENTERPRISE_FEATURES = frozenset({
    "fleet_control_plane",
    "sso_rbac",
    "ebpf_fleet",
    "siem_export",
    "compliance_packs",
    "github_pr_bot",
    "chatops_approvals",
})
# All software features execute freely for every non-excluded user under LICENSE.
OSS_FEATURES = COMMUNITY_FEATURES | ENTERPRISE_FEATURES


def is_entity_excluded(org_name: str) -> bool:
    """Return True when ``org_name`` matches an entity excluded under LICENSE (Anthropic or OpenAI)."""
    norm = unicodedata.normalize("NFKC", str(org_name or "")).strip()
    if not norm:
        return False
    collapsed = re.sub(r"[^a-z0-9]+", " ", norm.lower()).strip()
    if EXCLUDED_ENTITY_RE.search(collapsed):
        return True
    compact = collapsed.replace(" ", "")
    return any(ent in compact for ent in EXCLUDED_ENTITIES)

SUPPORT_ENTITLEMENTS = frozenset({
    "sla_24x7",
    "dedicated_tam",
    "fleet_support",
    "compliance_attestation",
    "priority_cve_response",
})


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def all_oss_features_enabled() -> frozenset[str]:
    """Return all software features permitted to non-excluded users under LICENSE."""
    return OSS_FEATURES


@dataclass(frozen=True)
class SupportEntitlementPayload:
    """Offline Ed25519-signed commercial SLA / fleet support entitlement token."""

    entitlement_id: str
    org_name: str
    support_tier: str  # community | pro | enterprise | sla
    max_hosts: int
    entitlements: tuple[str, ...]
    issued_at: int
    expires_at: int
    issuer: str = "Enternovate Pty (Ltd)"


@dataclass(frozen=True)
class SupportEntitlementResult:
    """Verification result for an optional support entitlement token (OSS stays MIT)."""

    valid: bool
    support_tier: str
    org_name: str
    max_hosts: int
    entitlements: frozenset[str]
    oss_license: str
    oss_features: frozenset[str]
    reason: str


@dataclass(frozen=True)
class LicensePayload:
    """Legacy-compatible payload wrapper mapped onto MIT + optional support entitlements."""

    license_id: str
    org_name: str
    tier: str
    max_hosts: int
    features: tuple[str, ...]
    issued_at: int
    expires_at: int
    issuer: str = "Enternovate Pty (Ltd)"


@dataclass(frozen=True)
class LicenseCheckResult:
    """Legacy-compatible verification result (OSS features always unconditionally enabled)."""

    valid: bool
    tier: str
    org_name: str
    max_hosts: int
    features: frozenset[str]
    reason: str
    oss_license: str = OSS_LICENSE


def sign_support_entitlement(
    payload: SupportEntitlementPayload,
    private_key: Ed25519PrivateKey,
) -> str:
    """Sign an optional commercial SLA/fleet support entitlement token with Ed25519."""
    if not isinstance(payload, SupportEntitlementPayload):
        raise ValueError("invalid_support_payload")
    if not payload.entitlement_id.strip() or not payload.org_name.strip():
        raise ValueError("missing_entitlement_identity")
    if is_entity_excluded(payload.org_name):
        raise ValueError("excluded_entity_prohibited")
    if payload.support_tier not in VALID_SUPPORT_TIERS:
        raise ValueError(f"invalid_support_tier:{payload.support_tier}")
    if type(payload.max_hosts) is not int or payload.max_hosts < 1:
        raise ValueError("invalid_max_hosts")
    if (
        type(payload.issued_at) is not int
        or type(payload.expires_at) is not int
        or payload.expires_at <= payload.issued_at
    ):
        raise ValueError("invalid_entitlement_window")

    body: dict[str, Any] = {
        "entitlement_id": payload.entitlement_id.strip(),
        "org_name": payload.org_name.strip(),
        "support_tier": payload.support_tier,
        "max_hosts": int(payload.max_hosts),
        "entitlements": sorted(set(str(e) for e in payload.entitlements)),
        "issued_at": int(payload.issued_at),
        "expires_at": int(payload.expires_at),
        "issuer": payload.issuer,
        "oss_license": OSS_LICENSE,
    }
    raw_body = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    body_b64 = _b64u_enc(raw_body)
    signing_input = f"{SUPPORT_TOKEN_PREFIX}.{body_b64}".encode("ascii")
    sig_b64 = _b64u_enc(private_key.sign(signing_input))
    return f"{SUPPORT_TOKEN_PREFIX}.{body_b64}.{sig_b64}"


def verify_support_entitlement(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    now: int,
    required_entitlement: str | None = None,
    requested_hosts: int = 1,
) -> SupportEntitlementResult:
    """Verify an optional Ed25519 support entitlement token offline (fail-closed on token,
    while always preserving unconditional MIT OSS execution).
    """
    if type(now) is not int or now < 0:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_clock"
        )
    if type(requested_hosts) is not int or requested_hosts < 1:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_requested_hosts"
        )

    parts = (token or "").strip().split(".")
    if len(parts) != 3 or parts[0] not in {SUPPORT_TOKEN_PREFIX, LICENSE_PREFIX}:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "malformed_support_token"
        )
    try:
        raw_body = _b64u_dec(parts[1])
        sig = _b64u_dec(parts[2])
        data = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_support_encoding"
        )
    if not isinstance(data, dict):
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_support_payload"
        )

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        public_key.verify(sig, signing_input)
    except InvalidSignature:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_ed25519_signature"
        )

    org = str(data.get("org_name", "")).strip()
    tier = str(data.get("support_tier", data.get("tier", ""))).strip()
    if not org:
        return SupportEntitlementResult(
            False, "community", "", 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "missing_org_name"
        )
    if is_entity_excluded(org):
        return SupportEntitlementResult(
            False, "excluded", org, 0, frozenset(), OSS_LICENSE, frozenset(), "excluded_entity_prohibited"
        )
    if tier not in VALID_SUPPORT_TIERS:
        return SupportEntitlementResult(
            False, "community", org, 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_support_tier"
        )

    try:
        issued_at = int(data["issued_at"])
        expires_at = int(data["expires_at"])
        max_hosts = int(data["max_hosts"])
    except (KeyError, TypeError, ValueError):
        return SupportEntitlementResult(
            False, "community", org, 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "missing_support_fields"
        )
    if max_hosts < 1 or expires_at <= issued_at:
        return SupportEntitlementResult(
            False, "community", org, 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_support_bounds"
        )

    if now < issued_at or now >= expires_at:
        return SupportEntitlementResult(
            False, "community", org, max_hosts, frozenset(), OSS_LICENSE, OSS_FEATURES, "support_entitlement_expired"
        )
    if requested_hosts > max_hosts:
        return SupportEntitlementResult(
            False, tier, org, max_hosts, frozenset(), OSS_LICENSE, OSS_FEATURES, "support_host_quota_exceeded"
        )

    raw_ents = data.get("entitlements", data.get("features", ()))
    if not isinstance(raw_ents, list):
        return SupportEntitlementResult(
            False, "community", org, 0, frozenset(), OSS_LICENSE, OSS_FEATURES, "invalid_entitlements_field"
        )
    ents = frozenset(str(e) for e in raw_ents)
    if required_entitlement is not None and required_entitlement not in ents:
        return SupportEntitlementResult(
            False,
            tier,
            org,
            max_hosts,
            ents,
            OSS_LICENSE,
            OSS_FEATURES,
            f"entitlement_not_included:{required_entitlement}",
        )

    return SupportEntitlementResult(True, tier, org, max_hosts, ents, OSS_LICENSE, OSS_FEATURES, "valid")


def sign_license_key(
    payload: LicensePayload,
    private_key: Ed25519PrivateKey,
) -> str:
    """Sign an optional support entitlement token from a legacy LicensePayload (MIT-reconciled)."""
    ent_payload = SupportEntitlementPayload(
        entitlement_id=payload.license_id,
        org_name=payload.org_name,
        support_tier=payload.tier,
        max_hosts=payload.max_hosts,
        entitlements=payload.features,
        issued_at=payload.issued_at,
        expires_at=payload.expires_at,
        issuer=payload.issuer,
    )
    return sign_support_entitlement(ent_payload, private_key)


def verify_license_key(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    now: int,
    required_feature: str | None = None,
    requested_hosts: int = 1,
) -> LicenseCheckResult:
    """Verify an optional support token while preserving unconditional MIT OSS feature access."""
    res = verify_support_entitlement(
        token,
        public_key,
        now=now,
        required_entitlement=required_feature,
        requested_hosts=requested_hosts,
    )
    return LicenseCheckResult(
        valid=res.valid,
        tier=res.support_tier,
        org_name=res.org_name,
        max_hosts=res.max_hosts,
        features=res.oss_features | res.entitlements,
        reason=res.reason,
        oss_license=OSS_LICENSE,
    )
