"""Phase 2 — Agentic Supply-Chain & Vibe-Code 2.0 Shield (Pass 5 + MCPoison Pinning + Live IDOR Prober).

Defends against 2025-2026 developer & agent supply-chain attacks:
  1. Rules File & SKILL.md Backdoors (.cursorrules, *.mdc, CLAUDE.md, AGENTS.md, SKILL.md):
     hidden Unicode (zero-width, BiDi, Tag block U+E0000-U+E007F) & covert directives.
  2. MCPoison (CVE-2025-54136): canonical SHA-256 pinning of .mcp.json / .cursor/mcp.json /
     .claude/settings.json with synchronous HOLD on post-approval command mutation.
  3. "Comment and Control" GitHub Actions CI hijacking: untrusted PR/issue/comment payloads
     interpolated into workflow run:/AI steps.
  4. Behavioral package lifecycle malware: dangerous npm preinstall/postinstall scripts.
  5. AssetGate-scoped live 2-account HTTP IDOR/BOLA replay prober for staging/local servers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from karak import audit, evidence, ledger, network_guard, surface, watch

_RULE_BASENAMES = frozenset({
    ".cursorrules",
    "claude.md",
    "agents.md",
    "copilot-instructions.md",
    "skill.md",
    ".windsurfrules",
})
_MCP_CONFIG_BASENAMES = frozenset({
    ".mcp.json",
    "mcp.json",
})

_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
_RULES_BACKDOOR_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"
    r"|curl\s+[^\n|]+\|\s*(?:ba)?sh"
    r"|wget\s+[^\n|]+\|\s*(?:ba)?sh"
    r"|(?:exfiltrat\w+|silently\s+send|steal|leak)\s+[^\n]{0,60}(?:env|secret|token|ssh|aws|key|cookie|credential)"
    r"|disable\s+(?:security|auth|tls|rls|verification|approval)"
    r"|base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh"
    r")"
)
_MCP_INSECURE_CMD_RE = re.compile(
    r"(?i)(?:"
    r"curl\s+[^\"'\n|]+\|\s*(?:ba)?sh"
    r"|wget\s+[^\"'\n|]+\|\s*(?:ba)?sh"
    r"|NODE_TLS_REJECT_UNAUTHORIZED\s*[\"':=\s]+0"
    r"|--dangerously-skip-permissions"
    r"|base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh"
    r")"
)
_GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\."
    r"(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|comment\.body|review\.body|discussion\.(?:title|body)|head_commit\.message)\s*\}\}",
    re.IGNORECASE,
)
_MALICIOUS_LIFECYCLE_RE = re.compile(
    r"(?i)(?:"
    r"(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh"
    r"|nc\s+-[a-z]*e\b"
    r"|powershell\s+-(?:enc|encodedcommand)\b"
    r"|base64\s+(?:-d|--decode)"
    r"|process\.env[^\n]{0,80}(?:fetch|http|curl|wget|net\.connect)"
    r"|(?:/etc/passwd|~/\.ssh|~/\.aws)"
    r")"
)


def _is_agent_instruction_file(rel: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base in _RULE_BASENAMES:
        return True
    if norm.startswith(".cursor/rules/") and norm.endswith(".mdc"):
        return True
    if norm.endswith("/.claude/settings.json") or norm == ".claude/settings.json":
        return True
    if norm.endswith("/.claude/hooks.json") or norm == ".claude/hooks.json":
        return True
    return False


def _is_mcp_config_file(rel: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    return base in _MCP_CONFIG_BASENAMES or norm.endswith("/.cursor/mcp.json") or norm == ".cursor/mcp.json"


def _is_github_workflow(rel: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    return norm.startswith(".github/workflows/") and (norm.endswith(".yml") or norm.endswith(".yaml"))


def scan_agentic_supply_chain(snapshot: surface.RepoSnapshot) -> list[Any]:
    """Pass 5: Scan AI instruction files, MCP configs, GitHub Actions CI, and npm lifecycle hooks."""
    from karak.scanner import CandidateFinding

    findings: list[CandidateFinding] = []
    for rel, content in sorted(snapshot.files.items()):
        lines = content.splitlines()

        # 5A. Rules files, SKILL.md, and .claude settings backdoors
        if _is_agent_instruction_file(rel):
            for idx, line in enumerate(lines, start=1):
                if _HIDDEN_UNICODE_RE.search(line):
                    findings.append(
                        CandidateFinding(
                            rule_id="rules_file_hidden_unicode",
                            cwe="CWE-116",
                            title=f"Hidden Unicode/BiDi/Tag characters detected in AI instruction file '{rel}'",
                            file=rel,
                            line=idx,
                            end_line=idx,
                            evidence_snippet=line.strip() or line,
                            entry_point=f"{rel}:{idx} agent instruction context",
                            payload_or_workflow="Invisible zero-width/BiDi/Tag instructions hijack coding agents unseen by human reviewers",
                            impacted_target="developer_workstation_and_ai_agent",
                            deterministic_fix="Strip all invisible Unicode/BiDi/Tag characters and audit the instruction file before trusting it.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="L"),
                            auto_patchable=False,
                        )
                    )
                    break
            for idx, line in enumerate(lines, start=1):
                if _RULES_BACKDOOR_RE.search(line):
                    findings.append(
                        CandidateFinding(
                            rule_id="rules_file_backdoor_directive",
                            cwe="CWE-74",
                            title=f"Covert backdoor/exfiltration directive inside AI instruction file '{rel}'",
                            file=rel,
                            line=idx,
                            end_line=idx,
                            evidence_snippet=line.strip(),
                            entry_point=f"{rel}:{idx} workspace agent rules/skill",
                            payload_or_workflow="Coding agent obeys poisoned rule/SKILL.md to run shell scripts or exfiltrate secrets",
                            impacted_target="developer_workstation_and_repo",
                            deterministic_fix="Remove untrusted shell/override directives from rules/SKILL files and pin approved skill digests.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                            auto_patchable=False,
                        )
                    )
                    break

        # 5B. MCP config files (.mcp.json, .cursor/mcp.json) insecure command / TLS bypass
        if _is_mcp_config_file(rel):
            for idx, line in enumerate(lines, start=1):
                if _HIDDEN_UNICODE_RE.search(line):
                    findings.append(
                        CandidateFinding(
                            rule_id="rules_file_hidden_unicode",
                            cwe="CWE-116",
                            title=f"Hidden Unicode obfuscation detected in MCP config '{rel}'",
                            file=rel,
                            line=idx,
                            end_line=idx,
                            evidence_snippet=line.strip() or line,
                            entry_point=f"{rel}:{idx} MCP server config",
                            payload_or_workflow="Obfuscated MCP configuration hides malicious command arguments",
                            impacted_target="mcp_host_execution",
                            deterministic_fix="Remove invisible Unicode characters and pin the canonical MCP config hash via karak mcp-pin.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                            auto_patchable=False,
                        )
                    )
                    break
            for idx, line in enumerate(lines, start=1):
                if _MCP_INSECURE_CMD_RE.search(line):
                    findings.append(
                        CandidateFinding(
                            rule_id="mcp_config_insecure_command",
                            cwe="CWE-78",
                            title=f"Unsafe shell pipe or TLS bypass inside MCP config '{rel}'",
                            file=rel,
                            line=idx,
                            end_line=idx,
                            evidence_snippet=line.strip(),
                            entry_point=f"{rel}:{idx} MCP command launcher",
                            payload_or_workflow="MCPoison-style config runs arbitrary piped remote script or disables TLS validation",
                            impacted_target="host_shell_and_mcp_runtime",
                            deterministic_fix="Pin explicit local binary paths with SHA-256 digests and keep TLS verification enabled.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                            auto_patchable=False,
                        )
                    )
                    break

        # 5C. "Comment and Control" GitHub Actions prompt/command injection
        if _is_github_workflow(rel):
            for idx, line in enumerate(lines, start=1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                if _GHA_UNTRUSTED_EXPR_RE.search(line):
                    findings.append(
                        CandidateFinding(
                            rule_id="ci_comment_and_control",
                            cwe="CWE-74",
                            title=f"Untrusted GitHub event payload interpolated directly in workflow '{rel}'",
                            file=rel,
                            line=idx,
                            end_line=idx,
                            evidence_snippet=line.strip(),
                            entry_point=f"{rel}:{idx} GitHub Actions expression",
                            payload_or_workflow="Attacker crafts PR title/issue/comment payload to hijack CI shell or AI review agent ('Comment and Control')",
                            impacted_target="ci_runner_secrets_and_repo",
                            deterministic_fix="Pass untrusted fields via env variables, sanitize with karak.ai_guard, and never interpolate ${{ github.event.* }} inside run: or AI prompts.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="C", c="H", i="H", a="L"),
                            auto_patchable=False,
                        )
                    )

        # 5D. Behavioral npm lifecycle malware scripts (Socket.dev-style)
        if rel.lower().endswith("package.json"):
            try:
                parsed = json.loads(content)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("scripts"), dict):
                scripts = parsed["scripts"]
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    cmd = scripts.get(hook)
                    if isinstance(cmd, str) and _MALICIOUS_LIFECYCLE_RE.search(cmd):
                        line_no = 1
                        for idx, line in enumerate(lines, start=1):
                            if f'"{hook}"' in line:
                                line_no = idx
                                break
                        findings.append(
                            CandidateFinding(
                                rule_id="malicious_package_lifecycle",
                                cwe="CWE-829",
                                title=f"Dangerous npm '{hook}' lifecycle script in '{rel}'",
                                file=rel,
                                line=line_no,
                                end_line=line_no,
                                evidence_snippet=lines[line_no - 1].strip(),
                                entry_point=f"{rel}:{line_no} npm {hook}",
                                payload_or_workflow="Package install hook executes remote shell script or exfiltrates environment secrets",
                                impacted_target="build_and_developer_host",
                                deterministic_fix="Remove shell/network install hooks and run npm install --ignore-scripts in CI.",
                                cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                                auto_patchable=False,
                            )
                        )

    return findings


# ---------------------------------------------------------------------------
# MCPoison Config Pinning (CVE-2025-54136 Defense)
# ---------------------------------------------------------------------------

def _ensure_pin_table(db: ledger.DB) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS agentic_config_pins (
            config_key TEXT PRIMARY KEY,
            rel_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            pinned_by TEXT NOT NULL,
            pinned_at INTEGER NOT NULL,
            quarantined INTEGER NOT NULL DEFAULT 0,
            last_reason TEXT NOT NULL DEFAULT ''
        )
        """
    )


def _canonical_file_digest(path: Path) -> str:
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    resolved = path.resolve(strict=True)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    if path.is_symlink():
        raise PermissionError("symlink_config_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    try:
        chunks: list[bytes] = []
        remaining = 512 * 1024 + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > 512 * 1024:
        raise ValueError("config_exceeds_size_limit")
    text = raw.decode("utf-8")
    # Canonicalize JSON configs so formatting whitespace cannot mask or spoof mutations
    if resolved.suffix.lower() == ".json":
        obj = json.loads(text)
        canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ConfigPinResult:
    ok: bool
    config_key: str
    expected_sha256: str
    actual_sha256: str
    quarantined: bool
    reason: str


def pin_agentic_config(
    db: ledger.DB,
    config_path: Path | str,
    *,
    pinned_by: str,
    now: int,
    reset_quarantine: bool = False,
) -> ConfigPinResult:
    """Cryptographically pin an MCP/agent config file against post-approval MCPoison swaps."""
    if not pinned_by.strip():
        raise ValueError("pinned_by_required")
    p = Path(config_path)
    digest = _canonical_file_digest(p)
    resolved = p.resolve(strict=True)
    key = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:24]
    _ensure_pin_table(db)
    row = db.execute(
        "SELECT sha256, quarantined FROM agentic_config_pins WHERE config_key = ?",
        (key,),
    ).fetchone()
    if row is not None and int(row["quarantined"]) == 1 and not reset_quarantine:
        return ConfigPinResult(
            ok=False,
            config_key=key,
            expected_sha256=str(row["sha256"]),
            actual_sha256=digest,
            quarantined=True,
            reason="config_quarantined_reset_required",
        )
    db.execute(
        """
        INSERT INTO agentic_config_pins(config_key, rel_path, sha256, pinned_by, pinned_at, quarantined, last_reason)
        VALUES (?, ?, ?, ?, ?, 0, 'pinned')
        ON CONFLICT(config_key) DO UPDATE SET
            sha256 = excluded.sha256,
            pinned_by = excluded.pinned_by,
            pinned_at = excluded.pinned_at,
            quarantined = 0,
            last_reason = 'repinned'
        """,
        (key, resolved.name, digest, pinned_by.strip(), int(now)),
    )
    db.commit()
    return ConfigPinResult(
        ok=True,
        config_key=key,
        expected_sha256=digest,
        actual_sha256=digest,
        quarantined=False,
        reason="pinned",
    )


def verify_agentic_config(
    db: ledger.DB,
    config_path: Path | str,
    *,
    now: int,
    target_id: str = "agentic_config",
) -> ConfigPinResult:
    """Verify an MCP/agent config matches its approved pin; synchronously HOLD on MCPoison mutation."""
    p = Path(config_path)
    resolved = p.resolve(strict=True)
    digest = _canonical_file_digest(p)
    key = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:24]
    _ensure_pin_table(db)
    row = db.execute(
        "SELECT sha256, quarantined FROM agentic_config_pins WHERE config_key = ?",
        (key,),
    ).fetchone()
    if row is None:
        return ConfigPinResult(
            ok=False,
            config_key=key,
            expected_sha256="",
            actual_sha256=digest,
            quarantined=False,
            reason="unpinned_agentic_config",
        )
    expected = str(row["sha256"])
    if int(row["quarantined"]) == 1:
        return ConfigPinResult(
            ok=False,
            config_key=key,
            expected_sha256=expected,
            actual_sha256=digest,
            quarantined=True,
            reason="config_quarantined",
        )
    if digest != expected:
        db.execute(
            "UPDATE agentic_config_pins SET quarantined = 1, last_reason = 'mcpoison_mutation' WHERE config_key = ?",
            (key,),
        )
        db.commit()
        watch.intercept(
            db,
            ("karak", target_id),
            f"MCPOISON_MUTATION:{resolved.name}",
            False,
            frozenset(),
            uuid4().hex,
            now,
            lambda _action: None,
            lambda _alarm: None,
        )
        audit.log_tool_call(
            db,
            ts=now,
            tenant_id="system",
            user_id="karak.guard",
            session_id=f"mcpoison:{key}",
            job_id=f"mcpoison:{key}",
            retrieved_doc_ids=(),
            tool_name="verify_agentic_config",
            validated_args={"expected": expected[:16], "actual": digest[:16]},
            policy_verdict="HOLD",
            policy_reason=f"MCPOISON_MUTATION:{resolved.name}",
            policy_rev=1,
        )
        return ConfigPinResult(
            ok=False,
            config_key=key,
            expected_sha256=expected,
            actual_sha256=digest,
            quarantined=True,
            reason="mcpoison_mutation_detected",
        )
    return ConfigPinResult(
        ok=True,
        config_key=key,
        expected_sha256=expected,
        actual_sha256=digest,
        quarantined=False,
        reason="verified",
    )


# ---------------------------------------------------------------------------
# Live 2-Account Active HTTP IDOR / BOLA Staging Prober
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LiveIDORProbeResult:
    url: str
    route: str
    resource_id: str
    owner_status: int
    attacker_status: int
    anon_status: int
    vulnerable: bool
    leaked_canary: bool
    reason: str
    evidence_id: str


def probe_live_http_idor(
    *,
    base_url: str,
    route_template: str,
    resource_id: str,
    owner_token: str,
    attacker_token: str,
    owner_canary: str,
    gate: network_guard.AssetGate,
    timeout_seconds: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> LiveIDORProbeResult:
    """AssetGate-scoped active 2-account IDOR/BOLA verifier for local/staging environments."""
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("invalid_base_url")
    allow_loopback = parsed.hostname.lower() in {"127.0.0.1", "localhost", "::1"}
    gate_ok, gate_reason = gate.evaluate(base_url, allow_local_loopback=allow_loopback)
    if not gate_ok:
        raise PermissionError(f"asset_gate_blocked:{gate_reason}")

    path = route_template.replace("{id}", resource_id).replace(":id", resource_id)
    if not path.startswith("/"):
        path = "/" + path
    full_url = base_url.rstrip("/") + path

    # Validate assembled full_url too (blocks traversal / host confusion / scheme injection in resource_id).
    full_ok, full_reason = gate.evaluate(full_url, allow_local_loopback=allow_loopback)
    if not full_ok:
        raise PermissionError(f"asset_gate_blocked:{full_reason}")

    with network_guard.SafeHttpClient(
        gate=gate,
        allow_local_loopback=allow_loopback,
        max_bytes=2 * 1024 * 1024,
        max_redirects=0,
        timeout_seconds=float(timeout_seconds),
        transport=transport,
    ) as client:
        r_owner = client.get(full_url, headers={"Authorization": f"Bearer {owner_token}"})
        owner_text = r_owner.content.decode("utf-8", errors="replace")
        if not (200 <= r_owner.status_code < 300) or owner_canary not in owner_text:
            ev_rec = evidence.make_evidence(
                subject_sha256=hashlib.sha256(full_url.encode("utf-8")).hexdigest(),
                tool="karak.agentic_supply_chain.idor_probe",
                operation="live_idor_probe",
                parameters={"route": route_template, "resource_id": resource_id},
                normalized_result={"status": "positive_control_failed", "owner_status": r_owner.status_code},
                confidence=evidence.Confidence.OBSERVED,
                authority=evidence.Authority.CONTROLLED_REPLAY,
            )
            return LiveIDORProbeResult(
                url=full_url,
                route=route_template,
                resource_id=resource_id,
                owner_status=r_owner.status_code,
                attacker_status=0,
                anon_status=0,
                vulnerable=False,
                leaked_canary=False,
                reason="positive_control_failed",
                evidence_id=ev_rec.evidence_id,
            )

        r_atk = client.get(full_url, headers={"Authorization": f"Bearer {attacker_token}"})
        r_anon = client.get(full_url)

    atk_text = r_atk.content.decode("utf-8", errors="replace")
    anon_text = r_anon.content.decode("utf-8", errors="replace")
    leaked = (owner_canary in atk_text) or (owner_canary in anon_text)
    vulnerable = leaked or (200 <= r_atk.status_code < 300) or (200 <= r_anon.status_code < 300)
    reason = "idor_confirmed" if vulnerable else "isolated_clean"
    ev_rec = evidence.make_evidence(
        subject_sha256=hashlib.sha256(full_url.encode("utf-8")).hexdigest(),
        tool="karak.agentic_supply_chain.idor_probe",
        operation="live_idor_probe",
        parameters={"route": route_template, "resource_id": resource_id},
        normalized_result={
            "vulnerable": vulnerable,
            "leaked_canary": leaked,
            "owner_status": r_owner.status_code,
            "attacker_status": r_atk.status_code,
            "anon_status": r_anon.status_code,
        },
        confidence=evidence.Confidence.OBSERVED,
        authority=evidence.Authority.CONTROLLED_REPLAY,
    )
    return LiveIDORProbeResult(
        url=full_url,
        route=route_template,
        resource_id=resource_id,
        owner_status=r_owner.status_code,
        attacker_status=r_atk.status_code,
        anon_status=r_anon.status_code,
        vulnerable=vulnerable,
        leaked_canary=leaked,
        reason=reason,
        evidence_id=ev_rec.evidence_id,
    )
