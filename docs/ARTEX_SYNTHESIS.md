# ARTEX Clean-Room Architectural Synthesis & Karak Mapping

> **Clean-Room Compliance Notice:** This document is a conceptual architectural synthesis of ARTEX (`swh:1:dir:bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b`, AGPL-3.0). It documents architectural patterns, threat models, and defensive adaptations in original engineering prose. **Zero AGPL-3.0 source code, prompts, regexes, schemas, or UI assets are copied.** All corresponding Karak modules are original clean-room Python implementations.

---

## 1. Paradigm Inversion: Offensive Orchestration to Defensive Enforcement

ARTEX orchestrates autonomous offensive penetration-testing workflows across targets. Karak inverts those coordination, isolation, verification, and telemetry patterns into a **deterministic-first continuous defensive guard, uncensored-AI zero-trust assurance layer, and verified auto-patching platform**:

| Dimension | ARTEX (Offensive Pentest Platform) | Karak (Defensive Guard & Verified Auto-Patching) |
|---|---|---|
| **Primary Goal** | Discover and prove exploitable paths against targets | Prevent unauthorized actions, detect first drift, verify fixes, and fail closed |
| **Activation Model** | Task-triggered agent execution and graph debounce | Always-idle continuous background watch (**0 idle model calls**) -> synchronous deterministic `HOLD` -> bounded advisory assurance |
| **Graph & State** | Dual global/task exploration graph linked by anchors | Security Knowledge Graph (`Asset`, `Route`, `Finding`, `Patch`) + `UnknownLedger` + `RemediationDAG` (`karak/evidence.py`) |
| **Policy & Approval** | Rule engine with optional LLM fallback and configurable allow-on-timeout | Fail-closed Policy Gate (`karak/ai_guard.py`, `karak/mcp_guard.py`, `karak/rag_guard.py`), Lethal Trifecta breaker, single-use human approvals (`karak/site/approvals.py`), **zero model authority** |
| **Verification & Rollback** | Dedicated retest agent for reproduced/fixed checks | 3 independent deterministic verifiers (`Integrity` + `Prevention` [no-crash + positive-control + target-interaction] + `Stability`), high-impact operator gating, and SHA-256 atomic rollback (`karak/autopatch.py`) |
| **Secret Hygiene** | Plaintext traffic capture with UI-masked webhook configs | End-to-end PII/secret redaction before model context, audit logs, disk findings, or alerts (`karak/rag_guard.py`, `karak/surface.py`, `karak/network_guard.py`) |

---

## 2. Clean-Room Capability Mapping

### 2.1 Tool Interception, Governance Framing & Review Isolation
- **Conceptual Pattern:** Wrap tool invocation with pre/post hooks, distinguish platform-level policy blocks from target-side errors so autonomous agents do not attempt evasion, and isolate optional LLM review to a tightly bounded metadata envelope rather than full execution history.
- **Karak Implementation:**
  - `karak/ai_guard.py`: 4-tier tool risk gating, NFKC/base64/URL-hex/SVG deobfuscation (`normalize_and_deobfuscate()`), Lethal Trifecta breaker, and `platform_block_message()` governance framing.
  - `karak/model_assurance.py`: Strictly bounded `ReviewContext` (`build_review_context()`, capped at 4,000 characters, PII/secret-redacted) and fail-closed `AssuranceGateway` (`HOLD` / `ABSTAIN` on any timeout, error, or unexpected directive).
  - `karak/site/approvals.py`: Single-use human approvals blocking model/agent/leader/self approval.

### 2.2 Multi-Profile Model Pool, Circuit Breakers & Usage Metering
- **Conceptual Pattern:** Priority-grouped model pool with round-robin balancing across equal-rank profiles, context-window pre-filtering, escalating circuit-breaker cooldowns, pre-output-only failover, and lightweight token metering.
- **Karak Implementation (`karak/llm_pool.py`):**
  - `HealthRegistry`: Immediate hard trip on deterministic auth/qualification failures; 3-strike soft trip with `(60s, 300s, 1800s)` cooldown ladder on transient provider failures.
  - `ModelPool`: Window-size pre-filtering, round-robin priority selection, safe pre-output failover (never failing over after partial output, cancellation, or validation errors), and PII-free SQLite `llm_usage` metering connected to `ai_guard.consume_window_budget()` and `audit.detect_session_anomalies()` (`TOKEN_COST_SPIKE`, `OUTBOUND_TOOL_BURST`).
  - `SideQueryGuard`: Read-only (`tools_allowed=False`) Q&A wrapper with monotonic ordinal cursor replay and token budget ceilings.

### 2.3 Remote MCP Transport & Tool Allowlist Scoping
- **Conceptual Pattern:** Validate remote HTTP/SSE MCP endpoints, normalize headers against CRLF injection, and scope discovered tools per role/agent.
- **Karak Implementation (`karak/mcp_guard.py`, `karak/bridge.py`):**
  - `validate_remote_mcp_endpoint()`: Enforces `verify_tls=True` (rejecting insecure TLS bypasses), restricts transports to `http`/`sse`, blocks `\r`/`\n`/`\x00` header CRLF injection, and applies `ai_guard.validate_egress_url()` against SSRF/CGNAT/IMDS/DNS-rebinding.
  - `scope_server_tools()`: Enforces least-privilege tool allowlists prior to RFC 8785 SHA-256 catalog pinning and rug-pull quarantine.
  - `karak/bridge.py`: Validates argument JSON complexity via `count_json_elements()` and records every MCP call via `audit.log_tool_call()` outside SQLite `BEGIN IMMEDIATE` locks.

### 2.4 Network, Asset Gate, Channel & Archive Security
- **Conceptual Pattern:** Blocklist-before-allowlist target gating over domains/IPs/CIDRs/URLs, passive service/listener posture checks, destination-change credential protection on notification channels, and bounded archive validation.
- **Karak Implementation (`karak/network_guard.py`):**
  - `AssetGate`: Evaluates block rules before allow rules while enforcing immutable IMDS (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`), CGNAT (`100.64.0.0/10`), and reserved-TLD (`.gov`, `.mil`, `.edu`, `.int`, `.internal`, `.local`) restrictions.
  - `HostNetworkWatch`: Bounded (`<=2s`) local TCP/UDP listener collection, reconciliation against `ports.Binding` baselines (`UNAPPROVED_LISTENER`, `MISSING_LISTENER`, `INTERFACE_DRIFT`, `PUBLIC_WILDCARD_BIND`, `FEED_GAP`), and `AssetGate`-bounded HTTPS service posture checks.
  - `ChannelConfigGuard`: Masks secrets on read and rejects destination changes (`url`, `base_url`, `host`) unless credentials are explicitly re-supplied.
  - `SafeArchiveInspector`: Rejects encrypted entries, Unix symlinks, zip-slip path traversal, unsupported compression methods, and decompression bombs.

### 2.5 Always-Idle Background Guard Loop & Verified Auto-Patching
- **Conceptual Pattern:** Watermarked background observation loop that avoids replaying stale triggers, combined with atomic staging/verification and rollback.
- **Karak Implementation (`karak/guard_loop.py`, `karak/scanner.py`, `karak/autopatch.py`):**
  - `GuardDaemon`: Verifies self-integrity first (HMAC audit chain + package baseline digests), watches listeners/services/sensors/workspaces/approvals with **0 model calls per idle cycle** and **0 model calls on `OBSERVATION_GAP`**, suppresses repeat model wakes via `guard_anomaly_watermarks`, and engages bounded `AssuranceGateway` + verified auto-patching on new anomalies.
  - `karak/autopatch.py`: Adds built-in Attack-vs-Control staging probes, `HIGH_IMPACT_RULES` approval gating (`gate_high_impact=True` default), and persistent SHA-256 backup manifests with path-safe `rollback_patch_run()` exposed via `karak rollback`.

---

## 3. ARTEX Anti-Patterns Explicitly Rejected in Karak

1. **No Allow-on-Timeout or Allow-on-Failure Defaults:** Every ambiguous, timed-out, or tampered state resolves deterministically to `HOLD` or `DENY`.
2. **No Plaintext Secret Retention or Unredacted Captures:** Secrets, tokens, and PII are redacted before persistence, alerting, or model invocation; restricted local sanctuary directories are hard-excluded across snapshots, audits, and contexts.
3. **No TLS Verification Bypass:** `verify_tls=False` and `verify=False` are rejected on remote MCP endpoints, service probes, and scanned application code.
4. **No Model Authority Over Governance:** Backing models—including uncensored profiles—never approve requests, issue receipts, mutate standing policy, cast verifier votes, or delete backups.
