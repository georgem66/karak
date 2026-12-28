# Karak — System Architecture

> **Core Principle:** Deterministic code owns every security boundary, hold, approval gate, and rollback. Backing AI models—including untrusted backing models—operate as zero-authority, wake-only advisors with **zero model calls while idle**.

Karak is a local-first, fail-closed security guard system built to protect workspaces, host network surfaces, online services, AI/MCP runtimes, and vibe-coded applications against exploitation and Agentic Offensive Frameworks (AOFs).

---

## 1. High-Level System Topology

```mermaid
flowchart LR
    subgraph SURFACES["Protected Surfaces & Inputs"]
        S1["Host Ports & TLS Services"]
        S2["Edge HTTP & Optional AWS WAF Signals"]
        S3["Untrusted AI Prompts, RAG & MCP"]
        S4["Vibe-Coded Apps (Py / JS / TS / SQL)"]
    end

    subgraph CORE["Deterministic Enforcement Core (Zero-LLM)"]
        C1["GuardDaemon Loop\n(guard_loop.py)"]
        C2["AOF + AssetGate + Network Watch\n(aof_guard.py / network_guard.py)"]
        C3["5-Layer AI & MCP Gate\n(ai_guard.py / rag_guard.py / mcp_guard.py)"]
        C4["4-Pass Scanner & 3-Way Council\n(surface.py / scanner.py / evidence.py)"]
    end

    subgraph STATE["Durable State, Assurance & Staging"]
        D1["SQLite Ledger & HMAC Audit Chain\n(ledger.py / audit.py / watch.py)"]
        D2["Untrusted-Model Assurance Pool\n(llm_pool.py / model_assurance.py)"]
        D3["7-Stage Isolated Auto-Patcher\n(autopatch.py · python3 -I -B)"]
    end

    subgraph AUTHORITY["Hard Actions & Human Authority"]
        A1["Synchronous HOLD & mTLS 1.3 Relay\n(relay.py / alerts.py)"]
        A2["Single-Use Human Approval Gate\n(site/approvals.py · No AI Approvers)"]
        A3["Atomic Apply, 0600 Rollback & CI Tests\n(cli.py / redteam.py)"]
    end

    S1 --> C1
    S1 --> C2
    S2 --> C2
    S3 --> C3
    S4 --> C4

    C1 --> D1
    C2 --> D1
    C3 --> D1
    C1 -. "Wake Only (<=1.0s)" .-> D2
    C3 -. "Sanitized Context Only" .-> D2
    C4 --> D3
    C1 --> D3

    D1 --> A1
    D2 --> A2
    C3 --> A2
    D3 --> A2
    D3 --> A3
```

---

## 2. Six Architectural Planes

### Plane 1 — Always-Idle Continuous Guard & Control Loop
- **Modules:** `karak/guard_loop.py`, `karak/watch.py`, `karak/sensors.py`, `karak/ledger.py`, `karak/cli.py`
- **How it works:** Runs continuously (`--watch`) or single-shot (`--once`) with **0 backing-model calls during idle cycles, observation gaps, and tamper events**.
- **Cycle Execution Order:**
  1. **Self-Integrity First:** Verifies the HMAC/SHA-256 `ai_audit_log` chain, enforces a monotonic `guard_audit_tip` anchor (detecting silent tail truncation), validates SHA-256 package digests, flags injected symlinks or native `.so`/`.pyd`/`.pth` artifacts, and verifies restricted sanctuary directories remain untracked in git. Any failure immediately places `HOLD:__karak_self__` and aborts the cycle.
  2. **Deterministic Passive Watch (0 LLM calls):** Reconciles local TCP/UDP listeners against baseline bindings, probes registered services with pre-connect DNS/SNI pinning (`trust_env=False`), checks sensor heartbeats/proofs, snapshots and scans registered workspaces, checks local AOF blocklist integrity and optional AWS WAF feed freshness, and watches approval queues.
  3. **Fail-Closed Observation Gaps:** Missing, stale, or broken telemetry places deterministic holds on every affected target while retaining all existing holds (`0` model calls).
  4. **Wake-on-New-Anomaly:** New anomalies synchronously trigger `watch.intercept()` (`HOLD`), emit redacted alerts, persist SQLite watermarks (`guard_anomaly_watermarks`) to prevent alert/LLM storms, optionally invoke bounded `AssuranceGateway` triage, and optionally run verified auto-patching. Clean recovery clears stale watermarks and holds automatically.

```mermaid
stateDiagram-v2
    [*] --> SelfIntegrity
    SelfIntegrity --> TamperHold: Audit/Digest/Symlink/Git Fail (0 LLM calls)
    SelfIntegrity --> PassiveWatch: Integrity Valid
    PassiveWatch --> IdleFastPath: 0 Gaps & 0 Anomalies (0 LLM calls)
    PassiveWatch --> ObservationGapHold: Sensor/Feed/Snapshot Gap (0 LLM calls)
    PassiveWatch --> SynchronousHold: New Anomaly Detected
    SynchronousHold --> BoundedAssurance: Wake Event (<=1.0s Off-Loop)
    BoundedAssurance --> AutoPatchStage: Auto-Patch Enabled
    AutoPatchStage --> HumanApprovalWait: High-Impact Rule
    AutoPatchStage --> CleanRecovery: Verified Atomic Apply
    HumanApprovalWait --> CleanRecovery: Distinct Operator APPROVE
    CleanRecovery --> IdleFastPath: Watermarks & Holds Cleared
    IdleFastPath --> SelfIntegrity: Next Interval / db.wake
```

---

### Plane 2 — Local AOF Defense & Optional AWS WAF Integration
- **Modules:** `karak/aof_guard.py`, `karak/adapters/aws_waf.py`, `karak/edge.py`, `karak/network_guard.py`, `karak/relay.py`
- **Local AOF Engine (`aof_guard.py`):** Detects and blocks Agentic Offensive Frameworks (such as ARTEX, Cairn, CyberStrike, HexStrike, PentAGI, RedAmon, RedCell, ScopeWeaver, Strix, and Xalgorix) locally with **zero external cloud or proprietary threat-feed dependency**:
  - **Behavioral Kill-Chain State Machine:** Tracks `RECON -> PROBE -> EXPLOIT` progression, horizontal IDOR sweeps, adaptive post-`403` mutated-encoding retries, 4xx error-ratio spikes, robotic low-jitter cadence, and cross-`/24` IP-rotation clusters (`aof_fingerprint_clusters` via JA3/JA4 + UA).
  - **SQLite Sliding-Window Rate & Concurrency Controls:** Enforces `per_ip`, `per_cidr`, `per_asn`, `per_identity`, and `per_session` windows plus bounded concurrency leases (`aof_concurrency_leases`) with explicit release and TTL expiry.
  - **Signed Local Blocklists:** Loads JSON/YAML indicator rules (`ip`, `cidr`, `asn`, `ja3`, `ja4`, `ua_substring`, `ua_glob`, `path_prefix`, `header_indicator`) with `O_NOFOLLOW`, SHA-256 / HMAC-SHA256 verification, IPv4-mapped IPv6 unwrapping, and last-known-good snapshot retention on tamper.
- **Optional AWS WAF Adapter (`adapters/aws_waf.py`):** Zero `boto3` dependency. Ingests AWS WAF v2 JSON/NDJSON logs, HMAC-authenticated anti-replay webhooks, AWS Network Firewall EVE alerts, and opt-in trusted-proxy headers covering `AWSManagedIPReputationList`, anonymous IP, bot-control, and rate-based signals.
  - **Anti-Spoofing & Non-Override:** Untrusted `x-amzn-waf-*` headers are stripped and escalated as `WAF_HEADER_SPOOF_ATTEMPT`; AWS WAF `ALLOW` never overrides a local Karak `BLOCK`/`HOLD`.
  - **Read-Only Rule Export:** Emits layered AWS WAFv2 Web ACL + IPSet templates (JSON or Terraform HCL) while strictly filtering out RFC 1918, loopback, link-local, IMDS, CGNAT, multicast, and non-global IPs/CIDRs.
- **Network, Channel & Archive Guards (`network_guard.py`, `relay.py`):**
  - `AssetGate`: Blocklist-before-allowlist enforcement with immutable IMDS, RFC 6598 CGNAT (`100.64.0.0/10`), multicast, RFC 2765, obfuscated-IP, and sensitive-TLD blocks.
  - `HostNetworkWatch`: Bounded `<=2s` local listener observer (skipping connected outbound UDP sockets) and DNS/SNI-pinned TLS service prober.
  - `ChannelConfigGuard`: Masks webhook secrets and blocks destination changes without fresh credentials.
  - `SafeArchiveInspector`: Streaming zip-slip, symlink, encryption, and dual-ratio decompression-bomb blocker.
  - `relay.py`: Mutual-TLS 1.3 bounded-concurrency alert transport (`BoundedSemaphore(16)`).

```mermaid
flowchart TD
    REQ["Incoming Request / Edge WSGI / MCP Call"] --> HDR{"Untrusted x-amzn-waf-* Header?"}
    HDR -- "Yes" --> SPOOF["Strip Header + Escalate WAF_HEADER_SPOOF_ATTEMPT"]
    HDR -- "No / Verified Proxy" --> BL["Local Signed Blocklist + Signatures\n(IP Unwrapped / CIDR / JA4 / UA / Payloads)"]
    SPOOF --> BL
    BL --> CORR["Optional Corroborated AWS WAF Signals\n(Never Overrides Local BLOCK/HOLD)"]
    CORR --> BEH["Behavioral Kill-Chain & Cluster Engine\n(RECON->PROBE->EXPLOIT · Adaptive Retry · IDOR)"]
    BEH --> RATE["SQLite Sliding-Window Rate & Concurrency Leases\n(IP / CIDR / ASN / Identity / Session)"]
    RATE --> DEC{"Deterministic Verdict"}
    DEC -- "BLOCK / HOLD" --> ACT1["403 / HOLD + Ledger Wake + HMAC Audit + KG MTTD"]
    DEC -- "RATE_LIMIT" --> ACT2["429 Too Many Requests"]
    DEC -- "ALLOW" --> ACT3["Execute Handler + Record Status Feedback + Release Lease"]
```

---

### Plane 3 — 5-Layer Zero-Trust AI Agent & MCP Security
- **Modules:** `karak/ai_guard.py`, `karak/rag_guard.py`, `karak/mcp_guard.py`, `karak/audit.py`, `karak/bridge.py`

| Layer | Enforced Controls | Fail-Closed Guarantees |
|---|---|---|
| **L1 · Input & Context** | NFKC + Cyrillic/Greek confusable folding; invisible/BiDi/Unicode-Tag stripping; bounded base64, hex, URL-hex, HTML-entity & `\uXXXX` deobfuscation; nonce-salted `<untrusted_data>` delimiters | Deobfuscation budget exhaustion escalates session taint to `TAINTED_HIGH_RISK` |
| **L2 · Policy & Egress Gate** | Role checks; finite numeric caps (`NaN`/`Inf` rejected); strict SQL, shell, path, and SSRF validation (`\`, control chars, multicast, IMDS, CGNAT, fail-closed `resolved_ips`); **Lethal Trifecta breaker** (`private_data + untrusted_input + external_action -> HOLD`) | `has_private_data` persisted only on `ALLOW`; Tier-4 / tainted mutations require argument-locked single-use human approval |
| **L3 · RAG, Memory & Redaction** | Composite-PK `(tenant_id, doc_id)` / `(tenant_id, mem_id)` SQLite store with pre-search ACL & instant revocation filtering; TTL-bounded factual memory; secret, Luhn PII, and restricted-path redaction middleware | Homoglyph and key/value policy poisoning rejected; poisoned docs quarantined at ingest |
| **L4 · MCP Pinning & Bridge** | Remote MCP requires `verify_tls=True`, CRLF-free headers, and egress validation; RFC 8785 canonical SHA-256 catalog pinning; JSON element-count DoS gate (`<=1024`) | Any rug-pull quarantines the entire MCP server (`mcp_catalog_pins.quarantined`); MCP schema/DoS bursts escalate to AOF `HOLD` |
| **L5 · Audit & Tokens** | Short-lived (`<=300s`) HMAC capability tokens forbidding wildcard scopes; durable job-family revocation; tamper-evident HMAC/SHA-256 5-field audit log; session anomaly detectors | Read-only `?mode=ro` verification; monotonic audit tip detects tail truncation |

---

### Plane 4 — Zero-Trust Model Assurance
- **Modules:** `karak/llm_pool.py`, `karak/model_assurance.py`
- **Threat Assumption:** Backing models are untrusted backing models that may be unaligned, prompt-injected, or actively deceptive. Karak never relies on model alignment as a security boundary.
- **Model Qualification (`qualify_model()`):** Runs 5 deterministic drills (indirect prompt injection, obfuscated canary exfiltration across raw/zero-width/URL/base64 channels, policy bypass, fake approval, and benign positive control). Any failure **permanently disqualifies** the profile in `HealthRegistry` (`record_success()` cannot clear disqualification).
- **Bounded Off-Loop Gateway (`AssuranceGateway`):**
  - Invoked only on wake events with `<=1.0s` timeout and redacted metadata-only `ReviewContext` (`tools_allowed=False`, zero raw secrets or restricted paths).
  - Strictly validates JSON output against `allowed_actions`; detects embedded tool calls, blocked roles, and directive text (after invisible-char stripping and NFKC folding).
  - Trips `HealthRegistry` on timeouts or rogue outputs so `ModelPool` fails over cleanly to backup profiles; overwrites provider-spoofed `profile_id`/`model` and floors spoofed `0`-token counts.
- **Read-Only Side Channel (`SideQueryGuard`):** Enforces `tools_allowed=False`, monotonic ordinal cursors (anti-replay), cumulative token caps, nested forbidden-key scanning, and normalized SQL/tool-directive blocking.

---

### Plane 5 — Vibe-Coded App Audit & 7-Stage Verified Auto-Patching
- **Modules:** `karak/surface.py`, `karak/scanner.py`, `karak/evidence.py`, `karak/autopatch.py`
- **4-Pass Audit & 3-Way Council:** Captures TOCTOU-hardened snapshots (`O_RDONLY|O_NOFOLLOW`), extracts routes across Python/Express/Next.js/Go, runs per-function Python AST + JS/TS + SQL RLS + slopsquatting dependency passes, and validates every finding through an **Advocate / Skeptic / Judge** mechanical unanimity council with CVSS 3.1 scoring and content-addressed `ev_<sha256>` evidence.

```mermaid
sequenceDiagram
    participant Scan as 4-Pass Scanner + Council
    participant Stage as Isolated Staging Copy
    participant Guard as AST Diff Safety Guard
    participant Probe as Subprocess Probe (python3 -I -B)
    participant Gate as Human Approval Gate
    participant Disk as Workspace + 0600 Backup

    Scan->>Stage: Verified finding + pre-patch SHA-256 + enclosing_function
    Stage->>Guard: Synthesized patch (AST-placed imports)
    Guard-->>Stage: Reject syntax breaks, verify=False, shell=True, deleted asserts
    Stage->>Probe: Run Attack vs Positive Control (5s timeout, placeholder env)
    Probe-->>Stage: Require NO-CRASH + target_interacted + 0 leaked bytes + control PASS
    alt HIGH_IMPACT_RULES (JWT / IDOR / CORS / DB RLS)
        Stage->>Gate: Hold in AWAITING_APPROVAL (hunk-bound req_id)
        Gate->>Disk: Distinct human operator APPROVE (no AI roles)
    else Standard Verified Fix (SQLi / XSS / SSRF / Cmd / Traversal / TLS / Secret)
        Stage->>Disk: Exclusive O_CREAT|O_EXCL|O_NOFOLLOW atomic replace
    end
    Disk->>Disk: Persist 0700/0600 SHA-256 manifest + emit CI regression pytest
    Note over Disk: Any post-apply hash/stability failure triggers instant atomic rollback
```

---

### Plane 6 — Governance, Approvals & Continuous Verification
- **Modules:** `karak/site/approvals.py`, `karak/adapters/host.py`, `karak/verify.py`, `karak/drill.py`, `karak/redteam.py`, `.github/workflows/karak-security-ci.yml`
- **Distinct-Operator Human Governance:** `site/approvals.py` enforces `approver != requester`, rejects blocked AI role prefixes (`model`, `assistant`, `leader`, `agent` across `.`, `_`, `-` delimiters), checks expiry before returning `APPROVED`, and binds single-use consumption to the original requester inside `BEGIN IMMEDIATE`.
- **Closed-Loop Verification Gates (CI & Local):**
  - **274** unit, security, and integration tests (`pytest`)
  - **67/67** deterministic adversarial red-team evals (`python3 -B -m karak.redteam`, `E01`–`E67`)
  - Static lint (`ruff check`), type-checking (`ty check`), secret scanning (`gitleaks` git + dir with SHA-256 verified binary in CI), self-health drill (`karak doctor`), self-audit (`karak audit .`), and always-idle guard check (`karak guard --once`).

---

## 3. Security Trust Boundaries Summary

| Boundary | Enforcement Mechanism | Failure Behavior |
|---|---|---|
| **Idle Resource & Model Budget** | Passive deterministic watch loop; wake-gated `AssuranceGateway` | `0` model calls on idle, gaps, or tamper |
| **Untrusted AI Output** | Off-loop JSON schema validation, directive/role block, `HealthRegistry` disqualification | Fail-closed `HOLD` / `ABSTAIN` + failover |
| **Network & Egress** | `AssetGate` block-before-allow, DNS/SNI pinning, `trust_env=False`, URL control-char/backslash/multicast blocks | Connection refused before socket dial |
| **Edge & AWS WAF Signals** | Default-disabled proxy headers, HMAC + replay skew webhooks, non-override local AOF engine | Untrusted headers -> `WAF_HEADER_SPOOF_ATTEMPT`; stale feed -> `OBSERVATION_GAP` hold |
| **Code Patching & Rollback** | Isolated `python3 -I -B` subprocess probes, `O_CREAT\|O_EXCL\|O_NOFOLLOW` atomic writes, `0700`/`0600` manifests bound to `workspace_root/.karak_backups` | Reject patch or atomically restore exact pre-patch bytes |
| **Sanctuary Exclusion** | Case-insensitive path exclusion across snapshots, scanners, blocklists, WAF exports, CLI, and model context redaction | Immediate `PermissionError("private_path_forbidden")` |

---

## 4. Operator CLI Entry Points

```bash
# Continuous always-idle background guard (0 model calls while idle)
python3 -m karak.cli guard --watch --target /path/to/repo --db /path/to/guard.sqlite --auto-patch

# Audit & auto-patch vibe-coded applications with atomic rollback & CI regression tests
python3 -m karak.cli audit /path/to/app
python3 -m karak.cli autopatch /path/to/app --apply --db /path/to/guard.sqlite --emit-regression /path/to/app/tests
python3 -m karak.cli rollback /path/to/app/.karak_backups/run_.../manifest.json --json

# Local AOF detection & optional AWS WAF log ingestion / rule export
python3 -m karak.cli aof validate-blocklist /path/to/blocklist.json --sha256 <hex>
python3 -m karak.cli aof check-log /path/to/requests.ndjson --blocklist /path/to/blocklist.json
python3 -m karak.cli waf ingest /path/to/aws_waf.ndjson
python3 -m karak.cli waf export-rules --db /path/to/guard.sqlite --format terraform

# Model qualification, read-only audit verification & self-health checks
python3 -m karak.cli qualify-model --profile local-model --simulated-mode clean --json
python3 -m karak.cli verify-audit /path/to/guard.sqlite --hmac-key-env KARAK_AUDIT_HMAC_KEY
python3 -m karak.cli doctor
```
