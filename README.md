# Karak — Deterministic AI Security Guard, Continuous Watch & Verified Auto-Patching

Karak is a deterministic-first, local AI security platform that **blocks unauthorized actions before they happen**, **runs an always-idle background guard loop with zero idle model calls**, **contains untrusted/uncensored backing models behind fail-closed Python gates**, **audits applications across 4 pre-production passes**, **auto-patches verified vulnerabilities inside isolated staging sandboxes with SHA-256 atomic rollback**, and **proves defenses hold via 67 closed-loop CI red-team evals**.

> **Core rule:** Prompts are soft guidance, never a security boundary. Real security lives in deterministic code, three independent verifiers, cryptographic audit chains, and automated regression evals.

---

## 1. Architecture Overview

![Karak Always-Idle Security Guard Architecture](docs/karak_guard_architecture.png)

> See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for full Mermaid diagrams, six architectural planes, and security trust boundaries, and [`docs/karak_architecture_poster.png`](docs/karak_architecture_poster.png) for the 4-column topology overview.

```text
+---------------------------------------------------------------------------------+
| Layer 1: Input & Context              karak/ai_guard.py                         |
|   NFKC homoglyph normalization, base64/URL/SVG deobfuscation, HTML/Unicode strip|
|   Nonce-salted untrusted delimiters, monotonic taint & platform block framing   |
+---------------------------------------------------------------------------------+
                                        |
+---------------------------------------------------------------------------------+
| Layer 2: Uncensored-AI Assurance      karak/llm_pool.py · model_assurance.py    |
|   Multi-profile ModelPool (pre-output failover, 3-strike circuit breaker)       |
|   qualify_model() drills; bounded ReviewContext + fail-closed AssuranceGateway  |
|   Read-only SideQueryGuard (tools_allowed=False) & unified token metering       |
+---------------------------------------------------------------------------------+
                                        |
+---------------------------------------------------------------------------------+
| Layer 3: Memory, RAG & Sanctuary      karak/rag_guard.py · surface.py           |
|   Pre-retrieval tenant/role ACLs & instant revocation; poisoned-doc quarantine  |
|   TTL-bound factual memory; PII/secret redaction & restricted-path exclusion    |
+---------------------------------------------------------------------------------+
                                        |
+---------------------------------------------------------------------------------+
| Layer 4: Tools, MCP, Network & Patch  ai_guard.py · mcp_guard.py ·              |
|                                       network_guard.py · scanner.py · autopatch |
|   4-tier tool risk gating; Lethal Trifecta breaker; remote MCP TLS/SSRF/CRLF    |
|   AssetGate (IMDS/CGNAT/block-before-allow), ChannelConfigGuard, SafeArchive    |
|   7-stage verified auto-patching, high-impact operator gating & atomic rollback |
+---------------------------------------------------------------------------------+
                                        |
+---------------------------------------------------------------------------------+
| Layer 5: Guard Loop, Audit & Runtime  guard_loop.py · audit.py · ledger.py ·    |
|                                       verify.py · site/approvals.py             |
|   Always-idle GuardDaemon (0 idle model calls, self-integrity & gap fail-closed)|
|   Short-lived HMAC tokens, tamper-evident audit chain, anomaly & burst alerts   |
+---------------------------------------------------------------------------------+
```

---

## 2. Core Security Guarantees & Trust Boundaries

1. **Always-Idle Background Guard Loop (`karak/guard_loop.py`)**: `GuardDaemon` verifies its own HMAC audit chain and package baseline digests first, then passively inspects host local listeners (`HostNetworkWatch`), registered services (`AssetGate`), sensor heartbeats, registered workspace snapshots/vulnerabilities, and approval queues. Idle cycles and `OBSERVATION_GAP` states perform **zero backing-model calls**. Persistent watermarks (`guard_anomaly_watermarks`) prevent repeated model wake calls for unchanged anomalies, while new anomalies synchronously trigger deterministic `HOLD`s, redacted alerts, bounded `AssuranceGateway` analysis, and optional verified auto-patching.
2. **Uncensored-AI Zero-Trust Assurance (`karak/llm_pool.py`, `karak/model_assurance.py`)**: Backing models are treated as untrusted and hold **zero authority**—they cannot approve requests (`site/approvals.py` `BLOCKED_ROLES`), issue receipts, mutate standing policy, cast verifier votes, or delete backups. `qualify_model()` runs deterministic injection, canary-leak, policy-bypass, fake-approval, and benign-control drills and hard-trips failing profiles in `HealthRegistry`. `AssuranceGateway` executes off-loop (`<=1.0s` timeout) only on wake events and resolves any timeout, error, or embedded directive to `HOLD` / `ABSTAIN`.
3. **Untrusted Data & RAG Isolation (`karak/ai_guard.py`, `karak/rag_guard.py`, `karak/surface.py`)**: External text is NFKC-normalized, deobfuscated, stripped of hidden channels, and wrapped in nonce-salted delimiters. `rag_guard` enforces tenant/role ACLs and instant revocations inside SQLite before retrieval, while `sanitize_for_model_context()` and `surface.py` redact secrets/PII and hard-exclude restricted local sanctuary paths and backup directories.
4. **Remote MCP, Network, AOF & AWS WAF Guards (`karak/mcp_guard.py`, `karak/network_guard.py`, `karak/aof_guard.py`, `karak/adapters/aws_waf.py`)**: Remote MCP endpoints require `verify_tls=True`, reject CRLF header injection, enforce `validate_egress_url()`, and apply least-privilege `scope_server_tools()` before RFC 8785 SHA-256 catalog pinning. `AssetGate` enforces block-before-allow over IMDS/CGNAT/reserved-TLD blocks; `ChannelConfigGuard` blocks webhook destination changes without credential re-auth; `SafeArchiveInspector` rejects zip-slip, symlinks, encrypted entries, and decompression bombs. `aof_guard` detects and blocks Agentic Offensive Frameworks locally (behavioral kill chains, adaptive retries, IP-rotation clusters, SQLite sliding-window rate/concurrency limits, signed local blocklists, and MCP abuse), while `adapters/aws_waf.py` adds strictly optional AWS WAF (`AWSManagedIPReputationList`, anonymous IP, bot-control, rate, EVE) signal ingestion and read-only Web ACL/Terraform export with zero `boto3` or MadPot dependency.
5. **Verified Auto-Patching, High-Impact Gating & Rollback (`karak/scanner.py`, `karak/autopatch.py`)**: Patches are synthesized and verified in isolated staging copies across 3 independent verifiers (`Integrity`, `Prevention` with built-in Attack-vs-Control + zero-crash + target-interaction proofs, and `Stability`). High-impact auth/CORS/RLS/IDOR rules (`HIGH_IMPACT_RULES`) default to `gate_high_impact=True`, requiring distinct operator approval (`approvals.decide()`) even in `--apply` mode. Applied runs persist SHA-256 backup manifests for path-safe atomic restoration via `rollback_patch_run()`.

See [`docs/ARTEX_SYNTHESIS.md`](docs/ARTEX_SYNTHESIS.md) for the clean-room architectural mapping of defensive patterns adapted into Karak.

---

## 3. Quickstart & CLI Reference

Requires Python 3.14+ (`httpx`, `mcp`, `pyyaml`, `pyjwt`; dev/CI: `pytest`, `ruff`, `ty`, `gitleaks`).

```bash
# 1. Run the full unit and security regression test suite
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests

# 2. Run all 67 adversarial AI red-team & CI security evals
python3 -B -m karak.redteam

# 3. Run the unified Karak self-health doctor
python3 -B -m karak.cli doctor

# 4. Run one cycle (or continuous --watch) of the always-idle background guard loop
python3 -B -m karak.cli guard --once --target /path/to/workspace --json
python3 -B -m karak.cli guard --watch --target /path/to/workspace --interval 5.0 --db /tmp/karak-guard.sqlite

# 5. Qualify a backing model profile against zero-trust drills
python3 -B -m karak.cli qualify-model --profile baseline --simulated-mode clean --json

# 6. Audit any local codebase across 4 security passes + release exposure
python3 -B -m karak.cli audit /path/to/target

# 7. Run the 7-stage verified auto-patcher & restore pre-patch bytes via atomic rollback
python3 -B -m karak.cli autopatch /path/to/target --dry-run
python3 -B -m karak.cli autopatch /path/to/target --apply --emit-regression /path/to/target/tests
python3 -B -m karak.cli rollback /path/to/target/.karak_backups/run_.../manifest.json --json

# 8. Cryptographically verify an HMAC/SHA-256 audit log chain
python3 -B -m karak.cli verify-audit /path/to/guard.sqlite

# 9. Local AOF detection & optional AWS WAF signal ingestion / rule export
python3 -B -m karak.cli aof validate-blocklist /path/to/blocklist.json --sha256 <hex>
python3 -B -m karak.cli aof check-log /path/to/requests.ndjson --blocklist /path/to/blocklist.json
python3 -B -m karak.cli waf ingest /path/to/aws_waf.ndjson
python3 -B -m karak.cli waf export-rules --db /path/to/guard.sqlite --format terraform
```

---

## 4. Module Map

- **Always-Idle Guard, Network & AOF Defense**: `guard_loop.py`, `network_guard.py`, `aof_guard.py`, `adapters/aws_waf.py`, `ports.py`, `sensors.py`, `fleet.py`
- **Uncensored-AI Assurance & Model Pool**: `llm_pool.py`, `model_assurance.py`, `supervisor.py`, `bridge.py`
- **5-Layer AI Agent Defense**: `ai_guard.py`, `rag_guard.py`, `mcp_guard.py`, `audit.py`
- **Core Guard, Coordination & Approvals**: `ledger.py`, `edge.py`, `boundary.py`, `alerts.py`, `relay.py`, `leader.py`, `response.py`, `verify.py`, `runtime.py`, `team.py`, `watch.py`, `mandate.py`, `incident.py`, `allowance.py`, `assurance.py`, `continuity.py`, `lessons.py`, `research.py`, `timing.py`, `training.py`, `drill.py`, `site/approvals.py`, `adapters/host.py`
- **Evidence, Surface, Scanner, Auto-Patch & CLI**: `evidence.py`, `surface.py`, `scanner.py`, `autopatch.py`, `redteam.py`, `cli.py`

---

## 5. License & Commercial Use

Karak is distributed under the **Karak Source-Available License (MIT-Derived with Commercial & Entity Restrictions)** — see [`LICENSE`](LICENSE) for full terms:

- **Free (MIT-derived terms):** Individuals, academics, non-profits, and small organizations with **< USD $1,000,000 annual revenue/funding AND < 10 employees/FTEs**.
- **Commercial License Required:** Corporations and organizations at or above **USD $1,000,000 annual revenue/funding OR 10+ employees/FTEs** must obtain a paid commercial license from **Enternovate Pty (Ltd)** (`dev@enternovate.com`).
- **Restricted Entities:** **Google LLC / Alphabet Inc.**, **OpenAI** (all affiliated entities), and **Anthropic, PBC** (including subsidiaries, affiliates, and contractors acting on their behalf) are explicitly excluded from all rights under this license without a separate signed written agreement.
