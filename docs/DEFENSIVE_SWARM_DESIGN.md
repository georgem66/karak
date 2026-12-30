# Karak defensive swarm design

Automated attack tooling chains reconnaissance, credential probing, race bursts and payload delivery at machine speed. Static single-point rules fail fast. Coordinated defensive swarms pair continuous low-cost sensors with deterministic containment, verified patching and lawful evidence custody.

Every security decision in Karak belongs to deterministic Python code. Optional AI models stay advisory only. Those models never approve requests, edit firewalls, cast verifier votes or unlock secrets.

## Why coordinated defensive swarms stop automated attackers

Autonomous offensive scripts depend on fast feedback loops. They probe hundreds of paths, read error differences, harvest objects and outrun slow manual triage. Four lawful defensive stages break that loop.

First, passive edge sensors remove attacker visibility. `aof_guard.py` and `edge.py` track consecutive `404` streaks, think-then-act cadence, path enumeration, error storms, 32-way races and bulk reads. Reaching 400 `404` errors arms `HTTP 429` (`Retry-After >= 120s`, minimum 2 pages). Reaching 1,600 `404` errors triggers `HARD_SWARM_CONTAIN` scoped strictly to that source IP. Opt-in `uniform_error_envelope` emits identical JSON, headers and floor latency across `401`, `403`, `404` and `422`. Classifiers receive zero oracle signal.

Second, active-defense tarpits and localhost decoys drain attacker compute lawfully. `TarpitListener` in `active_defense.py` caps redirected abusive peers at 128 concurrent sockets and 512 outbound bytes. Per-lease `nftables` handle tracking and `pf` anchor regeneration remove one redirect without wiping active peer rules. Windows enforces `BLOCK_ONLY` strictly. It never touches `netsh portproxy` for redirection.

Third, verified high-confidence signals trigger 1-hour scoped containment with pre-built rollback. `containment.py` enforces dynamic safe-lists across gateway, DNS, active SSH client, RFC 1918, loopback, IMDS, CGNAT and transition prefixes. Blast-radius capacity reserves first. SQLite `BEGIN IMMEDIATE` transactions lock each slot before any OS command runs. Signals below confidence `0.95` or lacking verified attribution route to human approval in `site/approvals.py`.

Fourth, passive attribution and custody bundles preserve legal admissibility. `forensics.py` queries `PINNED_RIR_RDAP_HOSTS`, records passive DNS plus JA3/JA4 metadata and collects OS-permitted volatile state. Every bundle carries verifiable proof. Seals combine SHA-256 hashes, `messageImprint` plus `nonce` bound RFC 3161 timestamps and Ed25519 signatures. Staged RFC 5965, AbuseIPDB and CERT reports enforce a 24-hour cooldown and cancel cleanly during the grace window.

## Dual-graph asset truth and exploration separation

Security graphs corrupt quickly when unverified hypotheses overwrite confirmed infrastructure inventory. Karak separates confirmed facts from exploratory state inside `evidence.py`.

| Graph plane | Node kinds | Allowed writers | Required confidence |
| --- | --- | --- | --- |
| Asset truth graph | `Asset`, `Route`, `Dependency` | `Authority.SHIPPED_ARTIFACT` or `Authority.CONTROLLED_REPLAY` | `Confidence.OBSERVED` |
| Exploration graph | `Hypothesis`, `Finding`, `DetectionFired`, `DefenseAction`, `Patch` | Sensors, scanners, triage and patch verifiers | `OBSERVED`, `DERIVED` or `INFERRED` |

`record_graph_node()` blocks writes to `ASSET_TRUTH_KINDS` from LLM hypotheses or unverified OSINT feeds. Exploration nodes attach to confirmed assets through `ANCHORS` edges without mutating truth records.

Two companion ledgers prevent false certainty. `UnknownLedger` records every check blocked by OS policy, offline state or unsupported syntax as `CheckState.UNKNOWN`. `RemediationDAG` orders candidate patches so dependent fixes verify in deterministic sequence.

## Tool interception, governance framing and review isolation

Autonomous agents often treat tool errors as retryable faults and attempt prompt workarounds. `ai_guard.py` stops that loop with 4-tier tool gating, multi-layer deobfuscation and a Lethal Trifecta breaker. Inputs decode before evaluation. `normalize_and_deobfuscate()` unpacks NFKC, base64, URL hex and SVG payloads. Denied actions return `platform_block_message()` so governance blocks stay distinct from target errors.

Optional model review runs inside `model_assurance.py` with tight isolation. `build_review_context()` builds a PII-redacted, secret-redacted `ReviewContext` capped at 4,000 characters instead of exposing transcripts. Failures never fail open. `AssuranceGateway` resolves timeouts, malformed schemas, tool calls and unknown directives to `HOLD` or `ABSTAIN`. Single-use human approvals in `site/approvals.py` reject every AI, model, agent, leader or self-approval attempt.

## Multi-profile model pools, circuit breakers and usage metering

External LLM providers fail unpredictably through quota drops, rate limits or outages. `llm_pool.py` runs priority pools without breaking fail-closed guarantees.

`HealthRegistry` splits permanent faults from transient failures. Auth failures trip immediately. Transient timeouts or 5xx replies apply a 3-strike soft breaker with `60s`, `300s` and `1800s` cooldowns.

`ModelPool` filters profiles by context window before round-robin selection inside each priority rank. Failover stays strictly pre-output. Partial outputs, cancellations and validation errors never silently switch providers to hide faults. SQLite `llm_usage` tables record PII-free token counts for `TOKEN_COST_SPIKE` and `OUTBOUND_TOOL_BURST` detection. `SideQueryGuard` wraps read-only Q&A (`tools_allowed=False`) with monotonic cursor replay and hard token ceilings.

## Remote MCP transport security and catalog pinning

Model Context Protocol servers widen attack surface whenever transports or tool catalogs drift. `mcp_guard.py` and `bridge.py` lock down both layers.

`validate_remote_mcp_endpoint()` permits only `http` and `sse` transports with mandatory `verify_tls=True`. CRLF header bytes fail immediately. Every URL passes `validate_egress_url()` against SSRF, CGNAT, IMDS and DNS rebinding. `scope_server_tools()` enforces least-privilege tool allowlists before RFC 8785 SHA-256 catalog pinning catches rug-pull mutations. `bridge.py` bounds JSON argument complexity via `count_json_elements()` and writes audit logs outside SQLite locks.

## AssetGate, network watch, channel guard and archive safety

`network_guard.py` centralizes target safety across outbound HTTP, port monitoring, webhook configs and archives.

`AssetGate` evaluates block rules before allow rules across domains, IPs, CIDRs and URLs. Built-in immutable rules forbid sensitive targets:

- IMDS metadata hosts (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) and CGNAT (`100.64.0.0/10`)
- IPv6 transition prefixes (`::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`)
- Reserved TLDs (`.gov`, `.mil`, `.edu`, `.int`, `.internal`, `.local`)

`HostNetworkWatch` collects TCP and UDP listeners inside a 2-second budget. Unapproved sockets fire alerts immediately. Baseline reconciliation flags `UNAPPROVED_LISTENER`, `MISSING_LISTENER`, `INTERFACE_DRIFT`, `PUBLIC_WILDCARD_BIND` and `FEED_GAP`.

Two guards block secondary exfiltration paths. `ChannelConfigGuard` masks stored credentials on read and requires fresh credentials whenever `url`, `base_url` or `host` changes. `SafeArchiveInspector` rejects encrypted archives, symlinks, zip-slip paths, unsupported codecs and 20-to-1 decompression bombs.

## Always-idle patrol loop and 3-verifier auto-patching

![Auto-patcher and containment pipeline](diagrams/karak_autopatch_containment_pipeline.png)

Continuous monitoring cannot burn LLM tokens every 5 seconds on clean hosts. `GuardDaemon` and `PatrolEngine` keep idle spend at zero.

Each cycle verifies self-integrity first across the HMAC audit chain and Ed25519 baseline digests. Clean hosts exit immediately. `guard_anomaly_watermarks` suppresses duplicate model wakes for unchanged anomalies. Sensor exceptions persist fail-closed `OBSERVATION_GAP` holds with exponential retry backoff.

When code flaws appear inside a guarded target, `autopatch.py` stages a minimal fix inside an isolated workspace. Three deterministic verifiers gate every patch:

- `Integrity` checks syntax validity and file hash invariants
- `Prevention` confirms the attack probe fails while a positive control succeeds
- `Stability` executes the target test suite without regressions

High-impact rules in `HIGH_IMPACT_RULES` require human approval by default (`gate_high_impact=True`). Rollback stays one command away. Every applied patch writes a SHA-256 backup manifest for atomic restoration via `karak rollback`.

## Explicitly rejected anti-patterns

Five unsafe patterns stay permanently banned inside Karak.

1. No hack-back or unauthorized active probing: perimeter defenses block, tarpit or report inbound attackers lawfully and never launch counter-exploits against external hosts.
2. No allow-on-timeout or allow-on-failure defaults: every timeout, lock condition, parse failure or tamper mismatch resolves deterministically to `HOLD`, `DENY` or `CheckState.UNKNOWN`.
3. No TLS verification bypass: `verify_tls=False` and `verify=False` fail closed across remote MCP servers, service probes, SIEM sinks and scanned application code.
4. No plaintext secret retention: secrets and PII pass redaction before model prompts, audit logs, disk findings, forensic dossiers or alerts.
5. No AI self-approval or standing model authority: untrusted models never approve requests, sign receipts, modify standing policies, cast patch verifier votes or delete backup manifests.
