# Changelog

Notable changes to Karak appear in this file using `YYYY-MM-DD` release dates. Release tags follow Semantic Versioning.

## [5.0.0] - 2026-12-30

Karak 5.0.0 delivers a cross-OS autonomous security guardian across Linux, macOS and Windows. Idle patrol costs 0 tokens. Optional BYO models operate inside a Zero-Authority Enclave with automatic Layer 1 to Layer 2 escalation and deterministic fallback.

### Added

- Turnkey setup via `karak init` and `karak up` with unified AES-256-GCM `vault.enc`, Ed25519 `BaselineSeal` and detached `AuditAnchor`.
- Multi-cadence `PatrolEngine` with SQLite `BEGIN IMMEDIATE` budget ledgers, 4-layer anti-storm limits, persistent `patrol_observation_gaps` self-healing and automatic Layer 1 to Layer 2 deep assurance escalation.
- Nine BYO AI adapters (`anthropic`, `deepseek`, `gemini`, `local_openai`, `ollama`, `openai`, `openai_compatible`, `openrouter`, `xai`) supporting `--no-api-key` and `--uncensored` profiles behind 5 qualification drills.
- Cross-OS endpoint collectors (`adapters/host_os.py`), port baseline watcher (`device_ports.py`), anti-malware persistence FIM (`malware_guard.py`), Umber Finch v1/v2 desktop spyware inspector (`spyware_inspector.py`) and Tetragon eBPF runtime policies.
- Agent-swarm HTTP edge shield (`aof_guard.py`, `edge.py`) with cadence analysis, 400/1600 streak limits, bulk read-exfiltration detection, uniform error envelopes and `crt.sh` CT-log EASM (`easm.py`).
- Dual-graph asset truth model (`evidence.py`), 2-person STIX/MISP/Sigma/YARA/Suricata Threat Intel Hub (`intel_hub.py`, `intel_collectors.py`) and OTel/SIEM streaming (`audit.py`, `integrations.py`).
- Zero-FP honeyfiles and `127.0.0.1` honeypot traps (`deception.py`), offline X.509 CA with ACME (`pki_ca.py`), ephemeral DB/Cloud/GitHub/OpenSSH JIT leases (`jit_access.py`) and cross-OS CIS hardening (`hardening.py`).
- TOFU-pinned OSS orchestration (`oss_orchestrator.py`), seeded FAIR Monte Carlo risk engine (`risk_engine.py`), 10 zero-token playbooks (`playbooks.py`), bounded perimeter tarpit (`active_defense.py`), scoped 1-hour containment (`containment.py`) and RFC 3161/5965 forensics (`forensics.py`).
- Loopback-only zero-JS web console (`karak console`), human-only approval CLI (`karak approvals`), `karak budget`, `karak baseline` and 145 offline red-team evals (`E01` to `E145`).

### Changed

- Updated `LICENSE`, `pyproject.toml` and `karak/licensing.py` to the Karak Source-Available License granting MIT-style rights to everyone except Anthropic and OpenAI.
- Updated `Dockerfile` healthcheck to lightweight `karak status` and bumped `docker-compose.yml` image tag to `karak-guard:5.0.0`.
- Unified CLI state directory resolution across all v5 subcommands to default cleanly to `~/.karak`.
- Raised Layer 1 adapter timeout cap to 25 seconds for remote reasoning models.

### Security

- Bound `vault.enc` host fingerprints to stable cross-OS machine IDs with symlink-safe `0600` file writes.
- Enforced strict DNS-pinned SSRF filtering covering loopback, private ranges, IMDS, CGNAT, NAT64, IPv4-mapped IPv6, 6to4 and Teredo addresses.
- Hardened `karak console` with IPv6 `::1` support, fail-closed `--token-env`, server-side `/logout` revocation and `script-src 'none'` CSP headers.
- Enforced exact SHA-256 and public-bind scope matching on operator-approved port baselines.

## [4.0.0] - 2026-11-15

Release 4.0.0 introduced the always-idle security guard daemon, AppSec scanner, verified auto-patcher and MIT packaging.

### Added

- Always-idle `GuardDaemon` watching repository targets with zero idle model calls.
- Five-pass static AppSec scanner (`scanner.py`) with SARIF 2.1.0 export (`sarif.py`) and 7-stage 3-verifier auto-patcher (`autopatch.py`).
- Five-layer AI, RAG, MCP and A2A runtime shields (`ai_guard.py`, `rag_guard.py`, `mcp_guard.py`, `a2a_nhi_guard.py`, `ai_gateway.py`).
- Application-layer flood guard (`aof_guard.py`), AWS WAF adapter (`adapters/aws_waf.py`) and hardened `systemd`/`launchd` service rendering (`service.py`).
- MIT license packaging (`pyproject.toml`, `LICENSE`), container build (`Dockerfile`, `docker-compose.yml`) and offline Ed25519 SLA verifier (`licensing.py`).

## [3.0.0] - 2026-09-20

Scoped containment, workspace reconciliation and bounded worker supervision arrived in version 3.0.0.

### Added

- Scoped target enforcement and lease-backed containment controls.
- Human approval queue with strict identity validation and expiry handling.
- Bounded single-slot supervisor with leader term checks and SQLite hold restoration.
- Reconciliation, measurement and change-reporting pipelines across guarded workspaces.

## [2.0.0] - 2026-07-10

Reliable alert delivery, observation gap tracking and evidence corroboration landed in version 2.0.0.

### Added

- Bounded delivery retry loops with sender state persistence.
- Fail-closed observation gap raising when monitoring telemetry drops.
- Corroborated claim verification and formal declaration records.

## [1.0.0] - 2026-05-01

Initial release 1.0.0 shipped the core Karak guard runtime and HTTP edge protections.

### Added

- Append-only event journal, route inventory and notice feeds.
- Permit validation, WSGI edge protection middleware, egress filtering and status guard checks.
