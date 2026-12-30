# Karak v5 — System Architecture

> **Core Principle:** Deterministic code owns every security boundary, hold, perimeter block, containment lease, forensic custody seal, approval gate, and rollback. Optional BYO AI models operate strictly behind structural-only, zero-authority triage with **zero model calls while idle** and seamless fallback into **`DETERMINISTIC_SENTINEL_MODE`**.

Karak is an **MIT-licensed, cross-OS (Linux, macOS, Windows), local-first autonomous security guardian** protecting developer workstations, production servers, perimeter HTTP edges, AI/MCP/A2A runtimes, and applications against malware, covert spyware, and autonomous agent swarms.

---

## 1. High-Level System Topology

```mermaid
flowchart TB
    subgraph TURNKEY["1. Zero-Prompt Setup, Vault & Identity (`karak init` / `karak harden`)"]
        U1["onboard.py + hardening.py + service.py\nZero-Prompt Setup · Cross-OS CIS L1/L2 (Linux/macOS/Windows)\nEd25519 BaselineSeal (Verify-Only Pubkey in Daemon)"]
        U2["providers.py + pki_ca.py + jit_access.py\nUnified AES-256-GCM vault.enc (Headless -> VAULT_LOCKED)\n9 BYO AI Adapters · Private X.509 CA · Ephemeral SSH/DB/Cloud JIT"]
    end

    subgraph L0["2. Pure-Python Always-Idle L0 Sensors & OSS Orchestrator (0 Tokens · <1% CPU)"]
        L0A["adapters/host_os.py + device_ports.py + malware_guard.py + spyware_inspector.py\nLinux /proc+Netlink · macOS libproc+codesign · Win32 Direct WinDLL\n(pid,start_ns) · C2 Beacons · DNS · Persistence FIM · Umber Finch v1/v2"]
        L0B["aof_guard.py + edge.py + easm.py + deception.py\nKeysquid Swarm (ARTEX Cadence, 400/1600 404, 32-Race, Bulk Read)\nUniform Error Envelope · crt.sh EASM · Inert Honeyfiles & 127.0.0.1 Traps"]
        L0C["intel_collectors.py + threat_intel.py + intel_hub.py + oss_orchestrator.py\nPinned Tier-1 (KEV/OSV/EPSS/abuse.ch) · Quarantined Tier-2 OSINT\nSTIX/MISP/Sigma-AST/YARA/Suricata (2-Person Gate) · TOFU OSS Pins"]
    end

    subgraph PATROL["3. Autonomous Patrol, Risk & AI Shield (`karak patrol [--server] --watch`)"]
        P1["self_defense.py (Ed25519 Seal + Detached AuditAnchor + Watchdog)"]
        P2["patrol.py (Composes GuardDaemon + Atomic SQLite Token Ledger + Anti-Storm)"]
        P3["risk_engine.py + playbooks.py + ai_guard / mcp_guard / a2a_nhi_guard / scanner / autopatch"]
        P4{"Clean Idle / Triage / >=0.95?"}
        P5["IDLE FAST-PATH (0 Tokens)"]
        P6["Off-Loop Structural PatrolTriageEngine (0 Tools)\n-> DETERMINISTIC_SENTINEL_MODE on Cap / 429 / VAULT_LOCKED"]
    end

    subgraph RESPOND["4. Lawful Active Defense, Containment, Forensics & Command Console"]
        R1["active_defense.py + containment.py\nPerimeter Tarpit (<=128) · nftables/pf Redirect · Win BLOCK_ONLY\nconf>=0.95 & Verified Attribution -> Scoped 1h Containment + Rollback\n0.70..0.95 -> Canonical site/approvals.py Human HOLD"]
        R2["forensics.py + integrations.py + console.py\nPinned RDAP/ASN · JA3/JA4 · OS-Policy Volatile Capture · RFC 3161/SHA-256\nRFC 5965/AbuseIPDB/CERT · OTel Sidecar & SiemStreamSink · Console API"]
    end

    U1 --> P1
    U2 --> P6
    L0A --> P2
    L0B --> P2
    L0C --> P2
    P1 --> P2 --> P3 --> P4
    P4 -- "Clean" --> P5
    P4 -- "0.70..0.95" --> P6 --> R1
    P4 -- ">=0.95 & Verified" --> R1
    R1 --> R2
```

---

## 2. Core Architectural Planes

### Plane 1 — Zero-Prompt Autonomy, Unified AEAD Vault & Ed25519 Self-Defense
- **Modules:** `karak/onboard.py`, `karak/patrol.py`, `karak/guard_loop.py`, `karak/providers.py`, `karak/self_defense.py`, `karak/network_guard.py`
- **Unified AEAD Vault & 9 BYO AI Adapters (`providers.py`):** Encrypts BYO AI keys and runtime secrets across all 9 adapters (`anthropic`, `deepseek`, `gemini`, `local_openai`, `ollama`, `openai`, `openai_compatible`, `openrouter`, `xai`) in a single AES-256-GCM `vault.enc` with AAD binding, POSIX `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` / Windows reparse-point + strict NTFS ACL guards, `SecretBox` dynamic redaction, and non-blocking headless `VAULT_LOCKED` boot degrading directly to `DETERMINISTIC_SENTINEL_MODE` (with explicit downstream codes `ABUSE_REPORT_QUEUED_VAULT_LOCKED`, `PKI_RENEWAL_DEFERRED_VAULT_LOCKED`, `SIEM_STREAM_BUFFERED_VAULT_LOCKED`).
- **`openai_compatible` & `--uncensored` Zero-Authority Enclave (`providers.py`, `model_assurance.py`):** Remote `openai_compatible` endpoints enforce HTTPS-only SSRF/DNS-pinned transport (with optional `--no-api-key` keyless free-tier support), and `--uncensored` profiles run strictly inside the Zero-Authority Enclave (`tools: []` hardcoded, `tools`/`emit`/`tools_allowed` stripped, tool-call responses rejected via `HardProfileError`, 5-drill `provider qualify`, and deterministic L0 non-downgrade/anti-escalation clamping).
- **Asymmetric Self-Defense (`self_defense.py`):** Operator Ed25519 private signing key stays offline; daemon holds only `baseline_verify.pub` plus a detached signed `AuditAnchor` (detecting SQLite rollback/wipe -> `TAMPER_LOCKDOWN` with `0` model calls) and cross-OS `watchdog-check` (HMAC `heartbeat.json` + POSIX `ps state != T` / Windows `NtQuerySystemInformation` `WaitReason == 5`).
- **Patrol Composition & Fail-Closed Sensor Recovery (`patrol.py` + `guard_loop.py`):** `PatrolEngine` composes `GuardDaemon` via `run_embedded_tick()`, enforces atomic SQLite `BEGIN IMMEDIATE` spend reservations (`patrol_token_ledger`) and crash-persistent rate/anti-storm buckets, and sends strictly structural metadata to off-loop `PatrolTriageEngine`. Any sensor exception persists an active observation gap in `patrol_observation_gaps` (`HOLD:sensor:<name>`, `idle=False`, `0` LLM tokens, no spurious containment approvals, storing only `type(exc).__name__`), backs off exponentially (`5s -> 10s -> 20s -> 40s`), triggers bounded per-sensor backend self-healing, and clears via HMAC-chained `OBSERVATION_GAP_RECOVERED` once healthy.
- **DNS-Pinned Transport (`network_guard.py`):** `AssetGatedNetworkBackend` + `SafeHttpClient` validate DNS before socket dial, reject private/IMDS/CGNAT/NAT64/6to4/UDS targets, cap streaming size (`<=16 MiB`) and compression ratios (`20:1`), and expose immutable `PINNED_TIER1_ENDPOINTS` & `PINNED_RIR_RDAP_HOSTS`.

### Plane 2 — Cross-OS Endpoint, Port/C2/DNS, Anti-Malware, Umber Finch v1/v2 & eBPF
- **Modules:** `karak/adapters/host_os.py`, `karak/device_ports.py`, `karak/malware_guard.py`, `karak/spyware_inspector.py`, `karak/adapters/ebpf_runtime.py`
- **Zero-Callback-Thunk Cross-OS Collector (`adapters/host_os.py`):** Direct Linux `/proc`+Netlink+`inotify`, macOS self-calibrating `libproc`+merged `netstat -anv`+cached `codesign`+`kqueue <= 96`, and Windows direct `ctypes.WinDLL` (`argtypes`+`restype` ONLY—zero `CFUNCTYPE`/`WINFUNCTYPE`) with honest `CheckState.UNKNOWN` degradation on OS policy ceilings (`ERROR_ACCESS_DENIED` -> `ATTRIBUTION_DENIED_BY_OS_POLICY`, macOS `<private>` DNS redaction, `noatime`, Windows `NtfsDisableLastAccessUpdate`).
- **Endpoint & Spyware Detection:** `(pid, proc_start_ns)` attribution, `attribute_loopback_peer()`, wildcard/LLM port exposure, C2 `BeaconAnalyzer`, DNS tunneling, cross-OS persistence FIM with signed-vendor update downgrading, ClickFix/AMOS/JXA/`LD_PRELOAD`/`DYLD`/multi-store infostealer guards, Mach-O/ELF64/PE scanner, bounded `.asar` parser, Umber Finch v1/v2 `SidecarEntropyAnalyzer` (chunked `<16 KiB`, PNG pre/post-`IEND`, JPEG `APPn`/`COM`, WASM custom sections, encoded blobs, 5-cluster convergence + Zero-Disk RAM override), and Tetragon EDR tracing policies.

### Plane 3 — Keysquid Agent-Swarm Defense, Dual-Graph Truth, Threat Intel Hub & CT-Log EASM
- **Modules:** `karak/aof_guard.py`, `karak/edge.py`, `karak/evidence.py`, `karak/audit.py`, `karak/integrations.py`, `karak/threat_intel.py`, `karak/intel_collectors.py`, `karak/intel_hub.py`, `karak/easm.py`
- **Keysquid Swarm Shield (`aof_guard.py`, `edge.py`):** Preserves `recon_404_threshold=5` (`E58`) while adding `aof_keysquid_streaks` (`400` consecutive 404s -> `HTTP 429 + Retry-After >= 120s` across `>=2` pages; `1,600` -> `HARD_SWARM_CONTAIN`; 2xx resets; 401/403 preserve), `aof_read_volume` (`BULK_READ_EXFIL_ANOMALY` `>=500` distinct objects/300s or `>=5x p99` bytes), `ARTEX_THINK_RHYTHM`, `SWARM_PATH_ENUM`, `SWARM_ERROR_STORM`, `SWARM_RACE_BURST`, scoped `KEYSQUID_PROBE_SIGNATURE`, `AofMode.PASSIVE_CLASSIFY` OWASP tagging, `trusted_proxy_cidrs`-gated XFF/`Forwarded` IP extraction, and opt-in `uniform_error_envelope` (identical JSON, headers, and constant-floor timing across `401`/`403`/`404`/`422`).
- **Dual-Graph Truth & OTel/SIEM (`evidence.py`, `audit.py`, `integrations.py`):** Separates `ASSET_TRUTH_KINDS` (`Asset`, `Route`, `Dependency`—mutable only by `SHIPPED_ARTIFACT`/`CONTROLLED_REPLAY` + `OBSERVED`) from `EXPLORATION_KINDS` linked via `ANCHORS`; adds non-breaking `audit_otel_links` sidecar keeping 5-field `verify_audit_chain()` (`E34`) intact; provides `SiemStreamSink` (batched OTLP/CEF/Syslog-TLS with `siem_stream_cursor` checkpoint & bounded backpressure).
- **Live Threat Intel, 2-Person Intel Hub & EASM (`threat_intel.py`, `intel_collectors.py`, `intel_hub.py`, `easm.py`):** Atomic `sync_generation` swap + `<40%` shrinkage guard across 7 pinned Tier-1 feeds; XXE-proof `expat` RSS/Atom + X API v2 + Nitter Tier-2 radar with Anti-Sybil scoring (`<=0.20` unverified, `0.00` injection, corroborated read-only `spyware_inspector` audit); pure-Python STIX 2.1, MISP, YARA, Suricata, and bounded Sigma AST (max depth 8, ReDoS guard, unsupported aggregations -> `CheckState.UNKNOWN`) behind distinct 2-person human approval (`STAGED -> APPROVED_1 -> ACTIVE`) + ATT&CK Navigator export; pinned `crt.sh` CT-log EASM (`easm_assets`, offline -> `CheckState.UNKNOWN`).

### Plane 4 — Deception, Private PKI CA, Ephemeral JIT Access & Cross-OS Server Hardening
- **Modules:** `karak/deception.py`, `karak/pki_ca.py`, `karak/jit_access.py`, `karak/hardening.py`, `karak/service.py`
- **Deception (`deception.py`):** Inert clearly marked honeyfiles (forbidding `id_rsa*` and restricted sanctuary paths, macOS Spotlight/binary-plist Time Machine exclusions, startup `atime` self-test, SIP `mdworker_shared` read-only suppression, wire honeytoken matching) and `127.0.0.1`-only decoy listeners (`7890`/`11434`/`27042`) with `150ms` hold-open peer attribution and Ollama `GET /api/tags` (`LOW`) vs `POST /api/generate` (`CRITICAL`) split.
- **PKI, JIT & Hardening (`pki_ca.py`, `jit_access.py`, `hardening.py`, `service.py`):** Offline Root + Name-Constrained Intermediate CA + ACME HTTP-01/DNS-01 + `<=30%` TTL auto-renewal; ephemeral DB/Cloud/GitHub leases (`jit_leases`) + pure-Python OpenSSH `ssh-ed25519-cert-v01@openssh.com` User/Host CA (`<=15m`) & KRL; Linux/macOS/Windows CIS L1/L2 auditing + anti-lockout SSH/firewall hardening (`nftables`, `pf`, Windows `BLOCK_ONLY`); `systemd` `unprivileged` (`E69`) vs `system_enforcer` profiles, `launchd`, and pure-Python Windows Task Scheduler XML.

### Plane 5 — OSS Orchestration, Quantitative Risk, Playbooks, Lawful Active Defense & Forensics
- **Modules:** `karak/oss_orchestrator.py`, `karak/risk_engine.py`, `karak/playbooks.py`, `karak/active_defense.py`, `karak/containment.py`, `karak/forensics.py`
- **OSS Orchestrator (`oss_orchestrator.py`):** Auto-detects and TOFU-pins installed OSS tools (`oss_tool_pins`) checking POSIX `st_mode & 0o022 == 0` and owner across resolved `realpath` + every parent directory (passing Homebrew `0777` symlinks while rejecting writable targets/dirs) and Windows ACLs; falls back cleanly to pure-Python engines on drift (`OSS_TOOL_BINARY_DRIFT`).
- **FAIR Risk & Playbooks (`risk_engine.py`, `playbooks.py`):** Seeded deterministic PERT/triangular FAIR Monte Carlo (`n=2000`, finite-math guarded, `CheckState.UNKNOWN` uncertainty widening) + CVSS 3.1 + CTEM + NIST CSF 2.0 + MITRE D3FEND residual-risk delta; 10 deterministic DFIR/Hunting/Forensics/Risk playbooks mapped to ATT&CK, D3FEND, ATLAS, F3, CSF 2.0, and AI RMF at `0` tokens.
- **Lawful Active Defense, Scoped Containment & Forensics (`active_defense.py`, `containment.py`, `forensics.py`):** Zero hack-back. Bounded `TarpitListener` (`max_concurrent=128`, `bytes_out <= 512`), live dynamic safe-lists, confidence-gated (`>=0.95` & verified attribution) scoped 1-hour atomic containment (strictly scoped revocation so unauthenticated 404 floods never wipe global leases) with pre-written rollback; passive RDAP (`PINNED_RIR_RDAP_HOSTS` redirect guard), passive DNS, JA3/JA4, OS-policy volatile capture (`MEMORY_CAPTURE_BLOCKED_BY_OS_POLICY` -> `CheckState.UNKNOWN`), RFC 3161/SHA-256 + Ed25519 custody dossiers, and peer-socket-verified RFC 5965 / AbuseIPDB / CERT abuse report packs with 24h cooldown and grace-window cancellation.

### Plane 6 — 5-Layer AI/MCP/A2A Shield, 5-Pass Scanner, 7-Stage Auto-Patcher & Command Console
- **Modules:** `karak/ai_guard.py`, `karak/rag_guard.py`, `karak/mcp_guard.py`, `karak/a2a_nhi_guard.py`, `karak/ai_gateway.py`, `karak/llm_pool.py`, `karak/model_assurance.py`, `karak/scanner.py`, `karak/agentic_supply_chain.py`, `karak/autopatch.py`, `karak/sarif.py`, `karak/console.py`, `karak/site/approvals.py`, `karak/licensing.py`, `karak/redteam.py`
- **Command Console (`console.py` / `karak console`):** Loopback-only (`127.0.0.1`/`::1`) server with constant-time Bearer auth + zero-JS `HttpOnly; SameSite=Strict` cookie login (`GET/POST /login`, `POST /logout`), strict CSRF (`X-Karak-CSRF` / form `csrf_token`) on all POST mutations, CSP `script-src 'none'` / `X-Frame-Options: DENY`, full HTML XSS escaping, and matching CLI human-approval workflow (`karak approvals list|approve|deny`) across:
  - `GET /`, `GET /login`, `POST /login`, `POST /logout`, `POST /ui/approvals/decide`
  - `GET /api/v1/status`, `GET /api/v1/compliance`
  - `GET /api/v1/patrol/status`, `GET /api/v1/risk/summary`, `GET /api/v1/forensics/dossiers`
  - `POST /api/v1/approvals/decide`, `POST /api/v1/intel/promote`, `POST /api/v1/deception/allow`, `POST /api/v1/intel-hub/approve`, `POST /api/v1/containment/rollback`

---

## 3. Cross-OS Capability Matrix

| Capability | Linux | macOS | Windows |
|---|---|---|---|
| **Daemon (`service.py`)** | `systemd` (`unprivileged` or `system_enforcer`) | `launchd` `LaunchAgent` / `LaunchDaemon` | Pure-Python **Task Scheduler XML** (`NT AUTHORITY\SYSTEM` or `LeastPrivilege`) |
| **Firewall & Active Defense** | `nftables` `inet karak_guard` (`drop` + `redirect`) | `pf` `com.apple/karak` (`block drop quick` + `rdr pass`) | **`BLOCK_ONLY`** (WFP / `New-NetFirewallRule`) + `127.0.0.1` decoys; conditional `rdr` -> `CheckState.UNKNOWN` (never `netsh portproxy`) |
| **Process ID & Suspend** | `/proc/<pid>/*` + `SIGSTOP`/`SIGCONT` | `libproc` + `codesign` + `SIGSTOP`/`SIGCONT` | Direct `WinDLL` `GetProcessTimes` (`ERROR_ACCESS_DENIED` -> `CheckState.UNKNOWN`) + `NtSuspendProcess` |
| **Symlink & ACL Safety** | `O_NOFOLLOW` + `0o600`/`0o700` | `O_NOFOLLOW` + `0o600`/`0o700` | `Path.is_symlink()` + `FILE_ATTRIBUTE_REPARSE_POINT` + NTFS ACLs |
| **Watchdog Liveness** | `heartbeat.json` + `ps -o state=` (`!= T`) | `heartbeat.json` + `ps -o state=` (`!= T`) | `heartbeat.json` + `NtQuerySystemInformation` (`WaitReason == 5`) |
| **Persistence & Honeyfiles** | `inotify` + `systemd`/`cron`/`ld.so.preload` | `kqueue <= 96` + `LaunchAgents`/`Daemons`/BTM + Spotlight/TM exclusions | `ReadDirectoryChangesW` + Event `4663`/SACL/`NtfsDisableLastAccessUpdate` fallback + Registry/Tasks/Services/WMI |

---

## 4. Verification Gates (100% Offline CI)

- **Full unit, security & cross-OS regression suite:** `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests`
- **145 adversarial + positive-control red-team evals (`E01`–`E145`):** `python3 -B -m karak.redteam`
- **Static analysis & secret hygiene:** `ruff check karak tests`, `ty check`, `gitleaks dir --no-banner --redact`
- **Self-health & 0-token idle patrol check:** `karak doctor`, `karak audit karak`, `karak patrol --once --mode deterministic --json`
