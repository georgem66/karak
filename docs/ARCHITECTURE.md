# Karak v5 system architecture

![Karak v5 architecture](karak_v5_guard_architecture.png)

Deterministic Python code owns every security boundary, containment lease, custody seal, approval gate and rollback path. Optional AI models hold zero enforcement authority. Clean hosts trigger zero model calls. If budgets end or keys stay locked, patrol enters `DETERMINISTIC_SENTINEL_MODE` automatically.

Karak ships under the Karak Source-Available License for Linux, macOS and Windows workstations and servers. Everyone except Anthropic and OpenAI holds permissive rights. Each component runs locally first. Host sensors, edge guards, code scanners and AI shields stop malware, spyware and automated swarms.

## High-level topology

Six planes divide passive observation from active enforcement. Deterministic sensors run first. Escalation starts only when local rules confirm anomalous state.

![Six-plane module map](diagrams/karak_six_plane_modules.png)

```mermaid
flowchart TB
    subgraph PLANE1["Plane 1: Setup, Vault and Self-Defense"]
        U1["onboard.py + service.py + self_defense.py"]
        U2["providers.py + network_guard.py (AES-256-GCM vault.enc)"]
    end

    subgraph PLANE2["Plane 2: Cross-OS Host EDR and Spyware"]
        L0A["adapters/host_os.py + device_ports.py"]
        L0B["malware_guard.py + spyware_inspector.py + ebpf_runtime.py"]
    end

    subgraph PLANE3["Plane 3: Edge Swarm Shield, Dual-Graph and Intel"]
        L0C["aof_guard.py + edge.py + evidence.py + audit.py"]
        L0D["threat_intel.py + intel_collectors.py + intel_hub.py + easm.py"]
    end

    subgraph PLANE4["Plane 4: Deception, PKI, JIT and Hardening"]
        D1["deception.py + pki_ca.py + jit_access.py + hardening.py"]
    end

    subgraph PLANE5["Plane 5: Patrol, OSS Tools, Risk and Active Defense"]
        P1["patrol.py + guard_loop.py + oss_orchestrator.py"]
        P2["risk_engine.py + playbooks.py + active_defense.py + containment.py + forensics.py"]
    end

    subgraph PLANE6["Plane 6: AI Shield, Auto-Patcher and Console"]
        A1["ai_guard.py + rag_guard.py + mcp_guard.py + a2a_nhi_guard.py + ai_gateway.py"]
        A2["scanner.py + autopatch.py + console.py + site/approvals.py"]
    end

    U1 --> P1
    U2 --> P1
    L0A --> P1
    L0B --> P1
    L0C --> P1
    L0D --> P1
    D1 --> P1
    P1 --> P2
    P1 --> A1
    P2 --> A2
```

## Defensive swarm escalation sequence

Idle cycles run deterministic Python sensors and exit with zero token spend. Suspicious signals trigger a synchronous hold first. Optional model triage runs off the critical enforcement path in two bounded tiers.

![Zero-Authority Enclave and escalation ladder](diagrams/karak_escalation_enclave.png)

```mermaid
sequenceDiagram
    participant L0 as "L0 Passive Sensors (0 Tokens)"
    participant P as "PatrolEngine (SQLite Ledger)"
    participant L1 as "L1 Triage (tools=[], <=25s)"
    participant L2 as "L2 Deep Assurance (tools=[], <=45s)"
    participant AP as "3-Verifier Auto-Patcher"
    participant GATE as "Human / 2-Person Gate"
    participant RESP as "Containment + Forensics"

    L0->>P: Emit structural signal + confidence
    alt Clean host state
        P-->>L0: Idle fast-path (0 tokens spent)
    else Sensor exception
        P->>P: Persist patrol_observation_gaps HOLD + backoff
    else Moderate signal (0.70 to 0.95)
        P->>L1: Send redacted structural envelope
        L1-->>P: Advisory rank (no downgrade allowed)
        opt L1 action is ESCALATE or severity is CRITICAL
            P->>L2: Bounded deep assurance check
            L2-->>P: Secondary advisory record
        end
        P->>GATE: Open pending approval request
        GATE->>RESP: Human approval triggers scoped action
    else High-confidence verified signal (>=0.95)
        P->>RESP: Execute scoped 1-hour containment + rollback manifest
        P->>AP: Stage fix and run 3 deterministic verifiers
        RESP->>RESP: Seal RFC 3161 + Ed25519 forensic dossier
    end
```

When L1 returns `ESCALATE` or a signal carries `CRITICAL` severity, `PatrolEngine` invokes a bounded L2 deep assurance call. Neither tier holds tool access. Deterministic monotonicity blocks any model attempt to downgrade a hold or trigger unverified containment.

## Core architecture planes

### Plane 1: zero-prompt autonomy, vault and self-defense

Six modules manage bootstrap, secrets, transport and daemon integrity.

- `karak/onboard.py` and `karak/patrol.py`
- `karak/guard_loop.py` and `karak/providers.py`
- `karak/self_defense.py` and `karak/network_guard.py`

All provider keys and runtime secrets live inside one AES-256-GCM file named `vault.enc`. Nine adapters share that vault: `anthropic`, `deepseek`, `gemini`, `local_openai`, `ollama`, `openai`, `openai_compatible`, `openrouter` and `xai`. Each save generates a fresh 96-bit nonce and binds canonical KDF parameters into AAD. POSIX writers enforce `O_NOFOLLOW` and `0600`. Windows writers verify reparse points before resolution and apply strict NTFS access lists. Headless boots stay safe. Without an unlocked key, the vault returns `VAULT_LOCKED` and shifts downstream jobs into `DETERMINISTIC_SENTINEL_MODE`. Explicit codes track queued state: `ABUSE_REPORT_QUEUED_VAULT_LOCKED`, `PKI_RENEWAL_DEFERRED_VAULT_LOCKED` and `SIEM_STREAM_BUFFERED_VAULT_LOCKED`.

Remote `openai_compatible` adapters accept HTTPS targets only over DNS-pinned transport. Keyless free tiers work with `--no-api-key`. Uncensored profiles run inside the Zero-Authority Enclave in `providers.py` and `model_assurance.py`. That enclave hardcodes `tools: []`, strips tool parameters and rejects tool calls with `HardProfileError`. Five qualification drills run before activation.

Operator Ed25519 keys stay offline. Only `baseline_verify.pub` and a detached signed `AuditAnchor` load into the daemon. Tampered SQLite history trips `TAMPER_LOCKDOWN` with zero model calls. Watchdog checks verify HMAC-signed `heartbeat.json` stamps against live OS process state (`ps` outside `T` or Windows `WaitReason` 5).

`PatrolEngine` composes `GuardDaemon` through `run_embedded_tick()`. Atomic SQLite `BEGIN IMMEDIATE` transactions in `patrol_token_ledger` enforce daily and monthly spend limits. Sensor failures write `HOLD:sensor:<name>` into `patrol_observation_gaps` with zero LLM calls and only the exception class name. Retry backoff doubles across `5s`, `10s`, `20s` and `40s` while bounded backend self-healing runs. Recovery logs an HMAC-chained `OBSERVATION_GAP_RECOVERED` record.

`AssetGatedNetworkBackend` and `SafeHttpClient` in `network_guard.py` pin DNS answers before socket dial. Unscoped internal connections fail closed. Blocked ranges cover loopback, RFC 1918, IMDS, CGNAT, NAT64, 6to4, Teredo and Unix sockets. Streaming readers cap body size at 16 MiB and compression ratios at 20 to 1. Pinned hosts stay immutable inside `PINNED_TIER1_ENDPOINTS` and `PINNED_RIR_RDAP_HOSTS`.

### Plane 2: cross-OS host EDR, ports, anti-malware and covert spyware

Five modules observe the host kernel and userland.

- `karak/adapters/host_os.py` and `karak/device_ports.py`
- `karak/malware_guard.py` and `karak/spyware_inspector.py`
- `karak/adapters/ebpf_runtime.py`

Each OS backend collects sockets, processes and file events without foreign callback thunks. Linux reads `/proc`, Netlink and `inotify`. macOS calls `libproc`, merges `netstat -anv`, caches `codesign` checks and caps `kqueue` descriptors at 96. Windows invokes direct `ctypes.WinDLL` functions with explicit `argtypes` and `restype` and zero `CFUNCTYPE` allocations. Restricted OS metadata returns `CheckState.UNKNOWN` with exact limitation codes such as `ATTRIBUTION_DENIED_BY_OS_POLICY`.

Process attribution binds every socket and file event to `(pid, proc_start_ns)` so PID reuse never confuses identity. `device_ports.py` flags wildcard binds, exposed local LLM ports, `attribute_loopback_peer()` callers, C2 beacons and DNS tunnels. Operator port baselines require `approved_by == "operator"`, non-temporary paths, exact SHA-256 digests and matching interface scope. Binary drift fires `CRITICAL LISTENER_BINARY_HIJACK`.

`malware_guard.py` audits persistence across LaunchAgents, LaunchDaemons, systemd units, cron, Registry keys, tasks, WMI and shell profiles. Shell targets break vendor trust. Signed updates stay flagged when targeting interpreters such as `/bin/sh` or `osascript`. Dedicated detectors catch pipe-to-shell lures, JXA droppers, `LD_PRELOAD`, `DYLD` hijacking and credential theft. `spyware_inspector.py` inspects Mach-O, ELF64, PE and bounded `.asar` files with `RecursionError` guards. `SidecarEntropyAnalyzer` scans chunked blobs under 16 KiB, PNG `IEND` trailers, JPEG segments, WASM sections and memory overrides. `ebpf_runtime.py` writes validated Tetragon policies.

### Plane 3: edge swarm shield, dual-graph truth, threat intel and EASM

Nine modules guard HTTP edges, evidence integrity and intelligence feeds.

- `karak/aof_guard.py`, `karak/edge.py`, `karak/evidence.py`, `karak/audit.py` and `karak/integrations.py`
- `karak/threat_intel.py`, `karak/intel_collectors.py`, `karak/intel_hub.py` and `karak/easm.py`

Edge defenses in `aof_guard.py` and `edge.py` keep the 5-hit recon threshold and add `aof_keysquid_streaks` plus `aof_read_volume`. Reaching 400 consecutive `404` responses arms `HTTP 429` with `Retry-After` of 120 seconds across 2 pages. Reaching 1,600 consecutive `404` responses fires `HARD_SWARM_CONTAIN` scoped strictly to that source IP. Any `2xx` response resets the streak. Both `401` and `403` preserve the counter.

Additional detectors catch think-then-act cadence, `SWARM_PATH_ENUM`, `SWARM_ERROR_STORM`, `SWARM_RACE_BURST` and scoped probe signatures. `BULK_READ_EXFIL_ANOMALY` fires at 500 distinct objects in 300 seconds or 5 times the p99 byte baseline. `AofMode.PASSIVE_CLASSIFY` tags OWASP categories without blocking benign text. Forwarding headers require `trusted_proxy_cidrs`. Unauthenticated AWS WAF client IP headers stay ignored unless an HMAC key or explicit trust flag is active. Opt-in `uniform_error_envelope` emits identical JSON, headers and constant-floor latency across `401`, `403`, `404` and `422`.

`evidence.py` enforces dual-graph separation. `ASSET_TRUTH_KINDS` (`Asset`, `Route`, `Dependency`) accept writes only from `SHIPPED_ARTIFACT` or `CONTROLLED_REPLAY` at `OBSERVED` confidence. Hypotheses and findings stay in `EXPLORATION_KINDS` and link through `ANCHORS`. Trace links stay separate. `audit.py` keeps the 5-field `verify_audit_chain()` schema intact and queries `audit_otel_links` in static 500-row batches. `integrations.py` joins those links during OTLP export and streams OTLP, CEF and Syslog-TLS over DNS-pinned transports.

`threat_intel.py` and `intel_collectors.py` sync 7 pinned Tier-1 feeds using monotonic `sync_generation` swaps and a 40 percent shrinkage guard. Tier-2 RSS, Atom, Nitter and X API v2 collectors run an XXE-proof `expat` parser. Unverified accounts never exceed trust score `0.20`. Untrusted RSS author tags never corroborate unless the feed host appears in `trusted_feed_domains`. Corroborated trusted posts run read-only `spyware_inspector` audits without auto-blocking.

`intel_hub.py` parses STIX 2.1, MISP, YARA, Suricata and bounded Sigma ASTs (depth 8, node cap 128, iterative evaluation). Every bundle passes ReDoS checks, safe-list CIDR checks and a 2-person human gate (`STAGED`, `APPROVED_1`, `ACTIVE`). Navigator layers export automatically. Approved bundles generate MITRE ATT&CK Navigator v4.5 JSON layers. `easm.py` scans pinned `crt.sh` logs into `easm_assets` and degrades offline to `CheckState.UNKNOWN`.

### Plane 4: deception, private PKI, JIT access and server hardening

Five modules deploy active traps and cryptographic identity controls.

- `karak/deception.py`, `karak/pki_ca.py` and `karak/jit_access.py`
- `karak/hardening.py` and `karak/service.py`

`HoneyfileManager` deploys clearly marked inert decoys and rejects real SSH names such as `id_rsa*`. On macOS it writes `.metadata_never_index` and calls `libSystem.B.dylib` `setxattr` with `XATTR_NOFOLLOW` for Time Machine exclusion. Startup `atime` tests report `CheckState.UNKNOWN` on `noatime` mounts or Windows `NtfsDisableLastAccessUpdate`. Benign read suppression requires Apple platform binaries under `/System/Library/` with empty `team_id` and `com.apple` prefix signatures. Third-party impostors fire `CRITICAL` alerts.

`LocalhostHoneypotManager` binds `127.0.0.1` ports (`7890`, `11434`, `27042`) and skips occupied or proxy-configured ports. Peer attribution holds sockets 150 ms. Ollama decoys split `GET /api/tags` (`LOW`) from `POST /api/generate` (`CRITICAL`).

`pki_ca.py` keeps the Offline Root CA key exclusively in `operator_keys/pki_root_ca.key` at mode `0600`. Name-Constrained Intermediate CAs sign short-lived leaf certificates and renew at 30 percent remaining TTL. ACME URLs stay origin-pinned. `jit_access.py` issues ephemeral database, cloud, GitHub and OpenSSH `ssh-ed25519-cert-v01@openssh.com` credentials up to 15 minutes with KRL revocation.

`hardening.py` runs Linux, macOS and Windows CIS Level 1 and Level 2 audits. Applied SSH and firewall plans (`nftables`, `pf`, Windows `BLOCK_ONLY`) snapshot live kernel rules first. Failed checks trigger instant rollback. `service.py` renders and installs `systemd`, `launchd` and UTF-8 Windows Task Scheduler XML units.

### Plane 5: OSS orchestration, FAIR risk, playbooks, active defense and forensics

Six modules coordinate external scanners, risk math and incident response.

- `karak/oss_orchestrator.py`, `karak/risk_engine.py` and `karak/playbooks.py`
- `karak/active_defense.py`, `karak/containment.py` and `karak/forensics.py`

`oss_orchestrator.py` discovers installed security binaries and pins resolved SHA-256 digests in `oss_tool_pins`. Parent directory permissions stay locked. Binary drift emits `OSS_TOOL_BINARY_DRIFT` and switches back to built-in Python engines.

`risk_engine.py` runs seeded PERT and triangular FAIR Monte Carlo simulations (`n=2000`) with finite-math guards. Output includes CVSS 3.1, CTEM priority, NIST CSF 2.0 posture and MITRE D3FEND residual-risk deltas. Unknown states widen upper risk bounds. `playbooks.py` runs 10 deterministic DFIR, threat-hunting, forensics and risk playbooks at zero token cost.

Lawful active defense forbids hack-back. `TarpitListener` caps concurrency at 128 sockets and outbound replies at 512 bytes. `containment.py` checks dynamic safe-lists and reserves blast-radius slots inside SQLite `BEGIN IMMEDIATE` transactions before OS calls. Scoped containment requires confidence `>= 0.95`. Every lease stores a per-lease rollback plan that preserves unrelated firewall rules.

`forensics.py` pulls passive RDAP from `PINNED_RIR_RDAP_HOSTS`, records passive DNS and JA3/JA4 data and captures OS-permitted volatile state. Custody seals bind every artifact. Bundles carry SHA-256 hashes, `messageImprint` plus `nonce` bound RFC 3161 timestamps and Ed25519 signatures. Staged RFC 5965, AbuseIPDB and CERT reports wait through a grace window and enforce a 24-hour cooldown.

### Plane 6: AI shield, 5-pass scanner, 7-stage auto-patcher and console

Fifteen modules harden AI pipelines, application source code and operator workflows.

- `karak/ai_guard.py`, `karak/rag_guard.py`, `karak/mcp_guard.py`, `karak/a2a_nhi_guard.py` and `karak/ai_gateway.py`
- `karak/llm_pool.py`, `karak/model_assurance.py`, `karak/scanner.py`, `karak/agentic_supply_chain.py` and `karak/autopatch.py`
- `karak/sarif.py`, `karak/console.py`, `karak/site/approvals.py`, `karak/licensing.py` and `karak/redteam.py`

`ai_gateway.py` proxies OpenAI Chat, OpenAI Responses, Anthropic and Ollama payloads over a thread-safe `ThreadingHTTPServer`. Upstream traffic runs through DNS-pinned `SafeHttpClient`. Inbound scrubbing inspects `instructions`, `system`, `prompt`, `messages` and list-typed `input` recursively. Circuit breakers enforce RPM, TPM and USD caps while validating `output[].function_call` and Ollama `message.tool_calls`. `scanner.py` runs 5 deterministic passes and `autopatch.py` runs 7 remediation stages behind 3 deterministic verifiers.

`console.py` serves a loopback-only (`127.0.0.1` or `::1`) zero-JavaScript interface. HTTP headers enforce `script-src 'none'`, `X-Frame-Options: DENY` and `Cache-Control: no-store`. Operators sign in with Bearer headers or HMAC-SHA256 `HttpOnly` and `SameSite=Strict` cookies revoked server-side on `POST /logout`. Every state-changing POST requires CSRF verification. Prefix checks reject `agent`, `llm`, `bot`, `model` and `ai` identities across all symbol delimiters.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Render zero-JS status and approval dashboard |
| `/login` | `GET`, `POST` | Authenticate human operator and set HMAC session cookie |
| `/logout` | `POST` | Revoke active server session and clear cookie |
| `/ui/approvals/decide` | `POST` | Approve or deny a pending request from browser UI |
| `/api/v1/status` | `GET` | Read live patrol mode, audit chain health, holds and pending approvals |
| `/api/v1/compliance` | `GET` | Export framework posture summary |
| `/api/v1/patrol/status` | `GET` | Read live patrol cycle mode, vault state, spend ledger and OSS pins |
| `/api/v1/risk/summary` | `GET` | Read FAIR exposure summary and CTEM posture |
| `/api/v1/forensics/dossiers` | `GET` | List verified forensic custody dossiers and check states |
| `/api/v1/approvals/decide` | `POST` | Decide pending approval via Bearer token and `X-Karak-CSRF` |
| `/api/v1/intel/promote` | `POST` | Promote quarantined Tier-2 OSINT candidate as human operator |
| `/api/v1/deception/allow` | `POST` | Add validated `comm`, `exe_sha256`, `exe_path` or `signing_id` allowlist entry |
| `/api/v1/intel-hub/approve` | `POST` | Advance 2-person distinct-operator Threat Intel Hub bundle gate |
| `/api/v1/containment/rollback` | `POST` | Reverse active containment lease and cancel staged abuse reports |

## Cross-OS capability matrix

Platform behavior stays transparent across Linux, macOS and Windows. Kernel ceilings degrade honestly to `CheckState.UNKNOWN` instead of faking clean results.

| Capability | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Daemon (`service.py`) | `systemd` (`unprivileged` or `system_enforcer`) | `launchd` `LaunchAgent` or `LaunchDaemon` | Pure-Python UTF-8 Task Scheduler XML |
| Firewall and active defense | `nftables` `inet karak_guard` (`drop` and per-lease `redirect`) | `pf` `com.apple/karak` (`block drop quick` and per-lease `rdr`) | `BLOCK_ONLY` (`New-NetFirewallRule`) plus `127.0.0.1` decoys (never `netsh portproxy`) |
| Process identity and freeze | `/proc/<pid>` plus `SIGSTOP` and `SIGCONT` | `libproc`, `codesign`, `SIGSTOP` and `SIGCONT` | Direct `WinDLL` `GetProcessTimes` and `NtSuspendProcess` (`ERROR_ACCESS_DENIED` maps to `UNKNOWN`) |
| File and symlink safety | `O_NOFOLLOW`, `O_BINARY` and mode `0600` or `0700` | `O_NOFOLLOW`, `O_BINARY` and mode `0600` or `0700` | Pre-resolve `FILE_ATTRIBUTE_REPARSE_POINT`, `O_BINARY` and NTFS ACLs |
| Watchdog liveness | `heartbeat.json` and `ps -o state=` not `T` | `heartbeat.json` and `ps -o state=` not `T` | `heartbeat.json` and `NtQuerySystemInformation` (`WaitReason == 5`) |
| Persistence and honeyfiles | `inotify`, `systemd`, `cron` and `ld.so.preload` | `kqueue <= 96`, LaunchAgents/Daemons, Spotlight and `libSystem` `setxattr` | Overlapped `ReadDirectoryChangesW`, Event `4663`/SACL and Registry/Tasks/Services/WMI |

## Offline CI verification gates

Every release must pass 6 offline checks with zero network access. One failure blocks merges.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests
python3 -B -m karak.redteam
ruff check karak tests
ty check
python3 -B -m karak.cli audit karak
gitleaks dir --no-banner --redact
```

Run `karak doctor` locally after install. Follow with `karak patrol --once --mode deterministic --json` to confirm zero idle token spend and an intact HMAC chain.
