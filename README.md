# Karak v5 — Autonomous Cross-OS Device, Server & Agent-Swarm Security Guardian

Karak is an **MIT-licensed, zero-prompt, cross-OS (Linux, macOS, Windows) autonomous security guardian** spanning endpoint, server, perimeter, and AI-era workloads. Install Karak, run a single turnkey command (`karak init` / `karak up` / `karak harden`), and leave it standing continuous watch (`karak patrol [--server] --watch`) with **zero prompts**, **zero idle model tokens**, **pure-Python core execution** (with optional TOFU-pinned OSS orchestration), and **145 closed-loop CI red-team evals (`E01`–`E145`)**.

> **Core rule:** Prompts are soft guidance, never a security boundary. Every hold, perimeter block, containment action, cryptographic audit chain, and rollback runs in deterministic code—with optional BYO models strictly behind structural-only, zero-authority triage that degrades cleanly to **`DETERMINISTIC_SENTINEL_MODE`** on headless boot (`VAULT_LOCKED`), quota exhaustion, or absent keys.

---

## 1. What Karak v5 Defends

1. **Zero-Prompt Turnkey Autonomy & `DETERMINISTIC_SENTINEL_MODE`** (`onboard.py`, `patrol.py`, `providers.py`, `self_defense.py`):
   - Single-command `karak init` / `karak up` provisions a unified AES-256-GCM AEAD vault (`vault.enc`), clean host/port/persistence/app baselines, asymmetric Ed25519 `BaselineSeal` (verify-only public key in the daemon), detached `AuditAnchor`, and OS daemon unit.
   - Multi-cadence `PatrolEngine` composes always-idle `GuardDaemon` (`<1%` idle CPU, **0 LLM tokens**), persists fail-closed sensor observation gaps (`patrol_observation_gaps` -> `HOLD:sensor:<name>`) with self-healing recovery across restarts, enforces SQLite `BEGIN IMMEDIATE` token/USD caps (`$2/day`, `$20/mo`) + 4-layer anti-storm shield, supports **9 BYO AI providers** (including HTTPS `openai_compatible` and `--uncensored` models strictly inside the Zero-Authority Enclave), and degrades cleanly to `DETERMINISTIC_SENTINEL_MODE` whenever keys are absent, exhausted, or locked (`VAULT_LOCKED`) without ever failing open.
2. **Cross-OS Endpoint, Port, C2 Beacon, Anti-Malware & Umber Finch v1/v2 Defense** (`adapters/host_os.py`, `device_ports.py`, `malware_guard.py`, `spyware_inspector.py`, `adapters/ebpf_runtime.py`):
   - **Linux, macOS, and Windows** native collectors with zero paid Apple entitlements, zero kernel drivers, and a strict **zero `ctypes.CFUNCTYPE`/`WINFUNCTYPE` callback-thunk invariant** (`MemoryDenyWriteExecute=yes` preserved).
   - PID-reuse-safe `(pid, proc_start_ns)` attribution + `codesign`/Authenticode verification, listener CDHash hijack & wildcard LLM exposure (`11434`/`8000`/`1234`), periodic C2 beaconing (`CV < 0.30`), DNS tunneling (with honest `CheckState.UNKNOWN` degradation on macOS `<private>` redactions), cross-OS persistence FIM, ClickFix/AMOS/JXA/`DYLD`/`LD_PRELOAD`/multi-store infostealer detection, and pure-Python Mach-O/ELF64/PE scanning.
   - **Covert Desktop Spyware ("Umber Finch" v1 & v2):** Bounded `.asar` inspection (traversal/symlink/OOB rejection), uniform-ciphertext sidecar & chunk-aggregate detection, PNG pre/post-`IEND` & JPEG `APPn`/`COM` stego inspection, WASM encrypted custom sections, encoded blobs, 5-cluster convergence scoring (`0..100`), and Zero-Disk RAM override.
3. **Keysquid Agent-Swarm Defense, Dual-Graph Truth, OTel/SIEM & 2-Person Threat Intel Hub** (`aof_guard.py`, `edge.py`, `evidence.py`, `audit.py`, `integrations.py`, `intel_collectors.py`, `intel_hub.py`, `easm.py`):
   - **Keysquid Swarm Shield:** Detects ARTEX "think-then-act" cadence (`>=12` reqs `<=1.5s` apart across `20–38s` pauses), `>=100` paths/min, `>=50` errors/min, `>=32` race bursts, scoped probe signatures, `400`-streak `HTTP 429 + Retry-After >= 120s` across `>=2` pages & `1,600`-streak 1h containment, silent `200 OK` bulk read-exfiltration, opt-in uniform error envelopes, `trusted_proxy_cidrs`-gated XFF/`Forwarded` IP extraction, `PASSIVE_CLASSIFY` OWASP tagging, and `crt.sh` CT-log EASM.
   - **Dual-Graph Asset Truth & 2-Person Threat Intel Hub:** Enforces `ASSET_TRUTH_KINDS` (`Asset`, `Route`, `Dependency`) writable only by `SHIPPED_ARTIFACT`/`CONTROLLED_REPLAY` + `OBSERVED` vs `EXPLORATION_KINDS`; pure-Python STIX 2.1, MISP, YARA, Suricata, and bounded-AST Sigma (max depth 8, ReDoS guard, unsupported aggregations -> `CheckState.UNKNOWN`) behind a distinct 2-person human gate (`STAGED -> APPROVED_1 -> ACTIVE`) + MITRE ATT&CK Navigator export.
   - **OTel Sidecar & `SiemStreamSink`:** Non-breaking `audit_otel_links` sidecar preserving the 5-field HMAC `ai_audit_log` chain (`E34`), plus batched OTLP/CEF/Syslog-TLS streaming with SQLite cursor checkpointing and `SIEM_STREAM_BUFFERED_VAULT_LOCKED` degradation.
4. **Zero-FP Deception, Private PKI CA, Ephemeral JIT Access & Cross-OS Hardening** (`deception.py`, `pki_ca.py`, `jit_access.py`, `hardening.py`, `service.py`):
   - Inert clearly marked honeyfiles (never `id_rsa*`, macOS Spotlight/Time Machine exclusions, startup `atime` self-test, SIP `mdworker_shared` read-only suppression, wire honeytoken matching) and `127.0.0.1`-only honeypots (`7890`/`11434`/`27042`) with `150ms` hold-open loopback peer attribution and Ollama `GET /api/tags` (`LOW`) vs `POST /api/generate` (`CRITICAL`) split.
   - Offline `cryptography.x509` Root + Name-Constrained Intermediate CA + RFC 8555 ACME client; ephemeral DB/Cloud/GitHub JIT leases + pure-Python OpenSSH User/Host CA short-lived certificates (`<=15m`) & KRL; cross-OS CIS L1/L2 auditing & anti-lockout server hardening (`nftables`, `pf`, Windows WFP `BLOCK_ONLY`); `systemd` `unprivileged` vs `system_enforcer` profiles, `launchd`, and pure-Python Windows Task Scheduler XML.
5. **OSS Orchestration, FAIR Risk Engine, Playbooks, Lawful Active Defense & Forensics** (`oss_orchestrator.py`, `risk_engine.py`, `playbooks.py`, `active_defense.py`, `containment.py`, `forensics.py`):
   - TOFU-pinned optional OSS orchestration (`Suricata`, `Zeek`, `Falco`/`Tetragon`, `YARA`, `Sigma`, `Osquery`, `ClamAV`, `Trivy`, `CrowdSec`/`Fail2Ban`) verifying resolved `realpath` + parent dirs with pure-Python fallbacks.
   - Seeded deterministic FAIR Monte Carlo (`n=2000`) + CVSS 3.1 + CTEM + NIST CSF 2.0 + MITRE D3FEND residual-risk engine; 10 deterministic DFIR/Hunt/Forensics/Risk playbooks at `0` tokens.
   - Lawful perimeter-only `TarpitListener` (`max_concurrent=128`, zero hack-back), confidence-gated (`>=0.95` + verified attribution) scoped 1-hour atomic containment with live safe-lists & pre-written rollback, and `karak forensics` passive RDAP/TLS/volatile custody dossiers with RFC 3161/SHA-256 sealing & anti-spoofing abuse report packs.
6. **5-Layer AI/MCP/A2A Shield, 5-Pass Scanner & 7-Stage Verified Auto-Patcher** (`ai_guard.py`, `rag_guard.py`, `mcp_guard.py`, `a2a_nhi_guard.py`, `ai_gateway.py`, `scanner.py`, `agentic_supply_chain.py`, `autopatch.py`, `console.py`).

---

## 2. Quickstart & Turnkey CLI

Requires Python 3.12+ (`cryptography`, `httpx`, `mcp`, `pyjwt`, `pyyaml`; zero mandatory external binaries).

### Install locally in editable mode

```bash
python3 -m pip install -e .
karak --help
```

### 1. Zero-prompt turnkey setup & continuous autonomous patrol (0 tokens while idle)

```bash
karak init --non-interactive --local-first
karak up --once --mode deterministic --json
karak up --target /path/to/vibe-app --auto-patch --auto-contain --watch
karak patrol --once --mode deterministic --json
karak status --json
```

### 1b. Connect a local or remote BYO model (Zero-Authority Enclave: `tools=[]`, 5-drill `qualify`)

```bash
karak provider add --provider ollama --model dolphin-llama3 --uncensored
karak provider add --provider local_openai --model local-uncensored --base-url http://127.0.0.1:8000/v1/chat/completions --uncensored
karak provider add --provider openai_compatible --base-url https://api.example.com/v1 --model my-model --no-api-key --uncensored
karak provider qualify --provider ollama --json
```

### 2. Cross-OS CIS hardening (dry-run by default; anti-lockout SSH & safe-list guards)

```bash
karak harden --server --dry-run --cis-level 2 --json
```

### 3. Endpoint, malware, spyware, EASM, risk, playbooks, OSS tools & forensics

```bash
karak ports --json
karak ports --record-baseline --json
karak approvals list --json
karak console --port 8787
karak malware --scan /path/to/dir --json
karak spyware scan /path/to/App.app --json
karak easm scan --domain example.com --json
karak risk assess --seed 42 --json
karak playbook list
karak oss status
karak forensics collect --incident inc-001 --out ./dossier-001 --json
karak forensics verify ./dossier-001
```

### 4. Vault, BYO providers, private PKI, OpenSSH JIT, deception & Threat Intel Hub

```bash
karak provider list
karak pki status
karak ssh-jit status
karak deception status
karak intel-hub list
```

### 5. AppSec audit, verified auto-patching, rollback, daemon render & self-health

```bash
karak audit /path/to/target --sarif report.sarif
karak autopatch /path/to/target --dry-run
karak service render --platform systemd --privilege-profile unprivileged
karak service render --platform windows-task
karak doctor
```

### 6. Offline CI verification gates (full pytest suite + 145/145 red-team evals)

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests
python3 -B -m karak.redteam
```

---

## 3. Architecture & Documentation

![Karak v5 Autonomous Security Guard Architecture](docs/karak_v5_guard_architecture.png)

- See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete Karak v5 architecture, Mermaid diagrams, cross-OS capability matrix, and security trust boundaries.
- See [`docs/ARTEX_SYNTHESIS.md`](docs/ARTEX_SYNTHESIS.md) for the clean-room defensive synthesis reference.

---

## 4. License

Karak is 100% open-source under the **MIT License** (`Copyright (c) 2026 Andile Mushwana`) — see [`LICENSE`](LICENSE). All open-source security capabilities execute unconditionally under MIT; `karak/licensing.py` provides optional offline Ed25519 verification strictly for commercial SLA / enterprise support entitlement tokens.
