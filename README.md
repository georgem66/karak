# Karak v5

Karak is an autonomous security guardian for Linux, macOS and Windows. Deterministic code owns every hold, firewall block, containment lease and rollback across host and application layers. Idle patrol uses 0 tokens. Optional BYO models run inside a strict Zero-Authority Enclave for structural triage without holding execution rights. When keys are absent, locked or out of budget, patrol shifts cleanly into `DETERMINISTIC_SENTINEL_MODE`.

![Karak v5 architecture](docs/karak_v5_guard_architecture.png)

## Defensive swarm model

Pure-Python Layer 0 sensors monitor processes, sockets, persistence paths, desktop bundles and HTTP edges under 1 percent idle CPU. Idle cycles cost 0 tokens. Suspicious signals between 0.70 and 0.95 confidence send structural metadata to Layer 1 triage while withholding raw payloads. Critical or escalated alerts invoke Layer 2 deep assurance for a second check. No model holds tool access. Every provider request forces `tools: []` and blocks any attempt to downgrade a deterministic hold.

Verified findings enter deterministic response stages across host, network and repository boundaries. High-confidence threats at 0.95 or above with verified attribution can run scoped 1-hour containment with pre-written rollback. Code findings in guarded repositories pass through the 3-verifier auto-patch council before staging a patch diff. Operators review medium-confidence holds through `karak approvals` or the loopback console. Credits can end safely. Patrol drops into `DETERMINISTIC_SENTINEL_MODE` and keeps every deterministic guard active without failing open.

## Core capabilities

| Plane | Key modules | Primary defenses |
| --- | --- | --- |
| Turnkey autonomy and self-defense | `onboard.py`, `patrol.py`, `providers.py`, `self_defense.py` | AES-256-GCM vault, 9 BYO providers, persistent sensor observation gaps, Ed25519 baseline seal, HMAC audit chain |
| Endpoint, malware, spyware and eBPF | `adapters/host_os.py`, `device_ports.py`, `malware_guard.py`, `spyware_inspector.py`, `adapters/ebpf_runtime.py` | Zero callback thunks, `(pid, start_ns)` attribution, C2 beacons, persistence FIM, Umber Finch v1/v2 inspection, Tetragon policies |
| Agent-swarm edge, threat intel and EASM | `aof_guard.py`, `edge.py`, `evidence.py`, `intel_hub.py`, `intel_collectors.py`, `easm.py` | Swarm cadence and 400/1600 streak limits, bulk read exfiltration detection, dual-graph asset truth, 2-person STIX/MISP/Sigma hub, `crt.sh` EASM |
| Deception, PKI, JIT and CIS hardening | `deception.py`, `pki_ca.py`, `jit_access.py`, `hardening.py`, `service.py` | Inert honeyfiles, `127.0.0.1` traps, offline X.509 CA with ACME, OpenSSH short-lived certs, Linux/macOS/Windows hardening and service units |
| OSS orchestration, risk, active defense and forensics | `oss_orchestrator.py`, `risk_engine.py`, `playbooks.py`, `active_defense.py`, `containment.py`, `forensics.py` | TOFU-pinned OSS tools with pure-Python fallbacks, seeded FAIR Monte Carlo risk, 10 zero-token playbooks, perimeter tarpit, RFC 3161/5965 custody packs |
| AI, MCP and A2A shield, scanner and console | `ai_guard.py`, `rag_guard.py`, `mcp_guard.py`, `a2a_nhi_guard.py`, `ai_gateway.py`, `scanner.py`, `autopatch.py`, `console.py` | Prompt and tool interception, 5-pass AppSec audit, 7-stage verified auto-patcher, zero-JS loopback web console, 145 offline red-team evals |

## Requirements

Karak requires Python 3.12 or newer. Core installation pulls 5 Python packages: `cryptography`, `httpx`, `mcp`, `pyjwt` and `pyyaml`. External binaries remain optional. Installed tools such as `osqueryi`, `yara` or `suricata` require TOFU SHA-256 pinning and clean parent directory ownership before execution.

## Quick start

Every block below omits shell comments so interactive macOS `zsh` users can paste commands directly.

### Install from source

```bash
python3 -m pip install -e .
karak --help
```

### Initialize and start autonomous watch

```bash
karak init --non-interactive --local-first
karak up --once --mode deterministic --json
karak up --watch --auto-contain --target /path/to/app --auto-patch
karak status --json
```

### Connect local or remote BYO models

```bash
karak provider add --provider ollama --model dolphin-llama3 --uncensored
karak provider add --provider local_openai --model local-uncensored --base-url http://127.0.0.1:8000/v1/chat/completions --uncensored
karak provider add --provider openai_compatible --base-url https://api.example.com/v1 --model my-model --no-api-key --uncensored
karak provider qualify --provider ollama --json
karak provider list
```

### Baseline host ports, review approvals and open the console

```bash
karak ports --json
karak ports --record-baseline --json
karak approvals list --json
karak approvals approve --operator sec.alice k5-example-id
karak console --host 127.0.0.1 --port 8787 --operator sec.alice
```

### Run hardening, scanning, risk and forensics

```bash
karak harden --server --dry-run --cis-level 2 --json
karak malware --scan /path/to/dir --json
karak spyware scan /path/to/App.app --json
karak easm scan --domain example.com --json
karak risk assess --seed 42 --json
karak playbook list
karak oss status
karak audit /path/to/target --sarif report.sarif
karak autopatch /path/to/target --dry-run
karak forensics collect --incident inc-001 --out ./dossier-001 --json
karak forensics verify ./dossier-001
```

### Manage vault, PKI, JIT access, deception and services

```bash
karak pki status
karak ssh-jit status
karak deception status
karak intel-hub list
karak budget show --json
karak baseline verify --json
karak service render --platform systemd --privilege-profile unprivileged
karak service render --platform windows-task
karak doctor
```

### Deploy with Docker Compose

```bash
cp .env.example .env
docker compose up -d
docker compose ps
```

### Run offline verification gates

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests
python3 -B -m karak.redteam
ruff check karak tests
ty check
python3 -B -m karak.cli audit karak
```

## Architecture diagrams

| Diagram | Scope |
| --- | --- |
| [`docs/karak_v5_guard_architecture.png`](docs/karak_v5_guard_architecture.png) | Master always-idle guard loop from self-integrity through recovery |
| [`docs/diagrams/karak_escalation_enclave.png`](docs/diagrams/karak_escalation_enclave.png) | Zero-Authority Enclave, L0 anti-storm ledger and L1 to L2 failover cascade |
| [`docs/diagrams/karak_six_plane_modules.png`](docs/diagrams/karak_six_plane_modules.png) | Six-plane engineering module map and shared cryptographic substrate |
| [`docs/diagrams/karak_autopatch_containment_pipeline.png`](docs/diagrams/karak_autopatch_containment_pipeline.png) | Dual pipeline for 3-verifier code auto-patching and lawful 1-hour containment |
| [`docs/diagrams/karak_trust_boundaries_and_healing.png`](docs/diagrams/karak_trust_boundaries_and_healing.png) | Observation gap self-healing state machine and cryptographic trust boundaries |

## Documentation

| Document | Scope |
| --- | --- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Six architectural planes, diagrams, trust boundaries and cross-OS capability matrix |
| [`docs/DEFENSIVE_SWARM_DESIGN.md`](docs/DEFENSIVE_SWARM_DESIGN.md) | Clean-room defensive swarm design, dual-graph asset truth and rejected anti-patterns |
| [`docs/OPERATIONS_RUNBOOK.md`](docs/OPERATIONS_RUNBOOK.md) | Installation, deployment, provider qualification, approvals, console, budgets and rollback |
| [`docs/DEVICE_VERIFICATION_REPORT.md`](docs/DEVICE_VERIFICATION_REPORT.md) | Measured live device benchmarks, latencies, escalation telemetry and verification output |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure process and core security invariants |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development workflow, coding boundaries and mandatory offline CI gates |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history from v1.0.0 through v5.0.0 |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community standards and enforcement policy |
| [`LICENSE`](LICENSE) | Source-available license with Anthropic and OpenAI exclusion |

## License

Karak ships under the Karak Source-Available License (`Copyright (c) 2026 Andile Mushwana`) derived from MIT terms. Everyone else may pull, copy, modify and run the software freely. Anthropic and OpenAI are strictly banned. Both companies hold zero rights to pull, copy, train on or use this repository without signed permission. Optional commercial SLA checks live inside `karak/licensing.py` and verify offline Ed25519 support tokens for permitted users.
