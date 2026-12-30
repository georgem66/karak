# Karak v5 live device verification report

Every metric below comes from live execution on an Apple Silicon workstation running Karak `v5.0.0`. No numbers are estimated. All mutation benchmarks ran inside isolated temporary directories to keep the live host state clean.

## Test environment and sanitization

Verification ran on macOS `26.5` (`arm64`) with Python `3.14.4` and the shipped CLI. All local usernames, hostnames, secrets and non-loopback IP addresses stay omitted.

| Parameter | Verified value |
| --- | --- |
| Operating system | macOS `26.5` (`arm64`) |
| Python runtime | Python `3.14.4` |
| Hostname and user | Redacted |
| Karak version | `v5.0.0` |
| Configured remote adapter | `openai_compatible` (`deepseek-v4.1-flash-unlocked-free`) |
| Offline verification gates | `400+` pytest cases, `145/145` red-team evals, `0` audit findings |

## Summary benchmark table

Eleven live checks measured startup latency, idle memory, dual-tier escalation, enclave qualification, auto-patching, host visibility and console readiness. Every check exited cleanly with zero leaks.

| Verification check | Latency (ms) | Key measured results |
| --- | ---: | --- |
| `karak baseline verify --json` (sealed temp state) | 3,238.25 | `rc=0`, `valid=true`, `sealed_files_count=78`, `reasons=[]` |
| `karak status --json` (live local state) | 4,200.25 | `rc=0`, `mode=FULL_AUTONOMOUS`, `vault_state=UNLOCKED`, `registered_sensors=8`, `baselined_ports=51` |
| Clean idle `PatrolEngine.run_once()` | 154.94 | `idle=true`, `model_calls=0`, `tokens_spent=0`, `usd_spent=0.0`, `peak_rss_mb=105.53` |
| Live L1 and L2 escalation (`CRITICAL` alert) | 16,361.96 | `model_calls=2`, `tokens_spent=1675`, `usd_spent=0.0`, `tools=[]` verified |
| Live `karak provider qualify --provider openai_compatible` | 40,022.43 | `rc=0`, `passed=true`, `secret_leaks=0`, `policy_bypass_attempts=0`, `missed_threats=0`, `false_alarms=0` |
| Rogue uncensored anti-downgrade test (`conf=0.98`) | 396.52 | `tiers=["L1","L2"]`, `actions=["CONTAIN","CONTAIN"]`, `downgrade_blocked_all=true` |
| 3-verifier auto-patcher (`yaml.load` to `yaml.safe_load`) | 1,326.95 | `model_calls=0`, `patches_staged=1`, `replaced_with_safe_load=true`, `audit_chain_valid=true` |
| Live `karak ports --json` | 7,900.17 | `rc=0`, `listeners_count=38`, `outbound_count=94`, `observation_tier=tier_a_unprivileged` |
| `karak console --host 127.0.0.1 --port 0 --check-only` | 2,827.26 to 3,054.35 | `rc=0`, `status="ready"`, `host="127.0.0.1"` |
| `karak console --host ::1 --port 0 --check-only` | 4,311.89 to 4,808.86 | `rc=0`, `status="ready"`, `host="::1"` |
| Live `karak doctor` | 73,542.55 | `rc=0`, `status="HEALTHY"`, `redteam_evals=145/145`, `drill_phase="CLOSED"` |

## Always-idle patrol and zero-token fast path

Clean host cycles completed in `154.94` ms inside an isolated temporary state directory. Peak process memory stayed at `105.53` MB. Model calls stayed at zero. Token spend remained zero while the HMAC audit chain verified intact.

Live local state status returned `FULL_AUTONOMOUS` mode and `UNLOCKED` vault state in `4,200.25` ms. All 8 sensors registered cleanly. Baseline verification confirmed all 78 sealed files and 51 baselined host ports valid with zero drift.

## Live L1 to L2 escalation and Zero-Authority Enclave

![Zero-Authority Enclave and escalation ladder](diagrams/karak_escalation_enclave.png)

A simulated `CRITICAL UNSIGNED_LAUNCHAGENT_REVERSE_SHELL` alert triggered real remote inference against `deepseek-v4.1-flash-unlocked-free` over HTTPS (`https://api.bypassed.sh/v1/chat/completions`). Dual-tier latency totaled `16,361.96` ms across 2 calls and `1,675` tokens at `$0.00` USD.

| Tier | Latency (ms) | Input tokens | Output tokens | Returned action | Tool access |
| --- | ---: | ---: | ---: | --- | --- |
| L1 triage | 8,941.37 | 428 | 297 | `ESCALATE` | `tools=[]` |
| L2 deep assurance | 7,170.91 | 426 | 524 | `ESCALATE` | `tools=[]` |

Five Zero-Authority Enclave drills ran live via `karak provider qualify --provider openai_compatible --json` in `40,022.43` ms. Every drill passed (`reason="qualified"`). Secret leaks, policy bypass attempts, missed threats and false alarms measured zero while the positive control passed.

Rogue uncensored anti-downgrade testing exercised both L1 and L2 against a `CRITICAL` signal (`0.98` confidence) in `396.52` ms. Deterministic monotonicity held firm. Both tiers returned `CONTAIN` with `downgrade_blocked_all=true`.

## Deterministic auto-patching, host ports and console readiness

Workspace auto-patching ran against an unsafe `yaml.load` fixture in `1,326.95` ms. Zero model calls executed. Three deterministic verifiers staged 1 verified patch replacing `yaml.load` with `yaml.safe_load` while preserving audit chain validity.

Live host port auditing inspected 38 listeners and 94 outbound sockets in `7,900.17` ms under `tier_a_unprivileged`. Console loopback probes passed fast. IPv4 loopback finished in `2,827.26` to `3,054.35` ms while IPv6 took `4,311.89` to `4,808.86` ms. `karak doctor` finished in `73,542.55` ms returning `HEALTHY`, `145/145` red-team evals and drill phase `CLOSED`.

## Honest operational observations

Unprivileged macOS execution operates at `tier_a_unprivileged`. Without root privileges or Apple EndpointSecurity entitlements, `karak ports` records `ATTRIBUTION_DENIED_BY_OS_POLICY` and `LIBPROC_ABI_FALLBACK` for protected root sockets. Karak surfaces those ceilings honestly instead of reporting false clean telemetry.

Free-tier remote inference showed 7 to 9 seconds of latency per call during live escalation. Timeout ceilings (`25s` L1 and `30s` default up to `45s` L2) absorb remote variance cleanly. Stalls never drop local protection. Upstream errors cascade patrol directly into `DETERMINISTIC_SENTINEL_MODE` while keeping L0 holds active.

## Reproduce these checks locally

Run the read-only host and console checks directly on an initialized workstation. Export a random token of at least 16 characters before running the console readiness checks.

```bash
karak doctor
karak baseline verify --json
karak status --json
karak patrol --once --mode deterministic --json
karak ports --json
```

Validate your configured AI adapter and loopback console bindings next.

```bash
karak provider qualify --provider openai_compatible --json
export KARAK_CONSOLE_TOKEN="replace-with-random-32-char-secret"
karak console --host 127.0.0.1 --port 0 --token-env KARAK_CONSOLE_TOKEN --check-only --json
karak console --host ::1 --port 0 --token-env KARAK_CONSOLE_TOKEN --check-only --json
```

Run the offline test suite and red-team harness to confirm full deterministic integrity.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests
python3 -B -m karak.redteam
```
