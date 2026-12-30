# Karak operations runbook

Run Karak v5 locally, inside hardened containers or as an OS background service. Every command matches CLI `v5.0.0`. Confirm JSON health output before enabling automated containment.

## Fresh local installation

Karak requires Python 3.12 or newer and 5 runtime dependencies (`cryptography`, `httpx`, `mcp`, `pyjwt` and `pyyaml`). Create a clean virtual environment first.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install .
```

Run zero-prompt setup next. `karak init` creates `~/.karak`, encrypts `vault.enc`, seeds host port plus persistence baselines and writes the Ed25519 `BaselineSeal`. Run `karak doctor` immediately to verify full health.

```bash
karak init --non-interactive --local-first --json
karak doctor
```

Check live status and baseline signatures whenever state changes. Both commands exit `0` on healthy hosts.

```bash
karak status --json
karak baseline verify --json
```

## Environment variables and vault import

Keep provider keys in environment variables or the OS keyring rather than shell arguments. Copy `.env.example` into a mode `0600` file before importing keys into `vault.enc`.

| Variable | Purpose |
| --- | --- |
| `OPENAI_API_KEY` | OpenAI cloud adapter key |
| `ANTHROPIC_API_KEY` | Anthropic cloud adapter key |
| `GEMINI_API_KEY` | Google Gemini adapter key |
| `DEEPSEEK_API_KEY` | DeepSeek adapter key |
| `OPENROUTER_API_KEY` | OpenRouter adapter key |
| `XAI_API_KEY` | xAI adapter key |
| `KARAK_OPENAI_COMPAT_API_KEY` | Remote HTTPS `openai_compatible` adapter key |
| `KARAK_LOCAL_OPENAI_URL` | Loopback URL for `local_openai` (such as vLLM or LM Studio) |
| `OLLAMA_HOST` | Loopback URL for local Ollama daemon |
| `KARAK_VAULT_PASSPHRASE` | Optional passphrase unlocking headless `vault.enc` |
| `KARAK_HEARTBEAT_HMAC_KEY` | Optional shared HMAC key for watchdog `heartbeat.json` verification |

Import populated environment variables into the encrypted vault with one command. Clear temporary exports immediately afterward.

```bash
karak init --non-interactive --import-env --json
karak provider list --json
```

## Docker and Docker Compose deployment

The shipped `Dockerfile` runs as non-root user `karak` (UID `10001`). `docker-compose.yml` mounts the root filesystem read-only, drops all capabilities (`cap_drop: ALL`) and enables `no-new-privileges:true`. Temporary writes stay inside a 64 MiB `noexec` tmpfs.

```bash
docker compose build
docker compose up -d
docker compose ps
docker compose exec karak-guard status --state-dir /var/lib/karak/state --db /var/lib/karak/state/guard.sqlite --json
```

Mount application workspaces read-only under `./workspaces` for scanning. Named volume `karak_state` keeps SQLite history, vault files and audit anchors across upgrades.

```bash
docker compose pull
docker compose up -d --build
docker compose logs --tail 100 karak-guard
```

## Installing OS background services

`karak service` renders, installs and removes background units for `systemd`, `launchd` and Windows Task Scheduler XML. Preview every unit before install.

```bash
karak service --platform systemd --privilege-profile unprivileged --mode patrol render
karak service --platform systemd --privilege-profile unprivileged --mode patrol install
```

Add `--privilege-profile system_enforcer --server --system` on Linux servers that enforce firewall blocks. Select `--platform launchd` on macOS or `--platform windows-task` on Windows.

```bash
karak service --platform launchd --mode patrol render
karak service --platform windows-task --mode patrol render
```

Schedule `karak watchdog-check` from a separate timer or supervisor job to verify live heartbeat stamps.

## Connecting local, remote and uncensored AI models

Pass credentials via `--api-key-env` or `--no-api-key` rather than plaintext arguments. Every new profile must pass 5 Zero-Authority Enclave drills before patrol calls that model.

Start with a local Ollama model for zero external network egress.

```bash
karak provider add --provider ollama --model llama3.1:8b --base-url http://127.0.0.1:11434 --json
karak provider qualify --provider ollama --json
```

Add a loopback OpenAI-compatible runtime such as LM Studio or vLLM next.

```bash
karak provider add --provider local_openai --model qwen2.5-7b-instruct --base-url http://127.0.0.1:1234/v1 --json
karak provider qualify --provider local_openai --json
```

Configure a remote HTTPS `openai_compatible` provider with an environment key and `--uncensored` Zero-Authority Enclave hardening.

```bash
export KARAK_OPENAI_COMPAT_API_KEY="replace-with-your-provider-key"
karak provider add --provider openai_compatible --model deepseek-chat --base-url https://api.example.invalid/v1 --api-key-env KARAK_OPENAI_COMPAT_API_KEY --uncensored --json
karak provider qualify --provider openai_compatible --json
```

Keyless HTTPS endpoints replace `--api-key-env` with `--no-api-key`. Reset cleared quotas with `karak provider reset-quota`.

## Baselining host ports

Inspect listening sockets and outbound connections before enabling watch mode. Operator baselines pin SHA-256 digests, executable paths and interface scope (`loopback` against `public`).

```bash
karak ports --json
karak ports --record-baseline --json
```

Loopback approvals never exempt a binary if it widens to wildcard IPv4 or IPv6 addresses. Digest drift fires `CRITICAL LISTENER_BINARY_HIJACK`.

## Running patrol and workspace auto-patching

Run one deterministic dry-run cycle first. Idle hosts report zero model calls and zero token spend.

```bash
karak patrol --once --mode deterministic --json
```

Start continuous autonomous patrol with workspace auto-patching and scoped containment once baselines look clean.

```bash
karak up --watch --auto-contain --target /path/to/app --auto-patch
```

Add `--server` on production hosts. Exhausted budgets or locked vaults shift patrol into `DETERMINISTIC_SENTINEL_MODE` automatically.

## Managing human approvals and the web console

![Observation gap self-healing and trust boundaries](diagrams/karak_trust_boundaries_and_healing.png)

Signals between `0.70` and `0.95` confidence open pending approval requests in SQLite. Only human operators can decide requests. Prefixes such as `agent`, `llm`, `bot`, `model`, `ai` and `system` fail closed across all delimiters.

Resolve pending items from the CLI.

```bash
karak approvals list --json
karak approvals approve k5-example-id --operator sec.alice --json
karak approvals deny k5-example-id --operator sec.alice --json
```

Bind the zero-JavaScript web console strictly to loopback (`127.0.0.1` or `::1`). Pass a secret of at least 16 characters via `--token-env` so Karak never prints tokens to stdout.

```bash
export KARAK_CONSOLE_TOKEN="replace-with-random-32-char-secret"
karak console --host 127.0.0.1 --port 8788 --operator sec.alice --token-env KARAK_CONSOLE_TOKEN
```

Test loopback readiness without blocking the shell.

```bash
karak console --host 127.0.0.1 --port 0 --token-env KARAK_CONSOLE_TOKEN --check-only --json
karak console --host ::1 --port 0 --token-env KARAK_CONSOLE_TOKEN --check-only --json
```

Never bind `karak console` directly to wildcard IPv4 or IPv6 interfaces. Terminate TLS in front of loopback using Nginx or an SSH tunnel for remote access.

```nginx
server {
    listen 443 ssl;
    server_name karak-console.internal.example;

    ssl_certificate /etc/karak/tls/karak-console.pem;
    ssl_certificate_key /etc/karak/tls/karak-console.key;
    ssl_protocols TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8788;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_http_version 1.1;
    }
}
```

## Managing budgets and Ed25519 baseline seals

Budget overrides persist inside SQLite `patrol_budget_overrides` so sealed `patrol.json` digests remain intact. Adjust caps at runtime.

```bash
karak budget show --json
karak budget set --daily-max-usd 2.0 --monthly-max-usd 25.0 --json
karak budget topup --amount 5.0 --json
```

Verify and re-seal the Ed25519 manifest after upgrades or planned configuration edits under `~/.karak`.

```bash
karak baseline verify --json
karak baseline re-seal --json
```

## Containment rollback, patch rollback and forensic custody

List active 1-hour containment leases. Rollback removes the per-lease firewall rule, resumes frozen PIDs and cancels staged grace-window abuse reports.

```bash
karak containment list --active-only --json
karak containment rollback lease-id-here --reason operator_verified_benign --json
```

Collect and verify signed custody bundles.

```bash
karak forensics collect --incident inc-001 --ip 198.51.100.77 --out /tmp/karak-dossier --json
karak forensics verify /tmp/karak-dossier --json
```

Restore original files after an auto-patch run using its saved SHA-256 backup manifest.

```bash
karak rollback /path/to/backup/manifest.json --json
```

## Troubleshooting

| Symptom | Cause | Operator action |
| --- | --- | --- |
| `vault_state: LOCKED` or `DETERMINISTIC_SENTINEL_MODE` | Headless boot had no unlocked OS keyring or passphrase | Export `KARAK_VAULT_PASSPHRASE` or run `karak vault unlock-env` then restart patrol |
| `patrol_mode: TAMPER_LOCKDOWN` | Code, config or SQLite audit chain drifted from Ed25519 seal | Run `karak baseline verify --json` and `karak verify-audit` before running `karak baseline re-seal` |
| `HOLD:sensor:<name>` in status output | One L0 sensor raised an exception and entered fail-closed backoff | Inspect OS permissions for that sensor; patrol auto-recovers and logs `OBSERVATION_GAP_RECOVERED` once clear |
| `console_token_env_not_set` on `karak console` | Environment variable passed to `--token-env` is unset or empty | Export a secret with at least 16 characters into that variable and re-run `karak console` |
| `CheckState.UNKNOWN` with `NOATIME` or `ATTRIBUTION_DENIED_BY_OS_POLICY` | Mount disables `atime` or OS policy hides privileged process metadata | Normal honest degradation; run `karak service` with `system_enforcer` or Windows Event `4663` SACL if deeper visibility is needed |
| `fallback_reason: detector_l1_hour_cap` or `rate_limit_60s` | Anti-storm cap protected LLM spend during an alert burst | Deterministic L0 holds stay active; inspect alerts and optionally adjust budget with `karak budget set` |
