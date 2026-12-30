# Security policy

## Supported versions

| Version | Security updates |
| --- | --- |
| `5.0.x` | Supported |
| `< 5.0.0` | Unsupported |

## Reporting a vulnerability

Report suspected security flaws privately through GitHub Security Advisories or by email to `dev@enternovate.com`. Public issues stay off-limits for unpatched vulnerabilities. Include the affected module, exact reproduction steps, host OS and Python version in every private report. Sanitise logs before dispatch. Never attach live API keys, `vault.enc` files or host private keys to an advisory.

Maintainers acknowledge private reports within 48 hours. Triage finishes within 5 business days with a severity rating and remediation timeline. Fixes land with offline regression tests and red-team eval coverage before public disclosure. Reporters receive credit unless anonymity is requested.

## Security architecture invariants

![Cryptographic trust boundaries and healing](docs/diagrams/karak_trust_boundaries_and_healing.png)

### Zero-Authority Enclave for AI models

All 9 BYO model adapters execute inside a Zero-Authority Enclave with `tools: []` hardcoded on every outbound payload. Tool calls fail closed. Any model reply containing tool payloads triggers `HardProfileError` and disqualifies the profile from autonomous triage. Remote `openai_compatible` endpoints enforce HTTPS and DNS-pinned SSRF filtering blocking loopback, private ranges, IMDS, CGNAT, NAT64, 6to4 and Teredo hosts. Five qualification drills verify canary containment before activation. Deterministic Layer 0 holds remain immune to model downgrades.

### Hardware-bound AEAD vault

Karak encrypts provider credentials and runtime secrets inside `vault.enc` using AES-256-GCM bound to stable host fingerprints and AAD. File writes reject symlinks before path resolution and enforce `0600` permissions on POSIX or strict NTFS ACLs on Windows. Raw secrets stay redacted. Headless boots never stall on interactive TTY prompts during startup. Locked vaults enter `VAULT_LOCKED` and degrade cleanly into `DETERMINISTIC_SENTINEL_MODE`.

### Asymmetric baseline seal and chained audit log

Operator setups generate an Ed25519 signing key pair to seal clean host baselines. Private keys stay offline. Running daemons load only `baseline_verify.pub` and verify host files strictly read-only. Every decision enters an HMAC-chained `ai_audit_log` paired with a detached `AuditAnchor` file. Rollback or wipe attempts trigger `TAMPER_LOCKDOWN` with 0 model calls.

### Loopback console and human-only approvals

The operator console binds strictly to `127.0.0.1` or `::1` and refuses wildcard interfaces. Inline JavaScript stays forbidden. HTML responses carry `script-src 'none'`, `X-Frame-Options: DENY` and strict escaping across every rendered field. Session cookies store an HMAC digest with `HttpOnly` plus `SameSite=Strict` rather than the raw operator token. Every state mutation checks CSRF tokens and blocks non-human operator prefixes such as `agent:`, `llm/` or `bot@`.

### Lawful active defense without hack-back

Karak enforces perimeter defense only. No module scans external hosts, exploits remote peers or runs offensive retaliation. `TarpitListener` caps concurrent connections at 128 sockets and outbound responses at 512 bytes. Autonomous containment requires confidence of 0.95 or higher with verified attribution, checks live safe-lists and records rollback commands first. Windows firewalls remain `BLOCK_ONLY`. Native OS collectors avoid `shell=True`, `CFUNCTYPE`, `WINFUNCTYPE` and `netsh portproxy`.

## Verification before deployment

Run the built-in health and integrity checks after installation or upgrade.

```bash
karak doctor
karak baseline verify --json
python3 -B -m karak.redteam
```
