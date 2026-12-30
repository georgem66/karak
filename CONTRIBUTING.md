# Contributing to Karak

Contributions are welcome for bug fixes, cross-OS sensors, defensive playbooks and offline test coverage. Every change must remain deterministic and clear of secret leaks.

## Development setup

Install Karak in editable mode with the development extras on Python 3.12 or newer.

```bash
python3 -m pip install -e ".[dev]"
karak --help
```

## Coding and security rules

Core modules run in pure Python with zero new mandatory dependencies in `pyproject.toml`. Optional OS binaries sit behind TOFU SHA-256 pins and pure-Python fallbacks. Subprocess calls forbid `shell=True`. Native collectors avoid `ctypes.CFUNCTYPE` and `ctypes.WINFUNCTYPE` so `MemoryDenyWriteExecute=yes` stays intact on hardened hosts. TLS checks never use `verify=False` or `trust_env=True`.

Write state files atomically after checking for symlinks before path resolution. SQLite quota, lease and queue mutations use parameterized queries inside `BEGIN IMMEDIATE` transactions. Missing visibility reports `CheckState.UNKNOWN`. Active defenses stay strictly local and lawful without offensive scanning, hack-back logic or `netsh portproxy` rules.

Add focused unit and negative-control tests for every behavioral change across affected platforms. Every new defense needs both a positive trigger and a benign false-positive control. Tests stay 100 percent offline.

## Required offline verification gates

Run all 6 offline verification gates before opening a pull request. Every gate must exit 0.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests
python3 -B -m karak.redteam
ruff check karak tests
ty check
python3 -B -m karak.cli audit karak
gitleaks dir --no-banner --redact karak tests .github README.md LICENSE docs
```

## Pull request checklist

- Target one clear bug fix or capability per pull request.
- Keep all tests offline with zero live network requirements.
- Verify zero new mandatory dependencies in `pyproject.toml`.
- Confirm all 145 red-team evals and full `pytest` suite pass.
- Confirm `ruff check`, `ty check`, `karak audit karak` and `gitleaks` report 0 issues.
- Update relevant documentation when CLI flags or defaults change.
