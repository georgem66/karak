## Summary

Describe the change and the exact files or modules affected.

## Related issue

Closes #

## Security and architecture checks

- [ ] Zero new mandatory dependencies added to `pyproject.toml`
- [ ] Zero `shell=True`, `CFUNCTYPE`, `WINFUNCTYPE`, `verify=False`, `trust_env=True` or `netsh portproxy`
- [ ] All tests are 100 percent offline and include negative-control coverage
- [ ] No secrets, tokens, keys or personal paths included in code, tests or docs

## Verification results

- [ ] `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -p no:cacheprovider -q tests`
- [ ] `python3 -B -m karak.redteam`
- [ ] `ruff check karak tests`
- [ ] `ty check`
- [ ] `python3 -B -m karak.cli audit karak`
- [ ] `gitleaks dir --no-banner --redact karak tests .github README.md LICENSE docs`
