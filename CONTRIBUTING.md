# Contributing

Thanks for helping. Good first areas: detectors and rule packs (new countries,
GDPR/HIPAA, sector rules), provider protocols, docs.

## Rules
- Only fake/synthetic personal data, anywhere (tests, docs, issues). Use `dpdpgate.fakes`.
  Never paste real identifiers, even "your own".
- No secrets in code, logs, tests or issues.
- Detectors know nothing about laws; legal mapping lives in `packs/*.yaml`.
- New detectors need validation (checksum/format rules where they exist) and tests for
  both true and false positives.
- `cd gateway && uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest`
  must pass.
- Small PRs, one change each. Plain dash, never the em dash.

## Sign-off (DCO)
Every commit must be signed off, certifying the
[Developer Certificate of Origin](https://developercertificate.org/):

    git commit -s

Contributions to the core are licensed under Apache-2.0. Contributions to `ee/`
directories are licensed under `ee/LICENSE`.

## Security issues
Do not open public issues for vulnerabilities; see SECURITY.md.
