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
  must pass. CI runs these plus a secret scan, dependency audit, CodeQL, the Docker build,
  the name-model accuracy gate and a no-outbound-network check; all must pass to merge.
- Small PRs, one change each. Plain dash, never the em dash.

## How a PR gets merged
1. CI is green (required).
2. A maintainer reviews it. Security-sensitive paths (see `.github/CODEOWNERS`) get the
   closest review: auth, token vault, audit, proxy, model pinning, Dockerfile, lockfile.
3. The maintainer merges. Nobody merges their own PR once there are two maintainers.

## AI-assisted contributions
Welcome, and expected: see `AGENTS.md` for the conventions your agent should follow. Say in
the PR which tool you used. You are responsible for the change: you must be able to explain
every line. PRs that look generated without understanding are closed.

## Sign-off (DCO)
Every commit must be signed off, certifying the
[Developer Certificate of Origin](https://developercertificate.org/):

    git commit -s

Contributions to the core are licensed under Apache-2.0. Contributions to `ee/`
directories are licensed under `ee/LICENSE`.

## Security issues
Do not open public issues for vulnerabilities; see SECURITY.md.
