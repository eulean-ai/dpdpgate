# Working on DPDP Gate (for AI coding agents and humans)

DPDP Gate is a security product: it sits between apps and LLM providers and removes Indian
personal data from prompts. Correctness and our own security come before speed of change.

## Layout
- `gateway/`: the Python service (FastAPI). `src/dpdpgate/detect` detectors, `packs/` rule
  packs (YAML), `ext/` extension loader, `ner/` name model, `proxy/` provider protocols.
- `examples/extensions/`: a worked extension. `docs/`: architecture, extensions, names, benchmark.
- `site/`: static landing page. `ee/`: enterprise features (separate license, no code yet).

## Before you open a PR
```bash
cd gateway
uv sync --all-extras
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```
CI also runs: secret scan, dependency audit, CodeQL, Docker build, the name-model accuracy gate
and a no-outbound-network check. Commits need `git commit -s` (DCO).

## Rules
- Only fake personal data. Generate it with `dpdpgate.fakes` or `dpdpgate ext checkdigit`.
- Never log, print or put matched values in errors or audit records; audit keeps hashes only.
- Detectors know nothing about laws; legal categories and actions live in packs.
- New detector: a check digit or format rule where one exists, plus tests that it matches AND
  that near misses (wrong check digit, longer numbers, look-alikes) do not.
- Adding an org's own identifiers? Write an extension, not core code: see `docs/EXTENSIONS.md`.
- Dependencies are pinned exactly; add one only if it is needed, and say why in the PR.
- No network calls at request time. No telemetry, ever.
- Plain dash, never the em dash. Small PRs, one change each.
