# Extensions

Status: v1 shipped 2026-12-08 (detectors, validators, rule packs, tooling). Later sections
mark what is planned.

Any bank, hospital, insurer or government department can add its own identifiers and rules on
top of DPDP Gate without forking it, and keep them private. Install the CLI with
`uv tool install "dpdpgate @ git+https://github.com/eulean-ai/dpdpgate#subdirectory=gateway"`, or run any
command below through `docker run --rm -v "$PWD:/work" -w /work ghcr.io/eulean-ai/dpdpgate dpdpgate ...`.

## Principles

1. **An extension is a folder.** Copy, edit, mount. No build step for the common case.
2. **Declarative first, code when needed.** Most org identifiers are a pattern + a check digit +
   context words: YAML. Python only for ML models, lookups or calls to internal systems.
3. **Examples are tests.** Every detector carries examples that must and must not match; the
   loader refuses an extension whose examples fail. This is what makes extensions safe to share.
4. **Core knows no country, sector or company.** India itself ships as extensions (`in-core`
   detectors + `dpdp` pack). We use the same mechanism customers use.
5. **Org extensions live in the org's own repo.** A bank's or hospital's own rules are
   confidential; it mounts its folder, it does not commit it to ours. Public,
   reusable sector packs (in-finance, in-health, in-gov) live in our repo or a community registry.

## Layers (later layers may tighten; loosening needs an explicit app-policy override)

```
core engine        detector contract, validators library, actions, audit, proxy
official packs     in-core, dpdp, secrets, in-finance, in-health, in-gov      (our repo, Apache-2.0)
community packs    gdpr, hipaa, uae-pdpl, ...                                  (registry repo)
org extension      acme-bank/ : CIF, loan a/c, internal codenames, SIEM sink   (their repo, mounted)
app policy         per app/department overrides                               (control plane)
```

## Quick start (v1)

```bash
dpdpgate ext new ./acme-bank --id acme.bank      # scaffold, includes AGENTS.md
dpdpgate ext test ./acme-bank --json             # schema + every example; fix until ok
dpdpgate ext scan ./acme-bank --text "CIF4001234568 called"
dpdpgate ext schema detector                     # JSON Schema for agents/editors
DPDPGATE_EXTENSION_DIRS='["/etc/dpdpgate/extensions"]' dpdpgate serve
```

Then add the extension's pack to an app policy: `packs: [dpdp, secrets, acme.bank]`.
Worked example: `examples/extensions/acme-bank` (CIF with Luhn, loan account, blocked codename).

## Written by agents

Most extensions will be written by AI agents, so the format is built for them: every field has a
description published as JSON Schema; every error names the file, the field and a fix hint
(`--json`); every scaffold carries `AGENTS.md` with the edit-test loop and rules; examples make
the agent's work verifiable before anything loads.

## Folder

```
acme-bank/
  extension.yaml        id, version, requires: >=0.1, owner, description
  detectors/*.yaml      declarative detectors
  packs/*.yaml          rules: detector -> category, action, threshold, reason, legal ref
  plugins/*.py          optional code: detectors, actions, audit sinks, upstreams
  tests/*.yaml          extra end-to-end cases (prompt in -> what the model must see)
```

Declarative detector:

```yaml
id: acme.cif
label: CUSTOMER_ID
description: Acme Bank customer information file number
pattern: '\bCIF ?\d{11}\b'
validate: luhn                   # library: luhn, verhoeff, mod36_gstin, mod97, iso7064, ...
context: [cif, customer id, cust id]
confidence: 0.9
examples:
  match:    ["Customer CIF 40012345678 called"]
  no_match: ["invoice CIF2023", "CIF 40012345670"]   # bad check digit
```

Rule pack:

```yaml
pack: acme-internal
rules:
  - detector: acme.cif
    category: customer identifier
    action: tokenise
    reason: Customer IDs link prompts to a person.
  - detector: acme.codename           # "Project Garuda"
    action: block
    reason: Unannounced product names must not reach external models.
```

## Extension points (v1: detector, validator, rule pack; the rest planned, built when a customer needs one)

| hook | what an org plugs in | example |
|---|---|---|
| detector | identifiers (YAML or Python) | CIF, loan account, UHID/MRN, ABHA, employee code, file numbers |
| validator | a check-digit or lookup function | internal branch-code list |
| action | what to do with a finding | call the bank's existing tokenisation vault; format-preserving mask |
| audit sink | where decisions go | Splunk, QRadar, syslog, Kafka (bank SOC) |
| upstream | where prompts go | on-prem vLLM, Azure OpenAI in India region |
| approver | human yes/no before sending | DPO approves prompts containing health data |

## Tooling

`ext new`, `ext test`, `ext scan`, `ext list`, `ext schema`, all with `--json`.
Planned: CI template for the org's repo; audit events record the extension version.

## Safety

- Declarative regexes run on a linear-time engine (RE2 semantics): no ReDoS from a bad pattern.
- Ids are namespaced by the extension id; redefining a built-in detector or pack is rejected.
- Files over 256 KB are rejected. Planned: per-extension time budget; Python plugins (trusted
  code, off unless enabled, pinned by hash; signing in `ee/`).
- An extension cannot disable a core/DPDP rule; only app policy can, and that is audited.

## Distribution

Folder mount (`/etc/dpdpgate/extensions/*`), pip package (entry point `dpdpgate.extensions`),
or git URL. Later: a public registry repo of sector/community packs, like Homebrew taps.

## Paid (`ee/`) vs free

Free: loader, declarative + Python extensions, all tooling, official and community packs.
Paid: signed extensions, central fleet management, per-department extension rollout, approval workflows.

## Migration from M1

Today detectors are Python classes registered in `detect/`; packs are YAML. Step 1: validator
library + YAML detector loader. Step 2: re-express simple Indian detectors as YAML in an `in-core`
extension (Aadhaar keeps its Python for digit-run guards). Step 3 (done, as a built-in optional
detector rather than an extension until Python plugins land): names NER, `dpdpgate[ner]`, pack
`names`; see [NAMES.md](NAMES.md).
