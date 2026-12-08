# Writing this DPDP Gate extension (for AI agents and humans)

This folder adds detectors and rules to DPDP Gate. It loads only when every check passes.

## Loop
1. Edit files under `detectors/` (one detector per file) and `packs/`.
2. Run `dpdpgate ext test . --json`. It lists every problem with the file, field and a hint.
3. Fix all problems and repeat until it prints `"ok": true`.
4. Try real-looking (fake) text: `dpdpgate ext scan . --text "..."`. It shows each finding's
   action and exactly what the model would receive (or that the request is blocked).

## Rules
- Use ONLY fake data in examples. Never a real customer, patient or employee identifier.
- Ids: every detector, pack and rule id starts with the extension id from `extension.yaml`.
- Patterns are RE2: no lookahead, lookbehind or backreferences. Use `boundary` instead.
- Prefer a check digit (`validate: luhn | verhoeff | gstin | mod97`) over a looser pattern.
  Make valid fake values with `dpdpgate ext checkdigit luhn 400123456` (prints 4001234568).
- Quote YAML strings that contain ': ', e.g. `description: "Format: SH + 7 digits"`.
- `confidence` (detector) is how sure a match is; `min_confidence` (pack rule) is the bar a
  finding must reach for the rule to act. Keep min_confidence at or below confidence.
- Weak formats (a plain run of digits) need `require_context: true` and good `context` words.
- Every detector needs `examples.match` and `examples.no_match`. Put near misses in `no_match`:
  wrong check digit, same length but different meaning, the format embedded in a longer number.
- Field reference: `dpdpgate ext schema detector`, `... manifest`, `... pack`.
- Built-in detectors (Aadhaar, PAN, ...) already exist: `dpdpgate ext list`. Do not redefine
  them; reference them from a pack rule if you want a different action.

## Choosing an action
- `tokenise`: the model needs to refer to the value; it gets [LABEL_1] and the answer gets the
  real value back. Default for identifiers.
- `redact`: the model never needs it; replaced with [REDACTED:LABEL] for good.
- `block`: must never leave (credentials, confidential project names); the request is refused.
- `flag`: allowed through, recorded in the audit log.
