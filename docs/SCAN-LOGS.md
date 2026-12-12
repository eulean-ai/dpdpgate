# Scan old LLM logs: what already went out

DPDP Gate protects prompts from the day you put it in front of your app. `dpdpgate scan-logs`
looks backwards: point it at logs you exported from your LLM stack and it reports how much
Indian personal data (and how many secrets) your prompts and model answers already carried,
where it sits, and what the rule packs say about it.

It runs on your machine, makes no network calls, and never prints or stores the values it
finds: the report has counts, rule ids, categories and locations only. Distinct values are
counted with a keyed hash whose random key is thrown away when the run ends.

## Get the logs

Any export that is JSON Lines, JSON, plain text or CSV works, gzipped or not. Typical sources:

- **Your own app logs** that record requests to OpenAI, Anthropic, Gemini or Azure OpenAI.
- **Tracing and observability tools** (Langfuse, Helicone, LangSmith and similar): export
  traces or requests as JSON, JSONL or CSV from their UI or API.
- **LLM gateways and proxies** that log request and response bodies.
- **Provider-side stores** you control, such as stored completions or batch input and output
  files.

Copy the files somewhere local first. No vendor format is assumed: every string in every JSON
record is scanned. Common shapes are recognised so the report can say whether a value was in
a **prompt** (sent to the model) or a **response** (returned by it): `messages`, `system`,
`input`, `request`, `prompt` versus `choices`, `output`, `response`, `completion`, and chat
turns with `"role": "assistant"`. Anything else counts as `unknown`.

| File | Read as | A record is |
|---|---|---|
| `.jsonl`, `.ndjson` | one JSON value per line | a line |
| `.json` | one object or an array | the file, or each array item |
| `.txt`, `.log` | text | a non-empty line |
| `.csv` | cells; the first row names the columns | a row |
| any of these + `.gz` | decompressed on the fly | as above |

Folders are walked recursively; other file types in them are skipped and counted.

## Run it

```bash
# Markdown report on stdout, every built-in pack
dpdpgate scan-logs exports/

# JSON for tooling, HTML to share, written to a file
dpdpgate scan-logs exports/ traces.jsonl.gz --format json --out report.json
dpdpgate scan-logs exports/ --format html --out report.html

# Only the DPDP pack, plus your own identifiers from an extension
dpdpgate scan-logs exports/ --pack dpdp --ext ./acme-ext

# Stop after about 5 GB; fail a CI job if anything is found (exit code 3)
dpdpgate scan-logs exports/ --max-bytes 5000000000 --fail-on-findings
```

With Docker, mount the folder read-only:

```bash
docker run --rm -v "$PWD/exports:/logs:ro" ghcr.io/eulean-ai/dpdpgate dpdpgate scan-logs /logs
```

Exit codes: 0 done, 1 a file could not be read (the report is still written and lists it) or a
pack failed to load, 2 a path does not exist, 3 findings with `--fail-on-findings`.

Person names need the name model (`DPDPGATE_NER_MODEL_DIR`, see [NAMES.md](NAMES.md)); with it
set, pack `names` is used too. Strings over the model's length limit skip name detection only,
and the report counts them. Every other detector always sees every character: very long
records are scanned as text in overlapping pieces, and lines that are not valid JSON are
scanned as text.

## Sample report (fake data)

```text
## Summary

| Files scanned | 3 |
| Records (lines, rows, JSON items) | 7 |
| Records with findings | 6 (85.71%) |
| Findings | 12 |
| In prompts / responses / unknown | 7 / 3 / 2 |

## What was found

| Category | Label | Rules | Occurrences | Distinct | Records | Prompt | Response | Unknown |
|---|---|---|---|---|---|---|---|---|
| contact | PHONE | dpdp.mobile | 4 | 1 | 4 | 0 | 3 | 1 |
| government_id | PAN | dpdp.pan | 4 | 1 | 4 | 4 | 0 | 0 |
| government_id | AADHAAR | dpdp.aadhaar | 3 | 1 | 3 | 3 | 0 | 0 |

## Where (first locations per type)

- AADHAAR: logs/openai.jsonl:1 $.messages[1].content; logs/openai.jsonl:2 $.messages[1].content

## What this means under the DPDP Act

- AADHAAR (dpdp.aadhaar, government_id): Aadhaar number is personal data; Aadhaar Act s.29
  restricts sharing of the core identifier. Reference: DPDP Act 2023 s.2(t), s.8(5); Aadhaar
  Act 2016 s.29. Gateway default: tokenise.
```

The legal section repeats each rule pack's own `reason` and `reference`; it is not legal
advice. See [DPDP.md](DPDP.md) for the Act's duties. The report ends with next steps: route
traffic through DPDP Gate, decide retention for the logs themselves (they hold the data), and
ask your provider and logging tools what they kept.
