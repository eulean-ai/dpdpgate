# Person-name detection

Names are the most common personal data in prompts and the one a regex cannot find. DPDP Gate
finds them with a small ML model that runs on the gateway's own CPU: nothing is sent anywhere.

## Turn it on

Use the `ghcr.io/eulean-ai/dpdpgate:ner` image: the model is inside, checked at startup.
Without Docker:

```bash
uv tool install "dpdpgate[ner] @ git+https://github.com/eulean-ai/dpdpgate#subdirectory=gateway"
dpdpgate models fetch --dir /opt/dpdpgate/models/names   # pinned revision, sha256-checked
export DPDPGATE_NER_MODEL_DIR=/opt/dpdpgate/models/names
```

Then add the pack to an app's policy: `packs: [dpdp, secrets, names]`. Names are tokenised by
default (`Rahul Sharma` becomes `[PERSON_1]`, and the answer gets the real name back); override
per app like any rule, e.g. `names.person: { action: redact }`.

Try it: `dpdpgate scan --packs dpdp,names --text "Refund for Gurpreet Singh Bains, UPI gurpreet.b@okhdfc"`

```
tokenise  names.person   'Gurpreet Singh Bains'
tokenise  dpdp.upi       'gurpreet.b@okhdfc'
model sees: Refund for [PERSON_1], UPI [UPI_1]
```

## Model

[knowledgator/gliner-pii-base-v1.0](https://huggingface.co/knowledgator/gliner-pii-base-v1.0)
(Apache-2.0), int8 ONNX (196 MB), run with onnxruntime and `tokenizers`: no PyTorch. Our
inference code gives identical spans and scores to the reference `gliner` package on all 1246
evaluation texts (`eval/names/parity.py`).

## How we chose it

No public benchmark of Indian names exists, so we built one: `eval/names/names.jsonl`, 1246
synthetic texts (1274 names) in the style of bank, hospital, insurer and government prompts:
names from every region, initials, honorifics (Smt., Shri, Dr.), lowercase chat, Hinglish, native
scripts, and hard negatives (places, companies, deities, schemes: "Gandhi Nagar", "Bharat
Petroleum"). Every name is a random combination of common given names and surnames; no real
people. Regenerate with `eval/names/generate.py`, rerun with `eval/names/run.py`.

Threshold 0.5 for every model (their default), names.jsonl, 4 CPU threads, Apple M5:

| model (all Apache-2.0) | precision | recall | F1 | exact | false positives | native script | p50 latency |
|---|---|---|---|---|---|---|---|
| openai/privacy-filter | 0.971 | 0.933 | 0.952 | 0.971 | 36 | 8/26 | 68.0 ms |
| urchade/gliner_multi_pii-v1 | 0.962 | 0.980 | 0.971 | 0.980 | 50 | 1/26 | 34.9 ms |
| knowledgator/gliner-pii-base-v1.0 (fp32, torch) | 0.997 | 0.977 | 0.987 | 0.998 | 4 | 0/26 | 17.3 ms |
| **same model, int8 ONNX (shipped)** | 0.995 | 0.969 | 0.982 | 0.996 | 6 | 0/26 | 6.5 ms |

The int8 model gives up almost nothing in accuracy for a 2.7x speed-up and a third of the size.

Precision and recall count a name as found when a predicted span overlaps it; "exact" is the
share of found names whose boundaries match, ignoring honorifics. Latency is per text (typically
15 to 40 words) on 4 threads of an Apple M5. ai4bharat/IndicNER was not tested (gated download).

As shipped (our onnxruntime code, threshold 0.4 chosen from a sweep): precision 0.994, recall
0.977, 8 false positives in 1246 texts.

## Speed

Cost grows with prompt length (median, 4 threads, Apple M5):

| prompt | 25 words | 100 words | 400 words | 2000 words |
|---|---|---|---|---|
| 1 thread | 23 ms | 94 ms | 444 ms | 2.4 s |
| 2 threads (default) | 13 ms | 53 ms | 250 ms | 1.3 s |
| 4 threads | 8 ms | 31 ms | 147 ms | 0.78 s |

Chat-sized prompts stay well inside the 50 ms budget; long retrieval (RAG) prompts do not. Turn
names on for the apps that need them, and raise `DPDPGATE_NER_THREADS` on bigger machines.
Inspection runs in a worker thread, so other requests are not held up.

## Safety

- Pinned: model revision and the sha256 of every file are in the code; files are checked at
  every startup. No download at runtime; the gateway works with no network access.
- No telemetry: onnxruntime's Linux builds include Microsoft telemetry that connects out when a
  model loads. We switch it off in code and in the image, and `gateway/tools/no_egress_check.sh`
  proves it with strace (no outbound connections in 60 s of inference).
- Fail closed: a policy that uses `names` without the model refuses to start; text longer than
  `DPDPGATE_NER_MAX_CHARS` (default 20 000 per message) is refused with 413, never passed on
  unchecked. For model answers (audit only), over-long text is audited without names and the
  audit record says so.

## Limits

- Native scripts (Devanagari, Gurmukhi, Tamil, Bengali, ...) are not detected yet; every model we
  tried scored close to zero on them. Next candidate: a fine-tune on our synthetic set.
- A name on its own with little context ("Bill to Ramesh at the Pune branch") is sometimes
  missed. Tokenising other identifiers still breaks the link to the person in most prompts.
- The evaluation set is synthetic and has only 20 hard negatives; we will grow it from real
  (consented, anonymised) failure reports.
