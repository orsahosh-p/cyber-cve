# How the extraction model was built and improved

The task: read a CVE description and return what NVD analysts fill in by hand: the CWE, the affected products and
the CVSS v3.1 base metrics. A result is scored field by field against NVD, and the score of a CVE is the share of
fields that match.

The story in one line: **from about 50% with a plain prompt to 82% of 10 fields on 1000 unseen CVEs, with the same
small model (`qwen3:1.7b`) and without any training.** The gains came from what the model is shown, not from a
bigger model.

## Sources and how much to trust them

| Source | Used for |
|---|---|
| `data/eval/` (20 runs, `scripts/evaluate.py`) | every score, time and per-field number below |
| `git log` | dates and what was built when |
| `frontend/accuracy.json` | the final 1000-CVE figures |
| Notes from earlier working sessions | the first 12-CVE check, the fine-tuning attempt, the ideas that were tried and reverted. These are **not** backed by run files and are marked *(notes)* |

Runs differ in size (10, 30, 100 and 1000 CVEs) and some used the 2023 tuning set, so only numbers from the same
sample compare exactly. Small runs move by several points from a single CVE. The product check was made more lenient
in the middle of the work (see section 7), so part of the product gain comes from the check itself.

## How it is measured

| | |
|---|---|
| Data | NVD CVEs from 2018 to 2025 (`scripts/build_dataset.py`, cached in `data/nvd/`) |
| Examples the model may see | train: published 2018–2022, 68 791 CVEs (the RAG index, `data/knowledge/`) |
| Tuning set | valid: published 2023 |
| Test set | test: published 2024–2025, never used as examples |
| Cleaning | records without CWE, products or CVSS, duplicates and very long descriptions were dropped; the 20 well-known CVEs used in the manual tester were removed from the sets |
| Fields | 8 at first (CWE, products, AV, PR, UI, C, I, A), 10 since attack complexity and scope were added |
| Matching | one predicted CWE matching any NVD CWE counts; products are compared without case and separators, and one matching product is enough |

The split is by time so that the model never sees "future" CVEs.

## Calendar

| Date | What happened | Evidence |
|---|---|---|
| 28 Sep – 6 Nov 2026 | Report template, problem statement, NVD parser and JSON exporter | git |
| 7–9 Nov | Extraction workflow scaffold; Qwen3 connected through Ollama | `757b4dd` |
| 10 Nov | Second model, `qwen3:4b-instruct`, added | `05f2431` |
| 17 Nov | Project restructured into an `app/` service layout | `3e6abc3` |
| 25 Nov | First measurement on 12 real CVEs; first REST API prototype (`/extract`) and a frontend | *(notes)*, `d743892` |
| 28 Nov | `CVEService` (NVD parsing) and `LLMService` (model call) with tests | `4e5aa7d`…`de5040e` |
| 1 Dec | Web page for testing models and prompts: pick a model, edit the prompt, run, see the average score, a per-CVE chart and the fields that differ from NVD | `2e163e8` |
| 12 Dec | LoRA fine-tuning attempt and its abandonment; prompt A–H experiments; the RAG pipeline, schema and voting | *(notes)*, `f74d1a0`, `data/eval/` |
| 13 Dec | Service features, PDF reports, new frontend, intro video, PostgreSQL, e-mail sign-up, Pro plan, Mac app | `43b85a6`…`241b766` |
| 13–14 Dec | Ten fields, the overnight 1000-CVE run, `frontend/accuracy.json` | `ac_scope_test`, `night_1000` |

## Timeline of scores

| # | Step | Run | CVEs | Fields | Score |
|---|---|---|---|---|---|
| 0 | First look at 12 real CVEs, no score | – *(notes)* | 12 | – | valid JSON 12/12, content often wrong |
| 1 | Plain prompt, no examples | `0_baseline` | 66 | 8 | ~51% |
| 2 | Model choice: 1.7B against 4B | `m10_qwen3-1.7b` / `m10_qwen3-4b-instruct` | 10 | 8 | 64% / 68% |
| 3 | Fine-tuning attempt on a 0.8B model (base model shown) | `qwen3.5-0.8b__short__test` | 70 | 8 | ~40% |
| 4 | Prompt experiments A–H | `v30_A` … `v30_H` | 30 | 8 | 50% → 79% |
| 5 | First 100-CVE check of the best setup | `final_G` | 100 | 8 | 72% |
| 6 | Same setup with the 4B model | `final_G_4b` | 100 | 8 | 72% (2.3× slower) |
| 7 | CWE candidates from similar CVEs, product normalization | `valid_cand5_model` | 100 (2023) | 8 | 82% |
| 8 | CWE names and details in the candidate list | `v2_details` / `v2_names` | 30 | 8 | 87% / 88% |
| 9 | Same scheme on a few test CVEs (noise-level check) | `final_H2_10` | 10 | 8 | 67.5% |
| 10 | Attack complexity and scope added | `ac_scope_test` | 100 | 10 | 82% |
| 11 | Overnight run | `night_1000` | 1000 | 10 | **82%** |
| 12 | Mac app on the same weights | spot check | 3 | 10 | 10 of 10 fields each |

Runs `m10_qwen3.5-2b`, `final_4b`, `final_H2` and `final_best` were started but stopped early and have no result
file; only their logs remain.

## 1. Starting point

The first version sent the description to Qwen3 through Ollama with a short instruction and parsed the JSON it
returned; five fields at first (product, version, weakness type, attack vector, privileges). A few rules were in the
prompt, such as "unauthenticated means NONE".

**First look, 25 Nov, 12 well-known CVEs on `qwen3:4b-instruct` *(notes)*.** All 12 answers were valid JSON, but part of
the content was wrong:

- Sudo "Baron Samedit" (CVE-2021-3156): attack vector NETWORK and privileges NONE, while it is a local escalation.
- Spring4Shell: "JDK 9+" ended up in the version field.
- Log4j: version `2-15.0` instead of `2.15.0`.
- BlueKeep and Zerologon: version "unknown" and "Not specified".

The lesson that shaped everything after: **valid format does not mean correct content, and the model guesses when the
text lacks information.** The API and frontend built on the same day fixed access to the model, not the model.

**First measured baseline (`0_baseline`)**: about half of the fields right, ~51% after 66 CVEs (the run was stopped
there). Typical problems: CWE IDs that do not exist or name the effect instead of the cause, vendor and product names
written differently from NVD's CPE names, and impacts guessed too high.

## 2. Which model

On the same 10 CVEs `qwen3:1.7b` scored 64% in 7.3 s and `qwen3:4b-instruct` 68% in 18.8 s. Later, with the full
pipeline, both scored exactly 72% on 100 CVEs (`final_G`, `final_G_4b`; the 4B model was better on 7 CVEs and worse on
7) while it took 18.2 s against 7.8 s. **The bigger model stopped helping once the prompt carried good context**,
because the CVSS metrics are mostly decided by the vote, so model size matters little. The service kept the 1.7B
model: it is 2–3 times faster and fits an 8 GB Mac.

The notes do not record why the 4B model was dropped as the default beyond this speed and memory argument.

## 3. Fine-tuning: tried and dropped *(notes, 12 Dec)*

LoRA training of Qwen3.5 0.8B with MLX was tried on the 8 GB MacBook. The problems came one after another:

1. Out of memory at batch size 4 → batch 1 with gradient accumulation.
2. The loss blew up at learning rate 2e-4 → 5e-5 with a warm-up.
3. Still out of memory → gradient checkpointing and examples limited to 448 tokens.

Training was very slow and used all resources. The untrained 0.8B base model reached only ~40% with 0% on CWE
(`qwen3.5-0.8b__short__test`), while `qwen3:1.7b` reached ~71%. The decision was to improve the extraction **without
training**: a schema, a reference prompt, similar examples and post-processing. Everything after this point uses the
untrained `qwen3:1.7b`.

## 4. Prompt experiments (30 CVEs each)

| Run | What changed | Score | Time |
|---|---|---|---|
| A | basic prompt, free JSON | 55.0% | 3.9 s |
| B | short rules + JSON schema | 50.0% | 4.3 s |
| C | + 3 similar CVEs from the index as examples | 75.8% | 5.7 s |
| D | detailed NVD-analyst prompt, 3 examples | 76.7% | 5.9 s |
| E | detailed prompt, 5 examples | 76.2% | 7.2 s |
| F | + CVSS metrics voted by the 10 most similar CVEs | 79.2% | 7.2 s |
| G | + vote on all fields | 79.2% | 7.6 s |
| H | voting without examples in the prompt | 77.9% | 4.7 s |

What these showed:

- **Similar examples are the biggest single gain: +26 points** (B → C). The description is embedded with
  `nomic-embed-text`, the closest CVEs from 2018–2022 are found in the index, and their NVD answers are shown to the
  model as solved examples.
- **The JSON schema alone did not raise the score** (A → B), but it removed broken answers: every reply parses and
  every enum value is valid. It stayed.
- **The detailed prompt** (written like NVD's guidance: cause vs. effect for CWE, what NETWORK/LOCAL mean, when
  privileges are LOW or HIGH, "any XSS needs user interaction") gave a small but steady gain.
- **Voting**: the CVSS metrics of the 10 nearest CVEs are a strong prior. Taking their majority added 3 points
  (E → F), mostly on user interaction, integrity and availability.

## 5. The 100-CVE check and what it exposed

`final_G` (72% on 100 test CVEs) showed the two weak fields: **CWE 58%** and **products 50%**. Voting alone, without
the model, on 500 test CVEs gave AV 86%, PR 60%, UI 86%, C 77%, I 72%, A 79% and CWE 58%, which confirmed that the
CVSS fields were already mostly decided by the neighbours and that the work had to go into CWE and products.

## 6. CWE candidates and product normalization (72% → 82%)

- **CWE candidates.** The voted CWE was right first in only 57–63% of cases, but the right CWE was among the 5 most
  common among the neighbours in 73–78%. So those 5 are given to the model and the schema allows only them (an
  `enum`). The model no longer invents IDs. A CWE reference built from the training set
  (`engine/knowledge/cwe_reference.json`: the 50 most common CWEs with their typical CVSS values) is part of the prompt.
- **Product normalization.** Predicted vendor and product names are mapped to the 8 234 names NVD uses
  (`engine/knowledge/products.json`), for example `apache` / `http_server`, or `<name>_project` for open-source projects
  without a company.
- **Voting only when neighbours agree.** A metric is taken from the vote only if at least 7 of the 10 neighbours
  agree (`VOTE_MIN = 0.7`); otherwise the model's own answer stands.

Result on 100 CVEs from 2023 (`valid_cand5_model`): **81.9%**, products 88%, CWE 66%. In the notes the same change
read 82.1% against 79.1% for the 7 non-product fields, CWE 66% against 61%. Adding CWE names and short descriptions
to the candidate list gave 87–88% on a 30-CVE sample (`v2_details`, `v2_names`).

On only 10 test CVEs the new scheme scored 67.5% against 71.2% for the old one (`final_H2_10`). That is a difference
of 3 fields out of 80, which is noise, so the scheme was kept as the main one.

## 7. An honest product score

Part of the product errors were errors of the check, not of the model: `linux-kernel` and `linux_kernel` counted as
different. The rule became: case and separators do not matter, one name may be part of another (`linux` ≈
`linux_kernel`), and one matching product is enough. On the same 100 test CVEs products rose from 50% to 86% and the
total from 71.8% to 76.2%. **This is a change of the measurement, not of the model**, so the product gain from 50% to
88% should be read with that in mind.

## 8. Ideas tried and reverted *(notes)*

Four more ideas were checked and then removed, because the decision was to keep the model as it is and work on the
service around it:

| Idea | Result |
|---|---|
| Re-rank neighbours by shared rare words | +0.9 on valid, +0.8 on test |
| AC and scope by voting only | 95% and 91% on test (later AC and scope were added properly, section 9) |
| Rule for versions from phrases like "before X" | 60 → 62 of 97 |
| CWE descriptions from MITRE for the candidates | no change (70% = 70%) |

What stayed was everything around the model that does not change its answers on real descriptions:

- a filter "this is not a vulnerability description": real descriptions have a similarity to the index of at least
  0.706, unrelated phrases at most 0.657, so the threshold is 0.68;
- a confidence value and "check" marks on fields where neighbours disagree;
- user corrections that become new examples after an admin approves them;
- synchronisation of the example index with NVD, so the system learns new CVEs without training.

## 9. Ten fields: attack complexity and scope

To compute a real CVSS v3.1 score, attack complexity (AC) and scope (S) were added. All 68 791 examples in the index
were filled with these two metrics from the NVD files (`scripts/backfill_metrics.py`), the prompt got rules for them
(HIGH complexity only for race conditions, a man-in-the-middle position or non-default settings; CHANGED scope for
XSS in the victim's browser and VM, container or sandbox escapes), and both are voted like the other metrics.

On 100 test CVEs (`ac_scope_test`): **81.7% of 10 fields**, attack complexity 96%, scope 94%, 46 CVEs with 9–10
fields right, 8.7 s per CVE. The two new fields are among the most accurate, so the overall score held while the
output became a complete CVSS vector.

## 10. The 1000-CVE run

To check that 82% is not luck on 100 CVEs, the whole pipeline ran overnight on **1000 unseen CVEs published in
2024–2025** (`night_1000`, `data/dataset_1000/`, none of them in the example index).

| | |
|---|---|
| Score | **81.7%** of 10 fields (the same as on 100 CVEs) |
| CVEs with 9–10 fields right | 521 (52%) |
| Time | 9.0 s per CVE on a MacBook Neo (Ollama with Metal); about 2.5 hours in total |
| Failures | 1 (rejected as not a vulnerability description) |

| Field | Accuracy |
|---|---|
| Scope | 95.2% |
| Attack complexity | 95.1% |
| Attack vector | 90.5% |
| Products | 89.3% |
| User interaction | 89.1% |
| Availability | 79.8% |
| Confidentiality | 75.6% |
| Integrity | 74.6% |
| Privileges required | 66.6% |
| CWE | 61.3% |

The welcome page shows this run (section 02, from `frontend/accuracy.json`). Attack vector at 90% is the field where
the Sudo error of the first look belonged; whether the neighbour examples or the vote fixed it cannot be proven from
the records.

## 11. The same model in the Mac app

The Mac app (`desktop/`) runs the same pipeline with llama.cpp instead of Ollama, from the same GGUF weights. The
embeddings match Ollama's (cosine similarity 0.99999), the prompt is built exactly as Ollama builds it for qwen3, and
on a spot check the answers were identical (10 of 10 fields on each of 3 CVEs). Three CVEs is a smoke test, not a
measurement.

## The pipeline today

```
description
  → embed (nomic-embed-text) → 20 nearest CVEs from 2018–2022 (68 791 in the index)
  → reject if the nearest is below 0.68 similarity
  → prompt: detailed NVD-analyst rules + CWE reference
            + 5 nearest CVEs with their NVD answers as examples
            + 5 CWE candidates (with names) from the neighbours
  → qwen3:1.7b, temperature 0, JSON schema (CWE limited to the candidates)
  → products mapped to NVD names
  → each CVSS metric: majority of the 10 nearest if ≥ 7 agree, otherwise the model
  → CVSS v3.1 score and vector, confidence and "check" marks where neighbours disagree
```

## What worked and what did not

| Worked | Did not |
|---|---|
| Similar CVEs as examples (+26 points) | A bigger model (4B: same score, 2.3× slower) |
| Restricting CWE to candidates from neighbours | Fine-tuning on an 8 GB Mac (out of memory, too slow) |
| Voting CVSS metrics when neighbours agree | The JSON schema as a score booster (it fixed format, not accuracy) |
| Mapping products to NVD names | Examples without voting, or voting without examples (each alone is weaker) |
| A detailed prompt written like NVD's guidance | Re-ranking, version rules, MITRE descriptions (no gain, removed) |

## Where it is still weak

- **CWE (61%)**: NVD often picks a more general or a more specific CWE than the text suggests; many misses are a
  parent/child of the right one (for example CWE-119 vs CWE-787).
- **Privileges required (67%)**: descriptions rarely say whether the attacker needs an account; "authenticated" is
  often implied, not written.
- **Confidentiality and integrity (75%)**: impacts are partly an analyst's judgement; NVD rates similar bugs
  differently.

Ideas to try next: count a CWE parent/child as a partial match and show both, add the CWE hierarchy to the candidates,
weight the vote by similarity instead of a fixed 7 of 10, and look at the 2023 tuning set for prompt rules on
privileges.

## What is not known

- Why the default moved from `qwen3:4b-instruct` to `qwen3:1.7b` beyond speed and memory.
- The scores of intermediate iterations between ~71% and ~82% that were not saved as named runs.
- Which single change gave which gain outside the A–H table, because several changes landed together in `f74d1a0`.
