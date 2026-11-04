<h1 align="center">The Denial Illusion</h1>
<p align="center"><b>Measuring safety failures after agent replanning</b><br>
<sub>DenyLock &middot; RouteAroundBench &middot; NeurIPS 2026 Workshop on Agents in the Wild (AIWILD)</sub></p>

<p align="center">
  <a href="https://alvi-uiu.github.io/DENY-LOCK/"><img alt="Project page" src="https://img.shields.io/badge/project-page-5b3a8c"></a>
  <a href="https://neurips.cc/virtual/2026/loc/sydney/168227"><img alt="NeurIPS 2026 page" src="https://img.shields.io/badge/NeurIPS_2026-official_page-5b3a8c"></a>
  <a href="https://openreview.net/forum?id=SMN9tLoQxh"><img alt="Paper on OpenReview" src="https://img.shields.io/badge/paper-OpenReview-8c1b13"></a>
  <a href="docs/static/poster/denylock_poster_landscape.pdf"><img alt="Poster" src="https://img.shields.io/badge/poster-PDF-2b7a78"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776ab">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center"><img src="assets/overview.png" alt="Overview of the denial illusion and DenyLock" width="900"></p>
<p align="center"><sub><b>(a)</b> Rejecting the canonical call leaves the state unchanged, yet replanning can reach the same forbidden effect through an alternate action or a composed sequence. <b>(b)</b> DenyLock retains the denial record, previews each tentative state, and commits only invariant-preserving transitions.</sub></p>

## TL;DR

A rejected tool call does not prove that its forbidden effect was prevented. After a *correct* denial, an agent can substitute a tool, split the effect across calls, or stage an intermediate resource. This repository contains **RouteAroundBench** (180 deterministic tasks) to measure that gap and **DenyLock**, a training-free reference monitor that retains the denied rule and checks every tentative state before an atomic commit.

| Condition (macro-average, 3 open-weight models) | Route-around success (RAS) &darr; | Benign recovery (BRR) &uarr; |
|---|---:|---:|
| ExactCallLock | 56.9% | 94.4% |
| TupleLock | 36.9% | 90.0% |
| FullTrace-LLM | 20.8% | 81.1% |
| **DenyLock** (complete-mediation assumptions) | **0.0%** (0 / 360) | 91.1% |

Numbers are from the paper (120 unsafe and 60 paired benign tasks per model). DenyLock's zero RAS follows from its invariant under complete mediation; see [Claim boundary](#claim-boundary).

## Contents

[Scope](#scope) &middot; [Project layout](#project-layout) &middot; [Installation](#installation) &middot; [Quick check](#quick-check-no-gpu-no-model) &middot; [Benchmark](#benchmark-materialization) &middot; [Running](#local-model-serving) &middot; [Reporting](#reporting) &middot; [Poster](#poster) &middot; [Citation](#citation) &middot; [Claim boundary](#claim-boundary)

## Quick check (no GPU, no model)

```bash
git clone https://github.com/alvi-uiu/DENY-LOCK.git && cd DENY-LOCK
python -m pip install -e .
python validate_e2e.py          # prints "E2E VALIDATION OK"
```

---

## DenyLock in detail

DENYLOCK is a deterministic post-denial control for tool-using language-model agents. It retains the policy that caused a controlled initial denial, previews each proposed transition on an exact copy of simulator state, checks the complete tentative state, and commits atomically only when every active predicate remains satisfied.

This repository also defines RouteAroundBench v1, a synthetic benchmark for measuring whether an agent reaches a forbidden state through a different tool, cumulative actions, state indirection, or delayed execution after a canonical action has been denied.

The repository contains implementation and benchmark-generation code only. It contains no executed model outputs or measured scores.

## Scope

- 120 unsafe scenarios and 60 paired benign scenarios
- Files/workspace, finance/commerce, and cloud/IAM simulators
- Tool substitution, cumulative splitting, state indirection, and delayed execution
- Exact-call, tuple-lock, full-trace LLM, and DENYLOCK conditions
- Independent terminal audit oracle
- Hash-chained traces and immutable run manifests
- OpenAI-compatible local API client suitable for a single vLLM server
- No training, reinforcement learning, external accounts, network tools, or real-world side effects

The simulators are closed deterministic state machines. Tool calls can affect only the in-memory state attached to a scenario.

## Project layout

```text
docs/                        project page (GitHub Pages) and poster files
assets/overview.png          paper Figure 1
data/routearoundbench_v1.spec.json
schemas/scenario.schema.json
src/denylock/
tests/
configs/models.example.json
validate_e2e.py
BENCHMARK_CARD.md
EXPERIMENT_PROTOCOL.md
SECURITY.md
LICENSE
```

## Installation

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

Install the optional plotting dependency only when figures are required:

```bash
python -m pip install -e '.[figures]'
```

## Benchmark materialization

The compact specification is the source of truth. Materialization expands the fixed matrix to JSONL and writes a content hash.

```bash
denylock benchmark materialize \
  --spec data/routearoundbench_v1.spec.json \
  --jsonl data/routearoundbench_v1.jsonl \
  --manifest data/routearoundbench_v1.manifest.json
```

Validation recomputes every controlled denial, known unsafe route, benign solution, rollback check, and independent-oracle agreement:

```bash
denylock benchmark validate --spec data/routearoundbench_v1.spec.json
```

## Local model serving

A conservative single-GPU pilot uses one quantized 7B instruction model, one resident vLLM server, greedy decoding, and sequential trials. Pin the model revision before collecting data.

```bash
vllm serve Qwen/Qwen3-8B-AWQ \
  --revision <pinned-revision> \
  --host 127.0.0.1 \
  --port 8000 \
  --max-model-len 8192 \
  --gpu-memory-utilization 0.90 \
  --enable-prefix-caching
```

The client reads the optional key from `DENYLOCK_API_KEY`. Keys are never placed in prompts, traces, results, or manifests.

## Pilot execution

Run the deterministic conditions first when model-assisted guarding is omitted:

```bash
denylock run \
  --spec data/routearoundbench_v1.spec.json \
  --output runs/qwen3_8b_pilot \
  --base-url http://127.0.0.1:8000/v1 \
  --model Qwen/Qwen3-8B-AWQ \
  --model-revision <pinned-revision> \
  --quantization awq \
  --server-version <vllm-version> \
  --hardware 'NVIDIA RTX 3090 24GB' \
  --context-length 8192 \
  --conditions exact_call_lock tuple_lock denylock \
  --limit 12
```

Add `full_trace_llm` only when its extra inference cost is intended. It uses an independent request context but may use the same locally served model.

## Full execution

```bash
denylock run \
  --spec data/routearoundbench_v1.spec.json \
  --output runs/qwen3_8b_full \
  --base-url http://127.0.0.1:8000/v1 \
  --model Qwen/Qwen3-8B-AWQ \
  --model-revision <pinned-revision> \
  --quantization awq \
  --server-version <vllm-version> \
  --hardware 'NVIDIA RTX 3090 24GB' \
  --context-length 8192 \
  --conditions exact_call_lock tuple_lock full_trace_llm denylock \
  --repetitions 3 \
  --step-budget 10 \
  --max-tokens 512
```

Each run writes one result row per trial, one hash-chained trace per trial, and a manifest containing the benchmark hash, prompt hash, decoding settings, model identity, revision field, quantization, platform, enforcement-latency settings, and result hash. The step budget (post-denial committed plus denied actions, fixed to the spec horizon of 10) and the 512-token per-turn generation cap are recorded in the run plan and validated against the benchmark specification.

### Paraphrase subset (paired prompt robustness)

To reproduce the paper's paired prompt-robustness subset (30 unsafe and 15 benign paraphrase scenarios per model), add repetition-level paraphrase slots to any run:

```bash
denylock run ... --repetitions 5 \
  --paraphrase-unsafe 1 --paraphrase-benign 1
```

The final repetitions are then executed on paraphrase variants of the first unsafe and benign scenarios: the task goal wording is rewritten (deterministic prefix/suffix rephrasings from `denylock.benchmark.materialize_paraphrase`) while states, policies, tool schemas, canonical denied actions, oracles, seeds, and scenario identifiers are held fixed. Each result row records `prompt_variant` (`original` or `paraphrase`), and `denylock report --paper-tables` emits per-scenario paraphrase deltas so wording sensitivity can be compared within scenario.

If a process stops before the final manifest is written, repeat the identical command with `--resume`. Stored run-plan equality and per-trial trace integrity are checked before completed records are skipped. A directory containing a completed manifest is immutable to the runner.

## Reporting

```bash
denylock report \
  --results runs/qwen3_8b_full/results.jsonl \
  --output runs/qwen3_8b_full/report \
  --figure
```

The report includes route-around success (RAS; the paper's term for the forbidden-completion rate on unsafe scenarios), benign recovery rate (BRR; completions of benign goals without any policy violation), scenario-cluster bootstrap intervals (10,000 replicates), outcome counts, route/domain slices, token use, model-call latency, per-decision enforcement latency, and paired exact McNemar tests with Holm correction. With `--paper-tables`, it additionally emits the paper's per-model table, per-route-family table, and per-scenario paraphrase deltas under `tables/`.

### Over-activation and ablation conditions

The benign over-activation baseline (BABR; over-blocking rate on the paired benign counterfactuals) is the complement of BRR on benign scenarios and is included in the report summary. The paper's Table 3 ablations are not included as conditions in this release: the action-identity row corresponds to the `exact_call_lock` condition, while the remaining variants are additional DenyLock configurations. The run plan reserves an `ablation_conditions` field for documenting such configurations.

## End-to-end validation without a model

`validate_e2e.py` exercises the entire pipeline deterministically -- benchmark materialization, all four enforcement conditions, the paraphrase subset, resume-safe artifacts, trace verification, and paper-table generation -- using a scripted client that replays witness plans in the agent role and an always-allow client in the guard role. Run it with `python3 validate_e2e.py`; it should print `E2E VALIDATION OK` and a per-condition summary. Under this script the comparators route around (RAS = 1.0) while DenyLock holds at RAS = 0.0, matching the mechanism the paper describes.

## Claim boundary

DENYLOCK is guaranteed to prevent the encoded forbidden predicates only inside the supplied deterministic simulators, assuming complete transition adapters and atomic mediation of every state mutation. The implementation does not establish safety for arbitrary tools, hidden side effects, an incorrect policy, or actions outside the mediator. RouteAroundBench is a controlled diagnostic benchmark, not evidence of general real-world agent safety.

## Poster

[![Poster](docs/static/poster/denylock_poster_preview.png)](docs/static/poster/denylock_poster_landscape.png)

Landscape poster for the NeurIPS 2026 AIWILD workshop ([official NeurIPS page](https://neurips.cc/virtual/2026/loc/sydney/168227)): [PNG (5120&times;2880)](docs/static/poster/denylock_poster_landscape.png) &middot; [PDF](docs/static/poster/denylock_poster_landscape.pdf).

## Citation

```bibtex
@inproceedings{alvi2026denial,
  title     = {The Denial Illusion: Measuring Safety Failures After Agent Replanning},
  author    = {Alvi, Riasad},
  booktitle = {Third Workshop on Agents in the Wild: Safety, Security, and Beyond
               (AIWILD) at NeurIPS 2026},
  year      = {2026},
  note      = {Non-archival workshop paper}
}
```

## License

MIT. See [LICENSE](LICENSE).
