# Declarative long-term memory

Memory closes the loop **outcome → distill → recall → measure → promote**. It is
inspired by GenericAgent's "crystallize a skill, recall it next time", with one
deliberate difference: every entry is **data**, never executable code. The
command whitelist in `playbooks.py` and verbatim evidence verification in
`verify.py` remain the only execution/evidence boundaries.

## Model

Each entry is a compact prior:

| Field | Meaning |
|---|---|
| `fingerprint` / `fp_kind` | structural fingerprint from the same rules as the case library |
| `subsystem`, `fault_class` | L1/L2 routing prior |
| `severity` | severity prior (when known) |
| `title`, `root_cause` | compact, human-readable outcome (≤600 chars) |
| `tokens_json`, `core_json` | recall signals (tokens + triage signatures) |
| `observations`, `confidence` | how often and how strongly this outcome was seen |
| `provenance_json` | case ids / known-issue source ids that produced it |
| `status` | `candidate` → `promoted` (used in diagnosis) → `demoted` |
| `hits` | how often recall injected it (best effort) |

No free-form model-written SOPs, no shell snippets, no auto-generated tools.

## Sources

```bash
# confirmed/fixed cases from the per-host case library (outcome memory)
dmesg-agent memory build --from cases

# extracted known-issue records (global memory; needs root_cause)
dmesg-agent memory build --from known-issues

# both (default); merge is idempotent by (fp_kind, fingerprint)
dmesg-agent memory build
```

Only `confirmed`/`fixed` cases are used. `dismissed` cases are excluded: "known
noise" is not a diagnosis prior. Existing promoted entries keep their status when
rebuilt.

## Recall

`dmesg-agent ...` injects up to 3 promoted entries per suspicious segment as
**non-evidence context** (marker: `[Long-term memory — prior confirmed outcomes
… Leads, NOT evidence]`). The model is told to re-check them against the current
log; every `evidence.quote` must still be verbatim from this host.

Controls:

- `--memory-db PATH` / `DMESG_AGENT_MEMORY_DB`
- `--no-memory`
- `--memory-include-candidates` (evaluation only; not exposed on diagnosis)

Recall score combines exact fingerprint, triage-signature overlap, token
Jaccard, fault class, subsystem and observation count. It is deliberately
conservative: a matching subsystem alone is not enough.

## Promotion gate

Candidates are inert until promoted. Promotion requires an A/B on eval result
files:

```bash
# baseline (no memory) and candidate (memory) runs
python evals/run_eval.py --live --temperature 0 --repeat 3 \
  --result-out evals/results/base.json
python evals/run_eval.py --live --temperature 0 --repeat 3 \
  --memory-db /path/memory.db --memory-include-candidates \
  --result-out evals/results/mem.json

dmesg-agent memory promote --baseline evals/results/base.json \
  --candidate evals/results/mem.json
```

The gate is conservative and repeat-aware:

- detection uses **all-run** detection (`detected_all`), not the best run;
- evidence/dismissal use the **worst** run;
- noise may rise by at most `--noise-tolerance` (default 0.1).

If any check fails, candidates stay inactive and the report exits 1. Inspect the
JSON report to see which axis regressed. `--force` exists only for a manual
bootstrap; do not use it as a shortcut.

Rollback: `dmesg-agent memory demote [--id N]` (all promoted entries by default).

## Operations

```bash
dmesg-agent memory stats
dmesg-agent memory list --status promoted
```

Recommended cadence: rebuild weekly from confirmed outcomes, run a live A/B,
promote only on a pass. Keep the known-issue store and memory store separate in
your workflow: memory is a distilled prior, the known-issue store is raw
external corroboration. Running both injects overlapping context; disable one
(`--no-known-issues` or `--no-memory`) when measuring a single layer.

## Limits

- Memory cannot add reasoning ability; it only reuses prior outcomes.
- Per-host incident history is sparse. Gains concentrate on recurring faults and
  known upstream issues; novel faults still depend on the model + evidence.
- Entries can go stale. There is no automatic TTL yet; rebuild/demote when a
  prior starts misleading. Future work: decay by age and per-entry outcome
  counters (recall-hit vs later dismissed).
- Only system-confirmed outcomes can create entries, which limits poisoning via
  log injection, but promotion still depends on a finite regression suite.
