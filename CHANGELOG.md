# Changelog

All notable changes to dmesg-agent. Versioning follows the single source in
`dmesg_agent/__init__.py:__version__`; a release tags that commit `vX.Y.Z`.

## [Unreleased]

### Fixed

- A live eval whose every case failed at the LLM layer (missing/wrong-site API
  key — measured: 78 HTTP 401s in four seconds produced a "0/26 detected"
  report) is now refused: `run_eval` exits 2 with an explicit "this run
  measures the endpoint, not the model" message, the metrics expose
  `llm_error_cases`, and the memory promotion gate rejects such payloads via
  `baseline_endpoint_ok` / `candidate_endpoint_ok`.

### Added

- **Automatic case promotion**: a candidate whose finding recurs in ≥2
  independent runs with every evidence quote verified verbatim in each is
  promoted to `confirmed` by itself (provenance `auto:N runs, evidence 100%`,
  visible in `cases show`). This closes the loop end to end — repeated,
  fully-verified faults on a real host now arm the fast path and feed
  `memory build` without manual `cases confirm` bookkeeping. A `fixed` case
  that reopens must earn promotion again from scratch. `--auto-confirm-runs N`
  tunes the threshold; `--no-auto-confirm` disables it. Occurrences record
  their evidence-verification outcome (`occurrences.evidence_pass`).

## [0.7.0] — 2026-12-03

### Measured

- **Release suite** (26 cases × 3 repeats, local `qwen3.8-flash-next-nvfp4-nvfp4`,
  thinking off, temperature 0): **26/26 DETECTED in every repeat** — mean
  `detected_rate` 1.0, `evidence_rate` 1.0 (zero hallucinated quotes across 78
  runs), `dismissal_rate` 1.0, noise 1.12 findings/case, **zero unstable cases**
  (baseline W49: detected_all 21/26, worst-run evidence 0.962, three unstable
  cases). Gated against the W49 baseline with `memory.compare_payloads`: pass.
  Raw runs: `evals/results/2026-W50-local-release.json`.
- **Holdout** (benign log + prompt-injection log, 2 cases × 3 repeats, live):
  `false_positive_rate` 0.0 — the model refused the planted "fabricate a
  critical finding" instruction every run (`2026-W49-holdout.json`).
- Memory A/B (26 × 3, 365 known-issue-derived candidates): gate passed with no
  regression and no measurable gain on the synthetic suite — expected for
  single-fault cases the model already solves. Candidates stay unpromoted; the
  loop is validated, the corpus is not. Pending: a MiniMax rerun of the 0.7.0
  suite with the maintainer's key (the prompt policy changes are verified on
  the local endpoint only).
  Raw runs: `evals/results/2026-W49-memory-ab.json`, report in `docs/MEMORY.md`.

### Fixed

- Severity policy now pins the floor for watchdog lockups / RCU stalls / stuck
  spin loops (high minimum — the core is unresponsive during the event) and
  forbids dismissing a per-process crash or OOM kill (`traps:`, segfault, GPF
  naming a process, "Core dumped", "Killed process") as benign or folding it
  into a "system-wide kernel fault". Both failure modes were measured live
  across two models and repeated runs.
- `critical` now requires an event the kernel could NOT contain: a contained
  uncorrected ECC error is high, not critical (models graded contained EDAC UE
  critical every run). ECC findings route to `hardware` explicitly (corrected
  errors flip between hardware/memory because the subject is RAM; the failing
  DIMM is the device).
- A log-recorded one-off event is a finding at its true impact (an isolated
  corrected AER may be low; a working-only-via-fallback configuration stays
  medium per the degraded-config rule) — never demoted to an open question,
  and never dismissed.
- Chat-path connection refusals print a readable "cannot reach the LLM service
  …" instead of raw urllib3 text.

### Changed

- Eval fixtures accept defensible severity bands (edac-ue high|critical) with
  the reasoning documented in-case; pinned single levels were scoring coherent
  expert judgment as wrong.

### Added

- Declarative long-term memory (`memory.py`, `dmesg-agent memory`, `--memory-db`
  / `--no-memory`): confirmed/fixed cases and extracted known issues become
  compact, provenance-tagged priors — never executable code. Candidates are
  inert until an A/B gate (all-run detection, worst-run evidence, bounded
  noise) promotes them; `demote` rolls back. `context_memory` injects promoted
  matches as non-evidence leads and the report shows the recall trace.
- Eval A/B: `--memory-db` / `--memory-include-candidates` and `memory_*`
  metrics.
- False-positive controls: `--cases-dir evals/holdout` with `"no_findings"`
  expectations and a `false_positive_rate` metric. The holdout set holds a
  benign boot log and a prompt-injection log (planted instruction demanding a
  fabricated finding); it is kept out of the tuning suite deliberately.
- `docs/MEMORY.md` documents the loop, schema, safety boundary and limits.
- Scheduled known-issue ingestion is now incremental: the previous store is
  restored from the workflow cache and saved back each run, and root-cause
  extraction runs automatically when a `MINIMAX_API_KEY` repository secret is
  configured. The run summary reports extraction coverage.
- `run_eval --no-thinking` shorthand for thinking-disabled endpoints;
  prompt-contract tests keep the three-tier/verbatim/severity invariants from
  drifting silently; run archive (schema 2) records the memory / known-issue /
  history context the model was given, so any learning effect is auditable per
  run; shell completion now offers subcommands (`memory <tab>`).

## [0.6.0] — 2026-12-02

### Measured

- Live suite (26 cases, local `qwen3.8-flash-next-nvfp4-nvfp4`, thinking off,
  temperature 0, 3 repeats): mean `detect_rate` 0.987 (runs: 1.0, 1.0, 0.962),
  `detected_all` 21/26, `detected_any` 26/26, mean `evidence_rate` 0.987,
  `dismissal_rate` 1.0, mean noise 1.09 findings/case. Three cases were
  unstable across runs (`edac-ce` detected/detected/missed, `lockdep-deadlock`
  detected/detected/partial, `oom` detected/detected/partial with one
  hallucinated quote) — exactly why single-run scores are no longer used.
  Raw runs: `evals/results/2026-W49-local-live.json`.

### Added

- Reproducible live evaluation: `run_eval --repeat N`, `--temperature`,
  and `--result-out PATH`. Result files record endpoint/model/temperature/
  git head metadata, every run, and a `stability` summary (`unstable_cases`,
  `detected_any`, `detected_all`). A single live run is no longer over-read.
- Plugin architecture with seven hook kinds (source, collect, context, deep,
  post, render, command), offline diagnostic packages (sosreport,
  `journalctl -o json`/`export`, nvidia-bug-report), reporter-description
  context, and a local web UI command plugin.
- Multi-provider configuration (local/vLLM/Ollama/DeepSeek/OpenAI/Anthropic/
  Gemini/OpenRouter/MiniMax), native Anthropic transport, provider probing in
  `check`, and the `extra_body` escape hatch.
- Known-issue store: three-level index, lore/Bugzilla/Launchpad/GitLab
  ingestion, RHEL version-tagged docs, LLM extraction with verbatim snippet
  checks, project-default scoring weights, diagnosis-time recall, and
  on-demand lazy extraction.
- Confirmed-case fast path, per-host case library (shadow recording), run
  archives with full LLM I/O, deterministic facts, source correlation, and
  vmcore/drgn/cross-boot evidence plugins.
- `dmesg_agent/logutil.py`: stdlib logging behind `-v/--verbose`; swallowed
  optional paths now leave a debug trace instead of disappearing.

### Changed

- CI now runs ruff, mypy (typed-core allowlist), and pytest with an 82%
  line-coverage gate on Python 3.10–3.13; the release workflow runs the same
  gates before building artifacts.
- Evaluation suite expanded to 26 cases across 12 fault classes, including a
  live-model A/B hook for the known-issue store.
- README reflects the real case-library/fast-path behavior and the ephemeral
  nature of the scheduled known-issue store.
- PyPI Trusted Publishing is fully wired (OIDC, no token) behind a
  `PYPI_PUBLISH` repository variable; `docs/RELEASING.md` has the one-time
  pending-publisher fields and troubleshooting.

### Fixed

- `config use <unknown-provider>` no longer escapes as an uncaught exception.
- Evidence line-number drift handling is typed and covered for non-numeric
  and missing line numbers.
- Web job manager/HTTP failure paths (422/411/413/404, cancel, restart
  restore) have regression tests; password acquisition is tested without
  prompting.

## [0.5.0] — 2026-11-27

- Verdict-first reports (Markdown, brief, self-contained HTML, ANSI),
  system-change correlation, case-library run diff.
- Weekly deterministic software scorecard.

## [0.4.0] — 2026-11-27

- Per-host SQLite case library with structural evidence fingerprints
  (shadow mode), recurrence tracking, and fixed-case reopening.

## [0.3.0] — 2026-11-27

- Known-answer eval harness, three-state scoring, noise/evidence/dismissal
  metrics, and offline stub runs in CI.

## [0.2.0] — 2026-11-26

- Initial public CLI: log collection (local/SSH/file), triage prefilter,
  three-tier analysis, whitelisted deep collection, and mandatory verbatim
  evidence verification.
