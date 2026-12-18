# Changelog

All notable changes to dmesg-agent. Versioning follows the single source in
`dmesg_agent/__init__.py:__version__`; a release tags that commit `vX.Y.Z`.

## [Unreleased]

### Changed

- **Sensible defaults: fewer flags for the common case.** `--cross-boot` now
  defaults to 2 (correlate the previous two boots' error logs; `0` disables),
  and `--color auto` stays the default so a terminal report is colored without
  any flag. Provider and base URL come from the saved config file
  (`dmesg-agent config set base_url ...`) — no per-run `--provider/--base-url`.
- **Live, meaningful stage progress (with `--quiet` to silence it).** Every
  pipeline stage now prints what it did on stderr by default (`[1/5]` source /
  counts, `[2/5]` triage segments + signals, `[3/5]` collection items,
  `[4/5]` known-issue matches and model target, `[5/5]` deep verification
  outcome). The streamer surfaces completed JSON fields as they arrive —
  summary, each finding's `[severity] title`, root-cause hypothesis, verdicts
  — and validation retries state why. `--quiet` suppresses all analysis
  progress and prints only the final report.
- **Concise report by default; full system context behind `--verbose`.**
  System-wide collection appendices (system changes, cross-boot / proactive
  scan, prefetched commands and output) are hidden by default so the report
  leads with conclusions, their evidence, and per-issue collected commands;
  `--verbose` brings the full context appendices back.
- **AI selects deep-verification checks.** Deep collection is no longer
  routed by keyword matching on the concern text: an LLM planner reads the
  issue (title/subsystem/signal/hypothesis/question + previous verdict gap)
  and the catalog of whitelisted checks (id, subsystem, purpose) and returns
  the ids that answer THIS issue (max 3; unknown ids rejected; commands still
  come only from the whitelist). The previous verdict's stated gap drives the
  next round's plan; deterministic subsystem routing remains only as a
  fallback when the planner is unavailable or returns invalid JSON.
- **Per-issue report structure.** Each confirmed issue now reads in a fixed
  order: level/severity → how it was found (verbatim evidence table) →
  analysis (root-cause hypothesis, attribution, causal chain) → conclusion
  (impact judgment + next actions) → additional evidence (the commands
  collected for that issue, with purpose and output). Deep-collection output
  is attached to its issue instead of a global appendix, the duplicated
  system-change block is gone, and LLM responses are decoded as UTF-8 so
  em dashes and non-ASCII text no longer arrive mojibaked.
- **Clean terminal output with semantic colors.** The live model stream no
  longer echoes the raw JSON answer to stderr (it is rendered into the report);
  the terminal shows only compact progress lines (`▶`, `… thinking`, `✓ answer
  ready`). `apply_ansi` now color-codes by role — conclusions (verdict box, finding
  headlines, summary) in bold/severity colors, executed commands cyan, their
  output dim, verified log evidence and deterministic facts green,
  model-authored analysis (hypothesis / causal chain / next steps) magenta,
  warnings yellow — with a one-line legend. Each finding now separates a
  labelled **Evidence basis (N/N verbatim quotes verified)** table from a
  **Analysis (how this conclusion was derived)** block, and the report shows
  prefetched commands and their output in a new appendix.
- **Evidence verification now has teeth.** An unverified conclusion is no longer
  a conclusion: a finding whose quotes cannot be verified against the corpus is
  demoted to `inconclusive_concerns` (`unverified: "finding"`), and a dismissal
  without a verifiable counter-quote is reverted (`unverified: "dismissal"`).
  Demotion runs before the post plugins, so an unverified finding can no longer
  enter the case library as a confirmed case. The report, `--brief` and the HTML
  renderer show a banner, the verdict health becomes `UNVERIFIED`, and the CLI
  exits **5** (new) instead of 0.
- **Quote matching is one-directional.** Containment in the reverse direction
  (a real log line appearing somewhere inside a longer quote) let a fabricated
  sentence pass as evidence; it is no longer accepted. A quote may still be a
  ≥12-char fragment of a real line, and may now span consecutive lines.
- A validation failure that survives the feedback retry is recorded on the
  result (`validation_errors`) instead of being discarded, and is reported.
- `deep_dive` never merges a verdict that failed validation: the concern stays
  open and the discarded verdict's errors are kept in `deep_dive.rounds`.
- **There is no default LLM endpoint.** `DEFAULT_BASE_URL` is empty and the
  `custom` preset resolves to `not set`, so a run without `--base-url`, a
  provider preset, `DMESG_AGENT_BASE_URL` or a config file exits 2 with an
  actionable message *before any collection* — a diagnosis POSTs the whole
  kernel log, the system scan and the API key, so the target must be chosen
  explicitly rather than guessed.
- **Lazy known-issue extraction is opt-in.** Fetching from lore/Bugzilla/
  Launchpad/GitLab during a diagnosis is the only step that contacts
  third-party hosts, so `lazy_extract` now defaults to `false`; enable it per
  run with `--lazy-extract` or in the config file. `--no-lazy-extract` still
  force-disables.
- **Automatic case promotion is opt-in** (`--auto-confirm`); `--no-auto-confirm`
  remains the kill switch.
- A confirmed-case library match no longer skips deep collection: the stored
  case is injected as non-evidence context only, so a wrong past conclusion can
  no longer suppress the verification that would contradict it.
- Prefetched command output now joins the evidence corpus (`ctx.scan_lines`), so
  a quote taken from a prefetched fact can actually be verified.
- **Triage recalibrated against real machine logs.** Measured on two ThinkPad
  captures (kernel 6.17.0-1017-oem, plain boot and suspend/resume), the old
  prefilter selected 11–12 segments of which ~9 were healthy boot chatter
  (`Thermal monitoring enabled`, `Registered thermal governor`,
  `AER: enabled with IRQ n`, `_OSC: OS now controls [… AER …]`, `i8042:
  Warning: Keylock active`) while dropping every fault the user would actually
  report: an exFAT volume left dirty (`Please run fsck`), a missing SOF audio
  topology, Bluetooth codec read failures, i915 selective-fetch failures and
  igc register timeouts after resume. `thermal` / `pcie-aer` now require a real
  event, `SUPPRESS` removes known-benign chatter, GPU patterns are word-bounded
  (`hang` no longer matches inside `changed`), and the missing fault classes are
  covered — including a new `gpu-intel` signature routed to `gpu`. The same two
  logs now yield 7–10 segments, each containing a genuine signal. This matters
  beyond precision: every selected signature becomes a signal the analysis is
  *required* to address, so false positives forced the model to invent findings
  or dismissals for boot noise.

### Fixed

- **An unfinished resume can no longer be reported as a clean cycle.** A suspend
  whose `PM: suspend exit` only appears *after* the next suspend entry used to
  borrow that next cycle's exit, turning a resume that never completed into a
  "clean" row — a verifiable-absence statement the model is told it may cite.
  Pairing is now bounded to the cycle's own window.
- **Suppression is applied consistently.** `triage.match_names()` is the single
  entry point for the signatures; block selection, the cycle table and the
  cross-version matrix all go through it, so a known-benign line can no longer
  count as a fault in one table and not in another.
- **A bundle directory is treated as untrusted input**: symlinked members are
  refused (a planted link must not pull a host file into the corpus and out to
  the endpoint) and members over 64 MB are skipped on size, before being read
  into memory.
- `mypy` is clean again on the typed core (a shadowed loop variable in
  `verify.py`), and an unused import in the bundle source plugin is gone.
- **A fully-errored eval run no longer leaves a result file.** `--result-out`
  used to write a complete "0/26" payload *before* the endpoint-failure guard
  ran; `evals/results/` is a committed directory of measurements, so such a file
  reads exactly like a model score. Nothing is written when every case failed at
  the LLM layer, and the message names the configured endpoint instead of
  hardcoded provider hints.
- **`--bundle` no longer keys the case library on the bundle source string.**
  Raw-dmesg bundles have no hostname, so the host id fell through to
  `bundle:<path> (main=…, N artifact(s))` — every bundle got its own phantom
  host, recurrence could never accumulate (so auto-promotion could never fire)
  and a local path landed in the database. The hostname is now taken from *any*
  member, and the fallback is the bundle directory name with a warning to pass
  `--host-id`.
- A `firmware-load` fact no longer keeps the sentence's trailing comma in the
  captured topology path.
- **Known-issue recall gate, calibrated by a live A/B (KB on/off, 31 cases x
  3 repeats, same endpoint).** The first tightening dropped the bare
  fault-class admission (class-only matches were rejected by the model every
  live run). The A/B then measured KB as a NET REGRESSION (-4 cases) and the
  result dumps named the two keys still admitting junk: an exact fingerprint
  degrades to the bare signature whenever a record has no device/codes core
  (every OOM/EDAC record collides with every other), and shared/min template
  similarity admitted rows sharing 1 of 3 templates (the "possible deadlock
  in ..." boilerplate crowd — template masking hides function names, so
  unrelated deadlocks share a template and even a tsim-0.5 row with 0.04 token
  overlap biased the lockdep case's severity). Final gate: token similarity
  >= 0.20 admits alone; every structural signal (exact fingerprint, template
  tsim >= 0.5, class, subsystem) requires corroboration (sim >= 0.15);
  nothing admits on structure alone. Offline
  effect: the four regressed fixture cases now inject 0-2 records (all
  on-topic) instead of 7-10, and the one record the model *applied* in every
  run of the ON arm (ext4 journal abort, a genuine lore user report with
  verbatim dmesg) is still recalled. `evals/kb_audit.py` gained
  `strong_recall_rate`; honest recall on synthetic fixtures is now low
  (~0.2) — the store's matching value concentrates on real user reports.

### Added

- **C accelerator (first step of the gradual C migration).** `dmesg_agent/_fast.c`
  is a small setuptools C extension (built by `pip install -e .`; pure-Python
  fallback when unavailable) implementing `normalize_template` and
  `normalize_log_line`. Measured 4x faster (31.7ms -> 7.7ms for 2000 lines) with
  exact parity on 2172 real log lines; non-ASCII input falls back to Python.

- **C accelerator step 2: known-issue recall scan + triage prefilter.**
  `search_multi` now fetches only the 7 cheap gate columns as bytes
  (zero-copy in C), `_fast.kb_gate` decides in one pass which rows could pass
  the cheap-similarity gate (fingerprint / template / class / token overlap),
  and the full record + blobs are re-fetched only for those candidates
  (~200 of 32k rows). Measured 312ms -> 89ms per recall on the real 32,342-row
  store. `triage.match_names` gained a required-literal prefilter
  (`_SIG_LITERALS`, scanned in C with one pass per line, regex run only on
  candidate signatures; non-ASCII falls back to the full regex set):
  176ms -> 10ms for a 2003-line log (~18x). Parity is enforced by tests: the
  gated pass equals the ungated 36-regex pass on every line of every eval
  fixture, and adversarial store rows (escaped quotes, `\u` escapes, numeric
  array elements, empty/NULL columns, versioned docs, unicode) score
  identically with the gate on and off; the gate may only over-select.

- **Kernel git history as known-issue knowledge.** `dmesg-agent learn
  --git-history PATH` distills recent fix commits (`Fixes:` or
  `Reported-by: syzbot`, non-merge, defect subject/body) from a kernel git
  tree deterministically: subject/symptom, first description paragraph as
  root cause, the fix commit, its first release tag (`fix.upgrade_to`), and
  log-like lines as verbatim snippets/templates. No LLM, no network.
  `srcmap.release_tag_map()` resolves thousands of commits to releases in one
  pass. On the local tree since 2024-11-01 this added 30k records (including
  syzbot-reported fixes without a Fixes trailer), all with root cause + fix
  commit + release tag; `evals/kb_audit.py` useful-recall
  rose 0.677 -> 0.806.

- **High-value known-issue backfill: versions, root causes, fix commits.**
  `learn --backfill-versions --kernel-src PATH` resolves stored fix commits to
  the first kernel release containing them (`fix.upgrade_to`, deterministic
  `git describe --contains`; final releases preferred over -rc) so recall can
  label records `ALREADY FIXED` / `NOT yet in the running kernel`. `--reextract`
  now targets bug-tracker reports and mailing-list threads whose subject names
  a defect (not feature patches), extracts them with the configured LLM, marks
  records with nothing usable as `extracted=2` so reruns skip them, and
  resolves each new fix commit to its release. The extractor deterministically
  harvests a commit pointer the model omitted (upstream `commit <sha>`, else
  `Fixes:`), and recall treats `extracted=2` as index-only.
- **Message-template keys make known-issue recall precise.** A new
  `dmesg_agent/templates.py` masks volatile parts of a log line (timestamps,
  addresses, counters, pids) into a stable template; the same failure prints
  the same template on any machine and in any community report quoting it.
  Records now store `templates_json`, recall scores an exact template match
  above every other signal (`exact_template` weight 4.0), and a template hit
  alone is enough to surface a record. `dmesg-agent learn --backfill-templates`
  fills the key on records ingested before it existed (offline, no LLM).
  `evals/kb_audit.py` measures the yardstick: useful-recall rate (on-topic AND
  actionable) per eval case, before/after any matching change.
- **Kernel message origin correlation.** With `--kernel-src`, the log's fault
  message templates are located in the source tree: where the line is printed
  (`file:line`), which release introduced it (`git log -S` + `describe
  --contains`), and fix candidates touching that file with their release tags —
  so "is this already fixed in my kernel?" becomes deterministic evidence, not
  a guess. Rendered as a `[Kernel message origin]` context section.
- **Version-applicability negative signals.** A known-issue match whose fix
  lands in a release at or before the running kernel is labelled `ALREADY
  FIXED` (a negative signal: unlikely to be the cause); one landing later is
  labelled `NOT yet in the running kernel` (an upgrade candidate). Previously
  every match read as a lead.
- **Commit-hash claims are verified like quotes.** A finding asserting a fix
  commit must have that hash appear in the log or the supplied context
  (known issues / source correlation / facts); otherwise it is recorded as an
  `unverified_commits` claim and the report banner says so. Supplementary
  pointers do not demote an otherwise well-evidenced finding.
- **`dmesg-agent skills`** — skill crystallization (borrowed from
  GenericAgent: "don't preload skills, evolve them"): every confirmed case
  exports as a markdown recipe (trigger signatures, verbatim evidence, root
  cause, kernel range, and the whitelisted collection commands for its
  subsystem). `skills list|show|build`, files under the data dir, git-
  commitable. Not injected automatically — confirmed cases still drive the
  fast path.
- **`dmesg-agent tui`** — a two-pane terminal dashboard command plugin
  (`dmesg_agent/plugins/tui/`): the normal CLI runs as a child process while a
  fixed-height pipeline checklist redraws in place (cursor movement only, no
  curses/alternate screen), and on completion a full frame prints — findings
  table and summary left, context/model/evidence/collections/library/score
  panels right, status bar bottom. Every argument except `--no-live`,
  `--width` and `--color` is forwarded verbatim, so the plugin owns no copy of
  the main options; a non-TTY stdout gets the static frame without escapes;
  password prompts stay visible; the child's exit code propagates verbatim.
  A `command` plugin: disabling or deleting it leaves the CLI unchanged.
- **Deterministic facts for real-machine fault classes** (`facts.py`): unclean
  mounts, firmware/topology load failures per component, driver register-read
  timeouts and USB disconnect/error lines (routine enumeration resets are not
  faults). These are the faults a user actually reports on a laptop and none of
  them was visible to the generic counters.
- **`--no-thinking` on the main CLI**, mirroring the eval shorthand: merges
  `{"chat_template_kwargs":{"enable_thinking":false}}` into `extra_body` without
  discarding other endpoint knobs. Thinking output can overflow the token
  ceiling on a long log.
- **Severity agreement is measured across repeats** (`severity_unstable_cases`,
  `severity_agreement_rate` in the eval stability summary, reported separately
  from status stability). Two runs can both land inside the accepted band and
  still grade the same evidence differently — measured on real captures, an
  unclean-mount fault came back high / low / medium across three runs. README
  now says so: severity is a band, the evidence quotes are the result.

- `evidence: null` in a finding/concern/verdict no longer raises `TypeError`
  during verification.
- `validate_analysis` rejects out-of-range or non-integer `evidence.line`.
- `--brief` no longer hides the evidence pass rate and unverified conclusions.
- Removed a dead `return` at the end of `deep_dive`.
- SSH uses `RejectPolicy`: an unknown host key aborts instead of being trusted.
- An SSH command that exits non-zero returns `ok=False`, so a failed command's
  output is no longer collected as evidence; the channel is read for its exit
  status and closed.
- The run archive redacts `--api-key` / `--ssh-password` values (both `--flag
  value` and `--flag=value` forms) from the stored `argv`, since archives are
  downloadable from the web UI.

- A live eval whose every case failed at the LLM layer (missing/wrong-site API
  key — measured: 78 HTTP 401s in four seconds produced a "0/26 detected"
  report) is now refused: `run_eval` exits 2 with an explicit "this run
  measures the endpoint, not the model" message, the metrics expose
  `llm_error_cases`, and the memory promotion gate rejects such payloads via
  `baseline_endpoint_ok` / `candidate_endpoint_ok`.

### Added

- **Issue bundle input (`--bundle DIR`).** A filed problem is rarely one dmesg
  file — it is a whole report: the boot log, a failing-resume log, sosreports
  from several kernel/driver versions, and the reporter's description.
  `--bundle` ingests a directory as one analysis: the largest log drives triage,
  every other member joins the evidence corpus tagged with the kernel / NVIDIA
  driver / BIOS version detected inside it (so a quote can be attributed to a
  specific artifact), and `issue.json`/`description.txt`/`comments.txt` become
  untrusted reporter context — never evidence. Binary/oversized attachments are
  listed and skipped, not guessed at.
- **Suspend/resume cycle pairing (`cycles.py`, deterministic).** The log is
  sliced into `PM: suspend entry`/`suspend exit` cycles and the triage
  signatures are counted per window, yielding a clean/faulty/incomplete table.
  A "clean" cycle is a mechanically checkable negative-evidence statement
  (zero error-signature lines in that window) — the exact comparison that
  decides an intermittent resume bug, and something the model can no longer
  hallucinate. Rendered in the prompt context and the report appendix.
- **Cross-version signature matrix (`matrix.py`, bundle-only, deterministic).**
  Runs the triage signatures across every bundle artifact and renders the grid
  plus "follows the driver / kernel / BIOS" attribution leads — a version that
  carries a signature and a version that doesn't is the evidence that a defect
  tracks a component. Injected as a non-evidence lead; findings may carry an
  optional `attribution` label (`driver|kernel|firmware|bios|userspace|hardware|
  platform|unknown — reason`), validated by `validate_analysis` and rendered in
  the report.

- **Automatic case promotion**: a candidate whose finding recurs in ≥2
  independent runs with every evidence quote verified verbatim in each is
  promoted to `confirmed` by itself (provenance `auto:N runs, evidence 100%`,
  visible in `cases show`). This closes the loop end to end — repeated,
  fully-verified faults on a real host now arm the fast path and feed
  `memory build` without manual `cases confirm` bookkeeping. A `fixed` case
  that reopens must earn promotion again from scratch. `--auto-confirm-runs N`
  tunes the threshold; `--auto-confirm` enables it (it is off by default) and
  `--no-auto-confirm` disables it. Occurrences record their
  evidence-verification outcome (`occurrences.evidence_pass`).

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
