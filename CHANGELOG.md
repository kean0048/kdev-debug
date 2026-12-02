# Changelog

All notable changes to dmesg-agent. Versioning follows the single source in
`dmesg_agent/__init__.py:__version__`; a release tags that commit `vX.Y.Z`.

## [0.6.0] — 2026-12-02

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
