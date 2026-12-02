# dmesg-agent weekly scorecard

Scoring starts with 2026-W48. Each week a maintainer records one card with `dmesg-agent score --record [--live] --note "..."`; the machine-readable basis lives in `dmesg_agent/scorecards/<week>.json`. Users installing any release inherit this history — the score starts from the first recorded week, not from their install date.

| Week | Version | Overall | Architecture | Accuracy | Improvement | Grade |
|---|---|---|---|---|---|---|
| 2026-W49 | 0.6.0 | 9.9 | 10.0 | 9.69 | 10.0 | A |
| 2026-W48 | 0.5.0 | 7.0 | 10.0 | 5.0 | 6.5 | C |

## 2026-W49 — 9.9/10 (A)

Recorded 2026-12-02 · version 0.6.0 · head 212d7c1 · eval mode live
Note: v0.6.0 P0/P1: conservative card from 3 repeated live runs (26 cases, local Qwen thinking off, temperature 0). A case counts as detected only if all runs detected it; worst-run evidence is used. Archive: evals/results/2026-W49-local-live.json. MiniMax live rerun still pending (no key in the automation shell).

### Architecture — 10.0/10

- modularity (module count): 1.5/1.5 — 60 modules, 10145 lines
- largest module stays reviewable: 1.0/1.0 — dmesg_agent/plugins/learn.py = 1049 lines (cap 1200)
- test-file density: 1.0/1.0 — 39 test files / 60 modules
- test functions: 1.5/1.5 — 429 test functions (full credit at 60)
- docs: 1.0/1.0 — README=True, invariant docs (CLAUDE.md Architecture)=True
- module docstrings: 0.5/0.5 — 98% of modules documented
- CI runs tests: 1.5/1.5 — CI-with-pytest=True
- dependency hygiene: 1.0/1.0 — 1 runtime dependencies
- future annotations: 1.0/1.0 — 95% of modules

### Accuracy — 9.69/10

- eval category coverage: 3.0/3.0 — 12 categories: disk-space, firmware, gpu, hardware, locking, memory, network, security, service, storage, thermal, usb
- eval case count: 2.0/2.0 — 26 known-answer cases (full credit at 10)
- harness integrity: 1.0/1.0 — offline harness produced parseable metrics
- live-model accuracy: 3.69/4.0 — detect_all 21/26 over 3 runs / worst-run evidence 0.962 / dismissal 1.0

### Improvement — 10.0/10

- commits since baseline: 3.0/3.0 — 20 commit(s) since 50b09d2 (previous scorecard 2026-W48)
- code growth: 2.0/2.0 — 15116 insertions across 149 file(s)
- test growth: 2.0/2.0 — +308 test functions
- eval-case growth: 1.5/1.5 — +21 eval cases
- tests pass: 1.5/1.5 — pytest passed

Improvement evidence (commits since baseline):

- `212d7c1 fix(scorecard): score repeated live runs conservatively`
- `f537576 test(eval): make live measurements reproducible; add quality gates`
- `b3d1e18 chore: ignore local report artifacts and ad-hoc test data`
- `66d3470 feat(eval): five new fault classes and knowledge-base A/B support`
- `786b86b fix(diagnosis): severity policy for MCE/AER/flaps, confirmed-issue rule`
- `01a324d fix(diagnosis): align severity and subsystem with the eval's expectations`
- `22a19d2 feat(eval): per-case progress on stderr`
- `d5bf566 fix(check): verify a real chat completion, not just model listing`
- `bb4c010 feat(llm): MiniMax provider presets and honest endpoint checks`
- `2e71225 feat(diagnosis): enforce triage-signal coverage, bound lazy extraction`
- `f608008 perf(known-issues): halve classify cost, trim search parse overhead`
- `153231d fix(learn): inflate gzipped lore streams while downloading`

## 2026-W48 — 7.0/10 (C)

Recorded 2026-11-27 · version 0.5.0 · head 50b09d2 · eval mode stub
Note: v0.5.0: verdict-first reports (brief/HTML/ANSI), system-change correlation, case-library run diff. Live-model accuracy not yet measured (next weekly run with --live).

### Architecture — 10.0/10

- modularity (module count): 1.5/1.5 — 23 modules, 3875 lines
- largest module stays reviewable: 1.0/1.0 — dmesg_agent/scorecard.py = 487 lines (cap 1200)
- test-file density: 1.0/1.0 — 16 test files / 23 modules
- test functions: 1.5/1.5 — 121 test functions (full credit at 60)
- docs: 1.0/1.0 — README=True, invariant docs (CLAUDE.md Architecture)=True
- module docstrings: 0.5/0.5 — 96% of modules documented
- CI runs tests: 1.5/1.5 — CI-with-pytest=True
- dependency hygiene: 1.0/1.0 — 1 runtime dependencies
- future annotations: 1.0/1.0 — 87% of modules

### Accuracy — 5.0/10

- eval category coverage: 3.0/3.0 — 5 categories: gpu, locking, memory, service, storage
- eval case count: 1.0/2.0 — 5 known-answer cases (full credit at 10)
- harness integrity: 1.0/1.0 — offline harness produced parseable metrics
- live-model accuracy: 0.0/4.0 — live eval not run this week — accuracy above the offline harness is unmeasured (rerun with --live to record it)

### Improvement — 6.5/10

- commits since baseline: 3.0/3.0 — 20 commit(s) since repository start be99392 (baseline week)
- code growth: 2.0/2.0 — 7315 insertions across 60 file(s)
- test growth: 0.0/2.0 — baseline week (deltas start with the next scorecard)
- eval-case growth: 0.0/1.5 — baseline week (deltas start with the next scorecard)
- tests pass: 1.5/1.5 — pytest passed

Improvement evidence (commits since baseline):

- `50b09d2 feat: verdict-first reports, self-contained HTML, system-change correlation`
- `986002e scorecard: 2026-W48 baseline (7.0/10, grade C)`
- `1275023 feat: per-host case library (shadow) + weekly software scorecard`
- `e5a294f feat: harden the last two product pillars — enforced severity + actionable fix`
- `00e76d2 fix(collectors,executors): sudo elevation for log collection`
- `c4c8bda feat(cli): dmesg-agent check pre-flight subcommand`
- `fcd8b6f docs(readme): versioning and release process`
- `8d33384 ci: version control + CI/CD pipelines`
- `90ff8b3 docs(readme): full option reference — every flag, subcommand and env var`
- `64ae50e feat(cli): dmesg-agent eval subcommand (sashiko-benchmark-style entry)`
- `ba4d605 eval: sashiko-benchmark three-state scoring + noise rate (batch C)`
- `222bb83 feat: zero-token cross-run recurrence tracking (sashiko batch B)`

