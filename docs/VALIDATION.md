# Validation: cross-model calibration

Claim under test: **the detection quality measured on one model/endpoint holds
on a second model and on a real remote host.** A 1.0 detect_rate from a single
local endpoint is a statement about that endpoint only.

Everything is driven by `evals/validate.sh`; each stage can be run alone.

| Stage | Needs | Proves |
|---|---|---|
| L0 offline | nothing | code, harness, verbatim-evidence logic, 31 known-answer + holdout cases (stub model) |
| L1 local live | a reachable local LLM | the primary model's accuracy and run-to-run stability |
| L2 second model | a second LLM (e.g. MiniMax key) | the result is not specific to one model; surfaces calibration disagreements |
| L3 remote | SSH to a real host | collection, sudo probe, host identity, end-to-end on real logs |

## Pass criteria (applied by `validate.sh gate`)

A live result file counts only if **all** hold:

1. `llm_error_cases == 0` in every run. Otherwise the run is void: the
   2026-12-03 MiniMax file had HTTP 429 storms that looked like model misses.
2. `detected_any == cases` (every case found at least once).
3. Worst-run `evidence_rate >= 0.95`.
4. Worst-run `dismissal_rate == 1.0` (nothing real is waved off as benign).
5. `false_positive_rate == 0` on `evals/holdout` (clean host, prompt injection).
6. No unstable cases across the 3 repeats.

`detected_all` and `severity_agreement_rate` are reported, not gated: compare
them week over week and between models.

## Running it

```bash
evals/validate.sh l0
evals/validate.sh l1 --base-url http://HOST:PORT              # --no-thinking is added
export MINIMAX_API_KEY=...                                    # in YOUR shell
evals/validate.sh l2 --provider minimax-cn
evals/validate.sh compare evals/results/<WEEK>-local.json evals/results/<WEEK>-second.json
evals/validate.sh l3 --ssh teting@192.168.1.70 --key ~/.ssh/id_ed25519 --base-url http://HOST:PORT
evals/validate.sh gate evals/results/<file>.json              # re-check any result file
```

`l1`/`l2` run `dmesg-agent check` first and stop if the endpoint is not ready
(a cold local endpoint can take 40s+ on its first chat; `/v1/models` answering
is not enough). Result files are copied to `$BACKUP_DIR` (default
`~/eval-backups`): keep them off a disk that is throwing I/O errors.

## L2: closing a calibration disagreement

When the second model gives a different severity than a fixture band allows
(e.g. `lockdep-deadlock`, `page-alloc-failure`):

1. `l2` already wrote `--dump /tmp/<WEEK>-second-dump`; read the model's own
   reasoning for that case.
2. Decide from the reasoning: a fixture band that contradicts the prompt rules is
   a fixture bug (widen it, add the stub, cite the prompt rule); a model that
   ignores the rule is a model finding (record it, do not widen).
3. Never widen a band just because a score is below the gate.

## L3: remote

Collection and model are checked separately so a failure can be attributed:

- **3a** ssh works, `dmesg` readable (directly or via passwordless sudo).
- **3b** logs pulled to `evals/results/<WEEK>-remote/` as plain files.
- **3c** `dmesg-agent --file` on the pulled log: identical to any offline run,
  pins the model, removes the network from the picture.
- **3d** full `--ssh ... --boot previous` run. Check by eye: evidence N/N
  verified (exit 0, not 5), the report host is the remote machine (not the
  local one), sudo probe result.

Optional canary (needs the host owner's consent; it leaves lines in the remote
kernel log): `echo '<known signature line>' | sudo tee /dev/kmsg`, then confirm
the run reports it and that a fabricated quote is demoted by verification.

## Recording

```bash
.venv/bin/dmesg-agent score --live --record --eval-results evals/results/<WEEK>-second.json --note "..."
```

Commit both result files and the scorecard. A grade is only as strong as the
number of independent models behind it: say which models in the note.
