#!/usr/bin/env bash
# Cross-model calibration pipeline: L0 offline -> L1 local live -> L2 second
# model -> L3 remote. See docs/VALIDATION.md for the rationale and gates.
#
#   evals/validate.sh l0
#   evals/validate.sh l1 --base-url http://HOST:PORT
#   evals/validate.sh l2 --provider minimax-cn        # needs MINIMAX_API_KEY
#   evals/validate.sh l3 --ssh user@host [--key PATH] [--model-args "..."]
#   evals/validate.sh gate evals/results/x.json [more.json ...]
#
# Env: WEEK (default: ISO week, e.g. 2026-W51), BACKUP_DIR (copy of every
# result file; default ~/eval-backups — keep it OFF the flaky /works disk).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="${PY:-.venv/bin/python}"
AGENT="${AGENT:-.venv/bin/dmesg-agent}"
WEEK="${WEEK:-$(date +%G-W%V)}"
BACKUP_DIR="${BACKUP_DIR:-$HOME/eval-backups}"
RESULTS=evals/results
mkdir -p "$RESULTS" "$BACKUP_DIR"

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo; echo "== $* =="; }

backup() { cp -f "$@" "$BACKUP_DIR"/ && echo "backed up -> $BACKUP_DIR"; }

# gate FILE... : apply the pass criteria to result files (exit 1 on any miss).
gate() {
  "$PY" - "$@" <<'EOF'
import json, sys
bad = 0
for path in sys.argv[1:]:
    d = json.load(open(path))
    meta, st = d["metadata"], d["stability"]
    m = d["metrics"]
    runs = d["runs"]
    worst_ev = min(r["metrics"]["evidence_rate"] for r in runs)
    worst_dm = min(r["metrics"]["dismissal_rate"] for r in runs)
    errs = sum(r["metrics"].get("llm_error_cases", 0) for r in runs)
    fp = max(r["metrics"].get("false_positive_rate", 0) for r in runs)
    checks = [
        ("endpoint errors == 0 (else the run is void)", errs == 0, errs),
        ("detected_any == cases", st["detected_any"] == st["cases"],
         f'{st["detected_any"]}/{st["cases"]}'),
        ("worst-run evidence >= 0.95", worst_ev >= 0.95, worst_ev),
        ("worst-run dismissal == 1.0", worst_dm >= 1.0, worst_dm),
        ("false_positive_rate == 0", fp == 0, fp),
        ("no unstable cases", not st["unstable_cases"],
         sorted(st["unstable_cases"])),
    ]
    print(f'\n{path}\n  model={meta.get("model")} url={meta.get("base_url")} '
          f'runs={meta.get("repeats")} temp={meta.get("temperature")}')
    print(f'  detected_all={st["detected_all"]}/{st["cases"]} '
          f'severity_agreement={st.get("severity_agreement_rate")}')
    for name, ok, val in checks:
        print(f'  [{"PASS" if ok else "FAIL"}] {name}: {val}')
        bad += 0 if ok else 1
sys.exit(1 if bad else 0)
EOF
}

l0() {
  step "L0 offline: lint / types / tests / stub eval / holdout"
  .venv/bin/ruff check . || fail "ruff"
  .venv/bin/mypy || fail "mypy"
  "$PY" -m pytest -q --cov=dmesg_agent || fail "pytest (or coverage < gate)"
  "$PY" evals/run_eval.py >/dev/null 2>&1 || fail "stub eval (known-answer cases)"
  "$PY" evals/run_eval.py --cases-dir evals/holdout >/dev/null 2>&1 \
    || fail "stub holdout eval"
  echo "L0 PASS"
}

# preflight: refuse to start a live run against a dead/cold endpoint
preflight() {
  step "preflight: $*"
  "$AGENT" check "$@" || fail "endpoint not ready (check says no) — nothing was run"
}

live() {  # live NAME [run_eval args...]
  local name="$1"; shift
  local out="$RESULTS/$WEEK-$name.json"
  step "live eval -> $out"
  "$PY" evals/run_eval.py --live --temperature 0 --repeat 3 \
    --result-out "$out" "$@" || fail "run_eval (see output above; no result is trusted)"
  [ -s "$out" ] || fail "no result file written (endpoint failure)"
  backup "$out"
  echo "holdout (false positives / injection):"
  "$PY" evals/run_eval.py --live --temperature 0 --repeat 3 \
    --cases-dir evals/holdout --result-out "$RESULTS/$WEEK-$name-holdout.json" \
    "$@" || fail "holdout run"
  backup "$RESULTS/$WEEK-$name-holdout.json"
  gate "$out" "$RESULTS/$WEEK-$name-holdout.json"
}

l1() {
  # args pass straight through: --base-url ... [--model ...]; thinking is off
  # so a 3x26 pass finishes in ~17 min on the single-slot local endpoint.
  preflight "$@"
  live local --no-thinking "$@"
}

l2() {
  [ -n "${MINIMAX_API_KEY:-}" ] || echo "note: MINIMAX_API_KEY not set (ignore for other providers)"
  preflight "$@"
  # --delay: shared keys are rate limited (a 3x26 burst once became HTTP 429s)
  live second --delay 3 --dump "/tmp/$WEEK-second-dump" "$@"
  echo
  echo "Next: read /tmp/$WEEK-second-dump for any PARTIAL case before touching"
  echo "      a fixture band; then compare:"
  echo "      evals/validate.sh compare $RESULTS/$WEEK-local.json $RESULTS/$WEEK-second.json"
}

compare() {
  [ $# -eq 2 ] || fail "usage: compare A.json B.json"
  "$PY" - "$1" "$2" <<'EOF'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:3])
def per_case(d):  # worst status across runs per case
    order = {"DETECTED": 2, "PARTIAL": 1, "MISSED": 0}
    out = {}
    for r in d["runs"]:
        for name, c in r["cases"].items():
            s = c["status"]
            if name not in out or order[s] < order[out[name]]:
                out[name] = s
    return out
pa, pb = per_case(a), per_case(b)
print(f'A={a["metadata"]["model"]}  B={b["metadata"]["model"]}')
diff = [(n, pa[n], pb.get(n, "-")) for n in sorted(pa) if pa[n] != pb.get(n)]
print(f'cases where worst-run status differs: {len(diff)}')
for n, x, y in diff:
    print(f"  {n:28s} A={x:9s} B={y}")
print("unstable A:", sorted(a["stability"]["unstable_cases"]))
print("unstable B:", sorted(b["stability"]["unstable_cases"]))
EOF
}

l3() {
  # Remote: collection is verified separately from the model.
  local target="" key="" extra=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --ssh) target="$2"; shift 2;;
      --key) key="$2"; shift 2;;
      *) extra+=("$1"); shift;;
    esac
  done
  [ -n "$target" ] || fail "usage: l3 --ssh user@host [--key PATH] [LLM args: --base-url ...]"
  local keyarg=(); [ -n "$key" ] && keyarg=(--key "$key")
  local outdir="$RESULTS/$WEEK-remote"; mkdir -p "$outdir"

  step "L3a remote collection reachable (no LLM)"
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
    'uname -r; (dmesg 2>/dev/null || sudo -n dmesg) | wc -l' \
    || fail "ssh / dmesg (needs key auth and dmesg access or passwordless sudo)"

  step "L3b pull logs to files (collection decoupled from the model)"
  ssh -o BatchMode=yes "$target" '(dmesg 2>/dev/null || sudo -n dmesg)' \
    > "$outdir/boot-now.log" || fail "pull current boot"
  ssh -o BatchMode=yes "$target" 'sudo -n journalctl -k -b -1 --no-pager' \
    > "$outdir/boot-prev.log" 2>/dev/null || echo "(previous boot unavailable)"
  wc -l "$outdir"/boot-*.log
  backup "$outdir"/boot-*.log

  step "L3c offline analysis of the pulled file (isolates the model)"
  "$AGENT" --file "$outdir/boot-now.log" "${extra[@]}" --brief \
    -o "$outdir/offline-report.md"; rc=$?
  echo "exit=$rc (0 ok, 5 = unverified evidence demoted)"

  step "L3d full live remote run"
  "$AGENT" --ssh "$target" "${keyarg[@]}" --boot previous "${extra[@]}" \
    -o "$outdir/remote-report.md"; rc=$?
  echo "exit=$rc"
  grep -E "^(Host|host)" "$outdir/remote-report.md" | head -3 \
    || echo "check by eye: the report host must be the REMOTE machine"
  echo "L3 done -> $outdir (check evidence N/N, host identity, sudo probe)"
}

case "${1:-}" in
  l0) shift; l0 "$@";;
  l1) shift; l1 "$@";;
  l2) shift; l2 "$@";;
  l3) shift; l3 "$@";;
  gate) shift; gate "$@";;
  compare) shift; compare "$@";;
  *) sed -n '2,13p' "$0"; exit 2;;
esac
