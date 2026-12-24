#!/usr/bin/env bash
# Run the full semantic evaluation platform in N parallel shards.
#
# The large external benign corpus (cybersec_benign_clean.jsonl, ~107 MiB) is
# normally report-only and skipped by -short. Running it as one process can
# exceed the Go test time limit even though the paranoia sweep analyzes each
# sample once and re-grades its hits at levels 0..5. This script shards JSONL
# lines deterministically, writes each shard's JSON report via EVAL_REPORT_PATH,
# and merges them with merge-semantic-eval-shards.py.
#
# Usage:
#   SEMANTIC_EVAL_SHARDS=8 bash scripts/ci/run-semantic-eval-shards.sh
#
set -euo pipefail
unset CDPATH

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
shards="${SEMANTIC_EVAL_SHARDS:-8}"
timeout="${SEMANTIC_EVAL_TIMEOUT:-20m}"

if ! [[ "$shards" =~ ^[1-9][0-9]*$ ]]; then
  echo "::error::SEMANTIC_EVAL_SHARDS must be a positive integer (got '${shards}')" >&2
  exit 1
fi

log_dir="${SEMANTIC_EVAL_LOG_DIR:-/tmp/semantic-eval-shards}"
mkdir -p -- "$log_dir"
# Go test binaries run in their package directory, not the caller's directory.
log_dir="$(cd -- "$log_dir" && pwd -P)"

# Keep failed and concurrent runs out of the last published report. A shard
# can exit successfully even if its optional report could not be written.
stage="$(mktemp -d "${log_dir%/}/.eval-shards.XXXXXXXX")"
publishing=false
cleanup() {
  if [[ "$publishing" == true ]]; then
    rmdir -- "$log_dir/.eval-publish"
  fi
  rm -f -- "$stage"/report-shard-*.json "$stage/merged-report.json"
  rmdir -- "$stage"
}
trap cleanup EXIT

pids=()
reports=()
fail=0
for (( i = 0; i < shards; i++ )); do
  log="${log_dir}/shard-${i}.log"
  reports+=("${stage}/report-shard-${i}.json")
  (
    cd "$repo_root"
    SEMANTIC_EVAL_SHARDS="$shards" \
    SEMANTIC_EVAL_SHARD_INDEX="$i" \
    EVAL_REPORT_PATH="${reports[i]}" \
      bash scripts/ci/go-env.sh go test -run TestEvaluationPlatform -count=1 -timeout "$timeout" ./internal/engine/semantic/ >"$log" 2>&1
  ) &
  pids+=("$!")
done

for p in "${pids[@]}"; do
  if ! wait "$p"; then
    fail=1
  fi
done

for report in "${reports[@]}"; do
  if [[ ! -f "$report" || ! -s "$report" ]]; then
    echo "::error::missing or empty shard report: ${report##*/}" >&2
    fail=1
  fi
done

if [[ "$fail" -ne 0 ]]; then
  echo "::error::semantic eval shards failed (logs in ${log_dir})" >&2
  for (( i = 0; i < shards; i++ )); do
    if grep -qE 'FAIL|fatal|panic' "${log_dir}/shard-${i}.log" 2>/dev/null; then
      echo "--- shard ${i} tail ---" >&2
      tail -40 "${log_dir}/shard-${i}.log" >&2 || true
    fi
  done
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  python3 "${repo_root}/scripts/ci/merge-semantic-eval-shards.py" "${reports[@]}" > "$stage/merged-report.json"
  [[ -s "$stage/merged-report.json" ]] || { echo "::error::empty merged report" >&2; exit 1; }
fi

# Publish only after validation, with the merged file renamed last. Keep the
# documented report-shard-*.json glob usable when the shard count shrinks.
if ! mkdir -- "$log_dir/.eval-publish"; then
  echo "::error::cannot acquire publication lock in $log_dir" >&2
  exit 1
fi
publishing=true
for old in "$log_dir"/report-shard-*.json "$log_dir/merged-report.json"; do
  leaf="${old##*/}"
  # Retire a stale aggregate as well when python3 is unavailable this time.
  [[ -f "$old" && ! -e "$stage/$leaf" ]] || continue
  if [[ "$leaf" == merged-report.json || "$leaf" =~ ^report-shard-[0-9]+\.json$ ]]; then
    mv -f -- "$old" "$log_dir/.$leaf.previous"
  fi
done
mv -f -- "${reports[@]}" "$log_dir/"
if [[ -f "$stage/merged-report.json" ]]; then
  mv -f -- "$stage/merged-report.json" "$log_dir/"
  echo "All ${shards} semantic eval shards passed; merged report: ${log_dir}/merged-report.json"
else
  echo "All ${shards} semantic eval shards passed; reports: ${log_dir}/report-shard-*.json (python3 required to merge)"
fi
