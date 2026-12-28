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
reclaiming=false
reclaim_token="$$.$RANDOM.$RANDOM"
manifest=.semantic-shards.sha256
previous="$stage/previous"
rollback=false

restore_reports() {
  local report leaf saved failed=false
  # A multi-file mv may have installed only some files. Remove new names
  # that had no predecessor, then restore the old aggregate last.
  for report in "${reports[@]}" "$stage/merged-report.json"; do
    leaf="${report##*/}"
    if [[ ! -f "$previous/$leaf" ]]; then
      rm -f -- "$log_dir/$leaf" || failed=true
    fi
  done
  for saved in "$previous"/report-shard-*.json "$previous/merged-report.json"; do
    [[ -f "$saved" ]] || continue
    leaf="${saved##*/}"
    # Restore by rename without consuming the only copy of the old set.
    if ! cp -p -- "$saved" "$stage/.restore-$leaf" ||
       ! mv -f -- "$stage/.restore-$leaf" "$log_dir/$leaf"; then
      failed=true
    fi
  done
  # Do not mark a partial restoration as committed.
  [[ "$failed" == false ]] || return 1
  if [[ -f "$previous/$manifest" ]]; then
    cp -p -- "$previous/$manifest" "$stage/.pending" || return 1
    mv -f -- "$stage/.pending" "$log_dir/$manifest"
  else
    rm -f -- "$log_dir/$manifest"
  fi
}

cleanup() {
  local keep_stage=false
  if [[ "$publishing" == true ]]; then
    lock="$log_dir/.eval-publish"
    owner=""
    if [[ -r "$lock/owner" ]]; then
      IFS= read -r owner < "$lock/owner" || true
    fi
    if [[ "$rollback" == true ]]; then
      if [[ "$owner" != "$$" ]] || ! restore_reports; then
        echo "::error::publication rollback failed; previous reports retained in $previous" >&2
        keep_stage=true
      fi
    fi
    if [[ "$owner" == "$$" ]]; then
      released="$log_dir/.eval-publish.release.$$.$RANDOM"
      if mv -- "$lock" "$released" 2>/dev/null; then
        rm -rf -- "$released"
      fi
    fi
  fi
  if [[ "$reclaiming" == true ]]; then
    reclaim_lock="$log_dir/.eval-publish.reclaim"
    owner=""
    if [[ -r "$reclaim_lock/owner" ]]; then
      IFS= read -r owner < "$reclaim_lock/owner" || true
    fi
    if [[ "$owner" == "$reclaim_token" ]]; then
      rm -rf -- "$reclaim_lock"
    fi
  fi
  if [[ "$keep_stage" == true ]]; then
    return
  fi
  if [[ -d "$previous" ]]; then
    rm -f -- "$previous"/report-shard-*.json "$previous/merged-report.json" "$previous/$manifest"
    rmdir -- "$previous"
  fi
  rm -f -- "$stage"/report-shard-*.json "$stage/merged-report.json" "$stage/$manifest" "$stage/.pending"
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

# Direct readers use these checksums even when python3 is unavailable here.
(
  cd "$stage"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -b -- report-shard-*.json
  else
    shasum -a 256 -b -- report-shard-*.json
  fi
) > "$stage/$manifest"

# Publish only after validation, with the aggregate as the last report and
# the checksum manifest as the commit marker for direct readers.
publish_lock="$log_dir/.eval-publish"
if ! mkdir -- "$publish_lock" 2>/dev/null; then
  owner=""
  if [[ -r "$publish_lock/owner" ]]; then
    IFS= read -r owner < "$publish_lock/owner" || true
  fi
  if [[ "$owner" =~ ^[1-9][0-9]*$ ]] && kill -0 "$owner" 2>/dev/null; then
    echo "::error::cannot acquire publication lock in $log_dir (owned by live process $owner)" >&2
    exit 1
  fi
  if [[ ! "$owner" =~ ^[1-9][0-9]*$ ]]; then
    echo "::error::cannot determine publication lock owner in $log_dir; inspect or remove $publish_lock" >&2
    exit 1
  fi
  # Serialize stale-lock recovery. Rename alone is insufficient: a second
  # publisher could observe the same dead owner, pause, and then move the new
  # live lock created by the first publisher. A crashed reclaimer deliberately
  # requires manual inspection/removal rather than unsafe automatic takeover.
  reclaim_lock="$log_dir/.eval-publish.reclaim"
  if ! mkdir -- "$reclaim_lock" 2>/dev/null; then
    echo "::error::publication lock recovery is already in progress (or stale) in $log_dir; inspect or remove $reclaim_lock" >&2
    exit 1
  fi
  printf '%s\n' "$reclaim_token" > "$reclaim_lock/owner"
  reclaiming=true

  # Re-read under the recovery mutex because another contender may have
  # completed stale recovery while this process was waiting to enter.
  owner=""
  if [[ -r "$publish_lock/owner" ]]; then
    IFS= read -r owner < "$publish_lock/owner" || true
  fi
  if [[ "$owner" =~ ^[1-9][0-9]*$ ]] && kill -0 "$owner" 2>/dev/null; then
    echo "::error::cannot acquire publication lock in $log_dir (owned by live process $owner)" >&2
    exit 1
  fi
  if [[ ! "$owner" =~ ^[1-9][0-9]*$ ]]; then
    echo "::error::cannot determine publication lock owner in $log_dir; inspect or remove $publish_lock" >&2
    exit 1
  fi
  stale="$log_dir/.eval-publish.stale.$$.$RANDOM"
  if ! mv -- "$publish_lock" "$stale" 2>/dev/null; then
    echo "::error::publication lock changed while reclaiming it in $log_dir" >&2
    exit 1
  fi
  rm -rf -- "$stale"
  if ! mkdir -- "$publish_lock" 2>/dev/null; then
    echo "::error::cannot acquire publication lock in $log_dir" >&2
    exit 1
  fi
fi
printf '%s\n' "$$" > "$publish_lock/owner"
publishing=true
if [[ "$reclaiming" == true ]]; then
  reclaim_owner=""
  if [[ -r "$log_dir/.eval-publish.reclaim/owner" ]]; then
    IFS= read -r reclaim_owner < "$log_dir/.eval-publish.reclaim/owner" || true
  fi
  if [[ "$reclaim_owner" == "$reclaim_token" ]]; then
    rm -rf -- "$log_dir/.eval-publish.reclaim"
  fi
  reclaiming=false
fi
# Snapshot the entire managed set under the lock before making any changes.
# Failed backup must leave every public file untouched.
mkdir -- "$previous"
for old in "$log_dir"/report-shard-*.json "$log_dir/merged-report.json" "$log_dir/$manifest"; do
  leaf="${old##*/}"
  [[ "$leaf" == "$manifest" || "$leaf" == merged-report.json || "$leaf" =~ ^report-shard-[0-9]+\.json$ ]] || continue
  [[ -e "$old" || -L "$old" ]] || continue
  if [[ ! -f "$old" || -L "$old" ]]; then
    echo "::error::expected a regular report file: $old" >&2
    exit 1
  fi
  cp -p -- "$old" "$previous/"
done

rollback=true
# An empty marker also protects an interrupted first publication on disk.
: > "$stage/.pending"
mv -f -- "$stage/.pending" "$log_dir/$manifest"
for saved in "$previous"/report-shard-*.json "$previous/merged-report.json"; do
  leaf="${saved##*/}"
  # Retire a stale aggregate as well when python3 is unavailable this time.
  if [[ -f "$saved" && ! -e "$stage/$leaf" ]]; then
    rm -f -- "$log_dir/$leaf"
  fi
done
mv -f -- "${reports[@]}" "$log_dir/"
if [[ -f "$stage/merged-report.json" ]]; then
  mv -f -- "$stage/merged-report.json" "$log_dir/"
fi
mv -f -- "$stage/$manifest" "$log_dir/"
rollback=false
if [[ -f "$log_dir/merged-report.json" ]]; then
  echo "All ${shards} semantic eval shards passed; merged report: ${log_dir}/merged-report.json"
else
  echo "All ${shards} semantic eval shards passed; reports: ${log_dir}/report-shard-*.json (python3 required to merge)"
fi
