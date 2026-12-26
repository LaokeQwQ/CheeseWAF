"""Exercise the shard runner with local fixture files, not the Go evaluator."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CI_DIR = Path(__file__).resolve().parent
RUNNER = "run-semantic-eval-shards.sh"


def bash_executable():
    if os.name == "nt":
        # Prefer Git Bash to the Windows Store launcher for WSL.
        git = shutil.which("git")
        if git:
            bash = Path(git).resolve().parents[1] / "bin" / "bash.exe"
            if bash.is_file():
                return str(bash)
    return "bash"


class ShardRunnerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "shard reports"
        ci = self.root / "scripts" / "ci"
        ci.mkdir(parents=True)
        (self.root / "internal" / "engine" / "semantic").mkdir(parents=True)
        for script in (RUNNER, "merge-semantic-eval-shards.py"):
            shutil.copyfile(CI_DIR / script, ci / script)

        # go test runs each test binary in its package directory. Simulate a
        # test that can return success even if it did not write a report.
        (ci / "go-env.sh").write_text(
            """set -eu
[[ "$1" = go && "$2" = test ]]
cd internal/engine/semantic
if [[ "$SEMANTIC_EVAL_SHARD_INDEX" = 1 ]]; then
  case "$FIXTURE_MODE" in
    missing) exit 0 ;;
    empty) : > "$EVAL_REPORT_PATH"; exit 0 ;;
    malformed) echo '{' > "$EVAL_REPORT_PATH"; exit 0 ;;
    failed) exit 1 ;;
  esac
fi
printf '{"timestamp":"%s","sources":{"fixture":{"benign_total":1}}}' "$FIXTURE_MODE" > "$EVAL_REPORT_PATH"
""",
            encoding="utf-8", newline="\n",
        )
        # Also works on Windows hosts with Git Bash and no python3 alias.
        shim = ci / "python3"
        shim.write_text('#!/usr/bin/env bash\nexec "$FIXTURE_PYTHON" "$@"\n', encoding="utf-8", newline="\n")
        shim.chmod(0o755)
        # Gate the stale-lock rename in the concurrency regression below. The
        # second mover waits until a new owner appears, recreating the old
        # TOCTOU window in which it could move that live lock.
        mover = ci / "mv"
        mover.write_text(
            """#!/usr/bin/env bash
set -eu
if [[ -n "${FIXTURE_RECLAIM_BARRIER:-}" && "${2:-}" == */.eval-publish && "${3:-}" == *.stale.* ]]; then
  barrier="$FIXTURE_RECLAIM_BARRIER"
  old_owner=""
  if [[ -r "$2/owner" ]]; then IFS= read -r old_owner < "$2/owner" || true; fi
  printf '%s\\n' "$$" >> "$barrier/arrivals"
  if mkdir "$barrier/first" 2>/dev/null; then
    for _ in {1..100}; do
      count=0
      [[ ! -f "$barrier/arrivals" ]] || count=$(wc -l < "$barrier/arrivals")
      [[ "$count" -ge 2 ]] && break
      sleep 0.01
    done
  else
    for _ in {1..200}; do
      owner=""
      if [[ -r "$2/owner" ]]; then IFS= read -r owner < "$2/owner" || true; fi
      if [[ "$owner" =~ ^[1-9][0-9]*$ && "$owner" != "$old_owner" ]]; then
        : > "$barrier/stole-live-lock"
        break
      fi
      sleep 0.01
    done
  fi
fi
exec /usr/bin/mv "$@"
""",
            encoding="utf-8", newline="\n",
        )
        mover.chmod(0o755)

    def evaluate(self, shards, mode="ok", *, relative=False):
        env = dict(
            os.environ,
            SEMANTIC_EVAL_SHARDS=str(shards),
            SEMANTIC_EVAL_LOG_DIR=self.output.name if relative else self.output.as_posix(),
            FIXTURE_MODE=mode,
            FIXTURE_PYTHON=Path(sys.executable).as_posix(),
            PATH=str(self.root / "scripts" / "ci") + os.pathsep + os.environ["PATH"],
            GIT_DIR=str(self.root / "no-git"),
        )
        return subprocess.run(
            [bash_executable(), "scripts/ci/" + RUNNER], cwd=self.root, env=env,
            capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )

    def test_relative_directory_is_resolved_before_tests_change_directory(self):
        run = self.evaluate(1, relative=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue((self.output / "report-shard-0.json").is_file())
        self.assertTrue((self.output / "merged-report.json").is_file())

    def test_smaller_rerun_uses_only_its_own_reports(self):
        for count in (8, 4):
            run = self.evaluate(count)
            self.assertEqual(run.returncode, 0, run.stderr)
            merged = json.loads((self.output / "merged-report.json").read_text(encoding="utf-8"))
            self.assertEqual(merged["shards"], count)
            self.assertEqual(merged["overall"]["benign_total"], count)
            self.assertEqual(
                {p.name for p in self.output.glob("report-shard-*.json")},
                {f"report-shard-{i}.json" for i in range(count)},
            )

    def test_unowned_publisher_does_not_replace_reports_or_release_unknown_lock(self):
        initial = self.evaluate(1)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        lock = self.output / ".eval-publish"
        lock.mkdir()
        previous = (self.output / "merged-report.json").read_bytes()
        run = self.evaluate(2)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("cannot determine publication lock owner", run.stderr)
        self.assertTrue(lock.is_dir())
        self.assertEqual((self.output / "merged-report.json").read_bytes(), previous)
        self.assertFalse((self.output / "report-shard-1.json").exists())

    def test_dead_publisher_lock_is_reclaimed_after_crash(self):
        lock = self.output / ".eval-publish"
        lock.mkdir(parents=True)
        (lock / "owner").write_text("2147483647", encoding="ascii")
        run = self.evaluate(2)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertFalse(lock.exists())
        self.assertTrue((self.output / "merged-report.json").is_file())
        self.assertTrue((self.output / "report-shard-1.json").is_file())

    def test_stale_reclaimer_is_not_taken_over_automatically(self):
        lock = self.output / ".eval-publish"
        lock.mkdir(parents=True)
        (lock / "owner").write_text("2147483647", encoding="ascii")
        reclaim = self.output / ".eval-publish.reclaim"
        reclaim.mkdir()
        (reclaim / "owner").write_text("stale-reclaimer-token", encoding="ascii")
        run = self.evaluate(1)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("publication lock recovery is already in progress", run.stderr)
        self.assertTrue(lock.is_dir())
        self.assertTrue(reclaim.is_dir())
        self.assertFalse((self.output / "report-shard-0.json").exists())

    def test_concurrent_publishers_cannot_move_a_reclaimed_live_lock(self):
        lock = self.output / ".eval-publish"
        lock.mkdir(parents=True)
        (lock / "owner").write_text("2147483647", encoding="ascii")
        barrier = self.root / "lock-race"
        barrier.mkdir()
        env = dict(
            os.environ,
            SEMANTIC_EVAL_SHARDS="1",
            SEMANTIC_EVAL_LOG_DIR=self.output.as_posix(),
            FIXTURE_MODE="race",
            FIXTURE_PYTHON=Path(sys.executable).as_posix(),
            FIXTURE_RECLAIM_BARRIER=barrier.name,
            PATH=str(self.root / "scripts" / "ci") + os.pathsep + os.environ["PATH"],
            GIT_DIR=str(self.root / "no-git"),
        )
        command = [bash_executable(), "scripts/ci/" + RUNNER]
        runners = [
            subprocess.Popen(command, cwd=self.root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(2)
        ]
        results = [runner.communicate(timeout=30) for runner in runners]
        codes = [runner.returncode for runner in runners]
        if sum(code == 0 for code in codes) != 1:
            self.fail(f"expected exactly one publisher, exit codes={codes}, stderr={[result[1] for result in results]}")
        self.assertFalse((barrier / "stole-live-lock").exists(), "a contender tried to move a new live publication lock")
        self.assertTrue((self.output / "merged-report.json").is_file())
        self.assertFalse(lock.exists())

    def test_unsuccessful_run_preserves_previous_reports(self):
        initial = self.evaluate(3)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        previous = {p.name: p.read_bytes() for p in self.output.glob("*.json")}
        self.assertIn("merged-report.json", previous)
        for mode in ("missing", "empty", "malformed", "failed"):
            with self.subTest(mode=mode):
                run = self.evaluate(2, mode)
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse(list(self.output.glob(".eval-*")))
                self.assertEqual({p.name: p.read_bytes() for p in self.output.glob("*.json")}, previous)


if __name__ == "__main__":
    unittest.main()
