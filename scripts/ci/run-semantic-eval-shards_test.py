"""Exercise the shard runner with local fixture files, not the Go evaluator."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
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
        # Only the first publisher gets the barrier. Hold it first while
        # reclaiming, then while publishing with a live lock. Each contender
        # must finish before we release the corresponding stage.
        mover = ci / "mv"
        mover.write_text(
            """#!/usr/bin/env bash
set -eu
barrier="${FIXTURE_RECLAIM_BARRIER:-}"
if [[ -n "$barrier" ]]; then
  phase=""
  if [[ "${2:-}" == */.eval-publish && "${3:-}" == *.stale.* ]]; then
    phase=reclaim
  elif [[ "${1:-}" == -f && "${3:-}" == */report-shard-0.json ]]; then
    phase=publish
  fi
  if [[ -n "$phase" ]]; then
    : > "$barrier/$phase.ready"
    until [[ -e "$barrier/$phase.release" ]]; do
      if (( SECONDS > 45 )); then echo "barrier timeout: $phase" >&2; exit 1; fi
      sleep 0.02
    done
  fi
fi
if [[ "${1:-}" == -f ]]; then
  case "$FIXTURE_MODE:${3:-}" in
    partial:*/report-shard-0.json)
      # Multi-file mv can publish the first shard, then return failure.
      /usr/bin/mv -f -- "$3" "${!#}"
      echo "fixture: partial publication" >&2
      exit 41 ;;
    aggregate:*/merged-report.json|rollback:*/merged-report.json)
      # Even an error after the aggregate rename must restore its old bytes.
      /usr/bin/mv "$@"
      echo "fixture: aggregate publication" >&2
      exit 42 ;;
    marker:*/.semantic-shards.sha256)
      echo "fixture: marker publication" >&2
      exit 44 ;;
    rollback:*/.restore-report-shard-0.json)
      echo "fixture: rollback failure" >&2
      exit 43 ;;
  esac
fi
exec /usr/bin/mv "$@"
""",
            encoding="utf-8", newline="\n",
        )
        mover.chmod(0o755)
        # Git Bash prepends /usr/bin to an inherited PATH. Put the fixture
        # first inside bash so mv cannot silently bypass the barriers.
        self.command = [
            bash_executable(), "-c", 'export PATH="$PWD/scripts/ci:$PATH"; exec "$BASH" "$1"',
            "fixture", "scripts/ci/" + RUNNER,
        ]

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
            self.command, cwd=self.root, env=env,
            capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )

    def read_publication(self):
        return subprocess.run(
            [sys.executable, str(CI_DIR / "merge-semantic-eval-shards.py"), "--published", str(self.output)],
            capture_output=True, text=True, timeout=30,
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
            direct = self.read_publication()
            self.assertEqual(direct.returncode, 0, direct.stderr)
            self.assertEqual(json.loads(direct.stdout), merged)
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
        publisher = subprocess.Popen(
            self.command, cwd=self.root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            for phase, message in (
                ("reclaim", "publication lock recovery is already in progress"),
                ("publish", "owned by live process"),
            ):
                deadline = time.monotonic() + 30
                while not (barrier / f"{phase}.ready").exists():
                    if publisher.poll() is not None or time.monotonic() >= deadline:
                        self.fail(f"publisher did not reach the {phase} barrier (exit={publisher.poll()})")
                    time.sleep(0.02)
                owner = (lock / "owner").read_bytes()
                contender = self.evaluate(1, mode="contender")
                self.assertNotEqual(contender.returncode, 0, f"concurrent publication during {phase}")
                self.assertIn(message, contender.stderr)
                self.assertEqual((lock / "owner").read_bytes(), owner)
                self.assertFalse((self.output / "merged-report.json").exists())
                (barrier / f"{phase}.release").touch()
        finally:
            for phase in ("reclaim", "publish"):
                (barrier / f"{phase}.release").touch()
            try:
                _, stderr = publisher.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                publisher.kill()
                publisher.communicate()
                raise
        self.assertEqual(publisher.returncode, 0, stderr)
        merged = json.loads((self.output / "merged-report.json").read_text(encoding="utf-8"))
        self.assertEqual(merged["shards"], 1)
        self.assertFalse((self.output / ".eval-publish.reclaim").exists())
        self.assertTrue((self.output / "merged-report.json").is_file())
        self.assertFalse(lock.exists())

    def test_publication_failure_restores_entire_generation(self):
        initial = self.evaluate(3)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        previous = {p.name: p.read_bytes() for p in self.output.glob("*.json")}
        # Shrink with one replaced and one retired shard, then grow with a
        # new shard and an already-replaced aggregate.
        manifest = self.output / ".semantic-shards.sha256"
        previous_manifest = manifest.read_bytes()
        for count, mode in ((2, "partial"), (4, "aggregate"), (2, "marker")):
            with self.subTest(mode=mode):
                run = self.evaluate(count, mode)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(f"fixture: {mode} publication", run.stderr)
                self.assertEqual(manifest.read_bytes(), previous_manifest)
                self.assertFalse(list(self.output.glob(".eval-*")))
                self.assertEqual({p.name: p.read_bytes() for p in self.output.glob("*.json")}, previous)

    def test_failed_first_publication_leaves_no_reports(self):
        run = self.evaluate(2, "aggregate")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("fixture: aggregate publication", run.stderr)
        self.assertFalse(list(self.output.glob("*.json")))
        self.assertFalse((self.output / ".semantic-shards.sha256").exists())
        self.assertFalse(list(self.output.glob(".eval-*")))

    def test_rollback_failure_keeps_complete_backup(self):
        initial = self.evaluate(3)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        previous = {p.name: p.read_bytes() for p in self.output.glob("*.json")}
        run = self.evaluate(2, "rollback")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("fixture: rollback failure", run.stderr)
        self.assertIn("rollback failed", run.stderr)
        direct = self.read_publication()
        self.assertNotEqual(direct.returncode, 0)
        self.assertEqual(direct.stdout, "")
        self.assertFalse((self.output / ".eval-publish").exists())
        backup, = self.output.glob(".eval-shards.*/previous")
        self.assertIn(backup.parent.name, run.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in backup.glob("*.json")}, previous)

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
