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

    def test_concurrent_publisher_does_not_replace_reports_or_release_another_lock(self):
        initial = self.evaluate(1)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        lock = self.output / ".eval-publish"
        lock.mkdir()
        previous = (self.output / "merged-report.json").read_bytes()
        run = self.evaluate(2)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("cannot acquire publication lock", run.stderr)
        self.assertTrue(lock.is_dir())
        self.assertEqual((self.output / "merged-report.json").read_bytes(), previous)
        self.assertFalse((self.output / "report-shard-1.json").exists())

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
