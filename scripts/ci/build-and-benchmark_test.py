"""Local checks for the semantic benchmark report and cross-build recipe."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAKE = shutil.which("make") or shutil.which("mingw32-make")
BENCH = "BenchmarkSemanticAnalyzerMixedRequestPath"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ci = self.root / "repo" / "scripts" / "ci"
        self.ci.mkdir(parents=True)
        # Use Git Bash instead of the Windows Store launcher for WSL.
        paths = [str(self.ci)]
        git = shutil.which("git")
        if os.name == "nt" and git:
            git_root = Path(git).resolve().parents[1]
            paths.extend((str(git_root / "bin"), str(git_root / "usr" / "bin")))
        self.env = dict(
            os.environ,
            GIT_DIR=str(self.root / "not-a-repository"),
            PATH=os.pathsep.join([*paths, os.environ["PATH"]]),
        )

    def script(self, path, content):
        path.write_bytes(b"#!/usr/bin/env bash\nset -eu\n" + content.encode("utf-8"))
        path.chmod(0o755)


class SemanticBenchmarkTests(Fixture):
    def setUp(self):
        super().setUp()
        self.runner = self.ci / "run-semantic-benchmark.sh"
        shutil.copyfile(ROOT / "scripts" / "ci" / self.runner.name, self.runner)
        self.script(self.ci / "python3", 'exec "$PYTHON_BIN" "$@"\n')
        self.script(self.ci / "fixture-go", """
case "$1" in
  test) cat ../input.jsonl ;;
  env) echo "fixture-$2" ;;
  *) exit 2 ;;
esac
""")
        self.output = self.root / "results.json"

    def evaluate(self, rows, cpu="1", count=1):
        # go test -json can emit the benchmark name and numbers separately.
        events = [
            json.dumps({"Action": "output", "Output": text})
            for name, metrics in rows
            for text in (f"{BENCH}/{name}\t", f"200\t{metrics}\n")
        ]
        (self.root / "input.jsonl").write_text("\n".join(events) + "\n", encoding="utf-8")
        env = dict(
            self.env,
            SEMANTIC_BENCH_GO_BIN="fixture-go",
            SEMANTIC_BENCH_COUNT=str(count),
            SEMANTIC_BENCH_CPU=cpu,
            SEMANTIC_BENCH_OUTPUT=self.output.name,
            PYTHON_BIN=Path(sys.executable).as_posix(),
            TMPDIR=".",
        )
        return subprocess.run(
            [shutil.which("bash", path=env["PATH"]), "repo/scripts/ci/" + self.runner.name],
            cwd=self.root, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )

    def test_cpu_summaries_keep_legacy_fields_and_define_p95(self):
        rows = []
        for mode in ("sequential", "parallel"):
            rows.extend((mode, f"{ns} ns/op 20 B/op 2 allocs/op") for ns in (120, 11, 15))
            rows.extend((mode + "-4", f"{ns} ns/op 0 B/op 0 allocs/op") for ns in (3, 5, 7))
        run = self.evaluate(rows, cpu="1,4", count=3)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["version"], "semantic-benchmark-v1")
        for mode in ("sequential", "parallel"):
            summary = report["runs"][mode]
            self.assertEqual(summary["median_ns_per_op"], 9)
            self.assertEqual(summary["by_cpu"]["1"]["sample_count"], 3)
            self.assertEqual(summary["by_cpu"]["1"]["median_ns_per_op"], 15)
            self.assertEqual(summary["by_cpu"]["1"]["p95_ns_per_op"], 120)
            self.assertEqual(summary["by_cpu"]["4"]["median_ns_per_op"], 5)
            self.assertEqual(summary["by_cpu"]["4"]["p95_ns_per_op"], 7)
            self.assertEqual(summary["by_cpu"]["4"]["median_allocs_per_op"], 0)
        self.assertEqual(report["statistics"]["mode_summary_scope"], "mixed_gomaxprocs")
        self.assertIn("not per-request latency", report["statistics"]["p95"])

    def test_single_cpu_uses_unsuffixed_go_label(self):
        rows = [(mode, "12.5 ns/op 0 B/op 0 allocs/op") for mode in ("parallel", "sequential")]
        run = self.evaluate(rows)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["statistics"]["mode_summary_scope"], "single_gomaxprocs")
        self.assertEqual(report["runs"]["parallel"]["by_cpu"]["1"]["median_ns_per_op"], 12.5)

    def test_incomplete_benchmem_sample_never_replaces_previous_report(self):
        self.output.write_bytes(b"previous")
        for partial in ("12 ns/op", "12 ns/op 12 B/op", "12 ns/op 2 allocs/op"):
            with self.subTest(metrics=partial):
                run = self.evaluate([("sequential", "8 ns/op 0 B/op 0 allocs/op"), ("parallel", partial)])
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("-benchmem", run.stderr)
                self.assertEqual(self.output.read_bytes(), b"previous")


@unittest.skipUnless(MAKE, "GNU Make is needed to run build-all")
class BuildAllTests(Fixture):
    def build(self, failed_target):
        repo = self.root / "repo"
        shutil.copyfile(ROOT / "Makefile", repo / "Makefile")
        self.script(self.ci / "channel-from-git.sh", "echo dev\n")
        self.script(repo / "fake-go", """
echo "$GOOS/$GOARCH" >> targets
if [ "$GOOS/$GOARCH" = "$FAIL_TARGET" ]; then exit 12; fi
while [ "$1" != -o ]; do shift; done
echo fresh > "$2"
""")
        (repo / "bin").mkdir()
        (repo / "bin" / "cheesewaf-amd64-linux-test").write_bytes(b"stale")
        run = subprocess.run(
            [MAKE, "SHELL=sh", "GO=sh fake-go", "VERSION=test", "build-all"],
            cwd=repo, env=dict(self.env, FAIL_TARGET=failed_target), capture_output=True, timeout=30,
        )
        return repo, run

    def test_all_release_platforms_still_build_on_success(self):
        repo, run = self.build("")
        self.assertEqual(run.returncode, 0, run.stderr)
        built = list((repo / "bin").glob("waf-cli-*"))
        self.assertEqual(len(built), 7)
        for binary in built:
            self.assertEqual(binary.read_text().strip(), "fresh")

    def test_first_failed_target_stops_before_copying_stale_binary(self):
        repo, run = self.build("linux/amd64")
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertEqual((repo / "targets").read_text().splitlines(), ["linux/amd64"])
        self.assertFalse((repo / "bin" / "waf-cli-amd64-linux-test").exists())


if __name__ == "__main__":
    unittest.main()
