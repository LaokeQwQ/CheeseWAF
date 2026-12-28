#!/usr/bin/env python3
"""Regression coverage for importing cleaned protocol controls."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("import_waf2026_controls.py")
CONTROL = {
    "app_family": "rest",
    "authority": "example.test",
    "body": "",
    "body_encoding": "utf8",
    "event_id": "sample",
    "generated_at": "2026-01-01T00:00:00Z",
    "headers": {},
    "method": "GET",
    "origin": "generated_control",
    "strict_decision": "allow",
    "target": "/hello",
    "version": "HTTP/2",
    "ws_message": None,
}


class ImportControlsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        self.source = directory / "source.jsonl.gz"
        self.output = directory / "controls.jsonl.gz"
        self.manifest = directory / "manifest.json"
        self.write_rows(CONTROL)

    def write_rows(self, *rows):
        with gzip.open(self.source, "wt", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")

    def run_import(self, output, manifest):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--source", self.source, "--output", output, "--manifest", manifest],
            capture_output=True, text=True,
        )

    def test_valid_messages_and_source_digest(self):
        ws = dict(CONTROL, app_family="websocket", event_id="ws", ws_message="hello")
        self.write_rows(CONTROL, ws)
        original = self.source.read_bytes()
        result = self.run_import(self.output, self.manifest)
        self.assertEqual(0, result.returncode, result.stderr)
        with gzip.open(self.output, "rt", encoding="utf-8") as handle:
            self.assertEqual([CONTROL, ws], [json.loads(line) for line in handle])
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(original).hexdigest(), manifest["source_sha256"])
        self.assertEqual(hashlib.sha256(self.output.read_bytes()).hexdigest(), manifest["output_sha256"])

    def test_bad_field_types_leave_previous_files_intact(self):
        self.output.write_bytes(b"previous output")
        self.manifest.write_bytes(b"previous manifest")
        for field, value in (("version", 3), ("version", None), ("version", "  "), ("ws_message", {"text": "hello"})):
            with self.subTest(field=field, value=value):
                self.write_rows(CONTROL, {**CONTROL, field: value})
                result = self.run_import(self.output, self.manifest)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(f"line 2: {field}", result.stderr)
                self.assertEqual(b"previous output", self.output.read_bytes())
                self.assertEqual(b"previous manifest", self.manifest.read_bytes())

    def test_path_overlap_is_rejected_before_writes(self):
        original = self.source.read_bytes()
        for output, manifest in (
            (self.source, self.manifest),
            (self.output, self.source),
            (self.output, self.output),
            (self.output, self.output.parent / "unused" / ".." / self.output.name),
            (self.output, self.output / "manifest.json"),
        ):
            with self.subTest(output=output, manifest=manifest):
                result = self.run_import(output, manifest)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("distinct", result.stderr)
                self.assertEqual(original, self.source.read_bytes())
                self.assertFalse(self.output.exists())
                self.assertFalse(self.manifest.exists())

    def test_hard_link_alias_is_rejected(self):
        os.link(self.source, self.manifest)
        result = self.run_import(self.output, self.manifest)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("distinct", result.stderr)
        self.assertTrue(self.source.samefile(self.manifest))
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
