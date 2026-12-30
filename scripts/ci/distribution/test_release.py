import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseInputTests(unittest.TestCase):
    tag = "v0.4.8"
    commit = "1" * 40
    prefix = "cheesewaf-amd64-linux-0.4.8"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.destination = Path(tmp.name) / "server"
        self.extra = []
        self.corrupt = False

    def download(self, args, *, cwd, check):
        self.assertTrue(check)
        self.assertEqual(args[:6], ["gh", "release", "download", self.tag, "--repo", release.REPO])
        info = {"name": "CheeseWAF", "version": "0.4.8", "commit": self.commit,
                "channel": "stable", "branch": self.tag}
        archive = cwd / (self.prefix + ".tar.gz")
        with tarfile.open(archive, "w:gz") as out:
            for name in ["release.json", "LICENSE", "VERSION", "configs/cheesewaf.yaml",
                         "cheesewaf", "web/dist/index.html", *self.extra]:
                data = json.dumps(info).encode() if name == "release.json" else b"contents"
                member = tarfile.TarInfo(f"{self.prefix}/{name}")
                member.size = len(data)
                out.addfile(member, io.BytesIO(data))
        value = "0" * 64 if self.corrupt else hashlib.sha256(archive.read_bytes()).hexdigest()
        assets = [archive.name, "cheesewaf-arm64-linux-0.4.8.tar.gz", "cheesewaf-loong64-linux-0.4.8.tar.gz",
                  "cheesewaf.cdx.json", "cheesewaf-artifacts.cdx.json", "install-linux.sh"]
        (cwd / "SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name in assets))

    def run_fetch(self, *, commit=None, bad_signature=False):
        def run(args, **kwargs):
            if args[0] == "gh":
                return self.download(args, **kwargs)
            self.assertEqual(args[:4], ["cosign", "verify-blob", "--bundle", "SHA256SUMS.bundle"])
            identity = "https://github.com/LaokeQwQ/CheeseWAF/.github/workflows/ci.yml@refs/tags/v0.4.8"
            self.assertEqual(args[args.index("--certificate-identity") + 1], identity)
            self.assertEqual(args[args.index("--certificate-oidc-issuer") + 1],
                             "https://token.actions.githubusercontent.com")
            self.assertTrue(kwargs["check"])
            if bad_signature:
                raise subprocess.CalledProcessError(1, args)

        with patch.object(subprocess, "run", side_effect=run) as mocked:
            release.fetch(self.tag, commit or self.commit, "amd64", self.destination)
            self.assertEqual(mocked.call_count, 2)

    def test_verified_archive(self):
        self.run_fetch()
        self.assertEqual((self.destination / "cheesewaf").read_bytes(), b"contents")

    def test_signature_failure_stops_before_unpack(self):
        with patch.object(release, "unpack") as unpack:
            with self.assertRaises(subprocess.CalledProcessError):
                self.run_fetch(bad_signature=True)
            unpack.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_wrong_archive_hash(self):
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.run_fetch()
        self.assertFalse(self.destination.exists())

    def test_wrong_commit(self):
        with self.assertRaisesRegex(ValueError, "identity"):
            self.run_fetch(commit="2" * 40)
        self.assertFalse(self.destination.exists())

    def test_ambiguous_names(self):
        for name in ("../other", "./cheesewaf"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "layout"):
                self.extra = [name]
                self.run_fetch()
            self.assertFalse(self.destination.exists())

    def test_only_stable_tags(self):
        for tag in ["master", "v0.4.8-beta", "v0.4.08"]:
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "tag"):
                release.fetch(tag, self.commit, "amd64", self.destination)
