"""Fetch an already published stable server archive; never alter the release."""
import argparse
import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

REPO = "LaokeQwQ/CheeseWAF"
ARCHES = ("amd64", "arm64")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def signed_hashes(path, version):
    hashes = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(match and match[2] not in hashes, "invalid or duplicate checksum")
        hashes[match[2]] = match[1]
    expected = {f"cheesewaf-{arch}-linux-{version}.tar.gz" for arch in (*ARCHES, "loong64")}
    expected.update(("cheesewaf.cdx.json", "cheesewaf-artifacts.cdx.json", "install-linux.sh"))
    require(hashes.keys() == expected, "unexpected stable release inventory")
    return hashes


def unpack(archive, destination, tag, commit):
    prefix = archive.name.removesuffix(".tar.gz")
    with tarfile.open(archive, "r:gz") as tar:
        seen = set()
        size = 0
        for item in tar:
            path = PurePosixPath(item.name)
            require(item.isdir() or item.isfile(), "unexpected archive member type")
            require(path.parts and path.parts[0] == prefix and ".." not in path.parts
                    and "\\" not in item.name and path not in seen, "invalid archive layout")
            seen.add(path)
            size += item.size
            require(len(seen) <= 4096 and size <= 512 * 1024**2, "unexpected release size")
        tar.extractall(destination, filter="data")

    package = destination / prefix
    info = json.loads((package / "release.json").read_text(encoding="utf-8"))
    require(info["name"] == "CheeseWAF" and info["channel"] == "stable"
            and info["version"] == tag[1:] and info["commit"] == commit and info["branch"] == tag,
            "release identity does not match the tag")
    for name in ("cheesewaf", "web/dist/index.html", "configs/cheesewaf.yaml", "LICENSE", "VERSION"):
        item = package / name
        require(item.is_file() and item.stat().st_size > 0, f"missing {name}")
    return package


def fetch(tag, commit, arch, destination):
    require(re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag), "invalid tag")
    require(re.fullmatch("[0-9a-f]{40}", commit) and arch in ARCHES, "invalid target")
    archive = f"cheesewaf-{arch}-linux-{tag[1:]}.tar.gz"
    manifest = "SHA256SUMS"
    files = (archive, manifest, manifest + ".bundle")
    identity = f"https://github.com/{REPO}/.github/workflows/ci.yml@refs/tags/{tag}"

    destination.parent.mkdir(parents=True, exist_ok=True)
    require(not destination.exists() and not destination.is_symlink(), "destination must be new")
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        work = Path(directory)
        args = ["gh", "release", "download", tag, "--repo", REPO]
        for name in files:
            args.extend(("--pattern", name))
        subprocess.run(args, cwd=work, check=True)
        subprocess.run([
            "cosign", "verify-blob", "--bundle", manifest + ".bundle",
            "--certificate-identity", identity,
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", manifest,
        ], cwd=work, check=True)
        hashes = signed_hashes(work / manifest, tag[1:])
        require(digest(work / archive) == hashes[archive], "archive checksum mismatch")
        unpack(work / archive, work, tag, commit).rename(destination)
        print(f"Verified {archive} {hashes[archive]} from {commit}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("arch", choices=ARCHES)
    parser.add_argument("destination", type=Path)
    options = parser.parse_args()
    fetch(options.tag, options.commit, options.arch, options.destination)
