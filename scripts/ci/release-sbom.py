"""Gate Syft output before signing. Server SBOMs cover the shipped Go programs."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


MACHINES = {"amd64": 62, "arm64": 183, "loong64": 258}
PROGRAMS = ("cheesewaf", "experimental/cheesewaf-edr-sidecar")
MODULE = "github.com/LaokeQwQ/CheeseWAF"
PRODUCT = "cheesewaf-artifacts"


def stage_programs(release: Path, root: Path, tag: str) -> dict:
    """Copy only the two known programs per archive. Never execute an artifact."""
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(-beta)?", tag):
        raise ValueError("invalid server release tag")
    expected = {}
    for arch, machine in MACHINES.items():
        package = f"cheesewaf-{arch}-linux-{tag[1:]}"
        wanted = {f"{package}/{name}" for name in PROGRAMS}
        total = 0
        with tarfile.open(release / f"{package}.tar.gz", "r|gz") as archive:
            for index, member in enumerate(archive):
                total += member.size
                if index >= 4096 or member.size < 0 or total > 512 * 1024**2:
                    raise ValueError(f"archive exceeds inspection budget: {package}")
                if member.name not in wanted:
                    continue
                if (member.name in expected or not member.isreg() or member.issparse()
                        or not member.mode & 0o111 or not 64 <= member.size <= 256 * 1024**2):
                    raise ValueError(f"invalid or duplicate executable: {member.name}")
                path = root / member.name
                path.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                with archive.extractfile(member) as src, path.open("xb") as dst:
                    header = src.read(64)
                    if (header[:7] != b"\x7fELF\x02\x01\x01"
                            or int.from_bytes(header[18:20], "little") != machine):
                        raise ValueError(f"unexpected ELF architecture: {member.name}")
                    dst.write(header)
                    digest.update(header)
                    while block := src.read(1024 * 1024):
                        dst.write(block)
                        digest.update(block)
                    if dst.tell() != member.size:
                        raise ValueError(f"incomplete executable: {member.name}")
                expected[member.name] = (arch, digest.hexdigest())
        if not wanted.issubset(expected):
            raise ValueError(f"missing server executable in {package}")
    return expected


def sha256s(entry: dict) -> list:
    return [h["content"] for h in entry["hashes"] if h["alg"] == "SHA-256"]


def properties(entry: dict) -> dict:
    return {p["name"]: p["value"] for p in entry["properties"]}


def scan_relative_path(name: str, root: Path) -> str:
    # Syft 1.58 uses a virtual / (e.g. /go.mod). Older outputs used the
    # absolute host path. In either case accept only files in this scan.
    path = Path(name)
    if not path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError("invalid SBOM file path")
    if path.is_relative_to(root):
        relative = path.relative_to(root)
    else:
        relative = path.relative_to("/")
    target = root / relative
    if target.resolve() != target or not target.is_file():
        raise ValueError("SBOM file not in scan directory")
    return relative.as_posix()


def validate_source(components: list, root: Path) -> None:
    # A single unrelated workflow library must not satisfy the gate.
    files = {c["name"]: c for c in components if c["type"] == "file"}
    libs = [properties(c) for c in components if c["type"] == "library"]
    for path, kind in (("go.mod", "go-module"), ("web/package-lock.json", "npm")):
        digest = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if path not in files or sha256s(files[path]) != [digest]:
            raise ValueError(f"missing or mismatched source file: {path}")
        if not any(p.get("syft:location:0:path") == "/" + path
                   and p.get("syft:package:type") == kind for p in libs):
            raise ValueError(f"missing source dependencies: {path}")


def validate_server(components: list, expected: dict) -> None:
    files = set()
    libraries = {path: set() for path in expected}
    for entry in components:
        name = entry["name"]
        if entry["type"] == "file":
            hashes = sha256s(entry)
            if name not in expected or name in files or hashes != [expected[name][1]]:
                raise ValueError("unexpected, duplicate or mismatched server file hash")
            files.add(name)
        elif entry["type"] == "library":
            props = properties(entry)
            path = props["syft:location:0:path"].removeprefix("/")
            if path not in expected or not entry.get("version"):
                raise ValueError("unmapped or unversioned server dependency")
            if name == MODULE and props.get("syft:metadata:architecture") != expected[path][0]:
                raise ValueError(f"main module architecture mismatch: {path}")
            libraries[path].add(name)
        else:
            raise ValueError("unexpected server SBOM component type")

    for path, names in libraries.items():
        if path not in files or not {MODULE, "stdlib"}.issubset(names):
            raise ValueError(f"incomplete Go inventory: {path}")
        # The EDR sidecar can use only the standard library. The gateway cannot.
        if path.endswith("/cheesewaf") and not names.difference({MODULE, "stdlib"}):
            raise ValueError(f"no gateway dependencies: {path}")


def validate(path: Path, root: Path, name: str, tag: str, expected=None) -> dict:
    bom = json.loads(path.read_text(encoding="utf-8"))
    identity = bom["metadata"]["component"]
    if (bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") not in ("1.6", "1.7")
            or identity.get("name") != name or identity.get("version") != tag):
        raise ValueError(f"wrong CycloneDX format or identity for {name} {tag}")
    components = bom.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError(f"empty component inventory for {name}")
    seen_files = set()
    for entry in components:
        if not isinstance(entry.get("name"), str) or not entry["name"].strip():
            raise ValueError("missing component name")
        if entry["type"] == "file":
            entry["name"] = scan_relative_path(entry["name"], root)
            if entry["name"] in seen_files:
                raise ValueError("duplicate SBOM file")
            seen_files.add(entry["name"])
    if expected is not None:
        validate_server(components, expected)
    elif name == "cheesewaf":
        validate_source(components, root)
    return bom


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("source", "server", "preview"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("tag")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    # Keep raw server output and temporary edits out of the upload set, also
    # on failure. The final rename stays on the same filesystem.
    with tempfile.TemporaryDirectory(dir=args.output.parent) as work:
        staged = Path(work).resolve() / "inventory.json"
        if args.mode == "server":
            root = staged.parent / "programs"
            expected = stage_programs(args.directory, root, args.tag)
            subprocess.run([
                "syft", "scan", f"dir:{root}", "--source-name", PRODUCT, "--source-version", args.tag,
                "-o", f"cyclonedx-json={staged}",
            ], check=True, timeout=300)
            bom = validate(staged, root, PRODUCT, args.tag, expected)
        else:
            name = "cheesewaf" if args.mode == "source" else PRODUCT
            bom = validate(args.output, args.directory.resolve(), name, args.tag)
        # Keep the original bom-refs and dependency graph when normalizing names.
        with staged.open("w", encoding="utf-8") as f:
            json.dump(bom, f, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            f.write("\n")
        staged.replace(args.output)
        print(f"Validated {args.mode} SBOM: {len(bom['components'])} components")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RuntimeError, tarfile.TarError,
            subprocess.SubprocessError) as exc:
        raise SystemExit(f"SBOM generation failed: {exc}") from exc
