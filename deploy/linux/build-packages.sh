#!/usr/bin/env bash
# Input must be one extracted Linux archive whose release signature and hash
# have already been verified. Never execute the input or run an installer.
set -euo pipefail
export LC_ALL=C
umask 022

die() { echo "build-packages: $*" >&2; exit 1; }
[[ $# == 2 ]] || die "usage: SOURCE_DATE_EPOCH=... bash $0 RELEASE_DIR EMPTY_OUTPUT_DIR"
if [[ ! ${SOURCE_DATE_EPOCH:-} =~ ^(0|[1-9][0-9]{0,9})$ ]] || (( SOURCE_DATE_EPOCH > 4294967295 )); then
  die "set SOURCE_DATE_EPOCH to a valid Unix timestamp"
fi
for tool in python3 dpkg-deb rpmbuild rpm rpm2cpio cpio; do
  command -v "$tool" >/dev/null || die "missing $tool"
done
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
src=$(realpath -e -- "$1")
out=$(realpath -m -- "$2")
[[ -d "$src" && "$out/" != "$src/"* && ! -L "$2" ]] || die "invalid input or output directory"
mkdir -p -- "$out"
contents=$(find "$out" -mindepth 1 -printf x -quit)
[[ -z "$contents" ]] || die "output directory is not empty"

# Only canonical stable metadata can become package fields. Do not source VERSION
# or infer the architecture from the build host or the name of the input folder.
metadata=$(python3 -I - "$src" <<'PY'
import json, re, struct, sys
from pathlib import Path

root = Path(sys.argv[1])
dist = root / "web/dist"
for path in (root / "web", dist):
    if path.is_symlink() or not path.is_dir():
        sys.exit("Missing or linked UI directory")
for path in (root / "release.json", root / "VERSION", root / "LICENSE", root / "cheesewaf", dist / "index.html"):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        sys.exit(f"Missing or invalid release file: {path.name}")
for path in dist.rglob("*"):
    if path.is_symlink() or not (path.is_dir() or path.is_file()):
        sys.exit("Unexpected UI file type")
if not all(any(p.is_file() for p in (dist / "assets").glob(pattern)) for pattern in ("*.js", "*.css")):
    sys.exit("Missing UI assets")

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            sys.exit("Duplicate release field")
        result[key] = value
    return result

release = json.loads((root / "release.json").read_bytes(), object_pairs_hook=unique)
fields = unique(line.split("=", 1) for line in (root / "VERSION").read_text().splitlines())
if not isinstance(release, dict) or release.pop("name", None) != "CheeseWAF" or release != fields:
    sys.exit("VERSION and release.json disagree")
version = fields.get("version", "")
tag = "v" + version
if (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or fields.get("channel") != "stable"
        or fields.get("branch") != tag or fields.get("prerelease_tag") != tag
        or not re.fullmatch("[0-9a-f]{40}", fields.get("commit", "")) or not fields.get("build_time")):
    sys.exit("Expected a tagged stable release")

with (root / "cheesewaf").open("rb") as f:
    header = f.read(64)
if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
    sys.exit("Expected a little-endian ELF64 gateway")
kind, machine, revision = struct.unpack_from("<HHI", header, 16)
arches = {62: ("amd64", "x86_64"), 183: ("arm64", "aarch64")}
if kind != 2 or revision != 1 or machine not in arches:
    sys.exit("Only amd64 and arm64 Linux release binaries are supported")
print(version, *arches[machine])
PY
)
read -r version deb_arch rpm_arch <<<"$metadata"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# Keep all RPM build scripts, scratch files and package queries off the host DB.
export HOME="$work/home" TMPDIR="$work/tmp" CW_PAYLOAD="$work/payload"
mkdir -p "$HOME" "$TMPDIR" "$work/rpmdb"
usr="$CW_PAYLOAD/usr"
share="$usr/share/cheesewaf"
install -Dm755 "$src/cheesewaf" "$usr/bin/cheesewaf"
install -Dm644 "$here/cheesewaf-pkg.service" "$usr/lib/systemd/system/cheesewaf-pkg.service"
install -Dm644 "$src/LICENSE" "$usr/share/doc/cheesewaf/copyright"
install -Dm644 -t "$share" "$src/release.json" "$src/VERSION"
cp -R -- "$src/web/dist" "$share/dist"
find "$share/dist" -type d -exec chmod 0755 {} +
find "$share/dist" -type f -exec chmod 0644 {} +

deb="cheesewaf_$version-1_$deb_arch.deb"
rpm_file="cheesewaf-$version-1.$rpm_arch.rpm"
mkdir "$CW_PAYLOAD/DEBIAN"
cat >"$CW_PAYLOAD/DEBIAN/control" <<EOF
Package: cheesewaf
Version: $version-1
Architecture: $deb_arch
Section: net
Priority: optional
Maintainer: LaokeQwQ <LaokeQwQ@users.noreply.github.com>
Homepage: https://github.com/LaokeQwQ/CheeseWAF
Installed-Size: $(du -sk --apparent-size "$usr" | cut -f1)
Depends: ca-certificates
Suggests: systemd (>= 247)
Description: Web application firewall and management console
 The optional cheesewaf-pkg.service uses its own state directory.
 Installation does not start the service or migrate existing installations.
EOF
find "$CW_PAYLOAD" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zgzip -z6 --build "$CW_PAYLOAD" "$work/$deb"
rpmbuild -bb --quiet --target "$rpm_arch" --dbpath "$work/rpmdb" \
  --define "cw_version $version" \
  --define "_topdir $work/rpm" --define "_tmppath $TMPDIR" "$here/cheesewaf.spec"
rpm_path="$work/rpm/RPMS/$rpm_arch/$rpm_file"

# Check the actual packages without installing them or starting any service.
dpkg-deb --raw-extract "$work/$deb" "$work/deb"
[[ $(ls -A "$work/deb/DEBIAN") == control ]] || die "unexpected Debian control scripts"
cmp "$CW_PAYLOAD/DEBIAN/control" "$work/deb/DEBIAN/control"
diff -r --no-dereference "$CW_PAYLOAD" "$work/deb"
rm -rf -- "$work/deb"
identity=$(rpm --dbpath "$work/rpmdb" -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$rpm_path")
[[ "$identity" == "$rpm_file" ]] || die "RPM package identity mismatch"
hooks=$(rpm --dbpath "$work/rpmdb" -qp --scripts --triggers "$rpm_path")
[[ -z "$hooks" ]] || die "unexpected RPM scripts"
mkdir "$work/check"
(cd "$work/check" && rpm2cpio "$rpm_path" | cpio -idm --quiet --no-absolute-filenames)
[[ $(ls -A "$work/check") == usr ]] || die "unexpected RPM paths"
diff -r --no-dereference "$usr" "$work/check/usr"
install -m644 -t "$out" "$work/$deb" "$rpm_path"
(cd "$out" && sha256sum "$deb" "$rpm_file")
