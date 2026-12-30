#!/usr/bin/env bash
set -euo pipefail

root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$root"
product_version="$(tr -d '[:space:]' <"${root}/scripts/ci/product-version")"
stable_ref="v${product_version}"

fail() {
  echo "::error::$*" >&2
  exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fake_bin="${tmp}/bin"
mkdir -p "$fake_bin"
stable_commit='0123456789abcdef0123456789abcdef01234567'
stable_tag_object='1111111111111111111111111111111111111111'

cat >"${fake_bin}/syft" <<'EOF'
#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
assert args[0] == "scan" and args[1].startswith("dir:")
root = Path(args[1][4:])
name = args[args.index("--source-name") + 1]
tag = args[args.index("--source-version") + 1]
output = args[args.index("-o") + 1]
assert output.startswith("cyclonedx-json=")
product = name == "cheesewaf-artifacts"
mode = os.environ["FAKE_SYFT_ARTIFACT_MODE"]
components = [{"type": "library", "name": "example.org/lib", "version": "v1.0.0"}]
bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.6" if product else "1.7",
    "metadata": {"component": {"type": "application", "name": name, "version": tag}},
    "components": components,
}

# Current Syft reports paths under a virtual /; exercise the older host path
# format for beta as well. Both must normalize to the same archive names.
def file_name(path):
    return str(path) if tag.endswith("-beta") else "/" + path.relative_to(root).as_posix()


if not product:
    assert name == "cheesewaf"
    components.clear()
    for filename, ecosystem in (("go.mod", "go-module"), ("web/package-lock.json", "npm")):
        manifest = root / filename
        sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
        if mode == "source-bad-hash" and ecosystem == "go-module":
            sha = "0" * 64
        components.append({"type": "file", "name": file_name(manifest),
                           "hashes": [{"alg": "SHA-256", "content": sha}]})
        if mode == "source-no-library" or (mode == "source-no-web" and ecosystem == "npm"):
            continue
        components.append({"type": "library", "name": "example.org/lib", "version": "v1.0.0",
                           "properties": [{"name": "syft:package:type", "value": ecosystem},
                                          {"name": "syft:location:0:path", "value": "/" + filename}]})
    # Add a bad entry without removing either required manifest.
    invalid_names = {
        "source-unmapped": "/outside-workspace/go.mod",
        "source-parent": "/subdir/../go.mod",
        "source-relative": "go.mod",
        "source-duplicate": str(root / "go.mod"),
    }
    if mode in invalid_names:
        components.append({**components[0], "name": invalid_names[mode]})
elif mode == "empty":
    del bom["components"]  # A successful scan may emit only metadata.
elif mode == "empty-list":
    components.clear()
elif not tag.startswith("Alpha-"):
    # Library locations are scan-root-relative in both cases.
    expected = {
        f"cheesewaf-{arch}-linux-{tag[1:]}/{program}": arch
        for arch in ("amd64", "arm64", "loong64")
        for program in ("cheesewaf", "experimental/cheesewaf-edr-sidecar")
    }
    assert root.is_absolute()
    assert {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()} == set(expected)
    components.clear()
    for path, arch in expected.items():
        program = root / path
        gateway = program.name == "cheesewaf"
        digest = hashlib.sha256(program.read_bytes()).hexdigest()
        if mode == "bad-hash" and arch == "loong64" and not gateway:
            digest = "0" * 64
        components.append({"type": "file", "name": file_name(program),
                           "hashes": [{"alg": "SHA-256", "content": digest}]})
        if mode == "missing-sidecar" and arch == "arm64" and not gateway:
            continue
        module = "github.com/LaokeQwQ/CheeseWAF"
        libs = {module: "(devel)", "stdlib": "go1.26.5"}
        if gateway and not (mode == "missing-deps" and arch == "amd64"):
            libs["example.org/lib"] = "v1.0.0"
        for lib, version in libs.items():
            properties = [{"name": "syft:location:0:path", "value": "/" + path}]
            if lib == module:
                cpu = "amd64" if mode == "bad-arch" and arch == "arm64" and gateway else arch
                properties.append({"name": "syft:metadata:architecture", "value": cpu})
            components.append({"type": "library", "name": lib, "version": version,
                               "properties": properties})
    if mode == "bad-version":
        bom["metadata"]["component"]["version"] = "v0.0.0"

Path(output.split("=", 1)[1]).write_text("{" if product and mode == "bad-json" else json.dumps(bom))
with open(os.environ["FAKE_GH_LOG"] + ".syft", "a") as log:
    print(name, tag, mode, file=log)
if product and mode == "fail":
    sys.exit(1)  # Even valid-looking output must be discarded on failure.
EOF

cat >"${fake_bin}/cosign" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

action="${1:-}"
shift || true
printf '%s %s\n' "$action" "$*" >>"$FAKE_COSIGN_LOG"
if [[ "$action" == "sign-blob" ]]; then
  bundle=""
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--bundle" ]]; then
      shift
      bundle="${1:-}"
    fi
    shift || true
  done
  [[ -n "$bundle" ]] || exit 2
  printf 'test bundle\n' >"$bundle"
fi
EOF

cat >"${fake_bin}/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' "$*" >>"$FAKE_GH_LOG"
if [[ "${1:-}" == "api" ]]; then
  case "${2:-}" in
    */git/ref/tags/*)
      [[ "${FAKE_REMOTE_TAG_MISSING:-0}" != "1" ]] || exit 1
      printf '%s %s\n' "${FAKE_REMOTE_REF_TYPE:-commit}" "${FAKE_REMOTE_REF_SHA:-0123456789abcdef0123456789abcdef01234567}"
      ;;
    */git/tags/*)
      printf '%s %s\n' "${FAKE_REMOTE_TAG_OBJECT_TYPE:-commit}" "${FAKE_REMOTE_TAG_OBJECT_SHA:-0123456789abcdef0123456789abcdef01234567}"
      ;;
    *) exit 2 ;;
  esac
elif [[ "${1:-}" == "release" && "${2:-}" == "view" ]]; then
  if [[ "${FAKE_GH_STABLE_NEW:-0}" == "1" ]]; then
    exit 1
  fi
  field=""
  for arg in "$@"; do
    case "$arg" in
      assets|tagName|isDraft|isPrerelease|targetCommitish) field="$arg" ;;
    esac
  done
  case "$field" in
    assets)
      if [[ -n "${FAKE_REMOTE_ASSETS:-}" ]]; then
        printf '%s\n' "$FAKE_REMOTE_ASSETS"
      else
        find "$FAKE_RELEASE_DIR" -maxdepth 1 -type f ! -name release-manifest.txt -exec basename {} \; | sort
      fi
      ;;
    tagName) printf '%s\n' "${FAKE_REMOTE_TAG_NAME:-v${FAKE_PRODUCT_VERSION:-0.0.0}}" ;;
    isDraft) printf '%s\n' "${FAKE_REMOTE_IS_DRAFT:-false}" ;;
    isPrerelease) printf '%s\n' "${FAKE_REMOTE_IS_PRERELEASE:-false}" ;;
    targetCommitish) printf '%s\n' "${FAKE_REMOTE_TARGET:-${FAKE_REMOTE_TAG_OBJECT_SHA:-${FAKE_REMOTE_REF_SHA:-0123456789abcdef0123456789abcdef01234567}}}" ;;
  esac
elif [[ "${1:-}" == "release" && "${2:-}" == "download" ]]; then
  pattern=""
  download_dir=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pattern)
        shift
        pattern="${1:-}"
        ;;
      --dir)
        shift
        download_dir="${1:-}"
        ;;
    esac
    shift || true
  done
  [[ -n "$pattern" && -n "$download_dir" ]] || exit 2
  source="${FAKE_REMOTE_DIR}/${pattern}"
  [[ -f "$source" ]] || source="${FAKE_RELEASE_DIR}/${pattern}"
  mkdir -p "$download_dir"
  cp "$source" "${download_dir}/${pattern}"
elif [[ "${1:-}" == "release" && "${2:-}" == "create" ]]; then
  notes_file=""
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--notes-file" ]]; then
      shift
      notes_file="${1:-}"
    fi
    shift || true
  done
  [[ -n "$notes_file" && -f "$notes_file" ]] || exit 2
  cp "$notes_file" "${FAKE_GH_LOG}.notes"
fi
EOF

chmod +x "${fake_bin}/syft" "${fake_bin}/cosign" "${fake_bin}/gh"

make_release() {
  local dir="$1"
  mkdir -p "$dir"
  cat >"${dir}/release-manifest.txt" <<'EOF'
CheeseWAF release artifacts
prerelease_tag: Alpha-0.1.0-test.1-abc123
file_suffix: test
commit: abc123
EOF
  printf 'archive\n' >"${dir}/cheesewaf-amd64-linux-test.tar.gz"
}

verify_sums() {
  local dir="$1"
  (
    cd "$dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c SHA256SUMS
    else
      shasum -a 256 -c SHA256SUMS
    fi
  ) >/dev/null
}

run_publish() {
  local dir="$1"
  local mode="$2"
  local log="$3"
  local remote_dir="${4:-${dir}}"
  local new_release="${5:-0}"
  PATH="${fake_bin}:${PATH}" \
    FAKE_RELEASE_DIR="$dir" \
    FAKE_REMOTE_DIR="$remote_dir" \
    FAKE_SYFT_ARTIFACT_MODE="$mode" \
    FAKE_PRODUCT_VERSION="$product_version" \
    FAKE_GH_STABLE_NEW="$new_release" \
    FAKE_REMOTE_REF_TYPE="${FAKE_REMOTE_REF_TYPE:-commit}" \
    FAKE_REMOTE_REF_SHA="${FAKE_REMOTE_REF_SHA:-$stable_commit}" \
    FAKE_GH_LOG="$log" \
    FAKE_COSIGN_LOG="${log}.cosign" \
    bash scripts/ci/publish-prerelease.sh "$dir"
}

make_server_release() {
  local dir="$1" tag="$2" kind="$3" mode="${4:-success}"
  mkdir -p "$dir"
  printf 'CheeseWAF release artifacts\nversion: %s\nrelease_tag: %s\nrelease_kind: %s\nfile_suffix: %s\ncommit: %s\n' \
    "${tag#v}" "$tag" "$kind" "$kind" "$stable_commit" >"${dir}/release-manifest.txt"
  python3 - "$dir" "${tag#v}" "$stable_commit" "$mode" <<'PY'
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
import tarfile

directory, version, commit, mode = sys.argv[1:]
for arch, machine in (("amd64", 62), ("arm64", 183), ("loong64", 258)):
    prefix = f"cheesewaf-{arch}-linux-{version}"
    with tarfile.open(Path(directory) / (prefix + ".tar.gz"), "w:gz") as archive:
        def add(name, data, permissions=0o644):
            member = tarfile.TarInfo(prefix + "/" + name)
            member.mode, member.size = permissions, len(data)
            archive.addfile(member, BytesIO(data))

        add("web/dist/index.html", b"<html></html>\n")
        add("configs/cheesewaf.yaml", b"listen: 127.0.0.1:8080\n")
        add("systemd/cheesewaf.service", b"[Service]\nExecStart=/usr/local/bin/cheesewaf serve\n")
        add("VERSION", f"version={version}\ncommit={commit}\n".encode())
        add("release.json", json.dumps({"version": version, "commit": commit}).encode())
        add("waf-cli", b"#!/bin/sh\n", 0o755)
        for program in ("cheesewaf", "experimental/cheesewaf-edr-sidecar"):
            # Minimal ELF64 header plus distinct bytes for each program.
            cpu = 62 if mode == "archive-machine" and arch == "arm64" and program == "cheesewaf" else machine
            header = struct.pack("<16sHHI40x", b"\x7fELF\x02\x01\x01", 2, cpu, 1)
            if mode == "archive-directory" and program == "cheesewaf":
                directory_entry = tarfile.TarInfo(prefix + "/" + program)
                directory_entry.type = tarfile.DIRTYPE
                archive.addfile(directory_entry)
                continue
            add(program, header + program.encode(), 0o755)
            if mode == "archive-duplicate" and program == "cheesewaf":
                add(program, header + program.encode(), 0o755)
PY
}

run_server_publish() {
  local dir="$1" log="$2" tag="$3" mode="${4:-success}"
  PATH="${fake_bin}:${PATH}" \
    FAKE_RELEASE_DIR="$dir" \
    FAKE_REMOTE_DIR="$dir" \
    FAKE_SYFT_ARTIFACT_MODE="$mode" \
    FAKE_PRODUCT_VERSION="$product_version" \
    FAKE_REMOTE_TAG_NAME="$tag" \
    FAKE_GH_STABLE_NEW=1 \
    FAKE_REMOTE_REF_TYPE=tag \
    FAKE_REMOTE_REF_SHA="$stable_tag_object" \
    FAKE_REMOTE_TAG_OBJECT_TYPE=commit \
    FAKE_REMOTE_TAG_OBJECT_SHA="$stable_commit" \
    FAKE_GH_LOG="$log" \
    FAKE_COSIGN_LOG="${log}.cosign" \
    bash scripts/ci/publish-release.sh "$dir"
}

check_server_sbom() {
  local dir="$1"
  [[ -s "$dir/cheesewaf-artifacts.cdx.json.bundle" && ! -e "$dir/artifacts.manifest.json" ]] ||
    fail "server publish must sign the product SBOM, not a fallback manifest"
  verify_sums "$dir"
  python3 - "$dir" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tarfile

directory = Path(sys.argv[1])
source = json.loads((directory / "cheesewaf.cdx.json").read_text())
assert sorted(c["name"] for c in source["components"] if c["type"] == "file") == ["go.mod", "web/package-lock.json"]
bom = json.loads((directory / "cheesewaf-artifacts.cdx.json").read_text())
files = {c["name"]: c["hashes"][0]["content"] for c in bom["components"] if c["type"] == "file"}
# File names must be stable archive paths, not temporary scan paths.
expected = {}
for path in directory.glob("*.tar.gz"):
    with tarfile.open(path) as archive:
        for program in ("cheesewaf", "experimental/cheesewaf-edr-sidecar"):
            member = path.name[:-len(".tar.gz")] + "/" + program
            expected[member] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
assert len(expected) == 6 and files == expected, files
libraries = {}
for component in bom["components"]:
    if component["type"] == "library":
        props = {p["name"]: p["value"] for p in component["properties"]}
        libraries.setdefault(props["syft:location:0:path"], set()).add(component["name"])
for member in expected:
    required = {"github.com/LaokeQwQ/CheeseWAF", "stdlib"}
    if member.endswith("/cheesewaf"):
        required.add("example.org/lib")
    assert libraries["/" + member] == required, member
PY
}

reject_server_sbom() {
  local tag="$1" kind="$2" mode="$3"
  local dir="${tmp}/$kind-$mode" log="${tmp}/$kind-$mode.log"
  make_server_release "$dir" "$tag" "$kind" "$mode"
  if run_server_publish "$dir" "$log" "$tag" "$mode"; then
    fail "$kind publish accepted invalid SBOM input: $mode"
  fi
  if [[ "$mode" == source-* || "$mode" == archive-* ]]; then
    grep -Fxq "cheesewaf $tag $mode" "$log.syft" ||
      fail "$kind did not reach the intended source scan"
    if grep -q '^cheesewaf-artifacts ' "$log.syft"; then
      fail "$kind must reject $mode before scanning the product"
    fi
  else
    grep -Fxq "cheesewaf-artifacts $tag $mode" "$log.syft" ||
      fail "$kind did not reach the intended product scan: $mode"
  fi
  if [[ -s "$log.cosign" || -e "$dir/artifacts.manifest.json" ]] ||
      grep -Eq '^release (create|upload|edit) ' "$log"; then
    fail "$kind must not sign, fall back or publish after $mode"
  fi
}

mismatch_dir="${tmp}/mismatch"
mismatch_remote_dir="${tmp}/mismatch-remote"
mismatch_log="${tmp}/mismatch-gh.log"
make_release "$mismatch_dir"
mkdir -p "$mismatch_remote_dir"
printf 'remote stale archive\n' >"${mismatch_remote_dir}/cheesewaf-amd64-linux-test.tar.gz"
if run_publish "$mismatch_dir" success "$mismatch_log" "$mismatch_remote_dir"; then
  fail "publish must reject an existing asset whose remote SHA-256 differs"
fi
grep -Fq 'release download' "$mismatch_log" ||
  fail "publish must download existing assets before accepting them"

for mode in fail empty empty-list; do
  fallback_dir="${tmp}/fallback-${mode}"
  fallback_log="${tmp}/fallback-${mode}-gh.log"
  make_release "$fallback_dir"
  printf 'stale product\n' >"${fallback_dir}/cheesewaf-artifacts.cdx.json"
  printf 'stale bundle\n' >"${fallback_dir}/cheesewaf-artifacts.cdx.json.bundle"
  printf 'stale fallback\n' >"${fallback_dir}/artifacts.manifest.json"
  printf 'stale fallback bundle\n' >"${fallback_dir}/artifacts.manifest.json.bundle"
  run_publish "$fallback_dir" "$mode" "$fallback_log"
  [[ -s "${fallback_dir}/artifacts.manifest.json" ]] ||
    fail "fallback publish must generate artifacts.manifest.json"
  [[ -s "${fallback_dir}/artifacts.manifest.json.bundle" ]] ||
    fail "fallback artifact manifest must be signed"
  [[ ! -e "${fallback_dir}/cheesewaf-artifacts.cdx.json" ]] ||
    fail "failed artifact scan must not retain a stale product SBOM"
  [[ ! -e "${fallback_dir}/cheesewaf-artifacts.cdx.json.bundle" ]] ||
    fail "failed artifact scan must not retain a stale product SBOM bundle"
  grep -Fq 'artifacts.manifest.json' "${fallback_dir}/SHA256SUMS" ||
    fail "fallback artifact manifest must be present in the final checksums"
  verify_sums "$fallback_dir"
done

success_dir="${tmp}/success"
success_log="${tmp}/success-gh.log"
make_release "$success_dir"
printf 'stale fallback\n' >"${success_dir}/artifacts.manifest.json"
printf 'stale fallback bundle\n' >"${success_dir}/artifacts.manifest.json.bundle"
run_publish "$success_dir" success "$success_log"
[[ -s "${success_dir}/cheesewaf-artifacts.cdx.json" ]] ||
  fail "successful artifact scan must generate the product SBOM"
[[ -s "${success_dir}/cheesewaf-artifacts.cdx.json.bundle" ]] ||
  fail "product SBOM must be signed"
[[ ! -e "${success_dir}/artifacts.manifest.json" ]] ||
  fail "successful artifact scan must remove a stale fallback manifest"
[[ ! -e "${success_dir}/artifacts.manifest.json.bundle" ]] ||
  fail "successful artifact scan must remove a stale fallback bundle"
grep -Fq 'cheesewaf-artifacts.cdx.json' "${success_dir}/SHA256SUMS" ||
  fail "product SBOM must be present in the final checksums"
verify_sums "$success_dir"

stable_dir="${tmp}/stable"
stable_log="${tmp}/stable-gh.log"
make_server_release "$stable_dir" "$stable_ref" stable
run_server_publish "$stable_dir" "$stable_log" "$stable_ref"
check_server_sbom "$stable_dir"
grep -Fq "release create ${stable_ref}" "$stable_log" ||
  fail "stable publish must create the version tag release"
grep -Fq -- '--verify-tag' "$stable_log" ||
  fail "stable publish must refuse to create a missing tag"
grep -Fq "api repos/LaokeQwQ/CheeseWAF/git/tags/${stable_tag_object}" "$stable_log" ||
  fail "stable publish must peel an annotated remote tag"
grep -Fq "| \`cheesewaf-amd64-linux-${product_version}.tar.gz\` | Linux x86_64 |" "${stable_log}.notes" ||
  fail "server-only stable notes must list the Linux archive"
if grep -Eq '\| `cheesewaf-.*(darwin|windows)|macOS|Windows' "${stable_log}.notes"; then
  fail "server-only stable notes must not list desktop artifacts"
fi
if grep -Fq -- '--prerelease' "$stable_log"; then
  fail "stable publish must not mark the release as a pre-release"
fi
grep -Fq -- "--certificate-identity https://github.com/LaokeQwQ/CheeseWAF/.github/workflows/ci.yml@refs/tags/${stable_ref}" "${stable_log}.cosign" ||
  fail "stable Sigstore verification must bind the certificate identity to this exact tag"
grep -Fq -- "--certificate-identity 'https://github.com/LaokeQwQ/CheeseWAF/.github/workflows/ci.yml@refs/tags/${stable_ref}'" "${stable_log}.notes" ||
  fail "stable release notes must publish the exact Sigstore identity constraint"
if grep -Fq -- '--certificate-identity-regexp' "${stable_log}.notes"; then
  fail "stable release notes must not accept another stable tag identity"
fi
if grep -Fq '${identity_value}' "${stable_log}.notes"; then
  fail "stable release notes must not contain an unexpanded identity placeholder"
fi

beta_ref="${stable_ref}-beta"
beta_dir="${tmp}/beta-release"
beta_log="${tmp}/beta-gh.log"
make_server_release "$beta_dir" "$beta_ref" beta
run_server_publish "$beta_dir" "$beta_log" "$beta_ref"
check_server_sbom "$beta_dir"
grep -Fq "release create ${beta_ref}" "$beta_log" ||
  fail "beta publish must create the exact beta tag release"
grep -Fq -- '--latest=false' "$beta_log" ||
  fail "beta publish must keep the release out of GitHub Latest"
grep -Fq -- '--verify-tag' "$beta_log" ||
  fail "beta publish must refuse to create a missing tag"
grep -Fq -- "--certificate-identity https://github.com/LaokeQwQ/CheeseWAF/.github/workflows/ci.yml@refs/tags/${beta_ref}" "${beta_log}.cosign" ||
  fail "beta Sigstore verification must bind the certificate identity to this exact tag"
grep -Fq "CheeseWAF beta release \`${beta_ref}\`." "${beta_log}.notes" ||
  fail "beta release notes must identify the release as beta"
if grep -Fq -- '--prerelease' "$beta_log"; then
  fail "beta publish must create a regular GitHub Release"
fi

for mode in fail empty bad-hash bad-arch missing-sidecar; do
  reject_server_sbom "$stable_ref" stable "$mode"
  reject_server_sbom "$beta_ref" beta "$mode"
done
reject_server_sbom "$stable_ref" stable source-no-library
reject_server_sbom "$stable_ref" stable source-bad-hash
reject_server_sbom "$stable_ref" stable source-unmapped
reject_server_sbom "$stable_ref" stable source-parent
reject_server_sbom "$stable_ref" stable source-relative
reject_server_sbom "$stable_ref" stable source-duplicate
reject_server_sbom "$beta_ref" beta source-no-web
reject_server_sbom "$stable_ref" stable archive-machine
reject_server_sbom "$stable_ref" stable archive-directory
reject_server_sbom "$stable_ref" stable archive-duplicate
reject_server_sbom "$beta_ref" beta bad-json
reject_server_sbom "$beta_ref" beta empty-list
reject_server_sbom "$beta_ref" beta missing-deps
reject_server_sbom "$beta_ref" beta bad-version

stable_notes_command="${tmp}/stable-notes-command.sh"
awk '/^```$/ { in_code = !in_code; next } in_code { print }' "${stable_log}.notes" >"$stable_notes_command"
(
  cd "$stable_dir"
  PATH="${fake_bin}:${PATH}" \
    FAKE_COSIGN_LOG="${stable_log}.notes.cosign" \
    bash "$stable_notes_command"
) || fail "the Sigstore command in stable release notes must execute as written"

# Legacy versioned releases may have a signed, metadata-only product SBOM.
# Preserve it on a verified rerun rather than rebuilding or re-signing it.
printf '{"bomFormat":"CycloneDX","specVersion":"1.6"}\n' >"$stable_dir/cheesewaf-artifacts.cdx.json"
bash scripts/ci/rewrite-release-checksums.sh "$stable_dir"
stable_rerun_log="${tmp}/stable-rerun-gh.log"
run_publish "$stable_dir" success "$stable_rerun_log" "$stable_dir" 0
[[ ! -e "${stable_rerun_log}.syft" ]] ||
  fail "a verified stable rerun must not rescan a historical product SBOM"
if grep -Eq "release (create|upload|edit) ${stable_ref}" "$stable_rerun_log"; then
  fail "a verified stable rerun must not mutate an existing immutable release"
fi
if grep -Fq 'sign-blob ' "${stable_rerun_log}.cosign"; then
  fail "a verified stable rerun must not regenerate nondeterministic SBOM signatures"
fi
grep -Fq 'verify-blob ' "${stable_rerun_log}.cosign" ||
  fail "a verified stable rerun must verify the existing Sigstore bundles"

stable_missing_tag_log="${tmp}/stable-missing-tag-gh.log"
if PATH="${fake_bin}:${PATH}" \
  FAKE_RELEASE_DIR="$stable_dir" \
  FAKE_REMOTE_DIR="$stable_dir" \
  FAKE_SYFT_ARTIFACT_MODE=success \
  FAKE_GH_STABLE_NEW=1 \
  FAKE_REMOTE_TAG_MISSING=1 \
  FAKE_GH_LOG="$stable_missing_tag_log" \
  FAKE_COSIGN_LOG="${stable_missing_tag_log}.cosign" \
  bash scripts/ci/publish-release.sh "$stable_dir"; then
  fail "stable publish must reject a missing remote tag"
fi
if grep -Eq 'release (create|upload) v0\.3\.9' "$stable_missing_tag_log"; then
  fail "stable publish must reject a missing tag before mutating release assets"
fi

stable_moved_tag_log="${tmp}/stable-moved-tag-gh.log"
if PATH="${fake_bin}:${PATH}" \
  FAKE_RELEASE_DIR="$stable_dir" \
  FAKE_REMOTE_DIR="$stable_dir" \
  FAKE_SYFT_ARTIFACT_MODE=success \
  FAKE_GH_STABLE_NEW=1 \
  FAKE_REMOTE_REF_TYPE=commit \
  FAKE_REMOTE_REF_SHA=ffffffffffffffffffffffffffffffffffffffff \
  FAKE_GH_LOG="$stable_moved_tag_log" \
  FAKE_COSIGN_LOG="${stable_moved_tag_log}.cosign" \
  bash scripts/ci/publish-release.sh "$stable_dir"; then
  fail "stable publish must reject a remote tag moved away from the manifest commit"
fi
if grep -Eq 'release (create|upload) v0\.3\.9' "$stable_moved_tag_log"; then
  fail "stable publish must reject a moved tag before mutating release assets"
fi

partial_dir="${tmp}/partial"
partial_log="${tmp}/partial-gh.log"
make_release "$partial_dir"
printf 'disk image\n' >"${partial_dir}/cheesewaf-arm64-darwin-test.dmg"
printf 'installer\n' >"${partial_dir}/cheesewaf-amd64-windows-test-setup.exe"
run_publish "$partial_dir" success "$partial_log" "$partial_dir" 1
grep -Fq '| `cheesewaf-arm64-darwin-test.dmg` | macOS Apple Silicon disk image |' "${partial_log}.notes" ||
  fail "partial notes must list the disk image that actually exists"
grep -Fq '| `cheesewaf-amd64-windows-test-setup.exe` | Windows x86_64 GUI installer |' "${partial_log}.notes" ||
  fail "partial notes must list the installer that actually exists"
if grep -Fq 'cheesewaf-arm64-darwin-test.tar.gz' "${partial_log}.notes"; then
  fail "partial notes must not invent a macOS archive"
fi
if grep -Fq '| `cheesewaf-amd64-windows-test.exe` |' "${partial_log}.notes"; then
  fail "partial notes must not confuse an installer with the single-file CLI"
fi

stable_desktop_dir="${tmp}/stable-desktop"
stable_desktop_log="${tmp}/stable-desktop-gh.log"
cp -R "$stable_dir" "$stable_desktop_dir"
printf 'desktop\n' >"${stable_desktop_dir}/cheesewaf-amd64-windows-${product_version}.exe"
if run_server_publish "$stable_desktop_dir" "$stable_desktop_log" "$stable_ref"; then
  fail "stable server publish must reject desktop artifacts"
fi

stable_unknown_dir="${tmp}/stable-unknown"
stable_unknown_log="${tmp}/stable-unknown-gh.log"
cp -R "$stable_dir" "$stable_unknown_dir"
printf 'unknown\n' >"${stable_unknown_dir}/cheesewaf-amd64-linux-${product_version}.deb"
if run_server_publish "$stable_unknown_dir" "$stable_unknown_log" "$stable_ref"; then
  fail "stable server publish must reject unclassified top-level assets"
fi

stable_version_dir="${tmp}/stable-version"
stable_version_log="${tmp}/stable-version-gh.log"
cp -R "$stable_dir" "$stable_version_dir"
sed -i.bak "s/release_tag: ${stable_ref}/release_tag: v9.9.9/" "${stable_version_dir}/release-manifest.txt"
rm "${stable_version_dir}/release-manifest.txt.bak"
if PATH="${fake_bin}:${PATH}" \
  FAKE_RELEASE_DIR="$stable_version_dir" \
  FAKE_REMOTE_DIR="$stable_version_dir" \
  FAKE_SYFT_ARTIFACT_MODE=success \
  FAKE_GH_STABLE_NEW=1 \
  FAKE_PRODUCT_VERSION="$product_version" \
  FAKE_REMOTE_TAG_NAME="$stable_ref" \
  FAKE_REMOTE_REF_SHA="$stable_commit" \
  FAKE_GH_LOG="$stable_version_log" \
  FAKE_COSIGN_LOG="${stable_version_log}.cosign" \
  bash scripts/ci/publish-release.sh "$stable_version_dir"; then
  fail "stable publish must reject a tag that differs from product-version"
fi

stable_remote_extra_log="${tmp}/stable-remote-extra-gh.log"
if PATH="${fake_bin}:${PATH}" \
  FAKE_RELEASE_DIR="$stable_dir" \
  FAKE_REMOTE_DIR="$stable_dir" \
  FAKE_SYFT_ARTIFACT_MODE=success \
  FAKE_GH_STABLE_NEW=0 \
  FAKE_PRODUCT_VERSION="$product_version" \
  FAKE_REMOTE_TAG_NAME="$stable_ref" \
  FAKE_REMOTE_REF_SHA="$stable_commit" \
  FAKE_REMOTE_ASSETS=$'SHA256SUMS\ncheesewaf-amd64-linux-0.3.9.tar.gz\nlegacy-installer.msi' \
  FAKE_GH_LOG="$stable_remote_extra_log" \
  FAKE_COSIGN_LOG="${stable_remote_extra_log}.cosign" \
  bash scripts/ci/publish-release.sh "$stable_dir"; then
  fail "stable publish rerun must reject extra remote assets"
fi

stable_remote_target_log="${tmp}/stable-remote-target-gh.log"
if PATH="${fake_bin}:${PATH}" \
  FAKE_RELEASE_DIR="$stable_dir" \
  FAKE_REMOTE_DIR="$stable_dir" \
  FAKE_SYFT_ARTIFACT_MODE=success \
  FAKE_GH_STABLE_NEW=0 \
  FAKE_PRODUCT_VERSION="$product_version" \
  FAKE_REMOTE_TAG_NAME="$stable_ref" \
  FAKE_REMOTE_REF_SHA="$stable_commit" \
  FAKE_REMOTE_TARGET=deadbeef \
  FAKE_GH_LOG="$stable_remote_target_log" \
  FAKE_COSIGN_LOG="${stable_remote_target_log}.cosign" \
  bash scripts/ci/publish-release.sh "$stable_dir"; then
  fail "stable publish rerun must reject the wrong target commit"
fi

if grep -Fq -- '--clobber' "${tmp}"/fallback-*-gh.log "$success_log" "$stable_rerun_log"; then
  fail "publish regression test observed a mutable asset upload"
fi

echo "publish prerelease tests passed."
