#!/usr/bin/env bash
set -euo pipefail

root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$root"

fail() {
  echo "::error::$*" >&2
  exit 1
}

expect_match() {
  local name="$1"
  local want="$2"
  local got
  got="$(bash scripts/ci/verify-release.sh --print-host-match "$name")"
  [[ "$got" == "$want" ]] || fail "host match ${name}: got ${got}, want ${want}"
}

host_uname="$(uname -s)"
host_arch="$(uname -m)"
case "$host_uname" in
  Darwin)
    expect_match 'cheesewaf-arm64-darwin-0.1.0-PreTest.tar.gz' "$([[ "$host_arch" == arm64 || "$host_arch" == aarch64 ]] && echo yes || echo no)"
    expect_match 'cheesewaf-amd64-darwin-0.1.0-PreTest.tar.gz' "$([[ "$host_arch" == x86_64 || "$host_arch" == amd64 ]] && echo yes || echo no)"
    expect_match 'cheesewaf-amd64-linux-0.1.0-PreTest.tar.gz' no
    ;;
  Linux)
    expect_match 'cheesewaf-amd64-linux-0.1.0-PreTest.tar.gz' "$([[ "$host_arch" == x86_64 || "$host_arch" == amd64 ]] && echo yes || echo no)"
    expect_match 'cheesewaf-arm64-linux-0.1.0-PreTest.tar.gz' "$([[ "$host_arch" == arm64 || "$host_arch" == aarch64 ]] && echo yes || echo no)"
    expect_match 'cheesewaf-arm64-darwin-0.1.0-PreTest.tar.gz' no
    ;;
esac
expect_match 'cheesewaf-sparc-darwin-0.1.0-PreTest.tar.gz' no

# macOS ships BSD awk, which ignores GNU awk's IGNORECASE variable. The
# release smoke parser must therefore handle HTTP/2's lowercase header names
# through POSIX tolower() instead of relying on IGNORECASE.
content_type="$(printf 'content-type: text/javascript; charset=utf-8\r\n' | awk 'tolower($0) ~ /^content-type:/ {
  sub(/^[^:]+:[[:space:]]*/, "")
  sub(/\r$/, "")
  print
  exit
}')"
[[ "$content_type" == "text/javascript; charset=utf-8" ]] ||
  fail "case-insensitive Content-Type parsing returned ${content_type@Q}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

make_package() {
  local dest="$1"
  local branch="$2"
  local channel="$3"
  local with_gui="$4"
  local version="${5:-0.1.0-PreTest}"
  local commit="${6:-abc123}"
  mkdir -p "${dest}/web/dist" "${dest}/configs"
  printf '<html></html>\n' >"${dest}/web/dist/index.html"
  printf 'listen: 127.0.0.1:8080\n' >"${dest}/configs/cheesewaf.yaml"
  printf 'version=%s\nchannel=%s\nbranch=%s\ncommit=%s\nbuild_time=2026-08-20T00:00:00Z\n' \
    "$version" "$channel" "$branch" "$commit" >"${dest}/VERSION"
  printf '{\n  "name": "CheeseWAF",\n  "version": "%s",\n  "channel": "%s",\n  "branch": "%s",\n  "commit": "%s"\n}\n' \
    "$version" "$channel" "$branch" "$commit" >"${dest}/release.json"
  : >"${dest}/cheesewaf"
  chmod +x "${dest}/cheesewaf"
  : >"${dest}/waf-cli"
  chmod +x "${dest}/waf-cli"
  if [[ "$with_gui" == "yes" ]]; then
    : >"${dest}/cheesewaf-gui"
    chmod +x "${dest}/cheesewaf-gui"
  fi
}

rewrite_sums() {
  local work="$1"
  (
    cd "$work"
    local files=()
    while IFS= read -r file; do
      [[ -n "$file" ]] || continue
      files+=("$file")
    done < <(
      find . -maxdepth 1 -type f \
        \( -name '*.tar.gz' -o -name '*.zip' -o -name '*.exe' -o -name '*.dmg' \) \
        -print | sed 's#^\./##' | sort
    )
    [[ "${#files[@]}" -gt 0 ]] || fail "no fixture files to checksum in ${work}"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${files[@]}" >SHA256SUMS
    else
      shasum -a 256 "${files[@]}" >SHA256SUMS
    fi
  )
}

pack_and_sum() {
  local work="$1"
  local name="$2"
  tar -C "$work" -czf "${work}/${name}" pkg
  rewrite_sums "$work"
}

run_static() {
  VERIFY_RELEASE_STATIC_ONLY=1 bash scripts/ci/verify-release.sh "$1"
}

goreleaser_dir="${tmp}/goreleaser"
mkdir -p "${goreleaser_dir}/pkg"
make_package "${goreleaser_dir}/pkg" goreleaser release no
pack_and_sum "$goreleaser_dir" 'cheesewaf-sparc-darwin-0.0.1-PreTest.tar.gz'
run_static "$goreleaser_dir" || fail "GoReleaser darwin snapshot without GUI must pass"

channel_missing="${tmp}/channel-missing"
mkdir -p "${channel_missing}/pkg"
make_package "${channel_missing}/pkg" canary PreTest no
pack_and_sum "$channel_missing" 'cheesewaf-sparc-darwin-0.1.0-PreTest.tar.gz'
if run_static "$channel_missing"; then
  fail "channel darwin package without GUI must fail"
fi

channel_ok="${tmp}/channel-ok"
mkdir -p "${channel_ok}/pkg"
make_package "${channel_ok}/pkg" canary PreTest yes
pack_and_sum "$channel_ok" 'cheesewaf-sparc-darwin-0.1.0-PreTest.tar.gz'
run_static "$channel_ok" || fail "channel darwin package with GUI must pass"

expect_authenticode_failure() {
  local name="$1"
  local exit_code="$2"
  local output="$3"
  local fixture="${tmp}/${name}"
  local tools="${fixture}/tools"

  mkdir -p "${fixture}/pkg" "$tools"
  make_package "${fixture}/pkg" goreleaser release no
  pack_and_sum "$fixture" 'cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz'
  : >"${fixture}/cheesewaf.exe"
  rewrite_sums "$fixture"
  cat >"${tools}/osslsigncode" <<EOF
#!/usr/bin/env bash
printf '%s\n' '${output}'
exit ${exit_code}
EOF
  chmod +x "${tools}/osslsigncode"

  if PATH="${tools}:${PATH}" CHEESEWAF_REQUIRE_SIGNING=1 run_static "$fixture"; then
    fail "${name}: invalid Authenticode result must fail"
  fi
}

# Regression guards: neither a reassuring substring on a failed command nor
# the word "invalid" containing "valid" may pass the signing gate.
expect_authenticode_failure signing-exit-code 1 'Signature verification: ok'
expect_authenticode_failure signing-invalid-text 0 'Signature invalid'

signing_ok="${tmp}/signing-ok"
mkdir -p "${signing_ok}/pkg" "${signing_ok}/tools"
make_package "${signing_ok}/pkg" goreleaser release no
pack_and_sum "$signing_ok" 'cheesewaf-sparc-other-0.1.0-PreTest.tar.gz'
: >"${signing_ok}/cheesewaf.exe"
rewrite_sums "$signing_ok"
cat >"${signing_ok}/tools/osslsigncode" <<'EOF'
#!/usr/bin/env bash
echo Succeeded
EOF
chmod +x "${signing_ok}/tools/osslsigncode"
PATH="${signing_ok}/tools:${PATH}" CHEESEWAF_REQUIRE_SIGNING=1 run_static "$signing_ok" ||
  fail "anchored successful Authenticode result must pass"

mac_signing="${tmp}/mac-signing"
mkdir -p "${mac_signing}/pkg" "${mac_signing}/tools"
make_package "${mac_signing}/pkg" goreleaser release no
pack_and_sum "$mac_signing" 'cheesewaf-sparc-other-0.1.0-PreTest.tar.gz'
: >"${mac_signing}/cheesewaf.dmg"
rewrite_sums "$mac_signing"
cat >"${mac_signing}/tools/hdiutil" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

action="${1:-}"
shift || true
case "$action" in
  attach)
    mountpoint=""
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "-mountpoint" ]]; then
        shift
        mountpoint="${1:-}"
      fi
      shift || true
    done
    [[ -n "$mountpoint" ]] || exit 2
    mkdir -p "${mountpoint}/CheeseWAF.app"
    printf '/dev/disk-test Apple_HFS %s\n' "$mountpoint"
    ;;
  detach) ;;
  *) exit 2 ;;
esac
EOF
cat >"${mac_signing}/tools/codesign" <<'EOF'
#!/usr/bin/env bash
exit "${FAKE_CODESIGN_EXIT:-0}"
EOF
cat >"${mac_signing}/tools/spctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SPCTL_OUTPUT:-/tmp/CheeseWAF.app: accepted}"
exit "${FAKE_SPCTL_EXIT:-0}"
EOF
chmod +x "${mac_signing}/tools/hdiutil" "${mac_signing}/tools/codesign" "${mac_signing}/tools/spctl"

run_macos_signing_static() {
  PATH="${mac_signing}/tools:${PATH}" \
    CHEESEWAF_REQUIRE_SIGNING=1 \
    CHEESEWAF_SIGNING_SCOPE=macos \
    run_static "$mac_signing"
}

if FAKE_CODESIGN_EXIT=1 run_macos_signing_static; then
  fail "non-zero codesign verification must fail"
fi
if FAKE_SPCTL_EXIT=1 \
  FAKE_SPCTL_OUTPUT=$'/tmp/CheeseWAF.app: accepted\nsource=Notarized Developer ID' \
  run_macos_signing_static; then
  fail "non-zero spctl assessment must fail"
fi
if FAKE_SPCTL_OUTPUT=$'/tmp/CheeseWAF.app: not accepted\nsource=Notarized Developer ID' \
  run_macos_signing_static; then
  fail "spctl not-accepted text must not satisfy the anchored success check"
fi
FAKE_SPCTL_OUTPUT=$'/tmp/CheeseWAF.app: accepted\nsource=Notarized Developer ID' \
  run_macos_signing_static || fail "anchored successful macOS assessment must pass"

server_commit='0123456789abcdef0123456789abcdef01234567'
server_ok="${tmp}/server-ok"
mkdir -p "${server_ok}/pkg/systemd"
make_package "${server_ok}/pkg" stable stable no 0.1.0 "$server_commit"
printf '[Service]\nExecStart=/usr/local/bin/cheesewaf serve\n' >"${server_ok}/pkg/systemd/cheesewaf.service"
mkdir -p "${server_ok}/pkg/experimental"
printf 'fixture\n' >"${server_ok}/pkg/experimental/cheesewaf-edr-sidecar"
chmod +x "${server_ok}/pkg/experimental/cheesewaf-edr-sidecar"
printf 'CheeseWAF release artifacts\nversion: 0.1.0\nrelease_tag: v0.1.0\nrelease_kind: stable\ncommit: %s\n' \
  "$server_commit" >"${server_ok}/release-manifest.txt"
tar -C "$server_ok" -czf "${server_ok}/cheesewaf-amd64-linux-0.1.0.tar.gz" pkg
tar -C "$server_ok" -czf "${server_ok}/cheesewaf-arm64-linux-0.1.0.tar.gz" pkg
tar -C "$server_ok" -czf "${server_ok}/cheesewaf-loong64-linux-0.1.0.tar.gz" pkg
rewrite_sums "$server_ok"
if ! CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_ok"; then
  fail "server signing scope must allow a release without platform signing tools"
fi

missing_edr="${tmp}/missing-edr"
cp -R "$server_ok" "$missing_edr"
rm "${missing_edr}/pkg/experimental/cheesewaf-edr-sidecar"
tar -C "$missing_edr" -czf "${missing_edr}/cheesewaf-arm64-linux-0.1.0.tar.gz" pkg
rewrite_sums "$missing_edr"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$missing_edr"; then
  fail "server releases must carry the experimental EDR sidecar on every architecture"
fi

server_beta="${tmp}/server-beta"
mkdir -p "${server_beta}/pkg/systemd"
make_package "${server_beta}/pkg" master beta no 0.1.0-beta "$server_commit"
printf '[Service]\nExecStart=/usr/local/bin/cheesewaf serve\n' >"${server_beta}/pkg/systemd/cheesewaf.service"
mkdir -p "${server_beta}/pkg/experimental"
printf 'fixture\n' >"${server_beta}/pkg/experimental/cheesewaf-edr-sidecar"
chmod +x "${server_beta}/pkg/experimental/cheesewaf-edr-sidecar"
printf 'CheeseWAF release artifacts\nversion: 0.1.0-beta\nrelease_tag: v0.1.0-beta\nrelease_kind: beta\ncommit: %s\n' \
  "$server_commit" >"${server_beta}/release-manifest.txt"
tar -C "$server_beta" -czf "${server_beta}/cheesewaf-amd64-linux-0.1.0-beta.tar.gz" pkg
tar -C "$server_beta" -czf "${server_beta}/cheesewaf-arm64-linux-0.1.0-beta.tar.gz" pkg
tar -C "$server_beta" -czf "${server_beta}/cheesewaf-loong64-linux-0.1.0-beta.tar.gz" pkg
rewrite_sums "$server_beta"
if ! CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_beta"; then
  fail "server signing scope must allow a beta release with versioned Linux archives"
fi

server_bad_version="${tmp}/server-bad-version"
cp -R "$server_ok" "$server_bad_version"
sed -i.bak 's/^version=0.1.0$/version=9.9.9/' "${server_bad_version}/pkg/VERSION"
rm "${server_bad_version}/pkg/VERSION.bak"
tar -C "$server_bad_version" -czf "${server_bad_version}/cheesewaf-amd64-linux-0.1.0.tar.gz" pkg
rewrite_sums "$server_bad_version"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_bad_version"; then
  fail "server signing scope must reject an archive whose VERSION version differs from the manifest"
fi

server_bad_commit="${tmp}/server-bad-commit"
cp -R "$server_ok" "$server_bad_commit"
sed -i.bak "s/${server_commit}/ffffffffffffffffffffffffffffffffffffffff/" "${server_bad_commit}/pkg/release.json"
rm "${server_bad_commit}/pkg/release.json.bak"
tar -C "$server_bad_commit" -czf "${server_bad_commit}/cheesewaf-arm64-linux-0.1.0.tar.gz" pkg
rewrite_sums "$server_bad_commit"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_bad_commit"; then
  fail "server signing scope must reject an archive whose release.json commit differs from the manifest"
fi

server_incomplete="${tmp}/server-incomplete"
cp -R "$server_ok" "$server_incomplete"
rm "${server_incomplete}/cheesewaf-arm64-linux-0.1.0.tar.gz" \
  "${server_incomplete}/cheesewaf-loong64-linux-0.1.0.tar.gz"
rewrite_sums "$server_incomplete"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_incomplete"; then
  fail "server signing scope must require all three Linux architectures"
fi

server_unknown="${tmp}/server-unknown"
cp -R "$server_ok" "$server_unknown"
printf 'unexpected package\n' >"${server_unknown}/cheesewaf-amd64-linux-0.1.0.deb"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_unknown"; then
  fail "server signing scope must reject unclassified top-level assets"
fi

server_with_desktop="${tmp}/server-with-desktop"
cp -R "$server_ok" "$server_with_desktop"
: >"${server_with_desktop}/cheesewaf-amd64-windows-0.1.0.exe"
rewrite_sums "$server_with_desktop"
if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=server run_static "$server_with_desktop"; then
  fail "server signing scope must reject desktop artifacts"
fi

if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=windows run_static "$channel_ok"; then
  fail "strict Windows signing scope must reject a release without top-level PE artifacts"
fi

if CHEESEWAF_REQUIRE_SIGNING=1 CHEESEWAF_SIGNING_SCOPE=invalid run_static "$channel_ok"; then
  fail "invalid signing scope must fail"
fi

tampered="${tmp}/tampered"
mkdir -p "${tampered}/pkg"
make_package "${tampered}/pkg" goreleaser release no
pack_and_sum "$tampered" 'cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz'
printf 'tamper\n' >>"${tampered}/cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz"
if run_static "$tampered"; then
  fail "tampered release archive must fail checksum verification"
fi

unlisted="${tmp}/unlisted"
mkdir -p "${unlisted}/pkg"
make_package "${unlisted}/pkg" goreleaser release no
pack_and_sum "$unlisted" 'cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz'
cp "${unlisted}/cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz" \
  "${unlisted}/cheesewaf-sparc-linux-0.1.1-PreTest.tar.gz"
if run_static "$unlisted"; then
  fail "release archive omitted from the checksum manifest must fail"
fi

missing_config="${tmp}/missing-config"
mkdir -p "${missing_config}/pkg"
make_package "${missing_config}/pkg" goreleaser release no
rm "${missing_config}/pkg/configs/cheesewaf.yaml"
pack_and_sum "$missing_config" 'cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz'
if run_static "$missing_config"; then
  fail "release archive missing configs/cheesewaf.yaml must fail"
fi

if command -v python3 >/dev/null 2>&1; then
  unsafe="${tmp}/unsafe-path"
  mkdir -p "$unsafe"
  python3 - "$unsafe/cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz" <<'PY'
import io
import sys
import tarfile

with tarfile.open(sys.argv[1], "w:gz") as archive:
    info = tarfile.TarInfo("../escaped")
    payload = b"escape\n"
    info.size = len(payload)
    archive.addfile(info, io.BytesIO(payload))
PY
  (
    cd "$unsafe"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz >SHA256SUMS
    else
      shasum -a 256 cheesewaf-sparc-linux-0.1.0-PreTest.tar.gz >SHA256SUMS
    fi
  )
  unsafe_output="${unsafe}/verify.out"
  if run_static "$unsafe" >"$unsafe_output" 2>&1; then
    fail "archive path traversal must fail"
  fi
  grep -Fq 'unsafe archive path' "$unsafe_output" ||
    fail "archive path traversal must be rejected before extraction"
fi

echo "verify-release tests passed."
