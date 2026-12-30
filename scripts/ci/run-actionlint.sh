#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${script_dir}/tool-versions.env"

version="${ACTIONLINT_VERSION#v}"
case "$(uname -s):$(uname -m)" in
  Linux:x86_64 | Linux:amd64)
    archive="actionlint_${version}_linux_amd64.tar.gz"
    checksum="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
    checksum_tool="sha256sum"
    ;;
  Linux:aarch64 | Linux:arm64)
    archive="actionlint_${version}_linux_arm64.tar.gz"
    checksum="325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6"
    checksum_tool="sha256sum"
    ;;
  Darwin:arm64)
    archive="actionlint_${version}_darwin_arm64.tar.gz"
    checksum="aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f"
    checksum_tool="shasum"
    ;;
  Darwin:x86_64)
    archive="actionlint_${version}_darwin_amd64.tar.gz"
    checksum="5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644"
    checksum_tool="shasum"
    ;;
  *)
    echo "::error::unsupported actionlint runner platform: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

command -v curl >/dev/null 2>&1 || {
  echo "::error::curl is required to download actionlint" >&2
  exit 1
}
command -v tar >/dev/null 2>&1 || {
  echo "::error::tar is required to unpack actionlint" >&2
  exit 1
}
command -v "$checksum_tool" >/dev/null 2>&1 || {
  echo "::error::${checksum_tool} is required to verify actionlint" >&2
  exit 1
}

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
archive_path="${tmp_dir}/${archive}"
curl -fsSL -o "$archive_path" \
  "https://github.com/rhysd/actionlint/releases/download/v${version}/${archive}"
printf '%s  %s\n' "$checksum" "$archive_path" | "$checksum_tool" -c -
tar -xzf "$archive_path" -C "$tmp_dir" actionlint
exec "${tmp_dir}/actionlint" "$@"
