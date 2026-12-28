#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version_prefix="${CHEESEWAF_VERSION_PREFIX:-$(cat "${script_dir}/product-version")}"
product_version="$(tr -d '[:space:]' <"${script_dir}/product-version")"
ref_name="${CHEESEWAF_REF_NAME:-${GITHUB_REF_NAME:-}}"
if [[ -z "$ref_name" ]]; then
  ref_name="$(git branch --show-current 2>/dev/null || true)"
fi
if [[ -z "$ref_name" ]]; then
  ref_name="detached"
fi

commit="${CHEESEWAF_COMMIT:-${GITHUB_SHA:-}}"
if [[ -z "$commit" ]]; then
  commit="$(git rev-parse HEAD)"
fi
short_commit="${commit:0:12}"
run_number="${CHEESEWAF_RUN_NUMBER:-${GITHUB_RUN_NUMBER:-0}}"
build_time="${CHEESEWAF_BUILD_TIME:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"

case "$ref_name" in
  v[0-9]*.[0-9]*.[0-9]*-beta)
    if [[ "$ref_name" != "v${product_version}-beta" ]]; then
      echo "::error::beta release tag ${ref_name} does not match product version v${product_version}-beta" >&2
      exit 1
    fi
    channel="beta"
    file_suffix="beta"
    version="${product_version}-beta"
    release_tag="$ref_name"
    release_kind="beta"
    ;;
  v[0-9]*.[0-9]*.[0-9]*)
    if [[ ! "$ref_name" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "::error::stable release tag must use vMAJOR.MINOR.PATCH: ${ref_name}" >&2
      exit 1
    fi
    if [[ "$ref_name" != "v${product_version}" ]]; then
      echo "::error::stable release tag ${ref_name} does not match product version v${product_version}" >&2
      exit 1
    fi
    channel="stable"
    file_suffix="stable"
    version="${ref_name#v}"
    release_tag="$ref_name"
    release_kind="stable"
    ;;
  master|main)
    channel="stable"
    file_suffix="beta"
    version="${version_prefix}-beta.${run_number}+${short_commit}"
    ;;
  canary)
    channel="PreTest"
    file_suffix="PreTest"
    version="${version_prefix}-PreTest.${run_number}+${short_commit}"
    ;;
  dev)
    channel="dev"
    file_suffix="dev"
    version="${version_prefix}-dev.${run_number}+${short_commit}"
    ;;
  *)
    channel="$(printf "%s" "$ref_name" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g')"
    if [[ -z "$channel" ]]; then
      channel="custom"
    fi
    file_suffix="$channel"
    version="${version_prefix}-${channel}.${run_number}+${short_commit}"
    ;;
esac

artifact_version="${version//+/-}"
if [[ -z "${release_tag:-}" ]]; then
  release_tag="Alpha-${artifact_version}"
  release_kind="prerelease"
fi
module="$(go list -m)"
ldflags="-s -w -X ${module}/internal/version.Version=${version} -X ${module}/internal/version.Commit=${commit} -X ${module}/internal/version.BuildTime=${build_time} -X ${module}/internal/version.Channel=${channel}"
repo_root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
release_dir="${CHEESEWAF_RELEASE_DIR:-release}"
work_dir="${CHEESEWAF_RELEASE_WORK_DIR:-tmp/release-packages}"
if [[ "$release_dir" != /* ]]; then
  release_dir="${repo_root}/${release_dir}"
fi
if [[ "$work_dir" != /* ]]; then
  work_dir="${repo_root}/${work_dir}"
fi

assert_managed_output_dir() {
  local path="$1"
  local label="$2"
  local relative
  local remaining
  local component
  local current
  case "$path" in
    "${repo_root}/"*) ;;
    *)
      echo "::error::${label} must be a child of the repository: ${path}" >&2
      exit 1
      ;;
  esac
  relative="${path#"$repo_root"/}"
  case "/${relative}/" in
    */../* | */./*)
      echo "::error::${label} must not contain dot path segments: ${path}" >&2
      exit 1
      ;;
  esac
  [[ -n "$relative" && "$relative" != *$'\n'* ]] || {
    echo "::error::${label} has an invalid relative path: ${path}" >&2
    exit 1
  }

  remaining="$relative"
  current="$repo_root"
  while [[ -n "$remaining" ]]; do
    component="${remaining%%/*}"
    if [[ "$remaining" == */* ]]; then
      remaining="${remaining#*/}"
    else
      remaining=""
    fi
    [[ -n "$component" && "$component" != "." && "$component" != ".." ]] || {
      echo "::error::${label} contains an invalid path component: ${path}" >&2
      exit 1
    }
    current="${current}/${component}"
    if [[ -L "$current" ]]; then
      echo "::error::${label} must not traverse a symbolic link: ${current}" >&2
      exit 1
    fi
  done
}

assert_managed_output_dir "$release_dir" CHEESEWAF_RELEASE_DIR
assert_managed_output_dir "$work_dir" CHEESEWAF_RELEASE_WORK_DIR
[[ "$release_dir" != "$work_dir" ]] || {
  echo "::error::release and work directories must be different" >&2
  exit 1
}
case "${release_dir}/" in
  "${work_dir}/"*)
    echo "::error::release directory must not be nested inside the work directory" >&2
    exit 1
    ;;
esac
case "${work_dir}/" in
  "${release_dir}/"*)
    echo "::error::work directory must not be nested inside the release directory" >&2
    exit 1
    ;;
esac
if [[ "${CHEESEWAF_VALIDATE_OUTPUT_DIRS_ONLY:-0}" == "1" ]]; then
  echo "Release output directories are safe and disjoint."
  exit 0
fi

echo "Packaging CheeseWAF ${version} (${channel}) from ${commit}"

rm -rf "$release_dir" "$work_dir"
mkdir -p "$release_dir" "$work_dir"

# shellcheck disable=SC1091
source "${script_dir}/release-targets.sh"
targets=()
while IFS= read -r target; do
  [[ -n "$target" ]] || continue
  targets+=("$target")
done < <(release_targets)

metadata_dir="${work_dir}/release-metadata"
bash scripts/ci/generate-release-metadata.sh \
  "$metadata_dir" "$version" "$channel" "$ref_name" "$commit" "$build_time" "$release_tag"

bash scripts/ci/build-web.sh

for target in "${targets[@]}"; do
  goos="${target%/*}"
  goarch="${target#*/}"
  ext=""
  if [[ "$goos" == "windows" ]]; then
    ext=".exe"
  fi

  package_name="cheesewaf-${goarch}-${goos}-${artifact_version}"
  package_root="${work_dir}/${package_name}"
  mkdir -p "$package_root"

  echo "building ${target} -> ${package_name}"
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "${package_root}/cheesewaf${ext}" ./cmd/cheesewaf/
  if [[ "$goos" != "windows" ]]; then
    chmod +x "${package_root}/cheesewaf${ext}"
    cp scripts/ci/waf-cli "${package_root}/waf-cli"
    chmod +x "${package_root}/waf-cli"
    if [[ "$goos" == "darwin" ]]; then
      echo "building ${target} gui"
      GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" \
        -o "${package_root}/cheesewaf-gui" ./cmd/cheesewaf-gui/
      chmod +x "${package_root}/cheesewaf-gui"
    fi
  else
    cp scripts/ci/waf-cli.cmd "${package_root}/waf-cli.cmd"
    cp "${package_root}/cheesewaf.exe" "${package_root}/waf-cli.exe"
    echo "building ${target} gui"
    GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" \
      -o "${package_root}/cheesewaf-gui.exe" ./cmd/cheesewaf-gui/
  fi

  if [[ "$goos" == "linux" ]]; then
    mkdir -p "${package_root}/systemd"
    # Distribute the opt-in correlator without installing it as a service or
    # granting it any authority in the running gateway.
    mkdir -p "${package_root}/experimental"
    GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" \
      -o "${package_root}/experimental/cheesewaf-edr-sidecar" ./cmd/cheesewaf-edr-sidecar/
    chmod +x "${package_root}/experimental/cheesewaf-edr-sidecar"
    cp "${repo_root}/deploy/systemd/cheesewaf.service" "${package_root}/systemd/cheesewaf.service"
    cp "${repo_root}/scripts/ci/install-linux.sh" "${package_root}/install-linux.sh"
    chmod +x "${package_root}/install-linux.sh"
  fi

  mkdir -p "${package_root}/web"
  cp -R web/dist "${package_root}/web/dist"
  cp -R configs "${package_root}/configs"
  for doc in README.md README_CN.md LICENSE; do
    if [[ -f "$doc" ]]; then
      cp "$doc" "$package_root/"
    fi
  done
  cp "${metadata_dir}/VERSION" "${metadata_dir}/release.json" "$package_root/"

  if [[ "$goos" == "windows" ]]; then
    bash "${repo_root}/scripts/ci/sign-windows.sh" \
      "${package_root}/cheesewaf.exe" \
      "${package_root}/cheesewaf-gui.exe" \
      "${package_root}/waf-cli.exe"
    cp "${package_root}/cheesewaf.exe" "${release_dir}/${package_name}.exe"
    (
      cd "$work_dir"
      zip -qr "${release_dir}/${package_name}.zip" "$package_name"
    )
    if command -v makensis >/dev/null 2>&1; then
      nsis_out="${release_dir}/${package_name}-setup.exe"
      makensis -V2 \
        -DVERSION="${artifact_version}" \
        -DSOURCE_DIR="${package_root}" \
        -DOUTFILE="${nsis_out}" \
        "${repo_root}/deploy/windows/nsis/cheesewaf.nsi"
      bash "${repo_root}/scripts/ci/sign-windows.sh" "$nsis_out"
    else
      echo "makensis not installed; skipped NSIS installer for ${target}"
    fi
  else
    tar -C "$work_dir" -czf "${release_dir}/${package_name}.tar.gz" "$package_name"
  fi
done

# Publish the small bootstrap separately so operators can use the documented
# curl|sudo bash flow without downloading an architecture-specific archive.
cp "${repo_root}/scripts/install-linux.sh" "${release_dir}/install-linux.sh"
chmod 0755 "${release_dir}/install-linux.sh"

pushd "$release_dir" >/dev/null
hashed=()
while IFS= read -r artifact; do
  [[ -n "$artifact" ]] || continue
  hashed+=("$artifact")
done < <(find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name release-manifest.txt | sed 's#^\./##' | sort)
[[ "${#hashed[@]}" -gt 0 ]] || {
  echo "::error::no release artifacts were produced" >&2
  exit 1
}
cat >release-manifest.txt <<EOF
CheeseWAF release artifacts
version: ${version}
release_tag: ${release_tag}
release_kind: ${release_kind}
channel: ${channel}
file_suffix: ${file_suffix}
branch: ${ref_name}
commit: ${commit}
build_time: ${build_time}

Artifacts:
$(printf '%s\n' "${hashed[@]}" | sed 's/^/- /')
EOF
popd >/dev/null

bash "${script_dir}/rewrite-release-checksums.sh" "$release_dir"

echo "Artifacts written to ${release_dir}/"
echo "Release tag: ${release_tag} (${release_kind})"
