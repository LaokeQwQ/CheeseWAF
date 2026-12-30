#!/usr/bin/env bash
# BuildKit's named contexts replace the two compiler stages, not the runtime.
# Both the source build and this build therefore use the very same entrypoint.
set -euo pipefail
release="$(realpath "${1:?expected the verified release directory}")"
arch="${2:?expected amd64 or arm64}"
case "$arch:$(uname -m)" in
  amd64:x86_64|arm64:aarch64) ;;
  *) echo 'Run on a native Linux runner for the selected platform' >&2; exit 2 ;;
esac

tag="v$(jq -er .version "$release/release.json")"
commit="$(jq -er .commit "$release/release.json")"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$commit" =~ ^[a-f0-9]{40}$ ]]
image="cheesewaf-release:$arch"
work="$(mktemp -d)"
cid=""
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT

# Do not send repository source, other release files or runner state to Docker.
mkdir -p "$work/backend/out" "$work/web/src/web" "$work/context/deploy/docker" "$work/context/configs"
install -m 0755 "$release/cheesewaf" "$work/backend/out/cheesewaf"
cp -r "$release/web/dist" "$work/web/src/web/"
cp "$release/LICENSE" "$work/context/"
cp "$release/configs/cheesewaf.yaml" "$work/context/configs/"
cp deploy/docker/entrypoint.sh "$work/context/deploy/docker/"

docker buildx build --load --platform "linux/$arch" --provenance=false \
  --build-context "backend=$work/backend" --build-context "web=$work/web" \
  --label org.opencontainers.image.source=https://github.com/LaokeQwQ/CheeseWAF \
  --label "org.opencontainers.image.revision=$commit" \
  --label "org.opencontainers.image.version=$tag" \
  --label org.opencontainers.image.licenses=Apache-2.0 \
  -f deploy/docker/Dockerfile -t "$image" "$work/context"

[[ "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image")" == "linux/$arch" ]]
cid="$(docker create "$image")"
docker cp "$cid:/usr/local/bin/cheesewaf" "$work/binary"
docker cp "$cid:/usr/share/cheesewaf/web" "$work/dashboard"
docker cp "$cid:/usr/share/doc/cheesewaf/LICENSE" "$work/license"
cmp "$release/cheesewaf" "$work/binary"
cmp "$release/LICENSE" "$work/license"
diff -rq --no-dereference "$release/web/dist" "$work/dashboard"
CHEESEWAF_DOCKER_TAG="$image" bash scripts/ci/docker-build.sh --smoke-only

# Exercise the published Compose recipe, including its named volumes, on CI.
if [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]; then
  export CHEESEWAF_IMAGE="$image"
  compose=(docker compose -f deploy/docker/compose.ghcr.yml -p "cheesewaf-check-$$")
  trap '"${compose[@]}" down --volumes; cleanup' EXIT
  "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 120
  config_hash() {
    "${compose[@]}" exec -T cheesewaf sha256sum /var/lib/cheesewaf/config/cheesewaf.yaml
  }
  initial="$(config_hash)"
  "${compose[@]}" up -d --no-build --pull never --force-recreate --wait --wait-timeout 120
  [[ "$(config_hash)" == "$initial" ]]
fi
