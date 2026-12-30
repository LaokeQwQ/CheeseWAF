#!/usr/bin/env bash
# Run only in the protected, manually dispatched job. No release write access.
set -euo pipefail
repo=LaokeQwQ/CheeseWAF
image=ghcr.io/laokeqwq/cheesewaf
tag="${1:?stable tag required}"
commit="${2:?release commit required}"
input="${3:?image artifact directory required}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$commit" =~ ^[a-f0-9]{40}$ ]]
[[ "$GITHUB_REPOSITORY" == "$repo" && "$GITHUB_EVENT_NAME" == workflow_dispatch ]]
[[ "$GITHUB_REF" == refs/heads/master && "$GITHUB_REF_PROTECTED" == true ]]

check_latest() {
  [[ "$(gh api "repos/$repo/releases/latest" --jq .tag_name)" == "$tag" ]]
  [[ "$(gh api "repos/$repo/commits/$tag" --jq .sha)" == "$commit" ]]
}

check_latest
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export DOCKER_CONFIG="$work/docker"
mkdir -m 0700 "$DOCKER_CONFIG"
arches=(amd64 arm64)
declare -A configs

# Load and check BOTH jobs' artifacts before authenticating for a push.
for arch in "${arches[@]}"; do
  dir="$input/image-$arch"
  (cd "$dir"; sha256sum --strict -c image.sha256)
  # The daemon's image ID may refer to an index or a manifest. Compare the
  # pushed config against the actual config blob in the tested archive.
  config="$(tar -xOf "$dir/image.tar" manifest.json | jq -er --arg tag "cheesewaf-release:$arch" '
    select(length == 1) | .[0]
    | select(.RepoTags == [$tag] or .RepoTags == ["docker.io/library/" + $tag]) | .Config')"
  [[ "$config" =~ ^(blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}\.json)$ ]]
  configs[$arch]="sha256:$(tar -xOf "$dir/image.tar" -- "$config" | sha256sum | cut -d' ' -f1)"
  docker load --input "$dir/image.tar"
  docker image inspect "cheesewaf-release:$arch" | jq -e \
    --arg arch "$arch" --arg tag "$tag" --arg commit "$commit" '
    .[0] | .Os == "linux" and .Architecture == $arch and .Config.User == "cheesewaf"
    and .Config.Labels["org.opencontainers.image.version"] == $tag
    and .Config.Labels["org.opencontainers.image.revision"] == $commit
    and .Config.Labels["org.opencontainers.image.source"] == "https://github.com/LaokeQwQ/CheeseWAF"
    ' >/dev/null
done

printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
inspect() {
  docker buildx imagetools inspect --raw "$1" >"$2"
}

# Registry reads can lag behind a completed write. Retry only reads, never
# pushes, and keep the original digest/identity as the acceptance criterion.
retry_read() {
  local delay
  for delay in 0 2 4 8 15; do
    sleep "$delay"
    if "$@"; then return 0; fi
  done
  return 1
}

# Never treat a network or authorization error as permission to overwrite a tag.
exists() {
  if inspect "$1" "$2" 2>"$work/err"; then return 0; fi
  if grep -Eqi 'manifest unknown|manifest_unknown|: not found$|404 Not Found' "$work/err"; then
    return 1
  fi
  cat "$work/err" >&2
  exit 1
}

refs=()
for arch in "${arches[@]}"; do
  remote="$image:$tag-$arch"
  if ! exists "$remote" "$work/$arch"; then
    docker tag "cheesewaf-release:$arch" "$remote"
    docker push --platform "linux/$arch" "$remote"
    retry_read inspect "$remote" "$work/$arch"
  fi
  # An interrupted publish may resume only with the exact same image config.
  [[ "$(jq -er '.config.digest' "$work/$arch")" == "${configs[$arch]}" ]]
  digest="sha256:$(sha256sum "$work/$arch" | cut -d' ' -f1)"
  refs+=("$image@$digest")
  printf '%s %s\n' "$arch" "$digest" >>"$work/expected"
done

if ! exists "$image:$tag" "$work/index"; then
  docker buildx imagetools create --tag "$image:$tag" "${refs[@]}"
  retry_read inspect "$image:$tag" "$work/index"
fi
jq -er '.manifests[] | select(.platform.os == "linux") | "\(.platform.architecture) \(.digest)"' \
  "$work/index" | sort >"$work/actual"
[[ "$(jq -er '.manifests | length' "$work/index")" == 2 ]]
cmp "$work/expected" "$work/actual"
index="sha256:$(sha256sum "$work/index" | cut -d' ' -f1)"
cosign sign --yes "$image@$index"
retry_read cosign verify --certificate-identity "https://github.com/$repo/.github/workflows/linux-distribution.yml@refs/heads/master" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image@$index" >/dev/null

check_latest
same_index() {
  inspect "$1" "$work/remote" && cmp -s "$work/index" "$work/remote"
}
retry_read same_index "$image:$tag"
docker buildx imagetools create -t "$image:latest" "$image@$index"
retry_read same_index "$image:latest"
echo "Published $image:$tag and latest at $index" | tee -a "$GITHUB_STEP_SUMMARY"
