#!/bin/bash
set -euo pipefail
# The workflow calls this step only from its protected candidate environment.
root=$(cd "$(dirname "$0")/.." && pwd)
version=$1
candidate=$(realpath "$2")
repository=ghcr.io/alliededge/intriqo
[[ ${GITHUB_EVENT_NAME:-} == push && ${GITHUB_REPOSITORY:-} == AlliedEdge/intriqo ]]
[[ ${GITHUB_REF:-} == "refs/tags/v$version" && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-rc[1-9][0-9]*$ ]]
[[ ${INTRIQO_APPROVED_MANIFEST:-} =~ ^[a-f0-9]{64}$ ]]
printf '%s  %s/SHA256SUMS\n' "$INTRIQO_APPROVED_MANIFEST" "$candidate" | sha256sum --strict -c -
(cd "$candidate" && sha256sum --strict -c SHA256SUMS)
[[ $(jq -er .version "$candidate/PROVENANCE.json") == "$version" ]]
[[ $(jq -er .image_repository "$candidate/PROVENANCE.json") == "$repository" ]]
[[ $(jq -er .source_revision "$candidate/PROVENANCE.json") == "$(git -C "$root" rev-parse HEAD)" ]]
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export DOCKER_CONFIG="$stage/docker"
mkdir -m 0700 "$DOCKER_CONFIG"
oci="$stage/oci"
python3 "$root/deploy/release-images.py" "$candidate/intriqo-$version-images-linux-amd64.tar.gz" \
    "$repository" "$version" --extract-oci "$oci" | cmp - "$candidate/IMAGES.tsv"

# An existing release is never replaced. Treat other API errors as a hard stop.
if gh api "repos/$GITHUB_REPOSITORY/releases/tags/v$version" >"$stage/release" 2>"$stage/error"; then
    echo "The release already exists. Use a new candidate version." >&2
    exit 1
fi
grep -q 'HTTP 404' "$stage/error"

printf '%s' "$GH_TOKEN" | oras login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
while IFS=$'\t' read -r name digest config; do
    [[ "$name" != postgres ]] || continue
    reference="$repository/$name:$version"
    if oras manifest fetch --descriptor "$reference" >"$stage/image" 2>"$stage/error"; then
        [[ $(jq -er .digest "$stage/image") == "$digest" ]] || {
            echo "Refusing to overwrite existing image tag $reference" >&2; exit 1;
        }
    else
        grep -Eiq '404|MANIFEST_UNKNOWN|NAME_UNKNOWN' "$stage/error" || {
            cat "$stage/error" >&2; exit 1;
        }
        printf '%s\t%s\n' "$digest" "$reference" >>"$stage/pending"
    fi
done <"$candidate/IMAGES.tsv"
if [[ -f "$stage/pending" ]]; then
    while IFS=$'\t' read -r digest reference; do
        oras copy --from-oci-layout "$oci@$digest" "$reference"
        [[ $(oras manifest fetch --descriptor "$reference" | jq -er .digest) == "$digest" ]]
    done <"$stage/pending"
fi
assets=()
while read -r hash file; do assets+=("$candidate/$file"); done <"$candidate/SHA256SUMS"
gh release create "v$version" "${assets[@]}" "$candidate/SHA256SUMS" \
    --repo "$GITHUB_REPOSITORY" --verify-tag --draft --prerelease --notes-file "$candidate/RELEASE-NOTES.md"
gh release edit "v$version" --repo "$GITHUB_REPOSITORY" --draft=false --latest=false
