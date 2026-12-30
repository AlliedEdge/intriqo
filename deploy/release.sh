#!/bin/bash
set -euo pipefail
if [[ $# != 2 || ! $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]]; then
    echo "Usage: $0 RELEASE_VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi
version=$1
output=$(realpath -m "$2")
root=$(cd "$(dirname "$0")/.." && pwd)
repository=${INTRIQO_IMAGE_REPOSITORY:-ghcr.io/alliededge/intriqo}
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
bundle="intriqo-$version-compose"
mkdir -p "$output"
stage=$(mktemp -d "$output/.intriqo-release.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/$bundle"
images=()
printf 'INTRIQO_IMAGE_REPOSITORY=%s\nINTRIQO_VERSION=%s\n' "$repository" "$version" >"$stage/$bundle/release.env"
for name in app engine worker ml; do
    images+=("$repository/$name:$version")
    docker image inspect "$repository/$name:$version" --format '{{.Id}}' |
        awk -v image="$repository/$name:$version" '{print image, $0}' >> "$stage/$bundle/IMAGES.txt"
    if [[ ${INTRIQO_RELEASE_PIN_IMAGES:-0} = 1 ]]; then
        digest=$(docker buildx imagetools inspect "$repository/$name:$version" --format '{{json .Manifest.Digest}}')
        digest=${digest//\"/}
        [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
        printf 'INTRIQO_%s_IMAGE=%s/%s@%s\n' "${name^^}" "$repository" "$name" "$digest" >>"$stage/$bundle/release.env"
    fi
done
offline=()
if [[ ${INTRIQO_RELEASE_OFFLINE:-0} = 1 ]]; then
    [[ ${INTRIQO_RELEASE_PIN_IMAGES:-0} != 1 ]]
    postgres=$(sed -n 's/^    image: ${INTRIQO_POSTGRES_IMAGE:-\(.*\)}$/\1/p' "$root/deploy/compose/compose.yaml")
    docker image inspect "$postgres" >/dev/null
    docker image tag "$postgres" "$repository/postgres:$version"
    printf 'INTRIQO_POSTGRES_IMAGE=%s/postgres:%s\n' "$repository" "$version" >>"$stage/$bundle/release.env"
    offline=("intriqo-$version-images-linux-amd64.tar.gz")
    docker image save --platform linux/amd64 "${images[@]}" "$repository/postgres:$version" |
        gzip -n >"$stage/${offline[0]}"
fi
install -m 0644 "$root/deploy/compose/compose.yaml" "$stage/$bundle/"
install -m 0755 "$root"/deploy/compose/{intriqo,postgres-init.sh} "$stage/$bundle/"
install -m 0644 "$root/docs/self-hosting.md" "$stage/$bundle/INSTALL.md"
install -m 0644 "$root/LICENSE" "$stage/$bundle/"
revision=$(git -C "$root" rev-parse HEAD)
source="Source revision $revision."
if [[ -n $(git -C "$root" status --porcelain) ]]; then
    source="Local working-tree build based on $revision."
fi
cat > "$stage/$bundle/RELEASE-NOTES.md" <<NOTES
# Intriqo $version

$source

The Linux amd64 Compose distribution includes the local web console, PostgreSQL,
the C++ packet sensor, durable event delivery, and an investigation worker.
The optional ML image uses operator-supplied frozen controlled-v2 artifacts.

See INSTALL.md for setup, system requirements, upgrades, and removal.
NOTES
tar --sort=name --format=ustar --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - "$bundle" | gzip -n >"$stage/$bundle.tar.gz"
cp "$stage/$bundle/RELEASE-NOTES.md" "$stage/RELEASE-NOTES.md"
(
    cd "$stage"
    sha256sum "$bundle.tar.gz" "${offline[@]}" > SHA256SUMS
)
for artifact in "$bundle.tar.gz" "${offline[@]}" RELEASE-NOTES.md SHA256SUMS; do
    mv -f -- "$stage/$artifact" "$output/$artifact"
done
