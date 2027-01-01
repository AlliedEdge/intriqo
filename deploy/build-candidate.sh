#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
version=$1
output=$(realpath -m "$2")
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-rc[1-9][0-9]*$ || $(uname -m) != x86_64 ]]; then
    echo "Supply a release candidate version on a Linux amd64 builder." >&2
    exit 2
fi
if [[ -n $(git -C "$root" status --porcelain --untracked-files=all) ]]; then
    echo "Build from a clean source revision." >&2
    exit 2
fi
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export INTRIQO_IMAGE_REPOSITORY=${INTRIQO_IMAGE_REPOSITORY:-ghcr.io/alliededge/intriqo}
export INTRIQO_VERSION=$version
export INTRIQO_CONFIG="$stage/intriqo.env"
export SOURCE_DATE_EPOCH=$(git -C "$root" show -s --format=%ct HEAD)
launcher="$root/deploy/compose/intriqo"
"$launcher" configure
INTRIQO_FROM_SOURCE=1 "$launcher" --profile ml build
postgres=$(sed -n 's/^    image: ${INTRIQO_POSTGRES_IMAGE:-\(.*\)}$/\1/p' "$root/deploy/compose/compose.yaml")
docker pull --platform linux/amd64 "$postgres"
"$root/deploy/release.sh" "$version" "$output"
