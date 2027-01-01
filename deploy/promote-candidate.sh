#!/bin/bash
set -euo pipefail
# Called only after the protected job checks the approved rehearsal run.
root=$(cd "$(dirname "$0")/.." && pwd)
version=$1
candidate=$(realpath "$2")
[[ ${GITHUB_EVENT_NAME:-} == push && ${GITHUB_REPOSITORY:-} == AlliedEdge/intriqo ]]
[[ ${GITHUB_REF:-} == "refs/tags/v$version" && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-rc[1-9][0-9]*$ ]]
[[ ${INTRIQO_APPROVED_RUN:-} =~ ^[1-9][0-9]*$ && ${INTRIQO_APPROVED_MANIFEST:-} =~ ^[a-f0-9]{64}$ ]]
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export DOCKER_CONFIG="$stage/docker"
mkdir -m 0700 "$DOCKER_CONFIG"
python3 "$root/deploy/candidate-promotion.py" "$version" "$candidate" "$stage" "$(git -C "$root" rev-parse HEAD)"
