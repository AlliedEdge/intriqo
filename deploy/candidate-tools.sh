#!/bin/bash
set -euo pipefail
destination=$1
mkdir -p "$destination"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
while read -r name repo version expected; do
    asset="${name}_${version}_linux_amd64.tar.gz"
    curl -fsSLo "$stage/$asset" "https://github.com/$repo/releases/download/v$version/$asset"
    printf '%s  %s\n' "$expected" "$stage/$asset" | sha256sum --strict -c -
    tar -xzf "$stage/$asset" -C "$destination" "$name"
done <<'TOOLS'
actionlint rhysd/actionlint 1.7.12 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
syft anchore/syft 1.58.0 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
oras oras-project/oras 1.5.0 a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6
TOOLS
