#!/bin/bash
set -euo pipefail
fail() {
    printf '%s\n' "$*" >&2
    exit 1
}
root=$(cd "$(dirname "$0")/.." && pwd)
version=$1
candidate=$(realpath "$2")
stage=$(mktemp -d)
project="iqphasecandidate-${BASHPID}"
registry="intriqo-registry-${BASHPID}"
launcher="$stage/intriqo-$version-compose/intriqo"
oci="$stage/oci"
export INTRIQO_CONFIG="$stage/intriqo.env"
export INTRIQO_OFFLINE=1
export INTRIQO_SPOOL_MAX_EVENTS=1
cleanup() {
    if [[ -f "$INTRIQO_CONFIG" ]]; then
        "$launcher" -p "$project" down --volumes || :
    fi
    docker rm -f "$registry" >/dev/null 2>&1 || :
    rm -rf -- "$stage"
}
trap cleanup EXIT

repository=$(jq -er .image_repository "$candidate/PROVENANCE.json")
revision=$(git -C "$root" rev-parse HEAD)
actual_revision=$(jq -er .source_revision "$candidate/PROVENANCE.json") ||
    fail "Candidate provenance has no source revision"
[[ "$actual_revision" == "$revision" ]] ||
    fail "Candidate source revision mismatch. Expected $revision but found $actual_revision"
actual_version=$(jq -er .version "$candidate/PROVENANCE.json") ||
    fail "Candidate provenance has no version"
[[ "$actual_version" == "$version" ]] ||
    fail "Candidate version mismatch. Expected $version but found $actual_version"
(cd "$candidate" && sha256sum --strict -c SHA256SUMS)
deb="$candidate/intriqo-native_${version}_amd64.deb"
for field in Package Version Architecture; do
    case "$field" in
        Package) expected=intriqo-native ;;
        Version) expected=${version/-/\~} ;;
        Architecture) expected=amd64 ;;
    esac
    actual=$(dpkg-deb -f "$deb" "$field") || fail "Cannot read $field from $deb"
    [[ "$actual" == "$expected" ]] ||
        fail "Native package $field mismatch. Expected $expected but found $actual"
done
dpkg-deb -x "$deb" "$stage/native"
python3 "$root/deploy/release-sboms.py" "$candidate" "$stage/native" --verify
(cd "$stage/native/usr/lib/intriqo-native/wheels" && sha256sum --strict -c "$candidate/NATIVE-WHEELS.sha256")
tar -xzf "$candidate/intriqo-$version-compose.tar.gz" -C "$stage"
image_archive="$candidate/intriqo-$version-images-linux-amd64.tar.gz"
python3 "$root/deploy/release-images.py" "$image_archive" "$repository" "$version" \
    --extract-oci "$oci" | cmp - "$candidate/IMAGES.tsv" ||
    fail "Validated OCI archive inventory does not match IMAGES.tsv"
docker image load -i "$image_archive" || fail "Unable to load the verified image archive $image_archive"
while IFS=$'\t' read -r name digest config; do
    reference="$repository/$name:$version"
    actual=$(docker image inspect "$reference" --format '{{.Os}}/{{.Architecture}} {{.Id}}') ||
        fail "Cannot inspect $reference after loading $image_archive"
    [[ "$actual" == "linux/amd64 $config" || "$actual" == "linux/amd64 $digest" ]] ||
        fail "Image identity mismatch for $reference. Expected linux/amd64 with config $config or manifest $digest. Docker returned $actual"
done <"$candidate/IMAGES.tsv"

"$launcher" configure
port=${INTRIQO_TEST_PORT:-18761}
origin="http://127.0.0.1:$port"
sed -i -e "s/^INTRIQO_PORT=.*/INTRIQO_PORT=$port/" \
    -e "s#^SELF_HOSTED_ORIGIN=.*#SELF_HOSTED_ORIGIN=$origin#" "$INTRIQO_CONFIG"
"$launcher" --profile ml config --quiet
"$launcher" -p "$project" up -d --pull never --wait
python3 "$root/deploy/compose/smoke.py" --url "$origin" --project "$project" --launcher "$launcher"
"$launcher" -p "$project" down --volumes

# Serve the exact OCI manifests and blobs on loopback to test digest-addressed pulls
# before the remote packages exist. PostgreSQL retains its pinned upstream source.
docker run -d --name "$registry" -p 127.0.0.1::5000 registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 >/dev/null
address=$(docker port "$registry" 5000/tcp)
for attempt in {1..20}; do
    if curl -fsS "http://$address/v2/" >/dev/null; then break; fi
    sleep 1
done
curl -fsS "http://$address/v2/" >/dev/null ||
    fail "Loopback registry did not become ready at $address"
while IFS=$'\t' read -r name digest config; do
    [[ "$name" != postgres ]] || continue
    reference="$address/intriqo/$name"
    oras copy --to-plain-http --from-oci-layout "$oci@$digest" "$reference:$version"
    actual=$(oras manifest fetch --plain-http --descriptor "$reference:$version" | jq -er .digest) ||
        fail "Cannot read the loopback registry manifest for $reference:$version"
    [[ "$actual" == "$digest" ]] ||
        fail "Loopback registry digest mismatch for $reference:$version. Expected $digest but found $actual"
done <"$candidate/IMAGES.tsv"
export INTRIQO_OFFLINE=0
export INTRIQO_REGISTRY="$address/intriqo"
"$launcher" --profile ml config --quiet
"$launcher" -p "$project" --profile ml pull
"$launcher" -p "$project" up -d --wait
COMPOSE_PROJECT_NAME="$project" INTRIQO_PORT="$port" INTRIQO_TEST_LAUNCHER="$launcher" \
    python3 "$root/deploy/compose/runtime_test.py"
echo "Offline-tagged and online digest-addressed candidate checks passed."
