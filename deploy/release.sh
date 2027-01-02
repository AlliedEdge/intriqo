#!/bin/bash
set -euo pipefail
umask 022
fail() {
    printf '%s\n' "$*" >&2
    exit 1
}
if [[ $# != 2 || ! $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+-rc[1-9][0-9]*$ ]]; then
    echo "Usage: $0 MAJOR.MINOR.PATCH-rcN OUTPUT_DIRECTORY" >&2
    exit 2
fi
version=$1
output=$(realpath -m "$2")
root=$(cd "$(dirname "$0")/.." && pwd)
repository=${INTRIQO_IMAGE_REPOSITORY:-ghcr.io/alliededge/intriqo}
if [[ -n $(git -C "$root" status --porcelain --untracked-files=all) ]]; then
    echo "Build from a clean source revision." >&2
    exit 2
fi
revision=$(git -C "$root" rev-parse HEAD)
epoch=$(git -C "$root" show -s --format=%ct HEAD)
export SOURCE_DATE_EPOCH=$epoch
mkdir -p "$output"
if [[ -n $(find "$output" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    echo "Use an empty candidate output directory." >&2
    exit 2
fi
stage=$(mktemp -d "$output/.build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

bundle="intriqo-$version-compose"
offline="intriqo-$version-images-linux-amd64.tar.gz"
install -d -m 0755 "$stage/$bundle"
compose="$root/deploy/compose/compose.yaml"
postgres=$(sed -n 's/^    image: ${INTRIQO_POSTGRES_IMAGE:-\(.*\)}$/\1/p' "$compose")
[[ -n "$postgres" ]] || fail "PostgreSQL image reference is missing from $compose"
docker image tag "$postgres" "$repository/postgres:$version" ||
    fail "Unable to tag pinned PostgreSQL image $postgres"
images=()
for image in app engine worker ml postgres; do images+=("$repository/$image:$version"); done
docker image save --platform linux/amd64 "${images[@]}" | gzip -n >"$stage/$offline" ||
    fail "Unable to export Linux amd64 images into $offline"
python3 "$root/deploy/release-images.py" "$stage/$offline" "$repository" "$version" >"$stage/IMAGES.tsv" ||
    fail "OCI descriptor, platform or blob validation failed for $offline"
# Build tags can point to OCI indexes that include provenance attestations.
# Inspect and package the platform images from the verified distribution archive.
docker image load -i "$stage/$offline" ||
    fail "Unable to load the verified image archive $offline"
while IFS=$'\t' read -r name digest config; do
    reference="$repository/$name:$version"
    actual=$(docker image inspect "$reference" --format '{{.Os}}/{{.Architecture}} {{.Id}}') ||
        fail "Cannot inspect $reference after loading $offline"
    [[ "$actual" == "linux/amd64 $config" || "$actual" == "linux/amd64 $digest" ]] ||
        fail "Image identity mismatch for $reference. Expected linux/amd64 with config $config or manifest $digest. Docker returned $actual"
    syft scan "docker:$reference" -q -o "spdx-json=$stage/$name.spdx.json" ||
        fail "Unable to generate the image SBOM for $reference"
    printf 'INTRIQO_%s_IMAGE=%s\n' "${name^^}" "$reference" >>"$stage/$bundle/offline.env"
    if [[ "$name" == postgres ]]; then
        printf 'INTRIQO_POSTGRES_IMAGE=%s\n' "$postgres" >>"$stage/$bundle/release.env"
    else
        printf 'INTRIQO_%s_IMAGE=${INTRIQO_REGISTRY:-%s}/%s@%s\n' \
            "${name^^}" "$repository" "$name" "$digest" >>"$stage/$bundle/release.env"
    fi
done <"$stage/IMAGES.tsv"

deb_version=${version/-/\~}
INTRIQO_IMAGE_REPOSITORY="$repository" "$root/deploy/debian/build.sh" "$deb_version" "$version" "$stage" ||
    fail "Native package build failed for Debian version $deb_version"
deb="$stage/intriqo-native_${version}_amd64.deb"
mv -- "$stage/intriqo-native_${deb_version}_amd64.deb" "$deb"
dpkg-deb --extract "$deb" "$stage/native"
syft scan "dir:$stage/native" --source-name intriqo-native --source-version "$deb_version" \
    -q -o "spdx-json=$stage/native.spdx.json"
python3 "$root/deploy/release-sboms.py" "$stage" "$stage/native" ||
    fail "Unable to bind SBOMs to the reviewed OCI manifests and native installer"
(
    cd "$stage/native/usr/lib/intriqo-native/wheels"
    sha256sum ./*.whl
) >"$stage/NATIVE-WHEELS.sha256"
rm -r -- "$stage/native"
install -m 0644 "$compose" "$stage/$bundle/"
install -m 0755 "$root"/deploy/compose/{intriqo,postgres-init.sh} "$stage/$bundle/"
install -m 0644 "$root/docs/self-hosting.md" "$stage/$bundle/INSTALL.md"
install -m 0644 "$root"/docs/{runtime-reliability.md,compose-recovery.md,native-operations.md} "$stage/$bundle/"
install -m 0644 "$root/LICENSE" "$stage/$bundle/"
install -m 0644 "$stage/IMAGES.tsv" "$stage/$bundle/"
cat >"$stage/RELEASE-NOTES.md" <<NOTES
# Intriqo $version

Source revision $revision. Candidate for independent review.

The Linux amd64 Compose bundle includes the console, packet sensor, durable
event delivery, investigation worker and PostgreSQL 16. The offline archive
contains all five images, including the optional ML image. ML requires
operator-supplied frozen controlled-v2 files. The Ubuntu 26.04 amd64 native
package uses systemd and PostgreSQL 18 and excludes ML. The download is
intriqo-native_${version}_amd64.deb and its internal Debian version is
$deb_version.

See INSTALL.md in the Compose archive, native-operations.md and the release
review for prerequisites, backups, upgrade and removal behavior.
NOTES
install -m 0644 "$stage/RELEASE-NOTES.md" "$stage/$bundle/"
tar --sort=name --format=ustar --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - "$bundle" | gzip -n >"$stage/$bundle.tar.gz"
rm -r -- "$stage/$bundle"

python3 - "$stage/PROVENANCE.json" "$root" "$version" "$repository" "$revision" "$epoch" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

output, root, version, repository, revision, epoch = sys.argv[1:]
root = pathlib.Path(root)
inputs = (
    "deploy/compose/runtime.Dockerfile", "deploy/compose/Engine.Dockerfile",
    "deploy/compose/compose.yaml", "frontend/dashboard/package-lock.json",
    "control-plane/requirements-runtime.txt", "deploy/compose/ml-requirements.txt",
    "deploy/debian/build.sh", "deploy/release.sh", "deploy/release-images.py",
    "deploy/release-sboms.py",
)
def command(*args):
    return subprocess.check_output(args, text=True).strip()

provenance = {
    "version": version,
    "source_revision": revision,
    "source_tree": command("git", "-C", str(root), "rev-parse", "HEAD^{tree}"),
    "source_date_epoch": int(epoch),
    "platform": "linux/amd64",
    "native_package": {
        "filename": f"intriqo-native_{version}_amd64.deb",
        "version": version.replace("-rc", "~rc"),
        "architecture": "amd64",
    },
    "image_repository": repository,
    "inputs_sha256": {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in inputs},
    "builder": {
        "docker": command("docker", "version", "--format", "{{.Server.Version}}"),
        "compose": command("docker", "compose", "version", "--short"),
        "buildx": command("docker", "buildx", "version"),
        "syft": command("syft", "version"),
        "dpkg_deb": command("dpkg-deb", "--version").splitlines()[0],
    },
}
pathlib.Path(output).write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n")
PY
(
    cd "$stage"
    LC_ALL=C find . -maxdepth 1 -type f ! -name .manifest -printf '%f\n' | LC_ALL=C sort | xargs sha256sum >"$stage/.manifest"
    mv .manifest SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
mv -- "$stage"/* "$output/"
