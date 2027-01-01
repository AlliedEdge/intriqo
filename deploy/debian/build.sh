#!/bin/bash
set -euo pipefail
if [[ $# != 3 || ! $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+(~[a-z0-9.]+)?$ || $(uname -m) != x86_64 ]]; then
    echo "Usage: $0 DEB_VERSION IMAGE_TAG OUTPUT_DIRECTORY (linux/amd64)" >&2
    exit 2
fi
version=$1
tag=$2
output=$(realpath -m "$3")
root=$(cd "$(dirname "$0")/../.." && pwd)
repo=${INTRIQO_IMAGE_REPOSITORY:-intriqo-local}
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
stage=$(mktemp -d)
app=$(docker create "$repo/app:$tag")
workers=$(docker create "$repo/worker:$tag")
sensor=$(docker create "$repo/engine:$tag")
trap 'docker rm "$app" "$workers" "$sensor" >/dev/null; rm -rf -- "$stage"' EXIT
pkg="$stage/package"
lib="$pkg/usr/lib/intriqo-native"
install -d "$pkg/usr/lib/tmpfiles.d" "$pkg/DEBIAN" "$lib/wheels" "$pkg/usr/bin" "$pkg/usr/lib/systemd/system" "$pkg/usr/share/doc/intriqo-native"
docker cp "$app:/opt/intriqo/." "$lib/"
docker cp "$workers:/opt/intriqo/agents" "$lib/"
docker cp "$workers:/opt/intriqo/worker.py" "$lib/"
docker cp "$workers:/opt/intriqo/intriqo-spool.py" "$lib/"
docker cp "$sensor:/usr/local/bin/intriqo-engine" "$lib/"
if [ -n "${INTRIQO_NATIVE_WHEELS:-}" ]; then
    cp "$INTRIQO_NATIVE_WHEELS"/*.whl "$lib/wheels/"
    docker run --rm --network none -v "$lib/wheels:/wheels:ro" "$repo/app:$tag" \
        python -m pip install --no-index --find-links=/wheels --ignore-installed --dry-run \
        -r /opt/intriqo/requirements-runtime.txt 'pip==26.1.2'
else
    docker run --rm --user "$(id -u):$(id -g)" -v "$lib/wheels:/wheels" "$repo/app:$tag" \
    python -m pip download --only-binary=:all: --dest /wheels \
    -r /opt/intriqo/requirements-runtime.txt 'pip==26.1.2'
fi
install -m 0755 "$root"/deploy/debian/DEBIAN/* "$pkg/DEBIAN/"
install -m 0755 "$root/deploy/debian/DEBIAN/preinst" "$pkg/DEBIAN/prerm"
install -m 0755 "$root/deploy/debian/DEBIAN/preinst" "$lib/stop-services"
install -m 0644 "$root/deploy/debian/intriqo-native.conf" "$pkg/usr/lib/tmpfiles.d/"
cp -R "$root/deploy/debian/units/." "$pkg/usr/lib/systemd/system/"
find "$pkg/usr/lib/systemd/system" -type f -exec chmod 0644 {} +
install -m 0755 "$root/deploy/debian/manage" "$lib/"
install -m 0644 "$root"/deploy/debian/*.py "$lib/"
install -m 0755 "$root"/deploy/compose/{postgres-init.sh,sensor.sh} "$lib/"
install -m 0644 "$root/LICENSE" "$pkg/usr/share/doc/intriqo-native/copyright"
install -m 0644 "$root/docs/native-operations.md" "$root/docs/runtime-reliability.md" "$pkg/usr/share/doc/intriqo-native/"
ln -s ../lib/intriqo-native/manage "$pkg/usr/bin/intriqo-native"
cat > "$pkg/DEBIAN/control" <<CONTROL
Package: intriqo-native
Version: $version
Architecture: amd64
Maintainer: AlliedEdge <security@intriqo.local>
Section: net
Priority: optional
Depends: ca-certificates, libpcap0.8t64, postgresql-18, postgresql-client-18, python3.14, python3.14-venv, systemd, adduser, util-linux, procps
Description: Intriqo native network intrusion detection console
 Native packet capture, local PostgreSQL, and a self-hosted dashboard.
CONTROL
mkdir -p "$output"
find "$pkg" -exec touch -h -d "@$epoch" '{}' +
SOURCE_DATE_EPOCH=$epoch dpkg-deb --root-owner-group --build "$pkg" "$output/intriqo-native_${version}_amd64.deb"
