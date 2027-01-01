#!/usr/bin/env python3
"""Verify the OCI content in a Docker archive and report the released images."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

NAMES = ("app", "engine", "worker", "ml", "postgres")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
IMAGE_MANIFEST = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def inspect(archive, repository, version, destination):
    expected = {f"{repository}/{name}:{version}": name for name in NAMES}
    found = {}
    with tarfile.open(archive, "r:gz") as bundle:
        members = {}
        for member in bundle.getmembers():
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or member.name in members:
                raise ValueError(f"Invalid archive path: {member.name}")
            members[member.name] = member

        def read(member):
            return json.load(bundle.extractfile(members[member]))

        for path, member in members.items():
            if not path.startswith("blobs/sha256/"):
                continue
            if not member.isfile() or not DIGEST.fullmatch("sha256:" + path[13:]):
                raise ValueError(f"Invalid OCI blob path: {path}")
        verified = set()

        def verify(descriptor):
            digest = descriptor["digest"]
            if not DIGEST.fullmatch(digest):
                raise ValueError(f"Invalid OCI digest: {digest}")
            path = "blobs/sha256/" + digest.split(":")[1]
            if members[path].size != descriptor["size"]:
                raise ValueError(f"Incorrect OCI size for {digest}")
            if digest not in verified:
                with bundle.extractfile(members[path]) as blob:
                    if hashlib.file_digest(blob, "sha256").hexdigest() != digest.split(":")[1]:
                        raise ValueError(f"Incorrect OCI digest for {digest}")
                verified.add(digest)
            return path

        for descriptor in read("index.json")["manifests"]:
            reference = descriptor.get("annotations", {}).get("io.containerd.image.name")
            if reference and reference.startswith("docker.io/"):
                reference = reference.removeprefix("docker.io/")
            if reference not in expected:
                continue
            name = expected[reference]
            if name in found or descriptor["mediaType"] not in IMAGE_MANIFEST:
                raise ValueError(f"Expected a single platform manifest for {reference}")
            manifest = read(verify(descriptor))
            config = read(verify(manifest["config"]))
            if (config["os"], config["architecture"]) != ("linux", "amd64"):
                raise ValueError(f"Unsupported image platform for {reference}")
            for layer in manifest["layers"]:
                verify(layer)
            found[name] = (descriptor["digest"], manifest["config"]["digest"])
        if set(found) != set(NAMES):
            raise ValueError(f"Missing images: {', '.join(sorted(set(NAMES) - set(found)))}")
        if destination is not None:
            destination.mkdir(mode=0o700)
            bundle.extractall(destination, filter="data")
    for name in NAMES:
        print(name, *found[name], sep="\t")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("repository")
    parser.add_argument("version")
    parser.add_argument("--extract-oci", type=Path)
    args = parser.parse_args()
    inspect(args.archive, args.repository, args.version, args.extract_oci)


if __name__ == "__main__":
    main()
