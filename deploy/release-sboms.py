#!/usr/bin/env python3
"""Bind SPDX documents to the released OCI manifests and account for the native installer."""

import argparse
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import re
import zipfile


def update_document(path, update, verify):
    document = json.loads(path.read_bytes())
    update(document)
    if not verify:
        path.write_text(json.dumps(document, indent=2) + "\n")


def image_subject(document, digest, verify):
    root, = (p for p in document["packages"] if p.get("primaryPackagePurpose") == "CONTAINER")
    references = root.setdefault("externalRefs", [])
    bindings = [ref for ref in references if ref.get("referenceType") == "oci-manifest-digest"]
    expected = {"referenceCategory": "OTHER", "referenceType": "oci-manifest-digest",
                "referenceLocator": digest}
    if verify:
        if bindings != [expected]:
            raise ValueError(f"Image SBOM is missing the exact OCI manifest binding for {digest}")
    elif bindings:
        raise ValueError("Image SBOM already contains an OCI manifest binding")
    else:
        references.append(expected)


def installer_package(native):
    wheel, = (native / "usr/lib/intriqo-native/wheels").glob("pip-*.whl")
    with zipfile.ZipFile(wheel) as archive:
        metadata, = (f for f in archive.namelist() if re.fullmatch(r"pip-[^/]+\.dist-info/METADATA", f))
        fields = BytesParser().parsebytes(archive.read(metadata))
    version = fields["Version"]
    if fields["Name"] != "pip" or version != wheel.name.split("-")[1]:
        raise ValueError("Bundled pip installer metadata does not match the wheel filename")
    with wheel.open("rb") as content:
        checksum = hashlib.file_digest(content, "sha256").hexdigest()
    return {
        "name": "pip",
        "SPDXID": "SPDXRef-Package-NativeInstaller-pip",
        "versionInfo": version,
        "packageFileName": wheel.name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}],
        "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                          "referenceLocator": f"pkg:pypi/pip@{version}"}],
        "comment": "Bundled wheel used to bootstrap the native application dependencies.",
    }


def native_installer(document, package, verify):
    root, = (p for p in document["packages"] if p["SPDXID"].startswith("SPDXRef-DocumentRoot-"))
    existing = [p for p in document["packages"] if p["SPDXID"] == package["SPDXID"]]
    relationship = {"spdxElementId": root["SPDXID"], "relationshipType": "CONTAINS",
                    "relatedSpdxElement": package["SPDXID"]}
    if verify:
        if existing != [package] or relationship not in document["relationships"]:
            raise ValueError("Native SBOM does not identify the bundled pip installer wheel")
    elif existing:
        raise ValueError("Native SBOM already contains the installer identifier")
    else:
        document["packages"].append(package)
        document["relationships"].append(relationship)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("native", type=Path, help="Extracted Debian package root")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    for row in (args.artifacts / "IMAGES.tsv").read_text().splitlines():
        name, digest, _ = row.split("\t")
        if name not in {"app", "engine", "worker", "ml", "postgres"} or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            raise ValueError("Invalid image inventory entry")
        update_document(args.artifacts / f"{name}.spdx.json",
                        lambda doc: image_subject(doc, digest, args.verify), args.verify)
    package = installer_package(args.native)
    update_document(args.artifacts / "native.spdx.json",
                    lambda doc: native_installer(doc, package, args.verify), args.verify)


if __name__ == "__main__":
    main()
