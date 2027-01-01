#!/usr/bin/env python3
"""Promote reviewed candidate bytes to Distribution and a GitHub prerelease."""

import base64
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
    parse_http_list,
    parse_keqv_list,
)


DIGEST = re.compile(r"[a-f0-9]{64}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-rc[1-9][0-9]*")
ASSET = re.compile(r"([a-f0-9]{64})  ([a-zA-Z0-9][a-zA-Z0-9._~-]*)")
COMMIT = re.compile(r"[a-f0-9]{40}")
PUBLISHER_ID = 41898282  # github-actions[bot] on GitHub.com
IMAGE_REPOSITORY = "ghcr.io/alliededge/intriqo"
MANIFEST_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)


class PromotionError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(method, url, *, headers=None, body=None, timeout=25):
    """Keep HTTP statuses separate from transport errors and never redirect credentials."""
    req = Request(url, method=method, headers=headers or {}, data=body)
    try:
        try:
            response = build_opener(NoRedirect).open(req, timeout=timeout)
        except HTTPError as exc:
            response = exc
        with response:
            data = response.read(20 * 1024 * 1024 + 1)
            if len(data) > 20 * 1024 * 1024:
                raise PromotionError("Response exceeded the size limit")
            return response.code, response.headers, data
    except (URLError, OSError, http.client.HTTPException) as exc:
        cause = exc.reason if isinstance(exc, URLError) else exc
        failure = "transport timeout" if isinstance(cause, TimeoutError) else "transport failure"
        raise PromotionError(f"{method} {url}: {failure} ({type(cause).__name__})") from exc


@dataclass(frozen=True)
class Candidate:
    directory: Path
    version: str
    revision: str
    approved_run: str
    manifest: str
    hashes: dict

    @property
    def tag(self):
        return f"v{self.version}"

    def notes(self, repository):
        marker = json.dumps({
            "repository": repository,
            "version": self.version,
            "source_revision": self.revision,
            "manifest_sha256": self.manifest,
            "approved_run": self.approved_run,
        }, sort_keys=True, separators=(",", ":"))
        notes = (self.directory / "RELEASE-NOTES.md").read_text(encoding="utf-8").rstrip()
        return f"{notes}\n\n<!-- intriqo-promotion-v1 {marker} -->"

    @classmethod
    def load(cls, directory, version, revision, approved_run, approved_manifest):
        if not (
            VERSION.fullmatch(version) and COMMIT.fullmatch(revision)
            and re.fullmatch(r"[1-9][0-9]*", approved_run) and DIGEST.fullmatch(approved_manifest)
        ):
            raise PromotionError("Candidate version, source revision or approval inputs are invalid")
        manifest = directory / "SHA256SUMS"
        if manifest.is_symlink() or not manifest.is_file():
            raise PromotionError("Expected a regular candidate checksum manifest")
        raw = manifest.read_bytes()
        if hashlib.sha256(raw).hexdigest() != approved_manifest:
            raise PromotionError("Candidate checksum manifest does not match the approved hash")
        hashes = {"SHA256SUMS": approved_manifest}
        for line in raw.decode("ascii").splitlines():
            match = ASSET.fullmatch(line)
            if not match or match[2] in hashes:
                raise PromotionError("Checksum manifest contains an unsafe or duplicate asset name")
            name = match[2]
            asset = directory / name
            if asset.is_symlink() or not asset.is_file():
                raise PromotionError(f"Expected a regular release asset: {name}")
            with asset.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != match[1]:
                    raise PromotionError(f"Checksum mismatch for release asset {name}")
            hashes[name] = match[1]
        native_name = f"intriqo-native_{version}_amd64.deb"
        required = {
            "SHA256SUMS", "PROVENANCE.json", "IMAGES.tsv", "RELEASE-NOTES.md",
            "NATIVE-WHEELS.sha256", native_name, f"intriqo-{version}-compose.tar.gz",
            f"intriqo-{version}-images-linux-amd64.tar.gz",
            *(f"{name}.spdx.json" for name in ("app", "engine", "worker", "ml", "postgres", "native")),
        }
        if hashes.keys() != required:
            raise PromotionError("Approved manifest does not contain the exact release asset names")
        provenance = json.loads((directory / "PROVENANCE.json").read_bytes())
        if (
            provenance.get("version") != version or provenance.get("source_revision") != revision
            or provenance.get("image_repository") != IMAGE_REPOSITORY
            or provenance.get("native_package") != {
                "filename": native_name, "version": version.replace("-rc", "~rc"), "architecture": "amd64",
            }
        ):
            raise PromotionError("Provenance differs from the reviewed version, revision or repository")
        return cls(directory, version, revision, approved_run, approved_manifest, hashes)


class Registry:
    def __init__(self, repository, username="", password="", *, scheme="https", timeout=25):
        self.repository = repository
        self.host, self.namespace = repository.split("/", 1)
        self.origin = f"{scheme}://{self.host}"
        if scheme != "https" and (
            not re.fullmatch(r"127\.0\.0\.1:[0-9]+", self.host) or username or password
        ):
            raise PromotionError("Plain HTTP is allowed only for credential-free loopback rehearsals")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.tokens = {}
        self.plain_http = scheme == "http"

    def login(self):
        if self.password:
            subprocess.run(
                ["oras", "login", self.host, "-u", self.username, "--password-stdin"],
                input=self.password, text=True, check=True,
            )

    def _bearer(self, challenge, image):
        scheme, _, params = challenge.partition(" ")
        params = parse_keqv_list(parse_http_list(params))
        # The only authenticated registry is GHCR. Never forward this credential
        # to a token endpoint selected by an untrusted challenge or redirect.
        if (
            scheme.lower() != "bearer" or self.origin != "https://ghcr.io"
            or params.get("realm") != "https://ghcr.io/token" or params.get("service") != self.host
            or not self.username or not self.password
        ):
            raise PromotionError(f"Registry authentication challenge rejected for {image} (HTTP 401)")
        query = urlencode({"service": self.host, "scope": f"repository:{image}:pull,push"})
        basic = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
        status, _, data = request(
            "GET", f"{self.origin}/token?{query}",
            headers={"Authorization": f"Basic {basic}"}, timeout=self.timeout,
        )
        if status != 200:
            raise PromotionError(f"Registry token request failed for {image} (HTTP {status})")
        token = json.loads(data).get("token")
        if not isinstance(token, str) or not token:
            raise PromotionError(f"Registry returned no bearer token for {image}")
        return token

    def digest(self, name, tag):
        image = f"{self.namespace}/{name}"
        url = f"{self.origin}/v2/{image}/manifests/{tag}"
        headers = {"Accept": ", ".join(MANIFEST_TYPES), "Accept-Encoding": "identity"}
        if image in self.tokens:
            headers["Authorization"] = f"Bearer {self.tokens[image]}"
        status, response, data = request("GET", url, headers=headers, timeout=self.timeout)
        if status == 401:
            self.tokens[image] = self._bearer(response.get("WWW-Authenticate", ""), image)
            headers["Authorization"] = f"Bearer {self.tokens[image]}"
            status, response, data = request("GET", url, headers=headers, timeout=self.timeout)
        if status == 404:
            try:
                errors = json.loads(data)["errors"]
                codes = {error["code"] for error in errors}
            except (KeyError, TypeError, ValueError):
                codes = set()
            if codes and codes <= {"MANIFEST_UNKNOWN", "NAME_UNKNOWN"}:
                return None
        if status in (401, 403):
            problem = "authentication failed" if status == 401 else "authorization denied"
            raise PromotionError(f"Registry {problem} for {name}:{tag} (HTTP {status})")
        if status != 200:
            raise PromotionError(f"Registry manifest lookup failed for {name}:{tag} (HTTP {status})")
        if response.get_content_type() not in MANIFEST_TYPES:
            raise PromotionError(f"Registry returned a non-manifest response for {name}:{tag}")
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if response.get("Docker-Content-Digest", actual) != actual:
            raise PromotionError(f"Registry returned inconsistent manifest bytes for {name}:{tag}")
        return actual

    def copy(self, layout, name, tag, digest):
        flags = ["--to-plain-http"] if self.plain_http else []
        subprocess.run(
            ["oras", "copy", *flags, "--from-oci-layout", f"{layout}@{digest}",
             f"{self.repository}/{name}:{tag}"],
            check=True,
        )


class GitHub:
    def __init__(self, repository, token, *, api="https://api.github.com", uploads="https://uploads.github.com"):
        self.repository = repository
        self.api = api
        self.uploads = uploads
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _call(self, method, path, expected, *, payload=None, asset=None):
        headers = self.headers.copy()
        if asset is None:
            body = None if payload is None else json.dumps(payload).encode()
            if body is not None:
                headers["Content-Type"] = "application/json"
            status, response, data = request(method, self.api + path, headers=headers, body=body)
        else:
            with asset.open("rb") as stream:
                headers["Content-Type"] = "application/octet-stream"
                headers["Content-Length"] = str(os.fstat(stream.fileno()).st_size)
                status, response, data = request(method, self.uploads + path, headers=headers, body=stream, timeout=120)
        if status != expected:
            raise PromotionError(f"GitHub {method} {path} returned HTTP {status}; inspect state before retrying")
        return json.loads(data), response

    def _list(self, path):
        page = 1
        while True:
            batch, headers = self._call("GET", f"{path}?per_page=100&page={page}", 200)
            if not isinstance(batch, list):
                raise PromotionError("GitHub response was not a list")
            yield from batch
            if 'rel="next"' not in headers.get("Link", ""):
                return
            page += 1

    @property
    def releases(self):
        return f"/repos/{self.repository}/releases"

    def verify_tag(self, candidate):
        ref = f"refs/tags/{candidate.tag}"
        data, _ = self._call("GET", f"/repos/{self.repository}/git/ref/tags/{quote(candidate.tag, safe='')}", 200)
        if data.get("ref") != ref:
            raise PromotionError("GitHub tag lookup does not match the approved tag")
        obj = data["object"]
        seen = set()
        while obj["type"] == "tag":
            sha = obj["sha"]
            if not COMMIT.fullmatch(sha) or sha in seen or len(seen) >= 8:
                raise PromotionError("Invalid annotated tag chain")
            seen.add(sha)
            data, _ = self._call("GET", f"/repos/{self.repository}/git/tags/{sha}", 200)
            obj = data["object"]
        if obj["type"] != "commit" or obj["sha"] != candidate.revision:
            raise PromotionError("GitHub tag does not resolve to the reviewed source revision")

    def _validate_release(self, release, candidate, *, draft):
        state = "draft" if draft else "published release"
        if release.get("draft") is not draft:
            if draft:
                raise PromotionError("An existing published release will not be changed")
            raise PromotionError("GitHub did not confirm publication of the reviewed prerelease")
        if (
            release.get("tag_name") != candidate.tag or release.get("prerelease") is not True
            or (release.get("author") or {}).get("id") != PUBLISHER_ID
            or release.get("name") != candidate.tag or release.get("body") != candidate.notes(self.repository)
        ):
            raise PromotionError(f"The {state} is not bound to the approved workflow candidate")
        release_id = release.get("id")
        if type(release_id) is not int or release_id <= 0:
            raise PromotionError(f"GitHub {state} has an invalid release ID")
        return release_id

    def find_draft(self, candidate):
        # The tag endpoint returns published releases only. An authenticated list
        # includes drafts and lets us reject ambiguity before registry writes.
        matches = [release for release in self._list(self.releases) if release.get("tag_name") == candidate.tag]
        if any(release.get("draft") is not True for release in matches):
            raise PromotionError("An existing published release will not be changed")
        if len(matches) > 1:
            raise PromotionError("More than one release draft uses the approved tag")
        return self._validate_release(matches[0], candidate, draft=True) if matches else None

    def assert_draft(self, release_id, candidate):
        release, _ = self._call("GET", f"{self.releases}/{release_id}", 200)
        if self._validate_release(release, candidate, draft=True) != release_id:
            raise PromotionError("GitHub returned a different draft ID")

    def create_draft(self, candidate):
        release, _ = self._call("POST", self.releases, 201, payload={
            "tag_name": candidate.tag, "target_commitish": candidate.revision, "name": candidate.tag,
            "body": candidate.notes(self.repository), "draft": True, "prerelease": True, "make_latest": "false",
        })
        return self._validate_release(release, candidate, draft=True)

    def assets(self, release_id, candidate):
        names = set()
        for asset in self._list(f"{self.releases}/{release_id}/assets"):
            name = asset.get("name")
            if name in names or name not in candidate.hashes:
                raise PromotionError(f"Unexpected or duplicate draft asset {name!r}")
            self._validate_asset(asset, name, candidate)
            names.add(name)
        return names

    @staticmethod
    def _validate_asset(asset, name, candidate):
        if (
            asset.get("name") != name or asset.get("state") != "uploaded"
            or asset.get("size") != (candidate.directory / name).stat().st_size
            or asset.get("digest") != "sha256:" + candidate.hashes[name]
        ):
            raise PromotionError(f"Existing or returned release asset {name!r} is incomplete or differs from the reviewed bytes")

    def upload(self, release_id, name, candidate):
        self.assert_draft(release_id, candidate)
        asset, _ = self._call(
            "POST", f"{self.releases}/{release_id}/assets?{urlencode({'name': name})}", 201,
            asset=candidate.directory / name,
        )
        self._validate_asset(asset, name, candidate)

    def _require_full_inventory(self, release_id, candidate):
        missing = candidate.hashes.keys() - self.assets(release_id, candidate)
        if missing:
            raise PromotionError(f"Release inventory is missing: {', '.join(sorted(missing))}")

    def publish(self, release_id, candidate, verify_images):
        verify_images()
        self.verify_tag(candidate)
        if self.find_draft(candidate) != release_id:
            raise PromotionError("The reviewed release draft changed before publication")
        self.assert_draft(release_id, candidate)
        self._require_full_inventory(release_id, candidate)
        try:
            release, _ = self._call(
                "PATCH", f"{self.releases}/{release_id}", 200, payload={"draft": False, "make_latest": "false"},
            )
            if self._validate_release(release, candidate, draft=False) != release_id:
                raise PromotionError("GitHub confirmed a different release ID")
            published, _ = self._call("GET", f"{self.releases}/{release_id}", 200)
            if self._validate_release(published, candidate, draft=False) != release_id:
                raise PromotionError("GitHub returned a different published release ID")
            self._require_full_inventory(release_id, candidate)
            self.verify_tag(candidate)
            verify_images()
        except (PromotionError, KeyError, OSError, ValueError, TypeError, AttributeError) as exc:
            raise PromotionError(
                f"Publication integrity failure for {candidate.tag} (release {release_id}): {exc}. "
                "The release may be public. Inspect the release and registry before taking further action."
            ) from exc


def promote(candidate, layout, registry, github):
    github.verify_tag(candidate)
    draft = github.find_draft(candidate)
    if draft is not None:
        github.assets(draft, candidate)

    images = {}
    for line in (candidate.directory / "IMAGES.tsv").read_text().splitlines():
        name, digest, _ = line.split("\t")
        if name != "postgres":
            images[name] = digest

    def check(name, digest):
        current = registry.digest(name, candidate.version)
        if current is not None and current != digest:
            raise PromotionError(f"Refusing to overwrite conflicting image tag {name}:{candidate.version}")
        return current

    pending = [name for name, digest in images.items() if check(name, digest) is None]
    if pending:
        registry.login()
    for name in pending:
        digest = images[name]
        if check(name, digest) is None:
            registry.copy(layout, name, candidate.version, digest)
        if check(name, digest) != digest:
            raise PromotionError(f"Registry did not retain reviewed digest for {name}:{candidate.version}")

    current = github.find_draft(candidate)
    if draft is not None and draft != current:
        raise PromotionError("The reviewed release draft changed during image promotion")
    draft = github.create_draft(candidate) if current is None else current
    for name in sorted(candidate.hashes.keys() - github.assets(draft, candidate)):
        github.upload(draft, name, candidate)
    def verify_images():
        for name, digest in images.items():
            if check(name, digest) != digest:
                raise PromotionError(f"Reviewed image tag disappeared: {name}:{candidate.version}")

    github.publish(draft, candidate, verify_images)


def main():
    version, directory, stage, revision = sys.argv[1:]
    try:
        candidate = Candidate.load(
            Path(directory), version, revision,
            os.environ["INTRIQO_APPROVED_RUN"], os.environ["INTRIQO_APPROVED_MANIFEST"],
        )
        layout = Path(stage) / "oci"
        archive = candidate.directory / f"intriqo-{version}-images-linux-amd64.tar.gz"
        inventory = subprocess.check_output([
            sys.executable, str(Path(__file__).with_name("release-images.py")), str(archive),
            IMAGE_REPOSITORY, version, "--extract-oci", str(layout),
        ])
        if inventory != (candidate.directory / "IMAGES.tsv").read_bytes():
            raise PromotionError("OCI archive does not match the reviewed image inventory")
        registry = Registry(IMAGE_REPOSITORY, os.environ["GITHUB_ACTOR"], os.environ["GH_TOKEN"])
        github = GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
        promote(candidate, layout, registry, github)
    except (PromotionError, KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Candidate promotion stopped: {exc}")


if __name__ == "__main__":
    main()
