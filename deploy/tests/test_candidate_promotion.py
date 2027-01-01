"""Promotion regression tests. Set INTRIQO_TEST_REGISTRY to a disposable loopback registry."""

from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4


DEPLOY = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("candidate_promotion", DEPLOY / "candidate-promotion.py")
promotion = module_from_spec(spec)
sys.modules[spec.name] = promotion
spec.loader.exec_module(promotion)
VERSION = "0.1.0-rc10"
NATIVE_ASSET = f"intriqo-native_{VERSION}_amd64.deb"
REVISION = "1234" * 10
REPOSITORY = "AlliedEdge/intriqo"
REGISTRY = os.getenv("INTRIQO_TEST_REGISTRY")
EXACT = os.getenv("INTRIQO_TEST_CANDIDATE")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def fixture_candidate(path):
    directory = path / "candidate"
    directory.mkdir()
    layout = path / "oci"
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')

    def blob(data, media_type):
        if not isinstance(data, bytes):
            data = json.dumps(data, separators=(",", ":")).encode()
        checksum = digest(data)
        (blobs / checksum.split(":")[1]).write_bytes(data)
        return dict(mediaType=media_type, size=len(data), digest=checksum)

    images, descriptors, configs = {}, [], {}
    for name in ("app", "engine", "worker", "ml"):
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            member = tarfile.TarInfo("fixture")
            member.size = len(name)
            archive.addfile(member, io.BytesIO(name.encode()))
        layer = blob(gzip.compress(tar.getvalue(), mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")
        config = blob({
            "architecture": "amd64", "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [digest(tar.getvalue())]},
        }, "application/vnd.oci.image.config.v1+json")
        manifest_type = "application/vnd.oci.image.manifest.v1+json"
        manifest = blob(dict(schemaVersion=2, mediaType=manifest_type, config=config, layers=[layer]), manifest_type)
        manifest["annotations"] = {"org.opencontainers.image.ref.name": name}
        descriptors.append(manifest)
        images[name] = manifest["digest"]
        configs[name] = config["digest"]
    (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": descriptors}))
    (directory / "RELEASE-NOTES.md").write_text("Reviewed test bytes\n")
    (directory / "IMAGES.tsv").write_text("".join(
        f"{name}\t{image}\t{configs[name]}\n" for name, image in images.items()
    ))
    (directory / "PROVENANCE.json").write_text(json.dumps({
        "version": VERSION, "source_revision": REVISION, "image_repository": promotion.IMAGE_REPOSITORY,
        "native_package": {"filename": NATIVE_ASSET, "version": "0.1.0~rc10", "architecture": "amd64"},
    }))
    (directory / f"intriqo-{VERSION}-images-linux-amd64.tar.gz").write_bytes(b"fixture archive")
    for name in (NATIVE_ASSET, "NATIVE-WHEELS.sha256", f"intriqo-{VERSION}-compose.tar.gz",
                 *(f"{n}.spdx.json" for n in (*images, "postgres", "native"))):
        (directory / name).write_bytes(b"fixture asset")
    hashes = "".join(f"{digest(p.read_bytes())[7:]}  {p.name}\n" for p in sorted(directory.iterdir()))
    (directory / "SHA256SUMS").write_text(hashes)
    candidate = promotion.Candidate.load(directory, VERSION, REVISION, "9876", digest(hashes.encode())[7:])
    return candidate, layout, images, configs


@contextmanager
def serve(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        worker.join()


class HttpFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body, headers=None):
        body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class GitHubFixture:
    def __init__(self, candidate):
        self.candidate = candidate
        self.repo = f"/repos/{REPOSITORY}"
        self.release = None
        self.assets = {}
        self.writes = []
        self.fault = None
        self.tag_target = candidate.revision
        self.second_page = False
        self.normalize_names = False

    def draft(self, **overrides):
        return dict({
            "author": {"id": promotion.PUBLISHER_ID},
            "tag_name": self.candidate.tag, "name": self.candidate.tag,
            "draft": True, "prerelease": True, "body": self.candidate.notes(REPOSITORY),
            "id": 73,
        }, **overrides)

    def handle(self, req):
        if req.headers.get("Authorization") != "Bearer local-test-only":
            return req.reply(403, {})
        target = urlsplit(req.path)
        path = target.path.removeprefix(self.repo)
        page = parse_qs(target.query).get("page")
        if req.command == "GET":
            if path == f"/git/ref/tags/{self.candidate.tag}":
                return req.reply(200, {"ref": f"refs/tags/{self.candidate.tag}",
                                       "object": {"type": "tag", "sha": "a" * 40}})
            if path == "/git/tags/" + "a" * 40:
                return req.reply(200, {"object": {"type": "commit", "sha": self.tag_target}})
            if path == "/releases":
                if self.second_page and page == ["1"]:
                    return req.reply(200, [{"tag_name": "old"}], {"Link": '<releases?page=2>; rel="next"'})
                return req.reply(200, [self.release] if self.release else [])
            if path == "/releases/73":
                if self.fault == "missing-before-publish" and len(self.assets) == len(self.candidate.hashes):
                    self.assets.pop("SHA256SUMS")
                return req.reply(200, self.release)
            if path == "/releases/73/assets":
                return req.reply(200, list(self.assets.values()))
        if req.command == "POST" and path == "/releases":
            payload = json.loads(req.rfile.read(int(req.headers["Content-Length"])))
            if self.release:
                return req.reply(422, {})
            assert payload["target_commitish"] == self.candidate.revision
            assert payload["draft"] is True and payload["prerelease"] is True
            self.release = self.draft(**payload)
            self.writes.append("create")
            return req.reply(502 if self.fault == "create-response" else 201, self.release)
        if req.command == "POST" and path == "/releases/73/assets":
            assert self.release["draft"] is True
            name = parse_qs(target.query)["name"][0]
            if self.normalize_names:
                name = re.sub(r"[^a-zA-Z0-9_+@-]+", ".", name)
            length = int(req.headers["Content-Length"])
            sha = hashlib.sha256()
            remaining = length
            while remaining:
                part = req.rfile.read(min(1024 * 1024, remaining))
                assert part
                sha.update(part)
                remaining -= len(part)
            if name in self.assets:
                return req.reply(422, {})
            self.writes.append(name)
            if self.fault == "starter":
                self.assets[name] = {"name": name, "size": 0, "state": "starter"}
                return req.reply(502, {})
            if self.fault == "upload-before-store":
                return req.reply(502, {})
            self.assets[name] = {
                "name": name, "size": length, "state": "uploaded", "digest": "sha256:" + sha.hexdigest(),
            }
            interrupted = self.fault == "upload-response" or (
                self.fault == "native-upload-response" and name == NATIVE_ASSET
            )
            return req.reply(502 if interrupted else 201, self.assets[name])
        if req.command == "PATCH" and path == "/releases/73":
            assert json.loads(req.rfile.read(int(req.headers["Content-Length"]))) == {"draft": False, "make_latest": "false"}
            assert self.release["draft"] is True
            self.writes.append("publish")
            self.release["draft"] = False
            confirmed = self.release.copy()
            if self.fault == "missing-after-publish":
                self.assets.pop("SHA256SUMS")
            if self.fault == "digest-after-publish":
                self.assets["SHA256SUMS"]["digest"] = "sha256:" + "0" * 64
            if self.fault == "metadata-after-publish":
                self.release["body"] = "changed after publication"
            if self.fault == "tag-after-publish":
                self.tag_target = "b" * 40
            return req.reply(502 if self.fault == "publish-response" else 200, confirmed)
        self.writes.append(f"UNEXPECTED {req.command} {path}")
        return req.reply(500, {})

    @contextmanager
    def client(self):
        fixture = self

        class Handler(HttpFixture):
            do_GET = do_POST = do_PATCH = do_DELETE = lambda self: fixture.handle(self)

        with serve(Handler) as origin:
            yield promotion.GitHub(REPOSITORY, "local-test-only", api=origin, uploads=origin)


class StatusTests(unittest.TestCase):
    def test_http_errors_and_unrecognized_404_do_not_mean_absence(self):
        for status, data in [(401, {}), (403, {}), (404, {}), (429, {}), (503, {})]:
            class Handler(HttpFixture):
                def do_GET(self):
                    self.reply(status, data)
            with self.subTest(status=status), serve(Handler) as url:
                reg = promotion.Registry(url.removeprefix("http://") + "/fixture", scheme="http")
                with self.assertRaisesRegex(promotion.PromotionError, f"HTTP {status}"):
                    reg.digest("app", VERSION)

    def test_transport_and_timeout_are_not_absence(self):
        with socket.socket() as unavailable:
            unavailable.bind(("127.0.0.1", 0))
            reg = promotion.Registry(f"127.0.0.1:{unavailable.getsockname()[1]}/fixture", scheme="http")
            with self.assertRaisesRegex(promotion.PromotionError, "transport failure"):
                reg.digest("app", VERSION)

        class Handler(HttpFixture):
            def do_GET(self):
                time.sleep(0.25)
                self.reply(404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]})
        with serve(Handler) as url:
            reg = promotion.Registry(url.removeprefix("http://") + "/fixture", scheme="http", timeout=0.05)
            with self.assertRaisesRegex(promotion.PromotionError, "transport timeout"):
                reg.digest("app", VERSION)

    def test_ghcr_bearer_scope_and_untrusted_challenge(self):
        headers = {"WWW-Authenticate": ('Bearer realm="https://ghcr.io/token",service="ghcr.io",'
                                         'scope="repository:alliededge/intriqo/app:pull"')}
        with patch.object(promotion, "request", side_effect=[
            (401, headers, b"{}"), (200, {}, b'{"token":"registry-fixture"}'), (404, {}, b'{"errors":[{"code":"NAME_UNKNOWN"}]}'),
        ]) as request:
            reg = promotion.Registry(promotion.IMAGE_REPOSITORY, "actor", "fixture")
            self.assertIsNone(reg.digest("app", VERSION))
            self.assertIn("scope=repository%3Aalliededge%2Fintriqo%2Fapp%3Apull%2Cpush", request.call_args_list[1].args[1])
            self.assertEqual(request.call_args_list[2].kwargs["headers"]["Authorization"], "Bearer registry-fixture")
        with patch.object(promotion, "request", return_value=(
            401, {"WWW-Authenticate": 'Bearer realm="https://untrusted.invalid/token",service="ghcr.io"'}, b"{}"
        )) as request:
            reg = promotion.Registry(promotion.IMAGE_REPOSITORY, "actor", "fixture")
            with self.assertRaisesRegex(promotion.PromotionError, "challenge rejected"):
                reg.digest("app", VERSION)
            self.assertEqual(request.call_count, 1)

    def test_bad_approval_and_changed_asset(self):
        with TemporaryDirectory() as temporary:
            candidate, _, _, _ = fixture_candidate(Path(temporary))
            args = (candidate.directory, VERSION, REVISION, candidate.approved_run)
            with self.assertRaisesRegex(promotion.PromotionError, "approved hash"):
                promotion.Candidate.load(*args, "0" * 64)
            (candidate.directory / "RELEASE-NOTES.md").write_bytes(b"changed")
            with self.assertRaisesRegex(promotion.PromotionError, "Checksum mismatch"):
                promotion.Candidate.load(*args, candidate.manifest)

    def test_promotion_shell_rejects_unapproved_dispatch_and_invalid_version(self):
        env = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
        env.update(GITHUB_REPOSITORY=REPOSITORY, GITHUB_REF=f"refs/tags/v{VERSION}",
                   GITHUB_EVENT_NAME="push", INTRIQO_APPROVED_MANIFEST="a" * 64, INTRIQO_APPROVED_RUN="123")
        for version, edits in [
            (VERSION, {"GITHUB_EVENT_NAME": "workflow_dispatch"}),
            (VERSION, {"INTRIQO_APPROVED_RUN": ""}),
            ("0.1.0", {"GITHUB_REF": "refs/tags/v0.1.0"}),
        ]:
            with self.subTest(version=version, edits=edits):
                result = subprocess.run(["bash", str(DEPLOY / "promote-candidate.sh"), version, "."], env=env | edits)
                self.assertNotEqual(result.returncode, 0)


@unittest.skipUnless(REGISTRY, "requires a disposable registry started on loopback")
class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.candidate, self.layout, self.images, self.configs = fixture_candidate(self.path)
        self.repository = f"{REGISTRY}/promotion-{uuid4().hex[:12]}"
        self.registry = promotion.Registry(self.repository, scheme="http")
        self.github = GitHubFixture(self.candidate)

    def promote(self, github, layout=None):
        promotion.promote(self.candidate, layout or self.layout, self.registry, github)

    def verify_published(self):
        self.assertFalse(self.github.release["draft"])
        self.assertEqual(set(self.github.assets), set(self.candidate.hashes))
        for name, expected in self.images.items():
            self.assertEqual(self.registry.digest(name, VERSION), expected)

    def test_clean_registry_and_published_release_protection(self):
        with self.github.client() as github:
            self.assertIsNone(self.registry.digest("app", VERSION))
            self.promote(github)
            self.verify_published()
            writes = self.github.writes.copy()
            with self.assertRaisesRegex(promotion.PromotionError, "published release"):
                self.promote(github)
            self.assertEqual(self.github.writes, writes)

    def test_conflicting_digest_stops_before_copy_or_draft(self):
        self.registry.copy(self.layout, "engine", VERSION, self.images["app"])
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "conflicting image tag"):
                self.promote(github)
        self.assertEqual(self.github.writes, [])
        self.assertEqual(self.registry.digest("engine", VERSION), self.images["app"])
        self.assertIsNone(self.registry.digest("app", VERSION))

    def test_interrupted_image_upload_reuses_matching_tag(self):
        broken = self.path / "incomplete-oci"
        missing = self.configs["engine"].split(":")[1]
        shutil.copytree(self.layout, broken, ignore=shutil.ignore_patterns(missing))
        with self.github.client() as github, patch.object(self.registry, "copy", wraps=self.registry.copy) as copying:
            with self.assertRaises(subprocess.CalledProcessError):
                self.promote(github, layout=broken)
            self.assertEqual(self.github.writes, [])
            self.assertEqual(self.registry.digest("app", VERSION), self.images["app"])
            self.assertIsNone(self.registry.digest("engine", VERSION))
            copying.reset_mock()
            self.promote(github)
            self.assertEqual([c.args[1] for c in copying.call_args_list], ["engine", "worker", "ml"])
        self.verify_published()

    def test_resume_draft_after_create_response_lost(self):
        self.github.fault = "create-response"
        self.github.second_page = True
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "HTTP 502"):
                self.promote(github)
            self.assertEqual(self.github.writes, ["create"])
            self.github.fault = None
            self.promote(github)
        self.verify_published()
        self.assertEqual(self.github.writes.count("create"), 1)

    def test_resume_asset_upload_after_response_lost(self):
        self.github.fault = "upload-response"
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "HTTP 502"):
                self.promote(github)
            saved = self.github.assets.copy()
            self.assertEqual(len(saved), 1)
            self.github.fault = None
            self.promote(github)
        self.verify_published()
        for name, entry in saved.items():
            self.assertIs(self.github.assets[name], entry)
            self.assertEqual(self.github.writes.count(name), 1)

    def test_native_filename_survives_normalization_and_interrupted_upload(self):
        self.github.normalize_names = True
        self.github.fault = "native-upload-response"
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "HTTP 502"):
                self.promote(github)
            saved = self.github.assets[NATIVE_ASSET]
            self.github.fault = None
            self.promote(github)
        self.verify_published()
        self.assertIs(self.github.assets[NATIVE_ASSET], saved)
        self.assertEqual(self.github.writes.count(NATIVE_ASSET), 1)

    def test_missing_asset_at_final_draft_check_blocks_publish(self):
        self.github.fault = "missing-before-publish"
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "inventory is missing: SHA256SUMS"):
                self.promote(github)
        self.assertTrue(self.github.release["draft"])
        self.assertNotIn("publish", self.github.writes)

    def test_post_publication_integrity_failures_never_trigger_writes_on_retry(self):
        for failure, diagnostic in (
            ("missing-after-publish", "inventory is missing: SHA256SUMS"),
            ("digest-after-publish", "release asset 'SHA256SUMS'"),
            ("metadata-after-publish", "published release is not bound"),
            ("tag-after-publish", "tag does not resolve"),
            ("publish-response", "returned HTTP 502"),
        ):
            with self.subTest(failure=failure):
                self.github = GitHubFixture(self.candidate)
                self.github.fault = failure
                with self.github.client() as github:
                    with self.assertRaisesRegex(
                        promotion.PromotionError, f"Publication integrity failure.*{diagnostic}",
                    ):
                        self.promote(github)
                    self.assertFalse(self.github.release["draft"])
                    writes = self.github.writes.copy()
                    self.assertEqual(writes.count("publish"), 1)
                    with self.assertRaisesRegex(promotion.PromotionError, "published release|tag does not resolve"):
                        self.promote(github)
                    self.assertEqual(self.github.writes, writes)

    def test_resume_asset_when_interruption_left_no_asset(self):
        self.github.fault = "upload-before-store"
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "HTTP 502"):
                self.promote(github)
            self.assertEqual(self.github.assets, {})
            self.github.fault = None
            self.promote(github)
        self.verify_published()

    def test_starter_asset_blocks_retry_without_deletion(self):
        self.github.fault = "starter"
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "HTTP 502"):
                self.promote(github)
            writes = self.github.writes.copy()
            self.github.fault = None
            with self.assertRaisesRegex(promotion.PromotionError, "release asset .* is incomplete"):
                self.promote(github)
        self.assertEqual(self.github.writes, writes)
        self.assertEqual(next(iter(self.github.assets.values()))["state"], "starter")

    def test_human_draft_altered_marker_and_changed_tag_are_rejected(self):
        with self.github.client() as github:
            for overrides in ({"author": {"id": 1}}, {"body": "unreviewed"}, {"prerelease": False}):
                self.github.release = self.github.draft(**overrides)
                with self.assertRaisesRegex(promotion.PromotionError, "not bound"):
                    self.promote(github)
            self.github.release = None
            self.github.tag_target = "b" * 40
            with self.assertRaisesRegex(promotion.PromotionError, "tag does not resolve"):
                self.promote(github)
        self.assertEqual(self.github.writes, [])
        self.assertIsNone(self.registry.digest("app", VERSION))

    def test_conflicting_and_extra_assets_block_before_registry_writes(self):
        self.github.release = self.github.draft()
        self.github.assets = {"SHA256SUMS": {
            "name": "SHA256SUMS", "state": "uploaded", "size": (self.candidate.directory / "SHA256SUMS").stat().st_size,
            "digest": "sha256:" + "0" * 64,
        }}
        with self.github.client() as github:
            with self.assertRaisesRegex(promotion.PromotionError, "differs"):
                self.promote(github)
            self.github.assets = {"other.zip": {"name": "other.zip"}}
            with self.assertRaisesRegex(promotion.PromotionError, "Unexpected"):
                self.promote(github)
        self.assertEqual(self.github.writes, [])
        self.assertIsNone(self.registry.digest("app", VERSION))

    @unittest.skipUnless(EXACT, "requires the exact packaged release candidate")
    def test_exact_candidate(self):
        directory = Path(EXACT)
        provenance = json.loads((directory / "PROVENANCE.json").read_bytes())
        version = provenance["version"]
        self.candidate = promotion.Candidate.load(
            directory, version, provenance["source_revision"], "9876",
            digest((directory / "SHA256SUMS").read_bytes())[7:],
        )
        self.github = GitHubFixture(self.candidate)
        layout = self.path / "exact-oci"
        archive = directory / f"intriqo-{version}-images-linux-amd64.tar.gz"
        inventory = subprocess.check_output([
            sys.executable, str(DEPLOY / "release-images.py"), str(archive),
            promotion.IMAGE_REPOSITORY, version, "--extract-oci", str(layout),
        ])
        self.assertEqual(inventory, (directory / "IMAGES.tsv").read_bytes())
        self.github.normalize_names = True
        with self.github.client() as github:
            self.promote(github, layout=layout)
        self.assertFalse(self.github.release["draft"])
        self.assertEqual(set(self.github.assets), set(self.candidate.hashes))
        for line in inventory.decode().splitlines():
            name, expected, _ = line.split("\t")
            if name != "postgres":
                self.assertEqual(self.registry.digest(name, version), expected)
                print(f"Exact candidate {name} preserved {expected}")


if __name__ == "__main__":
    unittest.main()
