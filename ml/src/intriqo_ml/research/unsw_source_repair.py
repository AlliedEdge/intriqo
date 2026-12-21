"""Stage only three suspicious January captures from the official public share."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import time
from urllib.parse import urlsplit

from .dataset_qualification import stream_digest, write_json

SOURCE_ROOT = Path("/run/media/rayan/Workspace/08_Datasets/UNSW-NB15")
RECOVERY = SOURCE_ROOT / ".unsw-nb15-recovery/recover.py"
MANIFEST = SOURCE_ROOT / ".unsw-nb15-recovery/manifest.json"
OFFICIAL = "https://research.unsw.edu.au/projects/unsw-nb15-dataset"
NUMBERS = (21, 32, 52)
BUDGET = 6_000_000_000


def _recovery_module():
    spec = importlib.util.spec_from_file_location("unsw_recovery_for_phase04c", RECOVERY)
    if spec is None or spec.loader is None:
        raise RuntimeError("original acquisition helper unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stage(output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    helper = _recovery_module()
    manifest = json.loads(MANIFEST.read_text())
    listed = {row["path"]: row for row in manifest["files"]}
    folder = helper.SOURCE + "/pcap files/pcaps 22-1-2015"
    client = helper.SharePoint()
    folders, files = client.children(folder)
    if folders or len(files) != 53:
        raise ValueError("live official January inventory differs from recorded collection")
    remote = {row["Name"]: row for row in files}
    selected = []
    for number in NUMBERS:
        name = f"{number}.pcap"
        relative = f"pcap files/pcaps 22-1-2015/{name}"
        old = listed[relative]
        live = remote[name]
        if (live["ServerRelativeUrl"] != helper.SOURCE + "/" + relative or
            int(live["Length"]) != old["size"] or
            live["UniqueId"].lower() != old["id"].lower() or
            live["ETag"] != old["etag"]):
            raise ValueError(f"official inventory identity/version changed for {name}")
        selected.append((number, old, live))
    if sum(old["size"] for _, old, _ in selected) > BUDGET:
        raise ValueError("selected download size exceeds six GB budget")
    receipt = {"status": "STAGING", "official_project_url": OFFICIAL,
        "public_share": helper.SHARE, "inventory_source": manifest["source"],
        "budget_bytes": BUDGET, "actual_new_transfer_bytes": 0,
        "remote_inventory": [{"number": number, "size": old["size"],
            "unique_id": live["UniqueId"], "etag": live["ETag"],
            "created_utc": live.get("TimeCreated"),
            "modified_utc": live.get("TimeLastModified")}
            for number, old, live in selected], "files": []}
    receipt_path = output / "source_repair_receipt.json"
    write_json(receipt_path, receipt)
    for number, old, _ in selected:
        name = f"{number}.pcap"
        target = output / name
        partial = output / f"{name}.partial"
        digest = hashlib.sha256()
        count = 0
        url = helper.BASE + "/_layouts/15/download.aspx"
        with client.get(url, params={"SourceUrl": helper.SOURCE + "/" + old["path"]},
                        headers={"Accept-Encoding": "identity"}) as response:
            if response.status_code != 200:
                raise RuntimeError(f"official file {name} returned HTTP {response.status_code}")
            content_type = response.headers.get("Content-Type", "").lower()
            if content_type.startswith(("text/html", "application/xhtml+xml")):
                raise RuntimeError("official download returned a web page")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise RuntimeError("unexpected download content encoding")
            length = response.headers.get("Content-Length")
            if length is not None and int(length) != old["size"]:
                raise RuntimeError("download response length differs from official inventory")
            response_etag = response.headers.get("ETag")
            if response_etag and response_etag != old["etag"]:
                raise RuntimeError("official source ETag changed during download")
            with partial.open("xb") as sink:
                for block in response.iter_content(4 * 1024 * 1024):
                    if not block:
                        continue
                    count += len(block)
                    if receipt["actual_new_transfer_bytes"] + count > BUDGET or count > old["size"]:
                        raise RuntimeError("download transfer budget or expected size exceeded")
                    sink.write(block)
                    digest.update(block)
            response_host = urlsplit(response.url).hostname
        receipt["actual_new_transfer_bytes"] += count
        if count != old["size"]:
            raise RuntimeError(f"short official download for {name}: {count} bytes")
        partial.replace(target)
        original = SOURCE_ROOT / old["path"]
        local_sha = stream_digest(original, "sha256")
        record = {"number": number, "staged_path": str(target),
            "remote_size_bytes": old["size"], "downloaded_bytes": count,
            "remote_unique_id": old["id"], "remote_etag": old["etag"],
            "http_etag": response_etag, "response_host": response_host,
            "staged_sha256_locally_computed": digest.hexdigest(),
            "original_local_sha256": local_sha,
            "remote_authoritative_sha256_available": False,
            "staged_matches_original_local": digest.hexdigest() == local_sha}
        receipt["files"].append(record)
        write_json(receipt_path, receipt)
        print(json.dumps({"number": number, "bytes": count,
            "sha256": digest.hexdigest(), "matches_local": record["staged_matches_original_local"]}), flush=True)
    receipt["status"] = "THREE_SUSPICIOUS_OFFICIAL_FILES_STAGED"
    receipt["completed_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_json(receipt_path, receipt)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    stage(args.output)


if __name__ == "__main__":
    main()
