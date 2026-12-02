"""Exercise the OCI checks on release layouts and hidden layer payloads."""

import gzip
import hashlib
import io
import json
import runpy
import tarfile
from pathlib import Path
from typing import Any

import pytest

OCI = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/container-oci.py"))


def write_blob(blobs: Path, data: bytes, media_type: str) -> dict[str, Any]:
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    return {"digest": f"sha256:{digest}", "size": len(data), "mediaType": media_type}


def write_image_json(blobs: Path, document: dict[str, Any], media_type: str) -> dict[str, Any]:
    return write_blob(
        blobs, json.dumps(document).encode(), f"application/vnd.oci.image.{media_type}"
    )


@pytest.mark.parametrize(
    ("scenario", "error"),
    [
        ("release", None),
        ("legacy", None),
        ("unmarked", "Unexpected platform"),
        ("wrong-subject", "does not reference the runtime image"),
        ("unknown-runtime", "Unexpected runtime descriptor platform"),
        ("marked-runtime", "Unexpected attestation descriptor platform"),
        ("whiteout", "Forbidden MCP layer payload: usr/local/bin/claude"),
    ],
)
def test_lean_oci_layout(tmp_path: Path, scenario: str, error: str | None) -> None:

    blobs = tmp_path / "blobs/sha256"
    blobs.mkdir(parents=True)
    layers = []
    diff_ids = []
    paths = (
        ("usr/local/bin/claude", "usr/local/bin/.wh.claude")
        if scenario == "whiteout"
        else ("usr/local/bin/mulder",)
    )
    for path in paths:
        contents = io.BytesIO()
        with tarfile.open(fileobj=contents, mode="w:") as archive:
            archive.addfile(tarfile.TarInfo(path))
        data = contents.getvalue()
        layers.append(
            write_blob(blobs, gzip.compress(data), "application/vnd.oci.image.layer.v1.tar+gzip")
        )
        diff_ids.append(f"sha256:{hashlib.sha256(data).hexdigest()}")

    config = {
        "os": "linux",
        "architecture": "amd64",
        "config": {
            "Entrypoint": ["mulder"],
            "Cmd": ["serve"],
            "User": "1000:1000",
            "WorkingDir": "/home/mulder",
            "Env": [
                "HOME=/home/mulder",
                "MULDER_ASSET_ROOT=/opt",
                "MULDER_YARA_RULES=/rules/yara",
            ],
            "Labels": {"io.modelcontextprotocol.server.name": "io.github.calebevans/mulder"},
        },
        "rootfs": {"diff_ids": diff_ids},
        "history": [],
    }
    manifest = {
        "config": write_image_json(blobs, config, "config.v1+json"),
        "layers": layers,
    }
    runtime = write_image_json(blobs, manifest, "manifest.v1+json")
    runtime["platform"] = (
        {"os": "unknown", "architecture": "unknown"}
        if scenario == "unknown-runtime"
        else {"os": "linux", "architecture": "amd64"}
    )
    if scenario == "marked-runtime":
        runtime["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
    subject = {field: runtime[field] for field in ("mediaType", "digest", "size")}
    if scenario == "wrong-subject":
        subject["digest"] = "sha256:" + "b" * 64
    attestation = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.docker.attestation.manifest.v1+json",
        "config": {
            **write_blob(blobs, b"{}", "application/vnd.oci.empty.v1+json"),
            "data": "e30=",
        },
        "layers": [write_blob(blobs, b"{}", "application/vnd.in-toto+json")],
        "subject": subject,
    }
    if scenario == "legacy":
        del attestation["artifactType"], attestation["subject"]
        attestation["config"] = write_image_json(
            blobs, {"architecture": "unknown", "os": "unknown"}, "config.v1+json"
        )
    metadata = write_image_json(blobs, attestation, "manifest.v1+json")
    metadata["platform"] = {"os": "unknown", "architecture": "unknown"}
    if scenario != "unmarked":
        metadata["annotations"] = {
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": subject["digest"],
        }
    (tmp_path / "index.json").write_text(json.dumps({"manifests": [runtime, metadata]}))
    options = {"arch": "amd64", "revision": None, "version": None, "lean": True}
    if error is None:
        assert OCI["inspect_oci"](tmp_path, **options)["architecture"] == "amd64"
    else:
        with pytest.raises(ValueError, match=error):
            OCI["inspect_oci"](tmp_path, **options)
