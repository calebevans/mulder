"""The absence checker must see lower layers hidden by later whiteouts."""

import gzip
import hashlib
import io
import json
import runpy
import tarfile
from pathlib import Path

import pytest

OCI = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/container-oci.py"))


def test_rejects_lower_layer_hidden_by_whiteout(tmp_path: Path) -> None:
    def descriptor(data: bytes, media_type: str) -> dict[str, object]:
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return {
            "digest": f"sha256:{digest}",
            "size": len(data),
            "mediaType": f"application/vnd.oci.image.{media_type}",
        }

    blobs = tmp_path / "blobs/sha256"
    blobs.mkdir(parents=True)
    layers = []
    diff_ids = []
    for path in ("usr/local/bin/claude", "usr/local/bin/.wh.claude"):
        contents = io.BytesIO()
        with tarfile.open(fileobj=contents, mode="w:") as archive:
            archive.addfile(tarfile.TarInfo(path))
        data = contents.getvalue()
        layers.append(descriptor(gzip.compress(data), "layer.v1.tar+gzip"))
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
        "config": descriptor(json.dumps(config).encode(), "config.v1+json"),
        "layers": layers,
    }
    (tmp_path / "index.json").write_text(
        json.dumps({"manifests": [descriptor(json.dumps(manifest).encode(), "manifest.v1+json")]})
    )
    options = {"arch": "amd64", "revision": None, "version": None, "lean": True}
    with pytest.raises(ValueError, match="Forbidden MCP layer payload: usr/local/bin/claude"):
        OCI["inspect_oci"](tmp_path, **options)
