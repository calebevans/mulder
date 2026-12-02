"""Inspect native build exports before comparing the two Mulder images."""

import argparse
import contextlib
import gzip
import hashlib
import io
import json
import posixpath
import re
import tarfile
from pathlib import Path, PurePosixPath
from typing import IO, Any, Protocol, cast

FORBIDDEN_PACKAGE = re.compile(r"^(?:claude_agent_sdk|litellm)(?:[-_.]|$)")
FORBIDDEN_SCRIPT = re.compile(
    r"(?:claude-agent-sdk|claude_agent_sdk|/opt/litellm|mulder-investigation)"
    r"|install[^\n]*\s+(?:litellm|claude)(?=[\s'\"]|$)"
)


def forbidden(name: str) -> bool:
    parts = PurePosixPath(posixpath.normpath("/" + name.lstrip("/"))).parts[1:]
    return (
        any(
            part in {"claude", "claude.exe", "litellm", "mulder-investigation", ".mcp.json"}
            for part in parts
        )
        or any(
            part == "mulder"
            and parts[i + 1 : i + 2]
            and (
                parts[i + 1] in {"cli.py", "orchestrator", "prompts"}
                or parts[i + 1 : i + 3] == ("data", "mcp.json")
            )
            for i, part in enumerate(parts)
        )
        or any(
            part in {"site-packages", "dist-packages"}
            and i + 1 < len(parts)
            and FORBIDDEN_PACKAGE.match(parts[i + 1])
            for i, part in enumerate(parts)
        )
    )


class Readable(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class Reader(io.RawIOBase):
    def __init__(self, contents: Readable) -> None:
        super().__init__()
        self.contents = contents
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, size: int = -1) -> bytes:
        data = self.contents.read(size)
        self.size += len(data)
        self.digest.update(data)
        return data


def inspect_tar(contents: Reader, *, lean: bool) -> None:
    with tarfile.open(fileobj=contents, mode="r|") as archive:
        for entry in archive:
            if not lean:
                continue
            links = [entry.name]
            if entry.issym():
                links.append(posixpath.join(posixpath.dirname(entry.name), entry.linkname))
            elif entry.islnk():
                links.append(entry.linkname)
            for name in links:
                if forbidden(name):
                    raise ValueError(f"Forbidden MCP layer payload: {entry.name} -> {name}")
            if entry.isfile() and "/mulder_mcp_image-" in entry.name:
                if entry.name.endswith(".dist-info/RECORD"):
                    record_file = archive.extractfile(entry)
                    assert record_file is not None
                    record = record_file.read().decode()
                    if any(forbidden(row.split(",", 1)[0]) for row in record.splitlines()):
                        raise ValueError("Forbidden MCP payload in installed wheel RECORD")
                if entry.name.endswith(".dist-info/METADATA"):
                    metadata_file = archive.extractfile(entry)
                    assert metadata_file is not None
                    metadata = metadata_file.read().decode()
                    if re.search(
                        r"^Requires-Dist:\s*(claude-agent-sdk|litellm)\b", metadata, re.M
                    ):
                        raise ValueError("Forbidden MCP dependency in installed wheel metadata")
            if (
                entry.isfile()
                and entry.name.endswith(".whl")
                and (entry.name.startswith(("app/", "dist/")) or "mulder" in entry.name.lower())
            ):
                raise ValueError(f"Unexpected bundled application wheel: {entry.name}")
    while contents.read(1024 * 1024):
        pass


def verify(reader: Reader, descriptor: dict[str, Any]) -> None:
    if f"sha256:{reader.digest.hexdigest()}" != descriptor["digest"]:
        raise ValueError(f"Digest mismatch for {descriptor['digest']}")
    if reader.size != descriptor["size"]:
        raise ValueError(f"Size mismatch for {descriptor['digest']}")


def blob_name(descriptor: dict[str, Any]) -> str:
    algorithm, digest = descriptor["digest"].split(":")
    if algorithm != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"Invalid blob digest: {descriptor['digest']}")
    return f"blobs/{algorithm}/{digest}"


def inspect_oci(
    path: Path,
    *,
    lean: bool,
    arch: str,
    revision: str | None,
    version: str | None,
) -> dict[str, Any]:
    with contextlib.ExitStack() as stack:
        if path.is_dir():

            def open_blob(name: str) -> IO[bytes]:
                return (path / name).open("rb")
        else:
            archive = stack.enter_context(tarfile.open(path, "r:"))

            def open_blob(name: str) -> IO[bytes]:
                file = archive.extractfile(name)
                if file is None:
                    raise ValueError(f"Missing OCI blob {name}")
                return file

        def read_json(descriptor: dict[str, Any]) -> dict[str, Any]:
            with open_blob(blob_name(descriptor)) as file:
                contents = Reader(file)
                result = json.loads(contents.read())
            verify(contents, descriptor)
            return cast(dict[str, Any], result)

        with open_blob("index.json") as file:
            index = json.load(file)
        descriptors = index["manifests"]
        # Buildx can wrap native images with one extra index plus attestations.
        if len(descriptors) == 1 and descriptors[0]["mediaType"].endswith("image.index.v1+json"):
            descriptors = read_json(descriptors[0])["manifests"]
        images = []
        runtime_digests = set()
        attestation_subjects = set()
        for descriptor in descriptors:
            manifest = read_json(descriptor)
            config = read_json(manifest["config"])
            platform = (config.get("os"), config.get("architecture"))
            annotations = descriptor.get("annotations", {})
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                subject = annotations.get("vnd.docker.reference.digest")
                descriptor_platform = descriptor.get("platform", {})
                if descriptor_platform != {"os": "unknown", "architecture": "unknown"}:
                    raise ValueError("Unexpected attestation descriptor platform")
                if platform != ("unknown", "unknown") and not (
                    config == {}
                    and manifest["config"]["mediaType"] == "application/vnd.oci.empty.v1+json"
                    and manifest.get("artifactType")
                    == "application/vnd.docker.attestation.manifest.v1+json"
                    and manifest.get("subject", {}).get("digest") == subject
                ):
                    raise ValueError("Unexpected attestation manifest configuration")
                attestation_subjects.add(subject)
                continue
            descriptor_platform = descriptor.get("platform")
            if platform != ("linux", arch):
                raise ValueError(f"Unexpected platform {platform}")
            if (
                descriptor_platform is not None
                and (descriptor_platform.get("os"), descriptor_platform.get("architecture"))
                != platform
            ):
                raise ValueError(f"Unexpected runtime descriptor platform {descriptor_platform}")
            images.append((manifest, config))
            runtime_digests.add(descriptor["digest"])
        if len(images) != 1:
            raise ValueError(f"Expected one {arch} image, got {len(images)}")
        if not attestation_subjects <= runtime_digests:
            raise ValueError("Attestation descriptor does not reference the runtime image")

        manifest, config = images[0]
        settings = config["config"]
        labels = settings.get("Labels") or {}
        if revision is not None and labels.get("org.opencontainers.image.revision") != revision:
            raise ValueError("Incorrect image revision label")
        if version is not None and labels.get("org.opencontainers.image.version") != version:
            raise ValueError("Incorrect image version label")
        if lean:
            if labels.get("io.modelcontextprotocol.server.name") != "io.github.calebevans/mulder":
                raise ValueError("Incorrect MCP Registry owner label")
            expected = {
                "Entrypoint": ["mulder"],
                "Cmd": ["serve"],
                "User": "1000:1000",
                "WorkingDir": "/home/mulder",
            }
            if any(settings.get(key) != value for key, value in expected.items()):
                raise ValueError(f"Incorrect MCP runtime settings: {settings}")
            if not {
                "HOME=/home/mulder",
                "MULDER_ASSET_ROOT=/opt",
                "MULDER_YARA_RULES=/rules/yara",
            } <= set(settings["Env"]):
                raise ValueError("Required MCP environment missing")
            if any(
                re.match(r"(MULDER_CWD|ANTHROPIC_.*|LITELLM_.*|GOOGLE_.*)=", env)
                for env in settings["Env"]
            ):
                raise ValueError("Unexpected investigation environment")
            if settings.get("Volumes"):
                raise ValueError("Unexpected anonymous volumes")
            for step in config["history"]:
                if FORBIDDEN_SCRIPT.search(step.get("created_by", "")):
                    raise ValueError(f"Forbidden MCP image history: {step}")
        elif settings.get("Entrypoint") != ["entrypoint.sh"] or settings.get("Cmd") != [
            "mulder",
            "investigate",
        ]:
            raise ValueError("Incorrect default full image command")

        diff_ids = config["rootfs"]["diff_ids"]
        layers = {}
        for layer, diff_id in zip(manifest["layers"], diff_ids, strict=True):
            with open_blob(blob_name(layer)) as file:
                compressed = Reader(file)
                if layer["mediaType"].endswith(("+gzip", ".gzip")):
                    with gzip.GzipFile(fileobj=compressed, mode="rb") as contents:
                        unpacked = Reader(contents)
                        inspect_tar(unpacked, lean=lean)
                elif layer["mediaType"].endswith(".tar"):
                    unpacked = compressed
                    inspect_tar(unpacked, lean=lean)
                else:
                    raise ValueError(f"Unsupported layer encoding: {layer['mediaType']}")
            verify(compressed, layer)
            if f"sha256:{unpacked.digest.hexdigest()}" != diff_id:
                raise ValueError(f"Unpacked layer digest mismatch: {diff_id}")
            layers[layer["digest"]] = {"compressed": compressed.size, "unpacked": unpacked.size}
        return {"architecture": arch, "layers": layers}


def compare(full: dict[str, Any], lean: dict[str, Any]) -> dict[str, dict[str, int]]:
    if full["architecture"] != lean["architecture"]:
        raise ValueError("Image architectures do not match")
    full_layers, lean_layers = full["layers"], lean["layers"]
    shared = {digest: full_layers[digest] for digest in full_layers.keys() & lean_layers.keys()}
    result = {}
    for metric in ("compressed", "unpacked"):
        sizes = [
            sum(layer[metric] for layer in layers.values())
            for layers in (full_layers, lean_layers, shared)
        ]
        if sizes[1] >= sizes[0]:
            raise ValueError(f"MCP image {metric} size did not decrease: {sizes}")
        result[metric] = dict(
            zip(("full", "mcp", "shared", "saved"), [*sizes, sizes[0] - sizes[1]], strict=True)
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--lean", action="store_true")
    parser.add_argument("--revision")
    parser.add_argument("--version")
    parser.add_argument("--compare", type=Path, metavar="FULL_REPORT")
    args = parser.parse_args()
    result = inspect_oci(
        args.archive, lean=args.lean, arch=args.arch, revision=args.revision, version=args.version
    )
    if args.compare:
        result["sizes"] = compare(json.loads(args.compare.read_text()), result)
    print(json.dumps(result, indent=2))
