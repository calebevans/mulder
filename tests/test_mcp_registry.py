"""Offline checks for the lean MCP Registry publication contract."""

import importlib.util
import json
import sys
from copy import deepcopy
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/render-mcp-registry.py"
spec = importlib.util.spec_from_file_location("render_mcp_registry", SCRIPT)
assert spec is not None and spec.loader is not None
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)

DIGEST = "sha256:" + "a1" * 32
REVISION = "b2" * 20


@pytest.fixture
def schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Exercise the checksum and renderer offline with a minimal schema. The
    # workflow validates against the hashed official schema before uploading.
    path = tmp_path / "schema.json"
    path.write_text('{"properties":{"version":{"type":"string"}}}')
    monkeypatch.setattr(registry, "SCHEMA_HASH", registry.sha256(path.read_bytes()))
    return path


def test_render_and_launch(schema: Path) -> None:
    manifest = registry.render("1.7.0", DIGEST, schema)
    assert manifest == registry.render("1.7.0", DIGEST, schema)
    assert manifest["version"] == "1.7.0"
    assert registry.docker_launch(manifest, registry.EXAMPLE_PATHS) == [
        "docker",
        "run",
        "-i",
        "--rm",
        "--mount",
        "type=bind,source=/srv/mulder cases,target=/home/mulder/.mulder/cases",
        "--mount",
        "type=bind,source=/srv/forensic evidence,target=/evidence,readonly,"
        "bind-recursive=disabled",
        "ghcr.io/calebevans/mulder-mcp@" + DIGEST,
    ]


@pytest.mark.parametrize(
    ("version", "digest"),
    [
        ("v1.7.0", DIGEST),
        ("0.0.0", DIGEST),
        ("1.7.0-rc.1", DIGEST),
        ("1.7.0", "latest"),
        ("1.7.0", "sha256:" + "0" * 64),
    ],
)
def test_rejects_non_release_values(schema: Path, version: str, digest: str) -> None:
    with pytest.raises(ValueError, match="Expected"):
        registry.render(version, digest, schema)


def test_rejects_schema_drift(schema: Path) -> None:
    schema.write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        registry.render("1.7.0", DIGEST, schema)


@pytest.mark.parametrize("change", ["args", "evidence"])
def test_rejects_launch_drift(
    schema: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    manifest = json.loads(registry.TEMPLATE.read_bytes())
    package = manifest["packages"][0]
    if change == "args":
        package["packageArguments"] = [{"type": "positional", "value": "serve"}]
    else:
        argument = package["runtimeArguments"][1]
        argument["value"] = argument["value"].replace(",readonly", "")
    path = tmp_path / "server.json"
    path.write_text(json.dumps(manifest))
    monkeypatch.setattr(registry, "TEMPLATE", path)
    with pytest.raises(ValueError, match="package arguments|launch argument"):
        registry.render("1.7.0", DIGEST, schema)


@pytest.mark.parametrize("scenario", ["valid", "label", "leaf", "missing-platform", "tag-moved"])
def test_checks_public_index_and_platform_configs(
    monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    image = "application/vnd.oci.image.manifest.v1+json"
    index = "application/vnd.oci.image.index.v1+json"
    config = "application/vnd.oci.image.config.v1+json"
    tag = "v1.7.0"
    labels = {
        "io.modelcontextprotocol.server.name": registry.NAME,
        "org.opencontainers.image.source": registry.SOURCE,
        "org.opencontainers.image.version": tag,
        "org.opencontainers.image.revision": REVISION,
    }
    objects: dict[str, tuple[bytes, Message]] = {}

    def add(kind: str, data: object) -> str:
        body = json.dumps(data).encode()
        digest: str = "sha256:" + registry.sha256(body)
        headers = Message()
        headers["Docker-Content-Digest"] = digest
        objects[f"{kind}/{digest}"] = body, headers
        return digest

    children = {}
    for arch in ("amd64", "arm64"):
        platform_labels = labels.copy()
        if scenario == "label" and arch == "arm64":
            del platform_labels["io.modelcontextprotocol.server.name"]
        config_digest = add(
            "blobs",
            {
                "architecture": arch,
                "os": "linux",
                "config": {"Labels": platform_labels},
            },
        )
        children[arch] = add(
            "manifests",
            {
                "mediaType": image,
                "config": {"digest": config_digest, "mediaType": config},
            },
        )
    descriptors = [
        {"digest": digest, "mediaType": image, "platform": {"architecture": arch, "os": "linux"}}
        for arch, digest in children.items()
    ]
    descriptors.append(
        {
            "digest": DIGEST,
            "mediaType": image,
            "platform": {"architecture": "unknown", "os": "unknown"},
            "annotations": {
                "vnd.docker.reference.type": "attestation-manifest",
                "vnd.docker.reference.digest": children["amd64"],
            },
        }
    )
    if scenario == "missing-platform":
        del descriptors[1]
    tag_digest = (
        children["amd64"]
        if scenario == "leaf"
        else add("manifests", {"mediaType": index, "manifests": descriptors})
    )
    objects["manifests/1.7.0"] = objects[f"manifests/{tag_digest}"]

    def get(url: str, headers: dict[str, str] | None = None) -> tuple[bytes, Message]:
        if "/token?" in url:
            assert headers is None
            return b'{"token":"anonymous"}', Message()
        assert headers is not None and headers["Authorization"] == "Bearer anonymous"
        return objects[url.split("/mulder-mcp/")[1]]

    monkeypatch.setattr(registry, "get", get)
    if scenario == "valid":
        assert registry.public_image(tag, REVISION, tag_digest) == children
    else:
        with pytest.raises(ValueError, match="ownership|image index|Linux platforms|match"):
            registry.public_image(tag, REVISION, DIGEST if scenario == "tag-moved" else tag_digest)


@pytest.mark.parametrize("scenario", ["absent", "matching", "conflict", "deleted", "deprecated"])
def test_exact_registry_version(
    schema: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    manifest = registry.render("1.7.0", DIGEST, schema)
    existing = deepcopy(manifest)
    if scenario == "conflict":
        existing["description"] = "Different content"
    status = scenario if scenario in {"deleted", "deprecated"} else "active"

    def get(url: str) -> tuple[bytes, Message]:
        assert url.endswith("/io.github.calebevans%2Fmulder/versions/1.7.0?include_deleted=true")
        if scenario == "absent":
            raise HTTPError(url, 404, "Not Found", Message(), None)
        record = {
            "server": existing,
            "_meta": {"io.modelcontextprotocol.registry/official": {"status": status}},
        }
        return json.dumps(record).encode(), Message()

    monkeypatch.setattr(registry, "get", get)
    if scenario in {"absent", "matching"}:
        assert registry.registry_state(manifest) == scenario
    else:
        with pytest.raises(ValueError, match="already exists"):
            registry.registry_state(manifest)


@pytest.mark.parametrize("appears", [True, False])
def test_checks_ambiguous_submission(
    schema: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    appears: bool,
) -> None:
    manifest = registry.render("1.7.0", DIGEST, schema)
    path = tmp_path / "server.json"
    path.write_text(json.dumps(manifest))
    delays: list[int] = []
    states = iter(["absent", "matching"] if appears else ["absent"] * 4)
    monkeypatch.setattr(registry, "registry_state", lambda _: next(states))
    monkeypatch.setattr(registry.time, "sleep", delays.append)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "check", str(path), "--wait"])
    if appears:
        registry.main()
        assert capsys.readouterr().out == "matching\n"
        assert delays == [0, 2]
    else:
        with pytest.raises(ValueError, match="still absent"):
            registry.main()
        assert delays == [0, 2, 4, 8]


@pytest.mark.parametrize(
    "subject_name", ["ghcr.io/calebevans/mulder-mcp", "ghcr.io/calebevans/mulder"]
)
def test_provenance_binds_index_to_release(
    monkeypatch: pytest.MonkeyPatch, subject_name: str
) -> None:
    def gh_json(*args: str) -> list[object]:
        assert args == (
            "attestation",
            "verify",
            f"oci://{registry.IMAGE}@{DIGEST}",
            "--repo",
            registry.REPO,
            "--signer-workflow",
            f"{registry.REPO}/.github/workflows/release.yml",
            "--source-ref",
            "refs/tags/v1.7.0",
            "--source-digest",
            REVISION,
            "--deny-self-hosted-runners",
            "--format",
            "json",
        )
        return [
            {
                "verificationResult": {
                    "statement": {
                        "subject": [
                            {
                                "name": subject_name,
                                "digest": {"sha256": DIGEST.removeprefix("sha256:")},
                            },
                        ]
                    }
                },
            }
        ]

    monkeypatch.setattr(registry, "gh_json", gh_json)
    if subject_name == registry.IMAGE:
        assert registry.verify_provenance("v1.7.0", REVISION, DIGEST)
    else:
        with pytest.raises(ValueError, match="canonical image subject"):
            registry.verify_provenance("v1.7.0", REVISION, DIGEST)
