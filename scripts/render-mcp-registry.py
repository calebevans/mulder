"""Render the MCP Registry payload and verify the inputs to publication."""

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import time
from email.message import Message
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

REPO = "calebevans/mulder"
SOURCE = f"https://github.com/{REPO}"
IMAGE = f"ghcr.io/{REPO}-mcp"
NAME = "io.github.calebevans/mulder"
SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
SCHEMA_HASH = "3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0"
REGISTRY = "https://registry.modelcontextprotocol.io"
ENVIRONMENT = "mcp-registry-publish"
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
DIGEST = r"sha256:[0-9a-f]{64}"
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
IMAGE_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
CONFIG_TYPES = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
}
MOUNTS = {
    "mulder_cases_dir": "type=bind,source={mulder_cases_dir},target=/home/mulder/.mulder/cases",
    "mulder_evidence_dir": (
        "type=bind,source={mulder_evidence_dir},target=/evidence,readonly,bind-recursive=disabled"
    ),
}
EXAMPLE_PATHS = {
    "mulder_cases_dir": "/srv/mulder cases",
    "mulder_evidence_dir": "/srv/forensic evidence",
}
TEMPLATE = Path(__file__).resolve().parents[1] / "server.json"


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def docker_launch(manifest: dict[str, Any], paths: dict[str, str]) -> list[str]:
    """Model the VS Code Docker launcher for the supported manifest shape."""
    (package,) = manifest["packages"]
    result = ["docker", "run", "-i", "--rm"]
    for argument in package["runtimeArguments"]:
        result.extend((argument["name"], argument["value"].format_map(paths)))
    return [*result, package["identifier"]]


def render(version: str, digest: str, schema_path: Path) -> dict[str, Any]:
    import jsonschema  # type: ignore[import-untyped]

    require(re.fullmatch(VERSION, version) and version != "0.0.0", "Expected stable version")
    require(
        re.fullmatch(DIGEST, digest) and digest != "sha256:" + 64 * "0", "Expected index digest"
    )
    manifest: dict[str, Any] = json.loads(TEMPLATE.read_bytes())
    require(
        manifest["$schema"] == SCHEMA and manifest["name"] == NAME, "Unexpected Registry identity"
    )
    require(
        manifest["repository"] == {"url": SOURCE, "source": "github"}
        and manifest["title"] == "Mulder",
        "Unexpected repository or server title",
    )
    require(
        set(manifest)
        == {"$schema", "name", "title", "description", "version", "repository", "packages"},
        "Unexpected fields in the Docker-only Registry template",
    )
    (package,) = manifest["packages"]
    arguments = package["runtimeArguments"]
    require(
        package
        == {
            "registryType": "oci",
            "identifier": IMAGE + "@sha256:" + 64 * "0",
            "transport": {"type": "stdio"},
            "runtimeHint": "docker",
            "runtimeArguments": arguments,
        },
        "Expected a lean OCI stdio package without package arguments",
    )
    require(len(arguments) == len(MOUNTS), "Expected two mount arguments")
    for argument, (variable, mount) in zip(arguments, MOUNTS.items(), strict=True):
        description = argument["variables"][variable]["description"]
        require(
            argument
            == {
                "type": "named",
                "name": "--mount",
                "value": mount,
                "isRepeated": True,
                "variables": {variable: {"description": description, "isRequired": True}},
            },
            f"Unexpected launch argument for {variable}",
        )
    manifest["version"] = version
    package["identifier"] = f"{IMAGE}@{digest}"
    schema = schema_path.read_bytes()
    require(sha256(schema) == SCHEMA_HASH, "Registry schema checksum changed")
    jsonschema.Draft7Validator(json.loads(schema)).validate(manifest)
    return manifest


def gh_json(*args: str) -> Any:
    return json.loads(subprocess.check_output(["gh", *args], timeout=90))


def release_source(tag: str) -> tuple[str, str, str]:
    require(tag.startswith("v") and re.fullmatch(VERSION, tag[1:]), "Expected a stable vX.Y.Z tag")
    release = gh_json("api", f"repos/{REPO}/releases/tags/{tag}")
    require(
        release.get("tag_name") == tag
        and release.get("draft") is False
        and release.get("prerelease") is False
        and release.get("published_at"),
        "Expected a published stable GitHub release",
    )
    require(release.get("immutable") is True, "The published GitHub release must be immutable")
    sha: str = gh_json("api", f"repos/{REPO}/commits/refs%2Ftags%2F{tag}")["sha"]
    require(re.fullmatch(r"[0-9a-f]{40}", sha), "Expected a release commit SHA")
    main = gh_json("api", f"repos/{REPO}/branches/main")
    require(
        main.get("name") == "main" and main.get("protected") is True, "Expected protected main"
    )
    main_sha: str = main["commit"]["sha"]
    require(re.fullmatch(r"[0-9a-f]{40}", main_sha), "Expected a protected main commit SHA")
    comparison = gh_json("api", f"repos/{REPO}/compare/{sha}...{main_sha}")
    require(
        comparison.get("status") in {"ahead", "identical"}
        and comparison["merge_base_commit"]["sha"] == sha,
        "Release commit is not in protected main history",
    )
    subprocess.run(
        ["gh", "release", "verify", tag, "--repo", REPO],
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=90,
    )
    source = subprocess.check_output(
        [
            "gh",
            "api",
            f"repos/{REPO}/contents/src/mulder/__init__.py?ref={sha}",
            "-H",
            "Accept: application/vnd.github.raw+json",
        ],
        timeout=30,
    )
    tree = ast.parse(source)
    version = next(
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        )
    )
    require(
        isinstance(version, str) and tag == f"v{version}", "Release tag and package version differ"
    )
    return tag[1:], sha, main_sha


def reviewer_configuration() -> tuple[int, set[int]]:
    environment = gh_json("api", f"repos/{REPO}/environments/{ENVIRONMENT}")
    environment_id: int = environment["id"]
    require(
        environment.get("name") == ENVIRONMENT and environment_id > 0,
        "Expected the configured production environment",
    )
    reviewers = {
        entry["reviewer"]["id"]
        for rule in environment["protection_rules"]
        if rule["type"] == "required_reviewers"
        for entry in rule["reviewers"]
        if entry["type"] == "User"
    }
    require(reviewers, "Configure at least one named user as a required environment reviewer")
    return environment_id, reviewers


def verify_approval(run_id: str, attempt: str, environment_id: int, checksum: str) -> None:
    # The approvals API is scoped to a run ID and exposes no attempt field.
    require(attempt == "1", "Start a new workflow dispatch for fresh approval")
    require(re.fullmatch(r"[1-9][0-9]*", run_id), "Expected a workflow run ID")
    require(re.fullmatch(r"[0-9a-f]{64}", checksum), "Expected the approved manifest SHA-256")
    current_id, reviewers = reviewer_configuration()
    require(current_id == environment_id, "The production environment changed after validation")
    reviews = gh_json("api", f"repos/{REPO}/actions/runs/{run_id}/approvals")
    expected = f"Approve MCP Registry {run_id} sha256:{checksum}"
    # Pending entries carry comments without a deployment decision.
    matching = [
        review
        for review in reviews
        if any(
            env["id"] == environment_id and env["name"] == ENVIRONMENT
            for env in review["environments"]
        )
        and review.get("state") != "pending"
    ]
    require(
        len(matching) == 1
        and matching[0]["state"] == "approved"
        and matching[0]["user"]["id"] in reviewers
        and matching[0]["comment"] == expected,
        "Missing approval for this run, environment and manifest from a required reviewer",
    )


def validate_payload(publisher: Path, manifest: Path, log_path: Path) -> int:
    """Retry the pinned publisher's transient HTTP failures and preserve its exit status."""
    with log_path.open("wb") as log:
        for delay in (1, 2, None):
            result = subprocess.run(
                ["timeout", "--kill-after=5", "45", str(publisher), "validate", str(manifest)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            log.write(result.stdout)
            sys.stdout.buffer.write(result.stdout)
            sys.stdout.buffer.flush()
            transient = result.returncode == 124 or re.search(
                rb"(?m)^(?:Error: )?validation failed: "
                rb"server returned status (?:408|429|500|502|503|504):",
                result.stdout,
            )
            if not result.returncode or not transient or delay is None:
                return result.returncode
            message = (
                f"Transient validation failure (exit {result.returncode}); retrying\n".encode()
            )
            log.write(message)
            sys.stdout.buffer.write(message)
            sys.stdout.buffer.flush()
            time.sleep(delay)
    raise AssertionError("Validation retry loop exhausted")


def get(url: str, headers: dict[str, str] | None = None) -> tuple[bytes, Message]:
    for delay in (1, 2, None):
        try:
            with urlopen(Request(url, headers=headers or {}), timeout=20) as response:
                return response.read(), response.headers
        except HTTPError as error:
            if error.code not in {429, 500, 502, 503, 504} or delay is None:
                raise
        except (URLError, TimeoutError):
            if delay is None:
                raise
        if delay is not None:
            time.sleep(delay)
    raise AssertionError("GET retry loop exhausted")


def public_image(tag: str, sha: str, digest: str) -> dict[str, str]:
    """Read GHCR anonymously and bind the tag, index, and platform configs."""
    token, _ = get(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{REPO}-mcp:pull")
    headers = {
        "Authorization": f"Bearer {json.loads(token)['token']}",
        "Accept": ", ".join(sorted(INDEX_TYPES | IMAGE_TYPES)),
    }

    def fetch(kind: str, ref: str) -> dict[str, Any]:
        raw, metadata = get(f"https://ghcr.io/v2/{REPO}-mcp/{kind}/{ref}", headers)
        content_digest = f"sha256:{sha256(raw)}"
        expected = digest if ref == tag[1:] else ref
        require(content_digest == expected, f"GHCR {kind}/{ref} does not match {expected}")
        if kind == "manifests":
            require(metadata["Docker-Content-Digest"] == expected, "Wrong GHCR manifest header")
        data: dict[str, Any] = json.loads(raw)
        return data

    fetch("manifests", tag[1:])
    index = fetch("manifests", digest)
    require(index["mediaType"] in INDEX_TYPES, "Expected a multi-platform image index")
    children = {}
    attestations = []
    for descriptor in index["manifests"]:
        child = descriptor["digest"]
        require(re.fullmatch(DIGEST, child), "Invalid child descriptor digest")
        platform = descriptor.get("platform", {})
        arch = platform.get("architecture")
        annotations = descriptor.get("annotations", {})
        if (
            platform.get("os") == arch == "unknown"
            and annotations.get("vnd.docker.reference.type") == "attestation-manifest"
        ):
            attestations.append(annotations.get("vnd.docker.reference.digest"))
            continue
        require(
            platform.get("os") == "linux" and arch in {"amd64", "arm64"} and arch not in children,
            f"Unexpected or repeated image platform {platform}",
        )
        require(descriptor["mediaType"] in IMAGE_TYPES, "Expected a runnable image descriptor")
        manifest = fetch("manifests", child)
        require(manifest["mediaType"] in IMAGE_TYPES, f"Expected image manifest for {arch}")
        config_digest = manifest["config"]["digest"]
        require(
            manifest["config"]["mediaType"] in CONFIG_TYPES
            and re.fullmatch(DIGEST, config_digest),
            f"Expected image config for {arch}",
        )
        config = fetch("blobs", config_digest)
        require(
            config["os"] == "linux" and config["architecture"] == arch,
            f"Wrong image config platform for {arch}",
        )
        expected_labels = {
            "io.modelcontextprotocol.server.name": NAME,
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.version": tag,
            "org.opencontainers.image.revision": sha,
        }
        labels = config["config"].get("Labels") or {}
        require(
            all(labels.get(key) == value for key, value in expected_labels.items()),
            f"Wrong Registry ownership or release labels for {arch}",
        )
        children[arch] = child
    require(set(children) == {"amd64", "arm64"}, "Expected both Linux platforms")
    require(
        all(child in children.values() for child in attestations),
        "Unlinked attestation descriptor",
    )
    return children


def verify_provenance(tag: str, sha: str, digest: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = gh_json(
        "attestation",
        "verify",
        f"oci://{IMAGE}@{digest}",
        "--repo",
        REPO,
        "--signer-workflow",
        f"{REPO}/.github/workflows/release.yml",
        "--source-ref",
        f"refs/tags/{tag}",
        "--source-digest",
        sha,
        "--deny-self-hosted-runners",
        "--format",
        "json",
    )
    require(
        any(
            subject["name"] == IMAGE
            and subject["digest"].get("sha256") == digest.removeprefix("sha256:")
            for result in results
            for subject in result["verificationResult"]["statement"]["subject"]
        ),
        "Verified provenance is missing the canonical image subject",
    )
    return results


def registry_state(manifest: dict[str, Any]) -> str:
    """An existing version is usable only if its payload and active status match."""
    name = quote(manifest["name"], safe="")
    version = quote(manifest["version"], safe="")
    try:
        data, _ = get(f"{REGISTRY}/v0.1/servers/{name}/versions/{version}?include_deleted=true")
    except HTTPError as error:
        if error.code == 404:
            return "absent"
        raise
    record = json.loads(data)
    status = record["_meta"]["io.modelcontextprotocol.registry/official"]["status"]
    require(
        status == "active" and record["server"] == manifest,
        f"Registry version {version} already exists with different content or status ({status})",
    )
    return "matching"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("render", "prepare"):
        command = commands.add_parser(name)
        command.add_argument("version" if name == "render" else "tag")
        command.add_argument("digest")
        command.add_argument("schema", type=Path)
        command.add_argument("output", type=Path)
    check = commands.add_parser("check")
    check.add_argument("manifest", type=Path)
    check.add_argument("--wait", action="store_true", help="Recheck after an attempted submission")
    commands.add_parser("review-environment")
    approve = commands.add_parser("verify-approval")
    approve.add_argument("run_id")
    approve.add_argument("attempt")
    approve.add_argument("environment_id", type=int)
    approve.add_argument("checksum")
    validate = commands.add_parser("validate")
    validate.add_argument("publisher", type=Path)
    validate.add_argument("manifest", type=Path)
    validate.add_argument("log", type=Path)
    args = parser.parse_args()
    if args.command == "review-environment":
        print(reviewer_configuration()[0])
        return
    if args.command == "verify-approval":
        verify_approval(args.run_id, args.attempt, args.environment_id, args.checksum)
        return
    if args.command == "validate":
        sys.exit(validate_payload(args.publisher, args.manifest, args.log))
    if args.command == "check":
        manifest = json.loads(args.manifest.read_bytes())
        if args.wait:
            for delay in (0, 2, 4, 8):
                time.sleep(delay)
                if registry_state(manifest) == "matching":
                    print("matching")
                    return
            raise ValueError(
                "Exact Registry version is still absent; retry only with the same approved payload"
            )
        print(registry_state(manifest))
        return

    version, sha, main_sha = (
        release_source(args.tag) if args.command == "prepare" else (args.version, None, None)
    )
    manifest = render(version, args.digest, args.schema)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(manifest, indent=2) + "\n").encode()
    if sha is not None:
        children = public_image(args.tag, sha, args.digest)
        provenance = verify_provenance(args.tag, sha, args.digest)
        state = registry_state(manifest)
        metadata = {
            "tag": args.tag,
            "commit": sha,
            "protectedMainCommit": main_sha,
            "registryName": NAME,
            "image": manifest["packages"][0]["identifier"],
            "platformDigests": children,
            "registryState": state,
            "manifestSha256": sha256(data),
        }
        args.output.with_name("release.json").write_text(json.dumps(metadata, indent=2) + "\n")
        args.output.with_name("provenance.json").write_text(
            json.dumps(provenance, indent=2) + "\n"
        )
        args.output.with_name("docker-argv.json").write_text(
            json.dumps(docker_launch(manifest, EXAMPLE_PATHS), indent=2) + "\n"
        )
    args.output.write_bytes(data)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
