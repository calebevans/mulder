"""Exercise the release gates with local command doubles and no registry writes."""

import json
import os
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

TAG = "v1.2.3"
SHA = "a" * 40
DIGEST = "sha256:" + "c" * 64


@pytest.fixture
def workflow() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
    return cast(dict[str, Any], yaml.safe_load(path.read_text())["jobs"])


@pytest.fixture
def release_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    commands = {
        "gh": """
case " $* " in
  *" --jq "*) printf '%s\n' "$LATEST_TAG" ;;
  *) printf '%s\n' "$RELEASE_JSON" ;;
esac
""",
        "git": """
case "$1" in
  rev-parse) printf '%s\n' "$REVISION" ;;
  ls-remote) printf '%s\n' "$REMOTE_REFS" ;;
  *) exit 2 ;;
esac
""",
        "docker": """
case " $* " in
  *" --dry-run "*)
    printf '%s\n' "$OCI_INDEX"
    ;;
  *" create "*)
    printf '%s\n' 'promoted' >> "$RUNNER_TEMP/promotion"
    printf '%s\n' '{"containerimage.descriptor":{"digest":"sha256:fixture"}}' \
      > "$RUNNER_TEMP/manifest.json"
    ;;
esac
""",
    }
    for name, script in commands.items():
        file = bin_dir / name
        file.write_text(f"#!/bin/bash\n{script}")
        file.chmod(0o755)
    env = {
        "OCI_INDEX": json.dumps(
            {
                "manifests": [
                    {"platform": {"os": "linux", "architecture": arch}}
                    for arch in ("amd64", "arm64")
                ]
            }
        ),
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": f"refs/tags/{TAG}",
        "GITHUB_SHA": SHA,
        "GITHUB_REPOSITORY": "calebevans/mulder",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "RUNNER_TEMP": str(tmp_path),
        "RELEASE_TAG": TAG,
        "REVISION": SHA,
        "LATEST_TAG": TAG,
        "REMOTE_REFS": f"{SHA}\trefs/tags/{TAG}",
        "RELEASE_JSON": json.dumps({"tagName": TAG, "isDraft": False, "isPrerelease": False}),
        "PUBLISH_MCP": "true",
        "TARGET": "mcp-runtime",
        "IMAGE": "ghcr.io/calebevans/mulder-mcp",
        "TAGS": "ghcr.io/calebevans/mulder-mcp:latest",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    source = tmp_path / "src/mulder"
    source.mkdir(parents=True)
    (source / "__init__.py").write_text('__version__ = "1.2.3"\n')
    return tmp_path


def run_step(job: dict[str, Any], name: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    step = next(step for step in job["steps"] if step["name"] == name)
    return subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize(
    ("event", "ref", "sha", "mcp", "targets"),
    [
        ("release", f"refs/tags/{TAG}", SHA, False, ["runtime", "mcp-runtime"]),
        ("release", "refs/heads/main", SHA, False, []),
        ("release", f"refs/tags/{TAG}", "b" * 40, False, []),
        ("workflow_dispatch", f"refs/tags/{TAG}", SHA, True, ["mcp-runtime"]),
        ("workflow_dispatch", "refs/heads/main", SHA, True, []),
        ("workflow_dispatch", f"refs/tags/{TAG}", "b" * 40, True, []),
        ("workflow_dispatch", "refs/heads/main", "b" * 40, False, ["runtime"]),
        ("workflow_dispatch", f"refs/tags/{TAG}", SHA, False, ["runtime"]),
        ("workflow_dispatch", "refs/tags/v1.2.2", SHA, False, []),
    ],
)
def test_release_identity_and_matrix(
    workflow: dict[str, Any],
    release_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    event: str,
    ref: str,
    sha: str,
    mcp: bool,
    targets: list[str],
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF", ref)
    monkeypatch.setenv("GITHUB_SHA", sha)
    monkeypatch.setenv("PUBLISH_MCP", str(mcp).lower())
    result = run_step(workflow["source"], "Verify published tag and package version", release_env)
    assert (result.returncode == 0) == bool(targets), result.stderr
    output = release_env / "output"
    if targets:
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert (values["tag"], values["sha"]) == (TAG, SHA)
        variants = json.loads(values["variants"])["include"]
        assert [(row["target"], row["suffix"]) for row in variants] == [
            (target, "-mcp" if target == "mcp-runtime" else "") for target in targets
        ]
        assert json.loads(values["builds"])["include"] == [
            {**variant, "arch": arch, "runner": runner}
            for variant in variants
            for arch, runner in (("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm"))
        ]
    else:
        assert not output.exists()
        assert f"--ref {TAG}" in result.stderr


@pytest.mark.parametrize(
    ("target", "variant", "accepted"),
    [
        ("runtime", "lightweight", True),
        ("mcp-runtime", "annotated", True),
        ("runtime", "superseded", False),
        ("mcp-runtime", "moved", False),
        ("mcp-runtime", "draft", False),
    ],
)
def test_alias_promotion(
    workflow: dict[str, Any],
    release_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    variant: str,
    accepted: bool,
) -> None:
    monkeypatch.setenv("TARGET", target)
    if variant == "annotated":
        monkeypatch.setenv(
            "REMOTE_REFS", f"{'b' * 40}\trefs/tags/{TAG}\n{SHA}\trefs/tags/{TAG}^{{}}"
        )
    elif variant == "superseded":
        monkeypatch.setenv("LATEST_TAG", "v1.2.4")
    elif variant == "moved":
        monkeypatch.setenv("REMOTE_REFS", f"{'b' * 40}\trefs/tags/{TAG}")
    elif variant == "draft":
        monkeypatch.setenv(
            "RELEASE_JSON", json.dumps({"tagName": TAG, "isDraft": True, "isPrerelease": False})
        )
    for arch in ("amd64", "arm64"):
        (release_env / f"{arch}.json").write_text(
            json.dumps(
                {"arch": arch, "target": target, "digest": DIGEST, "revision": SHA, "version": TAG}
            )
        )
    job = workflow["publish"]
    assert job["concurrency"] == {
        "group": "oci-aliases-${{ github.repository }}${{ matrix.suffix }}",
        "queue": "max",
    }
    result = run_step(job, "Publish manifest", release_env)
    assert (result.returncode == 0) == accepted, result.stderr
    assert (release_env / "promotion").exists() == accepted
