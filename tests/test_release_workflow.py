"""Exercise the release source gate and the native build matrix offline."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

TAG = "v1.6.3"
REF = f"refs/tags/{TAG}"
SHA = "a" * 40
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("event", "publish_mcp", "ref", "sha", "targets"),
    [
        ("release", "false", REF, SHA, ["runtime", "mcp-runtime"]),
        ("workflow_dispatch", "false", REF, SHA, ["runtime"]),
        ("workflow_dispatch", "true", REF, SHA, ["mcp-runtime"]),
        ("release", "false", REF, "b" * 40, []),
        ("release", "false", "refs/tags/v1.6.2", SHA, []),
        ("workflow_dispatch", "false", "refs/heads/main", SHA, []),
        ("workflow_dispatch", "true", "refs/heads/main", SHA, []),
        ("push", "false", REF, SHA, []),
    ],
)
def test_release_matrix_is_bound_to_tag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    event: str,
    publish_mcp: str,
    ref: str,
    sha: str,
    targets: list[str],
) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    step = next(step for step in workflow["jobs"]["source"]["steps"] if step.get("id") == "verify")
    script = step["run"].splitlines()[1:-1]
    package = tmp_path / "src/mulder/__init__.py"
    package.parent.mkdir(parents=True)
    package.write_text(f"__version__ = {TAG[1:]!r}\n")
    output = tmp_path / "outputs"
    monkeypatch.chdir(tmp_path)
    for name, value in {
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": ref,
        "GITHUB_SHA": sha,
        "GITHUB_REPOSITORY": "calebevans/mulder",
        "GITHUB_OUTPUT": str(output),
        "RELEASE_TAG": TAG,
        "PUBLISH_MCP": publish_mcp,
    }.items():
        monkeypatch.setenv(name, value)

    def check_output(args: list[str], *, text: bool = False) -> str | bytes:
        if args == ["git", "rev-parse", "HEAD"]:
            return SHA
        assert args[:3] == ["gh", "release", "view"]
        if text:
            return TAG
        return json.dumps({"isDraft": False, "isPrerelease": False, "tagName": TAG}).encode()

    monkeypatch.setattr(subprocess, "check_output", check_output)
    command = compile("\n".join(script), step["id"], "exec")
    if not targets:
        with pytest.raises(SystemExit, match="Expected a release or dispatch"):
            exec(command, {"__name__": "__main__"})
        assert not output.exists()
        return

    exec(command, {"__name__": "__main__"})
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["tag"] == TAG
    assert values["sha"] == SHA
    variants = json.loads(values["variants"])["include"]
    assert [(row["target"], row["suffix"]) for row in variants] == [
        (target, "-mcp" if target == "mcp-runtime" else "") for target in targets
    ]
    assert json.loads(values["builds"])["include"] == [
        {**variant, "arch": arch, "runner": runner}
        for variant in variants
        for arch, runner in [("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")]
    ]
