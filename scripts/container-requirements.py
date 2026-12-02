"""Regenerate or verify the Docker production inputs using uv 0.12.7."""

import argparse
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UV_VERSION = "0.12.7"


def requirement_blocks(contents: str) -> dict[str, str]:
    blocks: dict[str, str] = {}
    name = ""
    for line in contents.splitlines(keepends=True):
        if line.startswith(" "):
            blocks[name] += line
        else:
            name = line.split("==", 1)[0]
            if name in blocks:
                raise ValueError(f"Multiple versions for {name} in the production export")
            blocks[name] = line
    return blocks


def export(*options: str) -> dict[str, str]:
    result = subprocess.check_output(
        [
            "uv",
            "export",
            "--locked",
            "--no-dev",
            "--no-emit-project",
            "--no-header",
            "--no-annotate",
            "--quiet",
            *options,
        ],
        cwd=ROOT,
        text=True,
    )
    return requirement_blocks(result)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if subprocess.check_output(["uv", "--version"], text=True).split()[1] != UV_VERSION:
        raise SystemExit(f"Use uv {UV_VERSION} to generate container requirements")

    full = export()
    shared = export("--prune", "claude-agent-sdk")
    if any(full.get(name) != block for name, block in shared.items()):
        raise SystemExit("Full and MCP lock exports disagree on a shared requirement")
    delta = [block for name, block in full.items() if name not in shared]

    # The native MVT package has exact pins that differ from the public/dev
    # lock. Keep the narrow, hash-pinned override scoped to container builds.
    overrides = requirement_blocks((ROOT / "docker/mvt-compatible-requirements.txt").read_text())
    if not overrides.keys() <= (shared.keys() | {"packaging"}):
        raise SystemExit("An MVT override is no longer part of the shared requirements")
    shared.update(overrides)
    for variant, blocks in (
        ("shared", [shared[name] for name in sorted(shared)]),
        ("full", delta),
    ):
        path = ROOT / "docker" / f"mulder-{variant}-requirements.txt"
        expected = "".join(blocks)
        if args.check:
            if path.read_text() != expected:
                raise SystemExit(f"{path.relative_to(ROOT)} is stale. Run {__file__}")
        else:
            path.write_text(expected)


if __name__ == "__main__":
    main()
