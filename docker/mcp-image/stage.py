"""Stage only the Python modules and runtime data used in the MCP image."""

import argparse
import ast
import csv
import shutil
import tomllib
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZipFile

PACKAGE_ROOT = Path(__file__).resolve().parent
MODULES = [
    "__init__.py",
    "audit.py",
    "citations.py",
    "collect.py",
    "cut_short.py",
    "db.py",
    "dirroot.py",
    "job_status.py",
    "linuxvol.py",
    "logparse.py",
    "logtable.py",
    "m365.py",
    "mcp_cli.py",
    "models.py",
    "path_policy.py",
    "patterns.py",
    "questions.py",
    "py.typed",
]
SUBTREES = ("assets", "extractors", "index", "report", "server")
DATA = [
    "assets/assets.lock",
    "report/data/attack_tactics.json",
    "report/templates/report.html.j2",
    "report/templates/report.md.j2",
    "server/data/tool_guide.json",
    "server/data/ransomware/README.md",
    "server/data/ransomware/ransomware_extensions_lookup.csv",
    "server/data/ransomware/ransomware_notes_lookup.csv",
]
RULES = ("server/data/sigma/gcp/*.yml", "server/data/sigma/m365/*.yml")


def package_files(source: Path) -> set[Path]:
    rules = {p.relative_to(source) for pattern in RULES for p in source.glob(pattern)}
    if any(not list(source.glob(pattern)) for pattern in RULES):
        raise ValueError("Missing bundled Sigma rules")
    allowed_data = {Path(name) for name in DATA} | rules
    modules = {Path(name) for name in MODULES}
    for subtree in SUBTREES:
        for file in (source / subtree).rglob("*"):
            if not file.is_file() or "__pycache__" in file.parts:
                continue
            relative = file.relative_to(source)
            if file.suffix == ".py":
                modules.add(relative)
            elif relative not in allowed_data:
                raise ValueError(f"Unreviewed runtime data: {relative}")
    return modules | allowed_data


def stage(checkout: Path, destination: Path) -> None:
    project = tomllib.loads((checkout / "pyproject.toml").read_text())["project"]
    package = tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text())["project"]
    requirements = (PACKAGE_ROOT / "requirements.in").read_text().splitlines()
    expected = [req for req in project["dependencies"] if not req.startswith("claude-agent-sdk>=")]
    if requirements != expected or project["requires-python"] != package["requires-python"]:
        raise ValueError("MCP image metadata has drifted from the main project")

    source = checkout / "src/mulder"
    files = package_files(source)
    reject_agent_imports(source, files)
    for path in sorted(files):
        target = destination / "src/mulder" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / path, target)
    shutil.copyfile(checkout / "LICENSE", destination / "LICENSE")
    for name in ("pyproject.toml", "hatch_build.py", "requirements.in"):
        shutil.copyfile(PACKAGE_ROOT / name, destination / name)


def reject_agent_imports(source: Path, files: set[Path]) -> None:
    excluded = {"mulder.cli", "mulder.orchestrator", "claude_agent_sdk", "litellm"}
    for path in sorted(files):
        if path.suffix != ".py":
            continue
        for node in ast.walk(ast.parse((source / path).read_text())):
            imports = []
            if isinstance(node, ast.Import):
                imports = [name.name for name in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports = [node.module, *(f"{node.module}.{name.name}" for name in node.names)]
            for name in imports:
                if any(name == module or name.startswith(f"{module}.") for module in excluded):
                    raise ValueError(f"Excluded module imported by {path}: {name}")


def verify_wheel(staged: Path, wheel_path: Path) -> None:
    source = staged / "src/mulder"
    expected = {str(Path("mulder") / path) for path in package_files(source)}
    requirements = (staged / "requirements.in").read_text().splitlines()
    with ZipFile(wheel_path) as wheel:
        entries = set(wheel.namelist())
        metadata_dirs = {name.split("/", 1)[0] for name in entries if ".dist-info/" in name}
        if len(metadata_dirs) != 1:
            raise ValueError("Expected one wheel metadata directory")
        metadata_dir = metadata_dirs.pop()
        if entries != expected | {
            f"{metadata_dir}/{name}"
            for name in ("METADATA", "WHEEL", "RECORD", "entry_points.txt", "licenses/LICENSE")
        }:
            raise ValueError("Wheel files disagree with the code and data allowlist")
        metadata = BytesParser().parsebytes(wheel.read(f"{metadata_dir}/METADATA"))
        if sorted(metadata.get_all("Requires-Dist", [])) != sorted(requirements):
            raise ValueError("Wheel dependency metadata disagrees with the MCP manifest")
        record = wheel.read(f"{metadata_dir}/RECORD").decode().splitlines()
        if {row[0] for row in csv.reader(record)} != entries:
            raise ValueError("Wheel RECORD disagrees with the archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--verify-wheel", type=Path)
    args = parser.parse_args()
    if args.verify_wheel:
        verify_wheel(args.destination, args.verify_wheel)
    else:
        stage(args.checkout, args.destination)
