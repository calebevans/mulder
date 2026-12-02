"""Read the staged MCP image dependency manifest."""

from pathlib import Path

# Hatchling is installed in the build stage and absent from the lint environment.
from hatchling.metadata.plugin import interface  # type: ignore[import-not-found]


class CustomMetadataHook(interface.MetadataHookInterface):  # type: ignore[misc]
    def update(self, metadata: dict[str, object]) -> None:
        metadata["dependencies"] = (Path(self.root) / "requirements.in").read_text().splitlines()
