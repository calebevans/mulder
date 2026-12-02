"""Read the staged MCP image dependency manifest."""

from pathlib import Path

from hatchling.metadata.plugin.interface import MetadataHookInterface


class CustomMetadataHook(MetadataHookInterface):  # type: ignore[misc]
    def update(self, metadata: dict[str, object]) -> None:
        metadata["dependencies"] = (Path(self.root) / "requirements.in").read_text().splitlines()
