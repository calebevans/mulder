"""Private, bounded control messages for an investigation's MCP process."""

from __future__ import annotations

import json
from typing import Any, BinaryIO

TOKEN_ENV = "MULDER_MANAGED_MCP_TOKEN"
MAX_FRAME = 64 * 1024
START_TIMEOUT = 30.0
DRAIN_TIMEOUT = 10.0
KILL_GRACE = 0.5


def frame(message: dict[str, Any]) -> bytes:
    data = json.dumps(message, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_FRAME:
        raise ValueError("Managed MCP control frame exceeds size limit")
    return data


def decode(data: bytes) -> dict[str, Any]:
    if not data or not data.endswith(b"\n") or len(data) > MAX_FRAME:
        raise ConnectionError("Incomplete or oversized managed MCP control frame")
    message = json.loads(data)
    if not isinstance(message, dict):
        raise ValueError("Invalid managed MCP control message")
    return message


def receive(reader: BinaryIO) -> dict[str, Any]:
    return decode(reader.readline(MAX_FRAME + 1))
