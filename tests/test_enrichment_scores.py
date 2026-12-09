"""The IOC tool distinguishes missing reputation evidence from a numeric zero."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from mulder.server.tools import enrichment


@pytest.mark.parametrize(
    ("source", "payload", "expected"),
    [
        ("abuseipdb", {"data": {"countryCode": "US"}}, None),
        ("abuseipdb", {"data": {"abuseConfidenceScore": 0}}, 0),
        ("otx", {"pulse_info": {}}, None),
        ("otx", {"pulse_info": {"count": 0}}, 0),
        ("otx", {"pulse_info": {"count": 2}}, 20),
        ("virustotal", {"data": {"attributes": {"tags": ["test"]}}}, None),
        ("virustotal", {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}}, None),
        (
            "virustotal",
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 2}}}},
            0,
        ),
        ("urlscan", {"results": [{"verdicts": {}}]}, None),
        ("urlscan", {"results": [{"verdicts": {"malicious": False}}]}, 0),
        ("urlscan", {"results": [{"verdicts": {}}, {"verdicts": {"malicious": True}}]}, 100),
    ],
)
async def test_provider_score_on_fresh_and_cached_lookup(
    monkeypatch: pytest.MonkeyPatch, source: str, payload: dict[str, Any], expected: int | None
) -> None:
    monkeypatch.setattr(enrichment, "_session_cache", enrichment._SessionCache())
    client = AsyncMock(spec=httpx.AsyncClient)
    client.get.return_value = httpx.Response(200, json=payload)
    for cached in (False, True):
        result = await enrichment._enrich_single_ioc(
            client, "203.0.113.7", {"ip-api"}, {source: "test-key"}
        )
        assert result["cached"] is cached
        assert result["aggregate_score"] == expected
        [source_result] = result["sources"]
        assert "error" not in source_result
        assert source_result.get("reputation_score") == expected
    client.get.assert_awaited_once()


def test_average_counts_zero_and_ignores_unscored_sources() -> None:
    results = [
        enrichment.EnrichmentResult(
            "test", "example.org", "domain", found=True, reputation_score=score
        )
        for score in (0, None, 75)
    ]
    assert enrichment._aggregate_score(results) == 38


async def test_errors_and_skipped_indicators_are_indexed_as_unscored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    errors = [ValueError("unexpected")] + [httpx.ConnectError("offline")] * 3
    lookup = AsyncMock(side_effect=errors)
    index = Mock()
    monkeypatch.setattr(enrichment, "_enrich_single_ioc", lookup)
    monkeypatch.setattr(enrichment, "get_ctx", Mock())
    monkeypatch.setattr(enrichment, "extract_and_index", index)

    results = await enrichment.enrich_iocs("case-1", [f"host{i}.example" for i in range(5)])

    assert lookup.await_count == 4
    assert "circuit breaker" in results[-1]["error"]
    assert all(row["error"] and row["aggregate_score"] is None for row in results)
    assert json.loads(index.call_args.kwargs["raw_output"]) == results
