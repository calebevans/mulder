"""enrich_iocs: the NetAPI compromised lists."""

from __future__ import annotations

from typing import Any

import pytest

from mulder.server.tools import enrichment
from mulder.server.tools.enrichment import _enrich_single_ioc, _query_netapi

_KEY = "not-a-real-key"


class _Response:
    def __init__(self, status: int, payload: Any) -> None:
        self.status_code = status
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _Client:
    """Records each GET and answers with one canned response."""

    def __init__(self, status: int = 200, payload: Any = None) -> None:
        self.response = _Response(status, payload)
        self.calls: list[dict[str, Any]] = []

    async def get(self, url: str, **kwargs: Any) -> _Response:
        self.calls.append({"url": url, **kwargs})
        return self.response


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(enrichment, "_session_cache", enrichment._SessionCache())


async def test_an_ip_listed_now_scores_and_names_the_attack() -> None:
    client = _Client(
        payload={
            "value": "203.0.113.7",
            "type": "ip",
            "listed_now": True,
            "listed_ever": True,
            "matched_value": "203.0.113.7",
            "first_seen": "2026-11-21",
            "last_seen": "2026-12-09 03:23:23 UTC",
            "block_reason": "NetAPI network sensors: web exploit",
            "threat_type": None,
        }
    )

    result = await _query_netapi(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    (call,) = client.calls
    assert call["url"] == "https://netapi.com/api-json/"
    assert call["params"] == {"method": "compromised-check", "value": "203.0.113.7"}
    assert call["headers"]["Authorization"] == f"Bearer {_KEY}"
    assert (result.found, result.malicious, result.reputation_score) == (True, True, 100)
    assert result.tags == ["listed-now", "honeypot-attacker", "web exploit"]
    assert (result.first_seen, result.last_seen) == ("2026-11-21", "2026-12-09 03:23:23 UTC")


async def test_a_subdomain_matched_by_its_listed_parent_says_so() -> None:
    client = _Client(
        payload={
            "listed_now": True,
            "listed_ever": True,
            "matched_value": "phish.example",
            "block_reason": "hole.cert.pl",
            "threat_type": "cert-polska",
        }
    )

    result = await _query_netapi(client, "login.phish.example", "domain", _KEY)  # type: ignore[arg-type]

    assert result.malicious is True
    assert result.tags == ["listed-now", "phishing", "parent:phish.example"]


async def test_sinkholed_malware_domain_is_tagged() -> None:
    client = _Client(
        payload={
            "listed_now": True,
            "listed_ever": True,
            "matched_value": "dga1.example",
            "block_reason": "NetAPI: sinkholed malware domain",
            "threat_type": "sinkhole-ns",
        }
    )

    result = await _query_netapi(client, "dga1.example", "domain", _KEY)  # type: ignore[arg-type]

    assert result.tags == ["listed-now", "sinkholed-malware"]


async def test_a_past_listing_is_a_tag_and_does_not_score() -> None:
    client = _Client(payload={"listed_now": False, "listed_ever": True, "block_reason": None})

    result = await _query_netapi(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert (result.found, result.malicious, result.reputation_score) == (True, False, None)
    assert result.tags == ["listed-before"]


async def test_not_listed_is_not_found_and_not_an_error() -> None:
    client = _Client(payload={"listed_now": False, "listed_ever": False})

    result = await _query_netapi(client, "203.0.113.8", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error is None


@pytest.mark.parametrize(("status", "payload"), [(401, {"error": {}}), (429, {}), (500, None)])
async def test_http_errors_are_reported(status: int, payload: Any) -> None:
    client = _Client(status=status, payload=payload)

    result = await _query_netapi(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error == f"HTTP {status}"


@pytest.mark.parametrize("payload", [[], {"listed_now": "yes", "listed_ever": True}, {}])
async def test_an_unexpected_reply_is_an_error(payload: Any) -> None:
    client = _Client(payload=payload)

    result = await _query_netapi(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error


async def test_hashes_are_not_sent() -> None:
    client = _Client(payload={})

    result = await _query_netapi(client, "d41d8cd98f00b204e9800998ecf8427e", "md5", _KEY)  # type: ignore[arg-type]

    assert client.calls == []
    assert result.error


async def test_netapi_stays_off_without_a_key_and_sends_only_the_host() -> None:
    client = _Client(payload={"listed_now": False, "listed_ever": False})
    url = "https://login.phish.example/reset?token=s3cr3t"

    no_key = await _enrich_single_ioc(client, url, set(), {})  # type: ignore[arg-type]
    assert no_key["sources"] == []
    assert client.calls == []

    enrichment._session_cache = enrichment._SessionCache()
    with_key = await _enrich_single_ioc(client, url, set(), {"netapi": _KEY})  # type: ignore[arg-type]
    skipped = await _enrich_single_ioc(
        client,  # type: ignore[arg-type]
        "other.example",
        {"netapi"},
        {"netapi": _KEY},
    )

    assert [s["source"] for s in with_key["sources"]] == ["netapi"]
    assert skipped["sources"] == []
    (call,) = client.calls
    assert call["params"]["value"] == "login.phish.example"
    assert "s3cr3t" not in str(call)
