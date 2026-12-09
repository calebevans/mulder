"""MCP tool for enriching IOCs against public threat intelligence APIs.

Queries public sources for reputation, geolocation, and metadata on
extracted IOCs. Degrades gracefully when API keys are unavailable or
services are unreachable.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from mulder.server.app import get_ctx, mcp
from mulder.server.extract_helpers import extract_and_index
from mulder.server.helpers import hash_output, make_tool_call_id
from mulder.server.tool_access import Role, tool_access

logger = logging.getLogger(__name__)

IOCType = Literal["ipv4", "domain", "md5", "sha1", "sha256", "unknown"]

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
# Any label may hold digits and inner hyphens ("abc123.ngrok-free.app",
# "x.m.pipedream.net"); only the TLD must be alphabetic or punycode.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$"
)
_DEFANG = (("hxxp", "http"), ("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[://]", "://"))
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

_ENRICHMENT_SOURCES: dict[str, str] = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "otx": "OTX_API_KEY",
    "ip-api": "IP_API_KEY",
    "greynoise": "GREYNOISE_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
    "netapi": "NETAPI_API_KEY",
}

# Services that take data from anyone and hand it to whoever set the endpoint
# up. None is malicious in itself; seeing one as a destination in CI logs,
# proxy logs or a payload is what matters. Matched offline, on the domain and
# its subdomains.
# ponytail: a hand-kept list; load a maintained feed if it starts going stale.
_EXFIL_SERVICES: dict[str, str] = {
    **dict.fromkeys(
        (
            "webhook.site",
            "requestbin.com",
            "pipedream.net",
            "requestcatcher.com",
            "beeceptor.com",
            "hookbin.com",
            "requestbin.net",
            "requestrepo.com",
        ),
        "request-catcher",
    ),
    **dict.fromkeys(
        (
            "interact.sh",
            "oast.fun",
            "oast.pro",
            "oast.live",
            "oast.site",
            "oast.online",
            "oast.me",
            "oastify.com",
            "burpcollaborator.net",
            "dnslog.cn",
            "dnslog.ink",
            "ceye.io",
            "canarytokens.com",
        ),
        "oob-interaction",
    ),
    **dict.fromkeys(
        (
            "ngrok.io",
            "ngrok.app",
            "ngrok-free.app",
            "ngrok.dev",
            "ngrok-free.dev",
            "trycloudflare.com",
            "devtunnels.ms",
            "serveo.net",
            "localhost.run",
            "lhr.life",
            "loca.lt",
        ),
        "tunnel",
    ),
    **dict.fromkeys(
        (
            "pastebin.com",
            "pastebin.pl",
            "paste.ee",
            "rentry.co",
            "rentry.org",
            "hastebin.com",
            "dpaste.com",
        ),
        "paste-site",
    ),
    **dict.fromkeys(
        (
            "transfer.sh",
            "file.io",
            "0x0.st",
            "x0.at",
            "gofile.io",
            "anonfiles.com",
            "pixeldrain.com",
            "sendspace.com",
            "ufile.io",
            "mediafire.com",
            "mega.nz",
            "temp.sh",
            "bashupload.com",
            "catbox.moe",
        ),
        "file-drop",
    ),
    **dict.fromkeys(
        ("discord.com", "discordapp.com", "api.telegram.org", "hooks.slack.com"),
        # Webhooks, and for Discord also attachment hosting on its CDN.
        "messaging-platform",
    ),
}

_IP_API_ALLOW_HTTP_ENV = "MULDER_IP_API_ALLOW_HTTP"
_MAX_IP_API_FIELD_LEN = 128
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_URL_KEY_PARAM_RE = re.compile(r"([?&]key=)[^&\s\"']*")


def _redact_url_key(text: str, secret: str | None = None) -> str:
    """Mask any ``key=`` query parameter value, and *secret* itself, in *text*."""
    if secret:
        text = text.replace(secret, "[REDACTED]")
    return _URL_KEY_PARAM_RE.sub(r"\1[REDACTED]", text)


class _RedactUrlKeyFilter(logging.Filter):
    """Keep the ip-api pro key out of httpx's INFO request-line logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = _redact_url_key(message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        return True


logging.getLogger("httpx").addFilter(_RedactUrlKeyFilter())

_REQUEST_TIMEOUT = 10.0
_MAX_REQUESTS_PER_SECOND = 4


def _lookup_value(ioc: str) -> str:
    """Reduce an indicator to what is looked up: a bare host, IP or hash.

    Undoes common defanging (``hxxps://evil[.]example``), drops any scheme,
    credentials, port, path and query, lower-cases, and strips the root dot.
    Input that cannot be parsed is returned as given and classifies as unknown.
    """
    value = ioc.strip()
    for defanged, plain in _DEFANG:
        value = value.replace(defanged, plain)
    try:
        host = urlsplit("//" + value.split("://", 1)[-1]).hostname
    except ValueError:
        return ioc
    return host.rstrip(".") if host else ioc


def classify_ioc(value: str) -> IOCType:
    """Classify an IOC string by type.

    Args:
        value: Raw IOC string to classify.

    Returns:
        The detected IOC type.
    """
    value = value.strip()
    if _IPV4_RE.match(value):
        return "ipv4"
    if _SHA256_RE.match(value):
        return "sha256"
    if _SHA1_RE.match(value):
        return "sha1"
    if _MD5_RE.match(value):
        return "md5"
    if _DOMAIN_RE.match(value):
        return "domain"
    return "unknown"


@dataclass
class EnrichmentResult:
    """Structured result from a single threat intel source."""

    source: str
    ioc: str
    ioc_type: IOCType
    found: bool
    reputation_score: int | None = None
    malicious: bool = False
    tags: list[str] | None = None
    country: str | None = None
    asn: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    raw: dict[str, Any] | None = None
    error: str | None = None


class RateLimiter:
    """Token-bucket rate limiter for API calls."""

    def __init__(self, calls_per_second: float) -> None:
        """Initialize the rate limiter.

        Args:
            calls_per_second: Maximum allowed calls per second.
        """
        self._interval = 1.0 / calls_per_second
        self._last_call = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a request slot is available."""
        async with self._lock:
            now = time.monotonic()
            wait = self._interval - (now - self._last_call)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call = time.monotonic()


_global_limiter = RateLimiter(_MAX_REQUESTS_PER_SECOND)


@dataclass
class _SessionCache:
    """Per-session in-memory cache for enrichment results."""

    _cache: dict[str, list[EnrichmentResult]] = field(default_factory=dict)

    def get(self, ioc: str) -> list[EnrichmentResult] | None:
        """Retrieve cached results for an IOC."""
        return self._cache.get(ioc)

    def put(self, ioc: str, results: list[EnrichmentResult]) -> None:
        """Cache results for an IOC."""
        self._cache[ioc] = results


_session_cache = _SessionCache()


def _ip_api_field(data: dict[str, Any], name: str) -> str | None:
    """Return a reply field only if it is a string, stripped of control chars."""
    value = data.get(name)
    if not isinstance(value, str):
        return None
    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()[:_MAX_IP_API_FIELD_LEN]
    return cleaned or None


async def _query_ip_api(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str | None = None
) -> EnrichmentResult:
    """Query ip-api.com for geolocation data.

    The free ip-api.com endpoint is HTTP-only, so the queried IP would
    travel in cleartext and the reply could be forged on path. With an
    ``IP_API_KEY`` the HTTPS ``pro.ip-api.com`` endpoint is used; without
    one the lookup is skipped unless ``MULDER_IP_API_ALLOW_HTTP=1`` opts in,
    in which case results are tagged ``unauthenticated-transport``.

    Args:
        client: Async HTTP client instance.
        ioc: The IOC value to query.
        ioc_type: Classified type of the IOC.
        api_key: Optional ip-api pro key, enabling the HTTPS endpoint.

    Returns:
        Enrichment result with geolocation data.
    """
    if ioc_type != "ipv4":
        return EnrichmentResult(
            source="ip-api",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error="ip-api only supports IPv4 addresses",
        )
    params = {"fields": "status,message,country,regionName,city,isp,as,query"}
    if api_key:
        url = f"https://pro.ip-api.com/json/{ioc}"
        params["key"] = api_key
    elif os.environ.get(_IP_API_ALLOW_HTTP_ENV) == "1":
        url = f"http://ip-api.com/json/{ioc}"
    else:
        return EnrichmentResult(
            source="ip-api",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=(
                "ip-api skipped: the free endpoint is plaintext HTTP only; set "
                f"IP_API_KEY for HTTPS or {_IP_API_ALLOW_HTTP_ENV}=1 to allow cleartext"
            ),
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(url, params=params, timeout=_REQUEST_TIMEOUT)
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("unexpected ip-api response shape")
        if data.get("status") == "success":
            if data.get("query") != ioc:
                raise ValueError("ip-api response does not match the queried IP")
            return EnrichmentResult(
                source="ip-api",
                ioc=ioc,
                ioc_type=ioc_type,
                found=True,
                country=_ip_api_field(data, "country"),
                asn=_ip_api_field(data, "as"),
                tags=None if api_key else ["unauthenticated-transport"],
                raw=data,
            )
        return EnrichmentResult(
            source="ip-api",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=_redact_url_key(_ip_api_field(data, "message") or "unknown error", api_key),
        )
    except Exception as exc:
        return EnrichmentResult(
            source="ip-api",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=_redact_url_key(str(exc), api_key),
        )


def _query_exfil_list(ioc: str, ioc_type: IOCType) -> EnrichmentResult | None:
    """Tag a domain that belongs to a known exfiltration-capable service.

    Offline. Returns None for anything not on the list, so an ordinary domain
    gains no extra source entry.
    """
    if ioc_type != "domain":
        return None
    host = ioc.lower()
    for domain, category in _EXFIL_SERVICES.items():
        if host == domain or host.endswith("." + domain):
            return EnrichmentResult(
                source="exfil-list",
                ioc=ioc,
                ioc_type=ioc_type,
                found=True,
                tags=["exfil-service", category],
                raw={"service": domain},
            )
    return None


async def _query_greynoise(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Query the GreyNoise Community API: is this IP a known internet scanner?

    Separates an address that probes everyone (``noise``) or belongs to a
    common business service (``riot``) from one that singled this target out.
    """
    if ioc_type != "ipv4":
        return EnrichmentResult(
            source="greynoise",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error="GreyNoise only supports IPv4 addresses",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            f"https://api.greynoise.io/v3/community/{ioc}",
            headers={"key": api_key, "Accept": "application/json"},
            timeout=_REQUEST_TIMEOUT,
        )
        # 404 is GreyNoise's answer for an IP it has never seen, not a failure.
        if resp.status_code == 404:
            return EnrichmentResult(source="greynoise", ioc=ioc, ioc_type=ioc_type, found=False)
        if resp.status_code != 200:
            return EnrichmentResult(
                source="greynoise",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json()
        classification = data.get("classification")
        tags = [name for name in ("noise", "riot") if data.get(name) is True]
        if isinstance(classification, str) and classification:
            tags.append(classification)
        if isinstance(data.get("name"), str) and data["name"] not in ("", "unknown"):
            tags.append(data["name"][:_MAX_IP_API_FIELD_LEN])
        return EnrichmentResult(
            source="greynoise",
            ioc=ioc,
            ioc_type=ioc_type,
            found=True,
            # "benign" means a known scanner or service, not a clean bill for
            # this case, so it is a tag and does not pull the aggregate down.
            reputation_score=100 if classification == "malicious" else None,
            malicious=classification == "malicious",
            tags=tags or None,
            last_seen=data.get("last_seen") if isinstance(data.get("last_seen"), str) else None,
            raw=data,
        )
    except Exception as exc:
        return EnrichmentResult(
            source="greynoise", ioc=ioc, ioc_type=ioc_type, found=False, error=str(exc)
        )


_NETAPI_THREAT_TAGS = {
    "cert-polska": "phishing",
    "related-phishing": "phishing",
    "sinkhole-ns": "sinkholed-malware",
}


async def _query_netapi(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Check an IP or domain against the NetAPI compromised lists.

    IPs: addresses that attacked NetAPI's honeypot sensors, ``listed now`` if
    within the last 48 hours, ``listed before`` if within the last 30 days.
    Domains: malware domains held by sinkhole name servers, phishing domains
    related to listed ones, and the CERT Polska list; a subdomain matches a
    listed parent, reported as a ``parent:`` tag. Only a current listing
    scores; a past one is a tag.
    """
    if ioc_type not in ("ipv4", "domain"):
        return EnrichmentResult(
            source="netapi",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error="NetAPI only supports IPv4 addresses and domains",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            "https://netapi.com/api-json/",
            params={"method": "compromised-check", "value": ioc},
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            return EnrichmentResult(
                source="netapi",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json()
        now, ever = data.get("listed_now"), data.get("listed_ever")
        if not isinstance(now, bool) or not isinstance(ever, bool):
            raise ValueError("unexpected NetAPI response shape")
        if not ever:
            return EnrichmentResult(source="netapi", ioc=ioc, ioc_type=ioc_type, found=False)
        tags = ["listed-now" if now else "listed-before"]
        threat = data.get("threat_type")
        reason = data.get("block_reason")
        if isinstance(threat, str) and threat in _NETAPI_THREAT_TAGS:
            tags.append(_NETAPI_THREAT_TAGS[threat])
        elif isinstance(reason, str) and reason.startswith("NetAPI network sensors: "):
            tags.append("honeypot-attacker")
            tags.append(reason.removeprefix("NetAPI network sensors: ")[:_MAX_IP_API_FIELD_LEN])
        matched = data.get("matched_value")
        if isinstance(matched, str) and matched and matched.lower() != ioc.lower():
            tags.append(f"parent:{matched[:_MAX_IP_API_FIELD_LEN]}")
        first_seen, last_seen = data.get("first_seen"), data.get("last_seen")
        return EnrichmentResult(
            source="netapi",
            ioc=ioc,
            ioc_type=ioc_type,
            found=True,
            # A past listing is context, not a verdict on the indicator today.
            reputation_score=100 if now else None,
            malicious=now,
            tags=tags,
            first_seen=first_seen if isinstance(first_seen, str) else None,
            last_seen=last_seen if isinstance(last_seen, str) else None,
            raw=data,
        )
    except Exception as exc:
        return EnrichmentResult(
            source="netapi", ioc=ioc, ioc_type=ioc_type, found=False, error=str(exc)
        )


async def _query_urlscan(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Search urlscan.io for existing scans of a domain or IP.

    Search only. Nothing is submitted for scanning: a submission would fetch
    the indicator from urlscan's network and publish the result.
    Free plans search only a recent window, so the scan count is tagged with
    that window and no first-seen date is claimed.
    """
    # page.*: scans OF this indicator. Plain domain:/ip: also match every page
    # that merely loaded something from it.
    queries: dict[str, str] = {"domain": f"page.domain:{ioc}", "ipv4": f'page.ip:"{ioc}"'}
    query = queries.get(ioc_type)
    if not query:
        return EnrichmentResult(
            source="urlscan",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=f"Unsupported IOC type for urlscan: {ioc_type}",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": "100"},
            headers={"api-key": api_key},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            return EnrichmentResult(
                source="urlscan",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json()
        results = [r for r in data.get("results", []) if isinstance(r, dict)]
        # Verdicts are returned only on paid plans; without them urlscan tells
        # us the scan history and nothing about maliciousness, so no score.
        verdicts = [r["verdicts"] for r in results if isinstance(r.get("verdicts"), dict)]
        judged = [v["malicious"] for v in verdicts if isinstance(v.get("malicious"), bool)]
        flagged = sum(judged)
        # Results come newest first, so the first is the latest scan.
        times = [t for r in results if isinstance(t := (r.get("task") or {}).get("time"), str)]
        total = data.get("total")
        window = data.get("search_date_limit_days")
        scope = f" in the last {window} days" if isinstance(window, int) else ""
        return EnrichmentResult(
            source="urlscan",
            ioc=ioc,
            ioc_type=ioc_type,
            found=bool(results),
            reputation_score=round(flagged / len(judged) * 100) if judged else None,
            malicious=flagged > 0,
            tags=[f"{total} scans{scope}"] if results and isinstance(total, int) else None,
            last_seen=times[0] if times else None,
            raw={"total": total, "sampled": len(results), "malicious": flagged},
        )
    except Exception as exc:
        return EnrichmentResult(
            source="urlscan", ioc=ioc, ioc_type=ioc_type, found=False, error=str(exc)
        )


async def _query_abuseipdb(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Query AbuseIPDB for IP reputation data.

    Args:
        client: Async HTTP client instance.
        ioc: The IOC value to query.
        ioc_type: Classified type of the IOC.
        api_key: AbuseIPDB API key.

    Returns:
        Enrichment result with reputation data.
    """
    if ioc_type != "ipv4":
        return EnrichmentResult(
            source="abuseipdb",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error="AbuseIPDB only supports IPv4 addresses",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ioc, "maxAgeInDays": "90"},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            return EnrichmentResult(
                source="abuseipdb",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json().get("data", {})
        score = data.get("abuseConfidenceScore")
        return EnrichmentResult(
            source="abuseipdb",
            ioc=ioc,
            ioc_type=ioc_type,
            found=True,
            reputation_score=score,
            malicious=score is not None and score > 50,
            country=data.get("countryCode"),
            raw=data,
        )
    except Exception as exc:
        return EnrichmentResult(
            source="abuseipdb",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=str(exc),
        )


async def _query_otx(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Query OTX AlienVault for threat intelligence.

    Args:
        client: Async HTTP client instance.
        ioc: The IOC value to query.
        ioc_type: Classified type of the IOC.
        api_key: OTX API key.

    Returns:
        Enrichment result with pulse/threat data.
    """
    section_map: dict[str, str] = {
        "ipv4": f"indicators/IPv4/{ioc}/general",
        "domain": f"indicators/domain/{ioc}/general",
        "md5": f"indicators/file/{ioc}/general",
        "sha1": f"indicators/file/{ioc}/general",
        "sha256": f"indicators/file/{ioc}/general",
    }
    section = section_map.get(ioc_type)
    if not section:
        return EnrichmentResult(
            source="otx",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=f"Unsupported IOC type for OTX: {ioc_type}",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/{section}",
            headers={"X-OTX-API-KEY": api_key},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            return EnrichmentResult(
                source="otx",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json()
        pulse_info = data.get("pulse_info", {})
        pulse_count = pulse_info.get("count")
        tags = pulse_info.get("pulses", [])
        tag_names: list[str] = []
        for pulse in tags[:10]:
            tag_names.extend(pulse.get("tags", [])[:5])
        has_pulses = pulse_count is not None and pulse_count > 0
        score = min(100, pulse_count * 10) if pulse_count is not None else None
        return EnrichmentResult(
            source="otx",
            ioc=ioc,
            ioc_type=ioc_type,
            found=has_pulses,
            reputation_score=score,
            malicious=has_pulses,
            tags=tag_names[:20] if tag_names else None,
            raw={"pulse_count": pulse_count},
        )
    except Exception as exc:
        return EnrichmentResult(
            source="otx",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=str(exc),
        )


async def _query_virustotal(
    client: httpx.AsyncClient, ioc: str, ioc_type: IOCType, api_key: str
) -> EnrichmentResult:
    """Query VirusTotal for reputation data.

    Args:
        client: Async HTTP client instance.
        ioc: The IOC value to query.
        ioc_type: Classified type of the IOC.
        api_key: VirusTotal API key.

    Returns:
        Enrichment result with detection data.
    """
    endpoint_map: dict[str, str] = {
        "ipv4": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
        "md5": f"https://www.virustotal.com/api/v3/files/{ioc}",
        "sha1": f"https://www.virustotal.com/api/v3/files/{ioc}",
        "sha256": f"https://www.virustotal.com/api/v3/files/{ioc}",
    }
    url = endpoint_map.get(ioc_type)
    if not url:
        return EnrichmentResult(
            source="virustotal",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=f"Unsupported IOC type for VT: {ioc_type}",
        )
    try:
        await _global_limiter.acquire()
        resp = await client.get(
            url,
            headers={"x-apikey": api_key},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            return EnrichmentResult(
                source="virustotal",
                ioc=ioc,
                ioc_type=ioc_type,
                found=False,
                error=f"HTTP {resp.status_code}",
            )
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        malicious_count = stats.get("malicious")
        total = sum(stats.values())
        score = (
            round(malicious_count / total * 100) if total and malicious_count is not None else None
        )
        tags = data.get("tags", [])
        return EnrichmentResult(
            source="virustotal",
            ioc=ioc,
            ioc_type=ioc_type,
            found=True,
            reputation_score=score,
            malicious=malicious_count is not None and malicious_count > 0,
            tags=tags[:20] if tags else None,
            country=data.get("country"),
            asn=str(data.get("asn", "")) if data.get("asn") else None,
            raw={"malicious": malicious_count, "total": total},
        )
    except Exception as exc:
        return EnrichmentResult(
            source="virustotal",
            ioc=ioc,
            ioc_type=ioc_type,
            found=False,
            error=str(exc),
        )


def _aggregate_score(results: list[EnrichmentResult]) -> int | None:
    """Compute 0-100 aggregate threat score from multi-source results.

    Args:
        results: List of enrichment results from various sources.

    Returns:
        Aggregate threat score between 0 and 100, or None when no source scored the IOC.
    """
    scores = [r.reputation_score for r in results if r.reputation_score is not None]
    if not scores:
        return None
    return min(100, max(0, round(sum(scores) / len(scores))))


def _result_to_dict(result: EnrichmentResult) -> dict[str, Any]:
    """Convert an EnrichmentResult dataclass to a serializable dict.

    Args:
        result: The enrichment result to serialize.

    Returns:
        Dict representation of the result.
    """
    d: dict[str, Any] = {
        "source": result.source,
        "ioc": result.ioc,
        "ioc_type": result.ioc_type,
        "found": result.found,
    }
    if result.reputation_score is not None:
        d["reputation_score"] = result.reputation_score
    if result.malicious:
        d["malicious"] = result.malicious
    if result.tags:
        d["tags"] = result.tags
    if result.country:
        d["country"] = result.country
    if result.asn:
        d["asn"] = result.asn
    if result.first_seen:
        d["first_seen"] = result.first_seen
    if result.last_seen:
        d["last_seen"] = result.last_seen
    if result.error:
        d["error"] = result.error
    return d


async def _enrich_single_ioc(
    client: httpx.AsyncClient,
    ioc: str,
    skip_sources: set[str],
    api_keys: dict[str, str],
) -> dict[str, Any]:
    """Enrich a single IOC against all available sources.

    Args:
        client: Async HTTP client instance.
        ioc: The IOC value to enrich.
        skip_sources: Source names to skip.
        api_keys: Map of source name to API key.

    Returns:
        Dict with per-source results and aggregate score.
    """
    # Everything is looked up by host. A URL's path can carry a token or
    # stolen data and must not be sent to a third party, and the cache is
    # keyed the same way so ten URLs on one host cost one lookup.
    original = ioc
    ioc = _lookup_value(ioc)
    ioc_type = classify_ioc(ioc)

    cached = _session_cache.get(ioc)
    if cached is not None:
        return {
            "ioc": original,
            "ioc_type": ioc_type,
            "sources": [_result_to_dict(r) for r in cached],
            "aggregate_score": _aggregate_score(cached),
            "cached": True,
        }

    results: list[EnrichmentResult] = []

    if "exfil-list" not in skip_sources and (listed := _query_exfil_list(ioc, ioc_type)):
        results.append(listed)

    if "ip-api" not in skip_sources and ioc_type == "ipv4":
        results.append(await _query_ip_api(client, ioc, ioc_type, api_keys.get("ip-api")))

    if "greynoise" not in skip_sources and "greynoise" in api_keys and ioc_type == "ipv4":
        results.append(await _query_greynoise(client, ioc, ioc_type, api_keys["greynoise"]))

    if "urlscan" not in skip_sources and "urlscan" in api_keys and ioc_type in ("domain", "ipv4"):
        results.append(await _query_urlscan(client, ioc, ioc_type, api_keys["urlscan"]))

    if "netapi" not in skip_sources and "netapi" in api_keys and ioc_type in ("domain", "ipv4"):
        results.append(await _query_netapi(client, ioc, ioc_type, api_keys["netapi"]))

    if "abuseipdb" not in skip_sources and "abuseipdb" in api_keys:
        results.append(await _query_abuseipdb(client, ioc, ioc_type, api_keys["abuseipdb"]))

    if "otx" not in skip_sources and "otx" in api_keys:
        results.append(await _query_otx(client, ioc, ioc_type, api_keys["otx"]))

    if "virustotal" not in skip_sources and "virustotal" in api_keys:
        results.append(await _query_virustotal(client, ioc, ioc_type, api_keys["virustotal"]))

    _session_cache.put(ioc, results)

    return {
        "ioc": original,
        "ioc_type": ioc_type,
        "sources": [_result_to_dict(r) for r in results],
        "aggregate_score": _aggregate_score(results),
        "cached": False,
    }


def _load_api_keys() -> dict[str, str]:
    """Load available API keys from environment variables.

    Returns:
        Map of source name to API key for sources with configured keys.
    """
    keys: dict[str, str] = {}
    for source_name, env_var in _ENRICHMENT_SOURCES.items():
        val = os.environ.get(env_var, "").strip()
        if val:
            keys[source_name] = val
        else:
            logger.debug("No API key for %s (env var %s not set)", source_name, env_var)
    return keys


@mcp.tool()
@tool_access(Role.EXTRACT_ANALYST | Role.CROSS_EXECUTOR | Role.CROSS_ANALYST)
async def enrich_iocs(
    case_id: str,
    iocs: list[str],
    skip_sources: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Enrich IOCs against public threat intelligence APIs.

    Queries public sources for reputation, geolocation, and metadata
    on each IOC. Degrades gracefully when API keys are unavailable or
    services are unreachable. This discloses each indicator to those
    services: do not submit internal host names, private addresses, or
    anything that identifies the victim. The scores returned are
    heuristics, not findings.

    Args:
        case_id: Active case identifier.
        iocs: List of IOC strings (IPs, domains, MD5/SHA1/SHA256 hashes, or
            URLs, which are looked up by host only).
        skip_sources: Optional list of source names to skip (e.g.,
            ``["virustotal"]`` if no API key is configured).

    Returns:
        List of enrichment dicts, one per IOC, containing source
        results and an aggregate threat score (0–100, or null if no source scored the IOC).
    """
    ctx = get_ctx()
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    api_keys = _load_api_keys()
    skip = set(skip_sources or [])
    enrichment_results: list[dict[str, Any]] = []

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0)
    ) as client:
        consecutive_failures = 0
        for ioc in iocs:
            if consecutive_failures >= 3:
                enrichment_results.append(
                    {
                        "ioc": ioc,
                        "ioc_type": classify_ioc(_lookup_value(ioc)),
                        "sources": [],
                        "aggregate_score": None,
                        "error": "circuit breaker: skipped after 3 consecutive failures",
                    }
                )
                continue
            try:
                result = await _enrich_single_ioc(client, ioc, skip, api_keys)
                consecutive_failures = 0
                enrichment_results.append(result)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                consecutive_failures += 1
                logger.warning(
                    "Enrichment connection failed for IOC %s: %s", _lookup_value(ioc), exc
                )
                enrichment_results.append(
                    {
                        "ioc": ioc,
                        "ioc_type": classify_ioc(_lookup_value(ioc)),
                        "sources": [],
                        "aggregate_score": None,
                        "error": str(exc),
                    }
                )
            except Exception as exc:
                consecutive_failures = 0
                logger.warning("Enrichment failed for IOC %s: %s", _lookup_value(ioc), exc)
                enrichment_results.append(
                    {
                        "ioc": ioc,
                        "ioc_type": classify_ioc(_lookup_value(ioc)),
                        "sources": [],
                        "aggregate_score": None,
                        "error": str(exc),
                    }
                )

    elapsed = (time.monotonic() - t0) * 1000
    ctx.audit.log_tool_call(
        tool_call_id=tc_id,
        tool_name="enrich_iocs",
        params={"case_id": case_id, "ioc_count": len(iocs)},
        output_hash=hash_output(enrichment_results),
        duration_ms=elapsed,
    )

    if enrichment_results:
        try:
            raw_output = json.dumps(enrichment_results, indent=2, default=str)
            extract_and_index(
                raw_output=raw_output,
                source_name="enrichment.iocs",
                source_path="enrichment_analysis",
                extractor_name="enrichment",
            )
        except Exception:
            logger.warning("Failed to index enrichment results", exc_info=True)

    return enrichment_results
