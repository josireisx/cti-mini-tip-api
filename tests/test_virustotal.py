"""Unit tests for the VirusTotal API v3 client and payload extractor (mocked HTTP)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.services.virustotal import (
    VirusTotalAuthError,
    VirusTotalClient,
    VirusTotalNotFoundError,
    VirusTotalRateLimitError,
    extract_vt_data,
)
from tests.conftest import SAMPLE_SHA256


@pytest.mark.asyncio
async def test_fetch_full_report_success(sample_vt_raw_macho: dict[str, Any]) -> None:
    """Client fetches file report, behaviour, and network relations cleanly."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-apikey") == "fake-vt-key"
        path = request.url.path
        if path.endswith(f"/files/{SAMPLE_SHA256}"):
            return httpx.Response(200, json=sample_vt_raw_macho["file_report"])
        if path.endswith("/behaviour_summary"):
            return httpx.Response(200, json=sample_vt_raw_macho["behaviour_summary"])
        if path.endswith("/behaviours"):
            return httpx.Response(200, json=sample_vt_raw_macho["behaviours"])
        if path.endswith("/contacted_domains"):
            return httpx.Response(200, json=sample_vt_raw_macho["relationships"]["contacted_domains"])
        if path.endswith("/contacted_ips"):
            return httpx.Response(200, json=sample_vt_raw_macho["relationships"]["contacted_ips"])
        if path.endswith("/contacted_urls"):
            return httpx.Response(200, json=sample_vt_raw_macho["relationships"]["contacted_urls"])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="fake-vt-key", http_client=mock_http)
        raw = await client.fetch_full_report(SAMPLE_SHA256)

    assert raw["sha256"] == SAMPLE_SHA256
    extracted = extract_vt_data(raw)
    assert extracted.meaningful_name == "Installer_Update"
    assert extracted.file_type == "Mach-O"
    assert extracted.detection_stats.malicious == 38
    assert extracted.detection_stats.detection_ratio == "38/64"
    assert "macho" in extracted.tags
    assert "stealer-c2.example" in extracted.network.contacted_domains
    assert "185.199.110.42" in extracted.network.contacted_ips
    assert "http://185.199.110.42/gate.php" in extracted.network.contacted_urls
    assert len(extracted.top_detections) == 3


@pytest.mark.asyncio
async def test_fetch_full_report_degrades_gracefully_on_optional_endpoints(
    sample_vt_raw_macho: dict[str, Any],
) -> None:
    """When optional behaviour/relation endpoints return 403/404, file intelligence still succeeds."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(f"/files/{SAMPLE_SHA256}"):
            return httpx.Response(200, json=sample_vt_raw_macho["file_report"])
        return httpx.Response(403, json={"error": {"message": "Forbidden"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="fake-vt-key", http_client=mock_http)
        raw = await client.fetch_full_report(SAMPLE_SHA256)

    extracted = extract_vt_data(raw)
    assert extracted.sha256 == SAMPLE_SHA256
    assert extracted.detection_stats.malicious == 38
    assert extracted.network.contacted_domains == []


@pytest.mark.asyncio
async def test_fetch_full_report_not_found() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="fake-vt-key", http_client=mock_http)
        with pytest.raises(VirusTotalNotFoundError):
            await client.fetch_full_report(SAMPLE_SHA256)


@pytest.mark.asyncio
async def test_fetch_full_report_auth_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"code": "WrongCredentialsError"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="bad-key", http_client=mock_http)
        with pytest.raises(VirusTotalAuthError):
            await client.fetch_full_report(SAMPLE_SHA256)


@pytest.mark.asyncio
async def test_fetch_full_report_rate_limit() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": {"code": "QuotaExceededError"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="fake-vt-key", http_client=mock_http)
        with pytest.raises(VirusTotalRateLimitError):
            await client.fetch_full_report(SAMPLE_SHA256)


@pytest.mark.asyncio
async def test_fetch_full_report_missing_api_key() -> None:
    client = VirusTotalClient(api_key="")
    with pytest.raises(VirusTotalAuthError):
        await client.fetch_full_report(SAMPLE_SHA256)
