"""Integration/unit tests for FastAPI endpoints using dependency overrides and mocks."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.agent.graph import MalwareTriageAgent
from app.database import AnalysisRepository
from app.config import Settings, get_settings
from app.main import app, get_repository, get_triage_agent, get_vt_client
from app.schemas import TriageReport
from app.services.virustotal import VirusTotalNotFoundError
from tests.conftest import SAMPLE_SHA256
from tests.test_agent import FakeStructuredGemini


class FakeVirusTotalClient:
    """Mock VirusTotal client counting calls and returning fixture payloads."""

    def __init__(self, payload: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.payload = payload
        self.error = error
        self.calls: list[str] = []

    async def fetch_full_report(self, sha256: str) -> dict[str, Any]:
        self.calls.append(sha256)
        if self.error is not None:
            raise self.error
        assert self.payload is not None
        return self.payload


@pytest.fixture
def api_client(
    temp_repo: AnalysisRepository,
    sample_vt_raw_macho: dict[str, Any],
    sample_triage_report: TriageReport,
):
    fake_vt = FakeVirusTotalClient(payload=sample_vt_raw_macho)
    fake_llm = FakeStructuredGemini(sample_triage_report)
    fake_agent = MalwareTriageAgent(structured_llm=fake_llm)

    app.dependency_overrides[get_repository] = lambda: temp_repo
    app.dependency_overrides[get_vt_client] = lambda: fake_vt
    app.dependency_overrides[get_triage_agent] = lambda: fake_agent

    with TestClient(app) as client:
        yield client, fake_vt, fake_llm

    app.dependency_overrides.clear()


def test_health_and_frontend_index(api_client) -> None:
    client, _, _ = api_client

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    # A interface é o site CTI Mini-TIP; a raiz da API é o portal de documentação
    root = client.get("/")
    assert root.status_code == 200
    assert "createApiReference" in root.text and "/openapi.json" in root.text
    assert client.get("/static/scalar/standalone.js").status_code == 200
    assert client.get("/docs", follow_redirects=False).headers["location"] == "/"
    assert client.get("/swagger").status_code == 200
    spec = client.get("/openapi.json").json()
    assert spec["components"]["securitySchemes"]["APIKeyHeader"]["name"] == "X-API-Key"
    assert "CTI Mini-TIP" in spec["info"]["description"]


def test_analyze_hash_history_and_html_report_flow(api_client) -> None:
    client, fake_vt, fake_llm = api_client

    # 1. First analysis calls VT + LangGraph/Gemini and saves to SQLite
    resp1 = client.post("/analyze/hash", json={"hash": SAMPLE_SHA256.upper()})
    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["sha256"] == SAMPLE_SHA256
    assert body1["cached"] is False
    assert body1["triage_report"]["verdict"] == "malicious"
    assert body1["triage_report"]["malware_attribution"]["family_name"] == "AMOS (Atomic macOS Stealer)"
    assert body1["report_url"] == f"/report/{SAMPLE_SHA256}"
    assert len(fake_vt.calls) == 1
    assert len(fake_llm.invocations) == 1

    # 2. Second request without force_refresh returns cached SQLite record (0 extra API calls)
    resp2 = client.post("/analyze/hash", json={"hash": SAMPLE_SHA256})
    assert resp2.status_code == 200
    assert resp2.json()["cached"] is True
    assert len(fake_vt.calls) == 1
    assert len(fake_llm.invocations) == 1

    # 3. Request with force_refresh=True re-queries VT and Gemini
    resp3 = client.post("/analyze/hash", json={"hash": SAMPLE_SHA256, "force_refresh": True})
    assert resp3.status_code == 200
    assert resp3.json()["cached"] is False
    assert len(fake_vt.calls) == 2
    assert len(fake_llm.invocations) == 2

    # 4. GET /history returns saved record
    hist = client.get("/history")
    assert hist.status_code == 200
    hist_json = hist.json()
    assert hist_json["total"] == 1
    assert hist_json["items"][0]["sha256"] == SAMPLE_SHA256
    assert hist_json["items"][0]["malware_family"] == "AMOS (Atomic macOS Stealer)"

    # 5. GET /report/{hash} renders clean HTML triage report
    report_resp = client.get(f"/report/{SAMPLE_SHA256}")
    assert report_resp.status_code == 200
    assert "text/html" in report_resp.headers["content-type"]
    html = report_resp.text
    assert "Relatório de Triagem de Malware" in html
    assert "AMOS (Atomic macOS Stealer)" in html
    assert "T1059.002" in html
    assert "D3-PSA" in html
    assert "stealer-c2.example" in html
    assert "Ruídos de Sandbox Filtrados" in html


def test_analyze_hash_validation_and_error_handling(temp_repo: AnalysisRepository) -> None:
    fake_vt_404 = FakeVirusTotalClient(error=VirusTotalNotFoundError("f" * 64))
    app.dependency_overrides[get_repository] = lambda: temp_repo
    app.dependency_overrides[get_vt_client] = lambda: fake_vt_404

    try:
        with TestClient(app) as client:
            # Invalid SHA-256 format -> 422
            bad = client.post("/analyze/hash", json={"hash": "not-a-valid-sha256"})
            assert bad.status_code == 422

            # Hash not found in VT -> 404
            missing = client.post("/analyze/hash", json={"hash": "f" * 64})
            assert missing.status_code == 404

            # Report for unknown hash -> 404
            missing_report = client.get(f"/report/{'f' * 64}")
            assert missing_report.status_code == 404

            # Report for invalid hash -> 400
            invalid_report = client.get("/report/invalid-hash")
            assert invalid_report.status_code == 400
    finally:
        app.dependency_overrides.clear()


def test_access_key_required_when_configured(api_client, monkeypatch) -> None:
    """Com API_ACCESS_KEY definida, POST /analyze/hash recusa pedido sem a chave certa."""
    client, fake_vt, _ = api_client
    app.dependency_overrides[get_settings] = lambda: Settings(API_ACCESS_KEY="chave-teste")

    assert client.post("/analyze/hash", json={"hash": SAMPLE_SHA256}).status_code == 401
    wrong = client.post("/analyze/hash", json={"hash": SAMPLE_SHA256}, headers={"X-API-Key": "errada"})
    assert wrong.status_code == 401
    assert client.post("/analyze/c2", json={"indicator": "kys.li"}).status_code == 401
    assert fake_vt.calls == []

    ok = client.post("/analyze/hash", json={"hash": SAMPLE_SHA256}, headers={"X-API-Key": "chave-teste"})
    assert ok.status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/history").status_code == 200
