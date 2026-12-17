"""Unit tests for C2 infrastructure analysis (VT client, LangGraph agent, SQLite, FastAPI)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agent.c2_graph import C2TriageAgent, classify_infrastructure_context
from app.database import AnalysisRepository
from app.main import app, get_c2_agent, get_repository, get_vt_client
from app.schemas import C2TriageReport, MitreD3fendMitigation, validate_c2_indicator
from app.services.virustotal import VirusTotalClient, extract_vt_c2_data

SAMPLE_C2_IP = "3.139.131.151"


@pytest.fixture
def sample_vt_c2_raw_ip() -> dict[str, Any]:
    return {
        "indicator": SAMPLE_C2_IP,
        "indicator_type": "ip",
        "object_report": {
            "data": {
                "id": SAMPLE_C2_IP,
                "type": "ip_address",
                "attributes": {
                    "asn": 16509,
                    "as_owner": "AMAZON-02",
                    "country": "US",
                    "network": "3.128.0.0/11",
                    "reputation": -12,
                    "jarm": "2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb",
                    "tags": ["cloud"],
                    "last_analysis_stats": {
                        "malicious": 6,
                        "suspicious": 1,
                        "undetected": 70,
                        "harmless": 12,
                        "timeout": 0,
                    },
                    "last_analysis_results": {
                        "Abusix": {"category": "malicious", "result": "malicious"},
                        "CRDF": {"category": "malicious", "result": "malicious"},
                    },
                },
            }
        },
        "relationships": {
            "resolutions": {
                "data": [
                    {
                        "attributes": {
                            "host_name": "panel-update.example",
                            "date": 1710100000,
                        }
                    }
                ]
            },
            "communicating_files": {
                "data": [
                    {
                        "id": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e",
                        "attributes": {
                            "sha256": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e",
                            "meaningful_name": "Installer_Update",
                            "type_description": "Mach-O",
                            "last_analysis_stats": {"malicious": 38},
                        },
                    }
                ]
            },
            "referrer_files": {"data": []},
        },
    }


@pytest.fixture
def sample_c2_triage_report() -> C2TriageReport:
    return C2TriageReport(
        verdict="suspected_c2",
        severity="high",
        confidence="medium",
        risk_score=78,
        infrastructure_role="Cloud Hosting / Provável Servidor C2 (AWS)",
        is_shared_cdn_or_os_noise=False,
        executive_summary=(
            "IP 3.139.131.151 hospedado na AWS (AS16509) com 6 detecções no VirusTotal, "
            "reputação negativa e comunicação ativa com amostra Mach-O maliciosa."
        ),
        technical_analysis=(
            "O endereço apresenta JARM identificável, resolução passiva para panel-update.example "
            "e comunicação com binário malicioso (38 detecções). Como é um IP de nuvem pública, "
            "recomenda-se validar se o host está dedicado à campanha antes de bloqueio permanente."
        ),
        probable_malware_families=["Phebot / OSX.Agent"],
        pivoting_leads=[
            "Buscar o JARM 2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb no Shodan/Censys.",
            "Investigar o domínio panel-update.example no Passive DNS e URLScan.io.",
        ],
        d3fend_mitigations=[
            MitreD3fendMitigation(
                d3fend_id="D3-OTF",
                tactic="Isolate",
                technique_name="Outbound Traffic Filtering",
                recommendation="Monitorar e restringir conexões de saída para 3.139.131.151 e panel-update.example.",
                mitigated_ttp_ids=["T1071.001"],
            ),
            MitreD3fendMitigation(
                d3fend_id="D3-DNSDL",
                tactic="Isolate",
                technique_name="DNS Denylisting",
                recommendation="Adicionar panel-update.example à denylist DNS corporativa.",
                mitigated_ttp_ids=["T1071.001"],
            ),
        ],
        analyst_recommendations=[
            "Buscar logs de proxy/firewall por conexões para 3.139.131.151 nos últimos 30 dias.",
            "Pivote pelo hash comunicante para identificar outros C2s da mesma campanha.",
        ],
    )


class FakeStructuredC2Gemini:
    def __init__(self, response: C2TriageReport) -> None:
        self.response = response
        self.invocations: list[Any] = []

    async def ainvoke(self, messages: Any) -> C2TriageReport:
        self.invocations.append(messages)
        return self.response


class FakeVTC2Client:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload
        self.calls: list[tuple[str, str]] = []

    async def fetch_c2_report(self, indicator: str, indicator_type: str) -> dict[str, Any]:
        self.calls.append((indicator, indicator_type))
        return self.payload


def test_validate_c2_indicator_handles_ip_domain_url_and_defanged() -> None:
    assert validate_c2_indicator("3.139.131.151") == ("ip", "3.139.131.151")
    assert validate_c2_indicator("3[.]139[.]131[.]151:443") == ("ip", "3.139.131.151")
    assert validate_c2_indicator("hxxps://evil[.]example/gate.php") == ("domain", "evil.example")
    with pytest.raises(ValueError):
        validate_c2_indicator("not valid at all!")


@pytest.mark.asyncio
async def test_vt_fetch_c2_report_and_extract(sample_vt_c2_raw_ip: dict[str, Any]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith(f"/ip_addresses/{SAMPLE_C2_IP}"):
            return httpx.Response(200, json=sample_vt_c2_raw_ip["object_report"])
        if path.endswith("/resolutions"):
            return httpx.Response(200, json=sample_vt_c2_raw_ip["relationships"]["resolutions"])
        if path.endswith("/communicating_files"):
            return httpx.Response(200, json=sample_vt_c2_raw_ip["relationships"]["communicating_files"])
        if path.endswith("/referrer_files"):
            return httpx.Response(200, json=sample_vt_c2_raw_ip["relationships"]["referrer_files"])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = VirusTotalClient(api_key="fake-vt-key", http_client=mock_http)
        raw = await client.fetch_c2_report(SAMPLE_C2_IP, "ip")

    extracted = extract_vt_c2_data(raw)
    assert extracted.indicator == SAMPLE_C2_IP
    assert extracted.as_owner == "AMAZON-02"
    assert extracted.detection_stats.malicious == 6
    assert extracted.passive_dns_resolutions[0].value == "panel-update.example"
    assert extracted.communicating_files_count == 1

    ctx = classify_infrastructure_context(extracted)
    assert ctx["is_cloud_or_vps_provider"] is True
    assert ctx["high_malicious_communicating_files_count"] == 1


@pytest.mark.asyncio
async def test_c2_langgraph_agent_runs_end_to_end(
    sample_vt_c2_raw_ip: dict[str, Any],
    sample_c2_triage_report: C2TriageReport,
) -> None:
    fake_llm = FakeStructuredC2Gemini(sample_c2_triage_report)
    agent = C2TriageAgent(structured_llm=fake_llm)

    vt_data, report = await agent.run(sample_vt_c2_raw_ip)

    assert len(fake_llm.invocations) == 1
    assert vt_data.indicator == SAMPLE_C2_IP
    assert report.verdict == "suspected_c2"
    assert report.risk_score == 78


def test_c2_api_endpoints_and_html_report(
    temp_repo: AnalysisRepository,
    sample_vt_c2_raw_ip: dict[str, Any],
    sample_c2_triage_report: C2TriageReport,
) -> None:
    fake_vt = FakeVTC2Client(sample_vt_c2_raw_ip)
    fake_llm = FakeStructuredC2Gemini(sample_c2_triage_report)
    fake_c2_agent = C2TriageAgent(structured_llm=fake_llm)

    app.dependency_overrides[get_repository] = lambda: temp_repo
    app.dependency_overrides[get_vt_client] = lambda: fake_vt
    app.dependency_overrides[get_c2_agent] = lambda: fake_c2_agent

    try:
        with TestClient(app) as client:
            # 1. Analyze C2 (accepting defanged IP)
            resp1 = client.post("/analyze/c2", json={"indicator": "3[.]139[.]131[.]151"})
            assert resp1.status_code == 200
            data1 = resp1.json()
            assert data1["indicator"] == SAMPLE_C2_IP
            assert data1["cached"] is False
            assert data1["report_url"] == f"/report/c2/{SAMPLE_C2_IP}"
            assert len(fake_vt.calls) == 1

            # 2. Second call uses SQLite cache
            resp2 = client.post("/analyze/c2", json={"indicator": SAMPLE_C2_IP})
            assert resp2.status_code == 200
            assert resp2.json()["cached"] is True
            assert len(fake_vt.calls) == 1

            # 3. GET /c2/history
            hist = client.get("/c2/history")
            assert hist.status_code == 200
            assert hist.json()["total"] == 1
            assert hist.json()["items"][0]["indicator"] == SAMPLE_C2_IP

            # 4. GET /report/c2/{indicator}
            html_resp = client.get(f"/report/c2/{SAMPLE_C2_IP}")
            assert html_resp.status_code == 200
            assert "Relatório de Triagem de Infraestrutura C2" in html_resp.text
            assert "panel-update.example" in html_resp.text
            assert "D3-OTF" in html_resp.text

            # 5. Missing C2 report -> 404
            missing = client.get("/report/c2/8.8.4.4")
            assert missing.status_code == 404
    finally:
        app.dependency_overrides.clear()
