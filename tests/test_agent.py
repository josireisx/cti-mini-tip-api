"""Unit tests for the LangGraph + Gemini triage agent (with mocked structured LLM)."""

from __future__ import annotations

from typing import Any

import pytest

from app.agent.graph import MalwareTriageAgent, TriageAgentError
from app.schemas import TriageReport
from tests.conftest import SAMPLE_SHA256


class FakeStructuredGemini:
    """In-memory async mock replacing ChatGoogleGenerativeAI.with_structured_output(TriageReport)."""

    def __init__(self, response: TriageReport) -> None:
        self.response = response
        self.invocations: list[Any] = []

    async def ainvoke(self, messages: Any) -> TriageReport:
        self.invocations.append(messages)
        return self.response


@pytest.mark.asyncio
async def test_langgraph_agent_runs_end_to_end_with_mocked_gemini(
    sample_vt_raw_macho: dict[str, Any],
    sample_triage_report: TriageReport,
) -> None:
    """Agent executes all 4 LangGraph nodes, filters noise before Gemini, and returns valid structured JSON."""
    fake_llm = FakeStructuredGemini(sample_triage_report)
    agent = MalwareTriageAgent(structured_llm=fake_llm)

    vt_data, report = await agent.run(sample_vt_raw_macho)

    # Mocked Gemini was invoked exactly once with system + human messages
    assert len(fake_llm.invocations) == 1
    human_prompt = fake_llm.invocations[0][1].content
    assert "macOS (Mach-O)" in human_prompt
    assert "stealer-c2.example" in human_prompt

    # Final report has canonical hashes, TTPs, MITRE D3FEND mitigations, and merged noise audit trail
    assert vt_data.sha256 == SAMPLE_SHA256
    assert report.verdict == "malicious"
    assert report.malware_attribution.family_name == "AMOS (Atomic macOS Stealer)"
    assert report.iocs.sha256 == SAMPLE_SHA256
    assert report.iocs.md5 == "22222222222222222222222222222222"
    assert len(report.ttps) == 3
    assert any(mit.d3fend_id == "D3-PSA" for mit in report.d3fend_mitigations)

    # Deterministic noise filter entries were merged into final report without duplicating Zenbox Windows
    sandbox_indicators = [
        entry.indicator for entry in report.filtered_noise if entry.category == "sandbox"
    ]
    assert sandbox_indicators.count("Zenbox Windows") == 1
    assert any(entry.category == "registry" for entry in report.filtered_noise)


@pytest.mark.asyncio
async def test_langgraph_agent_raises_when_google_api_key_missing(
    sample_vt_raw_macho: dict[str, Any],
) -> None:
    """Without GOOGLE_API_KEY and without an injected LLM, agent raises a clear TriageAgentError."""
    agent = MalwareTriageAgent(google_api_key="")
    with pytest.raises(TriageAgentError, match="GOOGLE_API_KEY"):
        await agent.run(sample_vt_raw_macho)


@pytest.mark.asyncio
async def test_documented_artifact_overrides_av_label_and_bad_claims_are_removed(
    sample_vt_raw_macho: dict[str, Any],
    sample_triage_report: TriageReport,
) -> None:
    """O caso do desafio: antivírus dizem Phebot, o artefato documentado é da Phexia."""
    path = "/Users/x/Library/gfskjsnghdjsvuxj"
    sample_vt_raw_macho["behaviour_summary"]["data"]["files_written"].append(path)
    answer = sample_triage_report.model_copy(deep=True)
    answer.malware_attribution.family_name = "Phebot / OSX.Agent"
    answer.d3fend_mitigations[0].d3fend_id = "D3-FBA"
    answer.iocs.ips.append("17.253.7.201")
    sample_vt_raw_macho["relationships"]["contacted_ips"]["data"].append({"id": "17.253.7.201", "type": "ip_address"})

    fake_llm = FakeStructuredGemini(answer)
    _, report = await MalwareTriageAgent(structured_llm=fake_llm).run(sample_vt_raw_macho)

    assert "known_artifacts" in fake_llm.invocations[0][1].content
    assert report.malware_attribution.family_name == "Phexia"
    assert "Phebot" in report.malware_attribution.reasoning and "objective-see.org" in report.malware_attribution.reasoning
    assert "D3-FBA" not in {m.d3fend_id for m in report.d3fend_mitigations}
    assert "17.253.7.201" not in report.iocs.ips


def test_prompt_only_offers_verified_d3fend_codes() -> None:
    from app.agent.prompts import SYSTEM_PROMPT

    assert "D3-FIM" in SYSTEM_PROMPT and "__D3FEND__" not in SYSTEM_PROMPT
    assert not any(code in SYSTEM_PROMPT for code in ("D3-FBA", "D3-CSPP", "D3-SFA"))
