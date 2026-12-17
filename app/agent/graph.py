"""LangGraph StateGraph orchestrating VirusTotal triage with Gemini structured output."""

from __future__ import annotations

import json
import logging
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import END, START, StateGraph

from app.agent.d3fend import keep_known
from app.agent.known_artifacts import match_known_artifacts
from app.agent.noise_filter import filter_sandbox_noise
from app.agent.prompts import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE
from app.agent.state import TriageAgentState
from app.schemas import NoiseFilterEntry, TriageReport, VTExtractedData
from app.services.virustotal import extract_vt_data

logger = logging.getLogger(__name__)


class TriageAgentError(Exception):
    """Raised when the LangGraph/Gemini triage workflow cannot complete."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class MalwareTriageAgent:
    """LangGraph agent that filters sandbox noise and produces structured CTI triage reports."""

    def __init__(
        self,
        google_api_key: str = "",
        model_name: str = "gemini-3.5-flash-lite",
        structured_llm: Any | None = None,
    ) -> None:
        self.google_api_key = google_api_key.strip()
        self.model_name = model_name
        self._structured_llm = structured_llm
        self._graph = self._build_graph()

    def _get_structured_llm(self) -> Any:
        if self._structured_llm is not None:
            return self._structured_llm
        if not self.google_api_key:
            raise TriageAgentError(
                "GOOGLE_API_KEY não configurada. Defina GOOGLE_API_KEY no arquivo .env.",
                status_code=500,
            )
        llm = ChatGoogleGenerativeAI(
            model=self.model_name,
            google_api_key=self.google_api_key,
            temperature=0.1,
        )
        self._structured_llm = llm.with_structured_output(TriageReport)
        return self._structured_llm

    def _node_extract_vt_telemetry(self, state: TriageAgentState) -> dict[str, Any]:
        """Node 1: Parse raw VirusTotal JSON into normalized structured fields."""
        vt_raw = state["vt_raw"]
        extracted = extract_vt_data(vt_raw)
        return {"vt_extracted": extracted.model_dump()}

    def _node_filter_sandbox_noise(self, state: TriageAgentState) -> dict[str, Any]:
        """Node 2: Detect target OS/binary type and filter cross-platform & benign sandbox noise."""
        vt_data = VTExtractedData.model_validate(state["vt_extracted"])
        platform_key, platform_label, cleaned_telemetry, noise_entries = filter_sandbox_noise(vt_data)
        cleaned_telemetry["known_artifacts"] = match_known_artifacts(cleaned_telemetry)
        logger.info(
            "Triagem %s: plataforma=%s, ruídos filtrados=%d",
            vt_data.sha256[:12],
            platform_label,
            len(noise_entries),
        )
        return {
            "target_platform_key": platform_key,
            "target_platform": platform_label,
            "cleaned_telemetry": cleaned_telemetry,
            "filtered_noise": [entry.model_dump() for entry in noise_entries],
        }

    async def _node_triage_with_gemini(self, state: TriageAgentState) -> dict[str, Any]:
        """Node 3: Invoke Gemini with structured output to perform technical CTI triage."""
        structured_llm = self._get_structured_llm()
        cleaned = state["cleaned_telemetry"]
        filtered_noise = state.get("filtered_noise", [])
        target_platform = state.get("target_platform", "Desconhecida")

        user_prompt = USER_PROMPT_TEMPLATE.format(
            target_platform=target_platform,
            filtered_count=len(filtered_noise),
            telemetry_json=json.dumps(cleaned, ensure_ascii=False, indent=2),
        )

        messages = [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            result = await structured_llm.ainvoke(messages)
        except TriageAgentError:
            raise
        except Exception as exc:
            logger.exception("Erro ao invocar modelo Gemini para triagem")
            raise TriageAgentError(
                f"Falha ao executar triagem com Gemini ({self.model_name}): {exc}",
                status_code=502,
            ) from exc

        if isinstance(result, TriageReport):
            report = result
        elif isinstance(result, dict):
            report = TriageReport.model_validate(result)
        else:
            raise TriageAgentError(
                "Resposta inesperada do modelo Gemini ao gerar saída estruturada.",
                status_code=502,
            )

        return {"triage_report": report.model_dump()}

    def _node_finalize_report(self, state: TriageAgentState) -> dict[str, Any]:
        """Node 4: Guarantee canonical hashes in IoCs and merge deterministic noise audit trail."""
        vt_data = VTExtractedData.model_validate(state["vt_extracted"])
        report = TriageReport.model_validate(state["triage_report"])

        # Always guarantee canonical sample hashes are present in IoCs
        report.iocs.sha256 = vt_data.sha256
        if not report.iocs.md5 and vt_data.md5:
            report.iocs.md5 = vt_data.md5
        if not report.iocs.sha1 and vt_data.sha1:
            report.iocs.sha1 = vt_data.sha1

        self._apply_known_family(report, state["cleaned_telemetry"].get("known_artifacts", []))

        report.d3fend_mitigations, dropped = keep_known(report.d3fend_mitigations)
        if dropped:
            logger.warning("Códigos D3FEND fora do catálogo descartados: %s", ", ".join(dropped))

        # O que o filtro descartou não pode voltar como IoC pela resposta do modelo
        noise = {str(e.get("indicator", "")).lower() for e in state.get("filtered_noise", [])}
        report.iocs.domains = [d for d in report.iocs.domains if d.lower() not in noise]
        report.iocs.ips = [ip for ip in report.iocs.ips if ip.lower() not in noise]
        report.iocs.urls = [u for u in report.iocs.urls if u.lower() not in noise]

        if not report.target_platform:
            report.target_platform = state.get("target_platform", "Desconhecida")

        # Merge deterministic noise entries with any additional LLM-identified noise
        merged_noise: list[NoiseFilterEntry] = []
        seen_keys: set[tuple[str, str]] = set()

        for raw_entry in state.get("filtered_noise", []):
            entry = NoiseFilterEntry.model_validate(raw_entry)
            key = (entry.category.lower(), entry.indicator.lower())
            if key not in seen_keys:
                seen_keys.add(key)
                merged_noise.append(entry)

        for entry in report.filtered_noise:
            key = (entry.category.lower(), entry.indicator.lower())
            if key not in seen_keys:
                seen_keys.add(key)
                merged_noise.append(entry)

        report.filtered_noise = merged_noise[:50]
        return {"triage_report": report.model_dump()}

    @staticmethod
    def _apply_known_family(report: TriageReport, artifacts: list[dict[str, str]]) -> None:
        """Se a amostra tem artefato documentado de uma única família, ela prevalece sobre o rótulo de antivírus."""
        families = {a["family"] for a in artifacts}
        if len(families) != 1:
            return
        family, attribution = families.pop(), report.malware_attribution
        if family.lower() in attribution.family_name.lower():
            return
        sources = "; ".join(sorted({f"`{a['pattern']}` ({a['source']})" for a in artifacts}))
        attribution.reasoning = (
            f"A amostra contém artefato documentado da família {family}: {sources}. "
            f"O modelo havia sugerido '{attribution.family_name}' a partir dos antivírus: {attribution.reasoning}"
        )
        attribution.family_name = family

    def _build_graph(self) -> Any:
        workflow = StateGraph(TriageAgentState)
        workflow.add_node("extract_vt_telemetry", self._node_extract_vt_telemetry)
        workflow.add_node("filter_sandbox_noise", self._node_filter_sandbox_noise)
        workflow.add_node("triage_with_gemini", self._node_triage_with_gemini)
        workflow.add_node("finalize_report", self._node_finalize_report)

        workflow.add_edge(START, "extract_vt_telemetry")
        workflow.add_edge("extract_vt_telemetry", "filter_sandbox_noise")
        workflow.add_edge("filter_sandbox_noise", "triage_with_gemini")
        workflow.add_edge("triage_with_gemini", "finalize_report")
        workflow.add_edge("finalize_report", END)

        return workflow.compile()

    async def run(self, vt_raw: dict[str, Any]) -> tuple[VTExtractedData, TriageReport]:
        """Run the full LangGraph triage workflow starting from raw VirusTotal JSON."""
        final_state = await self._graph.ainvoke({"vt_raw": vt_raw})
        vt_data = VTExtractedData.model_validate(final_state["vt_extracted"])
        report = TriageReport.model_validate(final_state["triage_report"])
        return vt_data, report
