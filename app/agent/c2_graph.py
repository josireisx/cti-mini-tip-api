"""LangGraph StateGraph for C2 infrastructure (IP / Domain) pivoting and triage with Gemini."""

from __future__ import annotations

import ipaddress
import json
import logging
from typing import Any, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import END, START, StateGraph

from app.agent.d3fend import keep_known
from app.agent.graph import TriageAgentError
from app.agent.noise_filter import APPLE_CORP_NETWORK, BENIGN_DOMAIN_SUFFIXES
from app.schemas import C2TriageReport, VTC2ExtractedData
from app.services.virustotal import extract_vt_c2_data

logger = logging.getLogger(__name__)

SHARED_CDN_OWNERS = (
    "fastly",
    "akamai",
    "cloudflare",
    "edgecast",
    "verizon",
    "incapsula",
    "imperva",
    "apple",
    "google",
    "microsoft",
)

SHARED_CLOUD_VPS_OWNERS = (
    "amazon",
    "aws",
    "digitalocean",
    "hetzner",
    "ovh",
    "vultr",
    "linode",
    "choopa",
    "oracle",
    "alibaba",
    "contabo",
)

C2_SYSTEM_PROMPT = """Você é um Analista Sênior de Cyber Threat Intelligence (CTI) especializado em rastreamento de infraestrutura C2 (Command & Control), pivoting de rede e prevenção de falsos positivos em bloqueios de SOC.

Sua tarefa é analisar a telemetria do VirusTotal v3 (reputação, ASN/Owner, Passive DNS, arquivos maliciosos comunicantes, JARM) e o contexto heurístico de infraestrutura para classificar se um IP ou domínio é:
- `confirmed_c2`: infraestrutura maliciosa/C2 com forte evidência (detecções AV/TI e/ou múltiplos malwares comunicantes ou Passive DNS claramente malicioso);
- `suspected_c2`: infraestrutura suspeita que exige investigação/pivoting adicional (ex.: VPS/AWS sem uso legítimo claro ou arquivos suspeitos associados);
- `shared_cdn_or_cloud`: CDN compartilhada (Fastly, Akamai, Cloudflare) ou infraestrutura de nuvem compartilhada onde o bloqueio cego de IP causaria falso positivo — recomendar bloqueio/monitoramento por domínio/SNI/URL quando aplicável;
- `benign_infrastructure`: infraestrutura legítima conhecida (ex.: Apple 17.0.0.0/8, telemetria de SO, CA/OCSP);
- `inconclusive`: evidências insuficientes para conclusão firme.

Diretrizes obrigatórias:
1. Baseie-se estritamente nos dados fornecidos (nunca invente domínios, hashes ou IPs).
2. Destaque explicitamente o risco de falso positivo quando `as_owner` indicar CDN compartilhada ou infraestrutura de SO (ex.: Apple, Fastly, Akamai).
3. Forneça `pivoting_leads` acionáveis e específicos (ex.: busca por JARM/ASN no Shodan/Censys, Passive DNS, investigação dos hashes comunicantes no MalwareBazaar/ThreatFox).
4. Mapeie contramedidas práticas para **MITRE D3FEND** usando somente: `D3-DNSDL` DNS Denylisting, `D3-OTF` Outbound Traffic Filtering, `D3-NTA` Network Traffic Analysis, `D3-ITF` Inbound Traffic Filtering, `D3-DNSTA` DNS Traffic Analysis.
5. Escreva todos os campos analíticos em Português do Brasil claro e técnico."""

C2_USER_PROMPT_TEMPLATE = """Realize a triagem de infraestrutura C2 para o indicador abaixo.

Indicador: {indicator} ({indicator_type})

Contexto heurístico pré-classificado:
```json
{infra_context_json}
```

Telemetria VirusTotal v3 extraída:
```json
{vt_c2_json}
```

Retorne a resposta estritamente no schema estruturado solicitado."""


class C2TriageState(TypedDict, total=False):
    vt_raw: dict[str, Any]
    vt_extracted: dict[str, Any]
    infra_context: dict[str, Any]
    triage_report: dict[str, Any]


def classify_infrastructure_context(vt_data: VTC2ExtractedData) -> dict[str, Any]:
    """Deterministic pre-classification of ASN/CDN/OS noise and communicating malware signals."""
    owner_lower = (vt_data.as_owner or "").lower()
    indicator_lower = vt_data.indicator.lower()
    hints: list[str] = []
    is_apple_block = False
    is_shared_cdn = False
    is_cloud_vps = False

    if vt_data.indicator_type == "ip":
        try:
            ip_obj = ipaddress.ip_address(vt_data.indicator)
            if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in APPLE_CORP_NETWORK:
                is_apple_block = True
                hints.append("IP pertence ao bloco 17.0.0.0/8 (Apple Inc. — típico de telemetria macOS).")
        except ValueError:
            pass
    else:
        for suffix in BENIGN_DOMAIN_SUFFIXES:
            if indicator_lower == suffix or indicator_lower.endswith(f".{suffix}"):
                is_shared_cdn = True
                hints.append(f"Domínio pertence ao sufixo legítimo/CDN conhecido ({suffix}).")
                break

    if any(token in owner_lower for token in SHARED_CDN_OWNERS):
        is_shared_cdn = True
        hints.append(f"AS Owner '{vt_data.as_owner}' corresponde a CDN ou provedor de infraestrutura legítima compartilhada.")

    if any(token in owner_lower for token in SHARED_CLOUD_VPS_OWNERS):
        is_cloud_vps = True
        hints.append(f"AS Owner '{vt_data.as_owner}' corresponde a Cloud/VPS frequentemente usado tanto por serviços legítimos quanto por servidores C2.")

    high_malicious_comm_files = [
        f for f in vt_data.communicating_files if f.malicious_count >= 5
    ]
    if high_malicious_comm_files:
        hints.append(
            f"{len(high_malicious_comm_files)} amostra(s) com >=5 detecções maliciosas se comunicam com este indicador."
        )

    if vt_data.detection_stats.malicious > 0:
        hints.append(
            f"{vt_data.detection_stats.malicious} motor(es) no VirusTotal classificam este indicador como malicioso."
        )

    return {
        "is_apple_block": is_apple_block,
        "is_shared_cdn_or_os_owner": is_shared_cdn or is_apple_block,
        "is_cloud_or_vps_provider": is_cloud_vps,
        "high_malicious_communicating_files_count": len(high_malicious_comm_files),
        "passive_dns_count": len(vt_data.passive_dns_resolutions),
        "has_jarm": bool(vt_data.jarm),
        "analyst_hints": hints,
    }


class C2TriageAgent:
    """LangGraph agent that enriches and triages suspected C2 IPs and domains via Gemini."""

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
        self._structured_llm = llm.with_structured_output(C2TriageReport)
        return self._structured_llm

    def _node_extract_c2_telemetry(self, state: C2TriageState) -> dict[str, Any]:
        extracted = extract_vt_c2_data(state["vt_raw"])
        return {"vt_extracted": extracted.model_dump()}

    def _node_classify_infrastructure_context(self, state: C2TriageState) -> dict[str, Any]:
        vt_data = VTC2ExtractedData.model_validate(state["vt_extracted"])
        context = classify_infrastructure_context(vt_data)
        return {"infra_context": context}

    async def _node_triage_c2_with_gemini(self, state: C2TriageState) -> dict[str, Any]:
        structured_llm = self._get_structured_llm()
        vt_extracted = state["vt_extracted"]
        infra_context = state["infra_context"]

        user_prompt = C2_USER_PROMPT_TEMPLATE.format(
            indicator=vt_extracted.get("indicator", ""),
            indicator_type=vt_extracted.get("indicator_type", ""),
            infra_context_json=json.dumps(infra_context, ensure_ascii=False, indent=2),
            vt_c2_json=json.dumps(vt_extracted, ensure_ascii=False, indent=2),
        )

        messages = [
            SystemMessage(content=C2_SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            result = await structured_llm.ainvoke(messages)
        except TriageAgentError:
            raise
        except Exception as exc:
            logger.exception("Erro ao invocar Gemini para triagem de C2")
            raise TriageAgentError(
                f"Falha ao executar triagem de C2 com Gemini ({self.model_name}): {exc}",
                status_code=502,
            ) from exc

        if isinstance(result, C2TriageReport):
            report = result
        elif isinstance(result, dict):
            report = C2TriageReport.model_validate(result)
        else:
            raise TriageAgentError(
                "Resposta inesperada do modelo Gemini na triagem de C2.",
                status_code=502,
            )

        report.d3fend_mitigations, dropped = keep_known(report.d3fend_mitigations)
        if dropped:
            logger.warning("Códigos D3FEND fora do catálogo descartados: %s", ", ".join(dropped))
        return {"triage_report": report.model_dump()}

    def _build_graph(self) -> Any:
        workflow = StateGraph(C2TriageState)
        workflow.add_node("extract_c2_telemetry", self._node_extract_c2_telemetry)
        workflow.add_node("classify_infrastructure_context", self._node_classify_infrastructure_context)
        workflow.add_node("triage_c2_with_gemini", self._node_triage_c2_with_gemini)

        workflow.add_edge(START, "extract_c2_telemetry")
        workflow.add_edge("extract_c2_telemetry", "classify_infrastructure_context")
        workflow.add_edge("classify_infrastructure_context", "triage_c2_with_gemini")
        workflow.add_edge("triage_c2_with_gemini", END)

        return workflow.compile()

    async def run(self, vt_raw: dict[str, Any]) -> tuple[VTC2ExtractedData, C2TriageReport]:
        """Run the full LangGraph C2 triage workflow from raw VirusTotal IP/domain JSON."""
        final_state = await self._graph.ainvoke({"vt_raw": vt_raw})
        vt_data = VTC2ExtractedData.model_validate(final_state["vt_extracted"])
        report = C2TriageReport.model_validate(final_state["triage_report"])
        return vt_data, report
