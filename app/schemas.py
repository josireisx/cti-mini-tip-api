"""Pydantic schemas for VirusTotal extraction, GenAI triage output, and API contracts."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def validate_sha256(value: str) -> str:
    """Validate and normalize a SHA-256 hex digest."""
    cleaned = value.strip().lower()
    if not SHA256_REGEX.match(cleaned):
        raise ValueError(
            "Hash inválido. Informe um hash SHA-256 válido com exatamente 64 caracteres hexadecimais."
        )
    return cleaned


def validate_c2_indicator(value: str) -> tuple[Literal["ip", "domain"], str]:
    """Validate and normalize an IP address or domain (accepts URLs and defanged IoCs)."""
    cleaned = value.strip()
    # Refang common CTI notations like hxxp://, [.] or (.)
    cleaned = re.sub(r"^hxxp(s?)://", r"http\1://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or ""
    elif "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0]

    # Strip port on IPv4/domain if provided (e.g. 1.2.3.4:8080)
    if cleaned.count(":") == 1 and not cleaned.startswith("["):
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            cleaned = host_part

    cleaned = cleaned.strip().strip(".").lower()
    if not cleaned:
        raise ValueError("Indicador C2 inválido. Informe um IP público ou domínio válido.")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return "ip", str(ip_obj)
    except ValueError:
        pass

    if DOMAIN_REGEX.match(cleaned):
        return "domain", cleaned

    raise ValueError(
        "Indicador C2 inválido. Informe um endereço IP (IPv4/IPv6) ou domínio válido (ex: 3.139.131.151 ou exemplo.com)."
    )


# ---------------------------------------------------------------------------
# API Request Models
# ---------------------------------------------------------------------------


class AnalyzeHashRequest(BaseModel):
    """Request payload for POST /analyze/hash."""

    hash: str = Field(
        ...,
        description="Hash SHA-256 da amostra para análise de Threat Intelligence.",
        examples=["7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"],
    )
    force_refresh: bool = Field(
        default=False,
        description="Quando true, reconsulta o VirusTotal e reexecuta a triagem mesmo se já existir no SQLite.",
    )

    @field_validator("hash")
    @classmethod
    def check_sha256(cls, value: str) -> str:
        return validate_sha256(value)


# ---------------------------------------------------------------------------
# VirusTotal Extracted Data Models
# ---------------------------------------------------------------------------


class DetectionStats(BaseModel):
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0
    timeout: int = 0
    type_unsupported: int = 0
    failure: int = 0

    @property
    def total_engines(self) -> int:
        return (
            self.malicious
            + self.suspicious
            + self.undetected
            + self.harmless
            + self.timeout
            + self.failure
        )

    @property
    def detection_ratio(self) -> str:
        return f"{self.malicious}/{self.total_engines}"


class DetectionEngine(BaseModel):
    engine: str
    category: str
    result: str


class NetworkRelations(BaseModel):
    contacted_domains: list[str] = Field(default_factory=list)
    contacted_ips: list[str] = Field(default_factory=list)
    contacted_urls: list[str] = Field(default_factory=list)
    dns_lookups: list[str] = Field(default_factory=list)


class BehaviorSummary(BaseModel):
    sandboxes: list[str] = Field(default_factory=list)
    verdicts: list[str] = Field(default_factory=list)
    mitre_attack_techniques: list[dict[str, str]] = Field(default_factory=list)
    processes_created: list[str] = Field(default_factory=list)
    command_executions: list[str] = Field(default_factory=list)
    files_written: list[str] = Field(default_factory=list)
    files_dropped: list[str] = Field(default_factory=list)
    registry_keys_set: list[str] = Field(default_factory=list)
    registry_keys_opened: list[str] = Field(default_factory=list)
    modules_loaded: list[str] = Field(default_factory=list)
    mutexes_created: list[str] = Field(default_factory=list)


class VTExtractedData(BaseModel):
    """Normalized subset of VirusTotal v3 file, behaviour, and network data."""

    sha256: str
    sha1: str | None = None
    md5: str | None = None
    meaningful_name: str | None = None
    names: list[str] = Field(default_factory=list)
    file_type: str | None = None
    type_tag: str | None = None
    type_extension: str | None = None
    magic: str | None = None
    size_bytes: int | None = None
    first_submission_date: str | None = None
    last_analysis_date: str | None = None
    tags: list[str] = Field(default_factory=list)
    suggested_threat_label: str | None = None
    popular_threat_categories: list[str] = Field(default_factory=list)
    popular_threat_names: list[str] = Field(default_factory=list)
    detection_stats: DetectionStats = Field(default_factory=DetectionStats)
    top_detections: list[DetectionEngine] = Field(default_factory=list)
    behavior: BehaviorSummary = Field(default_factory=BehaviorSummary)
    network: NetworkRelations = Field(default_factory=NetworkRelations)
    vt_permalink: str = ""


# ---------------------------------------------------------------------------
# GenAI Triage Structured Output Models (LangGraph + Gemini)
# ---------------------------------------------------------------------------


class MitreAttackTTP(BaseModel):
    technique_id: str = Field(
        ...,
        description="ID da técnica no MITRE ATT&CK (ex: T1059.002, T1555.001).",
    )
    tactic: str = Field(
        ...,
        description="Tática MITRE ATT&CK associada (ex: Execution, Credential Access).",
    )
    technique_name: str = Field(
        ...,
        description="Nome da técnica no MITRE ATT&CK.",
    )
    evidence: str = Field(
        ...,
        description="Evidência concreta observada na telemetria filtrada do VirusTotal.",
    )


class MitreD3fendMitigation(BaseModel):
    d3fend_id: str = Field(
        ...,
        description="ID da técnica defensiva no MITRE D3FEND (ex: D3-PSA, D3-DNSDL, D3-FIM).",
    )
    tactic: str = Field(
        ...,
        description="Tática defensiva D3FEND (Harden, Detect, Isolate, Deceive, Evict, Restore).",
    )
    technique_name: str = Field(
        ...,
        description="Nome da técnica MITRE D3FEND.",
    )
    recommendation: str = Field(
        ...,
        description="Recomendação prática e acionável de mitigação/detecção para SOC/Blue Team.",
    )
    mitigated_ttp_ids: list[str] = Field(
        default_factory=list,
        description="Lista de IDs MITRE ATT&CK mitigados por esta contramedida.",
    )


class ExtractedIoCs(BaseModel):
    sha256: str = Field(..., description="Hash SHA-256 da amostra analisada.")
    md5: str | None = Field(default=None, description="Hash MD5 se disponível.")
    sha1: str | None = Field(default=None, description="Hash SHA-1 se disponível.")
    domains: list[str] = Field(default_factory=list, description="Domínios maliciosos/suspeitos relevantes.")
    ips: list[str] = Field(default_factory=list, description="Endereços IP relevantes.")
    urls: list[str] = Field(default_factory=list, description="URLs maliciosas/suspeitas relevantes.")
    file_paths: list[str] = Field(default_factory=list, description="Caminhos de arquivos criados/dropados relevantes.")
    commands: list[str] = Field(default_factory=list, description="Comandos relevantes executados pela amostra.")
    registry_keys: list[str] = Field(default_factory=list, description="Chaves de registro relevantes (apenas Windows).")
    mutexes: list[str] = Field(default_factory=list, description="Mutexes relevantes.")


class NoiseFilterEntry(BaseModel):
    category: str = Field(..., description="Categoria do artefato descartado (ex: registry, process, domain, sandbox).")
    indicator: str = Field(..., description="Valor do indicador ou artefato considerado ruído.")
    reason: str = Field(..., description="Motivo técnico pelo qual foi classificado como ruído de sandbox.")


class MalwareFamilyAttribution(BaseModel):
    family_name: str = Field(
        ...,
        description="Família de malware mais provável (ex: AMOS / Atomic Stealer, Poseidon, Lumma Stealer, Desconhecida).",
    )
    category: str = Field(
        ...,
        description="Categoria de ameaça (ex: Infostealer, Trojan, Ransomware, Backdoor, Adware, Benigno).",
    )
    confidence: Literal["high", "medium", "low"] = Field(
        ...,
        description="Nível de confiança da atribuição.",
    )
    reasoning: str = Field(
        ...,
        description="Justificativa técnica baseada em assinaturas AV, tags, formato do binário e comportamentos.",
    )


class TriageReport(BaseModel):
    """Structured JSON triage report produced by the LangGraph + Gemini agent."""

    verdict: Literal["malicious", "suspicious", "benign", "inconclusive"] = Field(
        ...,
        description="Veredito final da triagem.",
    )
    severity: Literal["critical", "high", "medium", "low", "info"] = Field(
        ...,
        description="Severidade para priorização de resposta a incidentes.",
    )
    risk_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Score numérico de risco entre 0 e 100.",
    )
    target_platform: str = Field(
        ...,
        description="Plataforma alvo real identificada a partir do tipo de binário (ex: macOS (Mach-O), Windows (PE), Linux (ELF)).",
    )
    executive_summary: str = Field(
        ...,
        description="Resumo executivo claro e objetivo (2-4 frases) para gestores e analistas de SOC.",
    )
    technical_analysis: str = Field(
        ...,
        description="Análise técnica detalhada sobre estrutura do artefato, detecções, comportamento e risco.",
    )
    malware_attribution: MalwareFamilyAttribution
    ttps: list[MitreAttackTTP] = Field(
        default_factory=list,
        description="Lista de TTPs mapeadas para o MITRE ATT&CK.",
    )
    iocs: ExtractedIoCs
    d3fend_mitigations: list[MitreD3fendMitigation] = Field(
        default_factory=list,
        description="Mitigações e detecções recomendadas mapeadas para MITRE D3FEND.",
    )
    filtered_noise: list[NoiseFilterEntry] = Field(
        default_factory=list,
        description="Resumo dos ruídos de sandbox descartados durante a triagem.",
    )
    analyst_recommendations: list[str] = Field(
        default_factory=list,
        description="Próximos passos recomendados para a equipe de Threat Intelligence / Incident Response.",
    )


# ---------------------------------------------------------------------------
# API Response Models
# ---------------------------------------------------------------------------


class AnalysisRecord(BaseModel):
    """Full stored analysis record returned by POST /analyze/hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    sha256: str
    cached: bool = False
    analyzed_at: datetime
    vt_data: VTExtractedData
    triage_report: TriageReport
    report_url: str


class HistoryItem(BaseModel):
    """Summary item returned in GET /history."""

    id: int
    sha256: str
    file_name: str | None = None
    file_type: str | None = None
    target_platform: str | None = None
    verdict: str
    severity: str
    risk_score: int
    malware_family: str
    detection_ratio: str
    analyzed_at: datetime
    report_url: str


class HistoryResponse(BaseModel):
    total: int
    items: list[HistoryItem]


# ---------------------------------------------------------------------------
# C2 Infrastructure Analysis Models (IP / Domain Pivoting & Triage)
# ---------------------------------------------------------------------------


class AnalyzeC2Request(BaseModel):
    """Request payload for POST /analyze/c2."""

    indicator: str = Field(
        ...,
        description="Endereço IP ou domínio suspeito de C2 (aceita URL ou IoC defanged como 3[.]139[.]131[.]151).",
        examples=["3.139.131.151"],
    )
    force_refresh: bool = Field(
        default=False,
        description="Quando true, reconsulta o VirusTotal e reexecuta a triagem mesmo se já existir no SQLite.",
    )

    @field_validator("indicator")
    @classmethod
    def check_indicator(cls, value: str) -> str:
        _, normalized = validate_c2_indicator(value)
        return normalized


class PassiveDNSResolution(BaseModel):
    value: str
    date: str | None = None


class RelatedMalwareFile(BaseModel):
    sha256: str
    name: str | None = None
    file_type: str | None = None
    malicious_count: int = 0


class VTC2ExtractedData(BaseModel):
    """Normalized VirusTotal v3 intelligence for an IP address or domain."""

    indicator: str
    indicator_type: Literal["ip", "domain"]
    asn: int | None = None
    as_owner: str | None = None
    country: str | None = None
    network: str | None = None
    registrar: str | None = None
    creation_date: str | None = None
    reputation: int = 0
    jarm: str | None = None
    tags: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    detection_stats: DetectionStats = Field(default_factory=DetectionStats)
    top_detections: list[DetectionEngine] = Field(default_factory=list)
    passive_dns_resolutions: list[PassiveDNSResolution] = Field(default_factory=list)
    communicating_files_count: int = 0
    communicating_files: list[RelatedMalwareFile] = Field(default_factory=list)
    referrer_files_count: int = 0
    vt_permalink: str = ""


class C2TriageReport(BaseModel):
    """Structured JSON C2 infrastructure triage report produced by LangGraph + Gemini."""

    verdict: Literal[
        "confirmed_c2",
        "suspected_c2",
        "shared_cdn_or_cloud",
        "benign_infrastructure",
        "inconclusive",
    ] = Field(
        ...,
        description="Classificação final da infraestrutura analisada.",
    )
    severity: Literal["critical", "high", "medium", "low", "info"] = Field(
        ...,
        description="Severidade para bloqueio/investigação no SOC.",
    )
    confidence: Literal["high", "medium", "low"] = Field(
        ...,
        description="Confiança na classificação do indicador C2.",
    )
    risk_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Score numérico de risco entre 0 e 100.",
    )
    infrastructure_role: str = Field(
        ...,
        description="Papel técnico provável (ex: Servidor C2 Dedicado, Cloud Hosting/Exfiltração, CDN Compartilhada, Telemetria Apple/SO).",
    )
    is_shared_cdn_or_os_noise: bool = Field(
        ...,
        description="True quando o IP/domínio pertence a CDN compartilhada ou infraestrutura legítima de SO/telemetria (exige cuidado contra falso positivo em bloqueio).",
    )
    executive_summary: str = Field(
        ...,
        description="Resumo executivo objetivo sobre o risco deste IP/domínio.",
    )
    technical_analysis: str = Field(
        ...,
        description="Análise técnica de ASN, Passive DNS, arquivos comunicantes, JARM/reputação e risco de falso positivo.",
    )
    probable_malware_families: list[str] = Field(
        default_factory=list,
        description="Famílias de malware associadas com base em arquivos comunicantes ou assinaturas.",
    )
    pivoting_leads: list[str] = Field(
        default_factory=list,
        description="Pistas concretas de pivoting em Shodan, Censys, Passive DNS, JARM ou ThreatFox.",
    )
    d3fend_mitigations: list[MitreD3fendMitigation] = Field(
        default_factory=list,
        description="Contramedidas de rede/detecção mapeadas para MITRE D3FEND (ex: D3-DNSDL, D3-OTF, D3-NTA).",
    )
    analyst_recommendations: list[str] = Field(
        default_factory=list,
        description="Próximos passos práticos para bloqueio seguro ou investigação no SOC.",
    )


class C2AnalysisRecord(BaseModel):
    """Full stored C2 analysis record returned by POST /analyze/c2."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator: str
    indicator_type: Literal["ip", "domain"]
    cached: bool = False
    analyzed_at: datetime
    vt_data: VTC2ExtractedData
    triage_report: C2TriageReport
    report_url: str


class C2HistoryItem(BaseModel):
    """Summary item returned in GET /c2/history."""

    id: int
    indicator: str
    indicator_type: Literal["ip", "domain"]
    as_owner: str | None = None
    infrastructure_role: str
    verdict: str
    severity: str
    risk_score: int
    detection_ratio: str
    analyzed_at: datetime
    report_url: str


class C2HistoryResponse(BaseModel):
    total: int
    items: list[C2HistoryItem]
