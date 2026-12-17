"""Async VirusTotal API v3 client and payload extractor."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Literal

import httpx

from app.schemas import (
    BehaviorSummary,
    DetectionEngine,
    DetectionStats,
    NetworkRelations,
    PassiveDNSResolution,
    RelatedMalwareFile,
    VTC2ExtractedData,
    VTExtractedData,
)

logger = logging.getLogger(__name__)

VT_API_BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalError(Exception):
    """Base error raised for VirusTotal API failures."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class VirusTotalNotFoundError(VirusTotalError):
    """Raised when the requested hash is not found in VirusTotal."""

    def __init__(self, file_hash: str) -> None:
        super().__init__(
            f"Hash '{file_hash}' não encontrado na base do VirusTotal.",
            status_code=404,
        )


class VirusTotalAuthError(VirusTotalError):
    """Raised when VT_API_KEY is missing or rejected by VirusTotal."""

    def __init__(self, message: str = "Chave da API do VirusTotal ausente ou inválida.") -> None:
        super().__init__(message, status_code=401)


class VirusTotalRateLimitError(VirusTotalError):
    """Raised when VirusTotal rate limit / quota is exceeded."""

    def __init__(self) -> None:
        super().__init__(
            "Limite de requisições (rate limit/quota) da API do VirusTotal atingido. Tente novamente em instantes.",
            status_code=429,
        )


def _format_unix_timestamp(value: int | float | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    except (ValueError, OSError, TypeError):
        return None


def _dedupe_preserve_order(items: list[str], limit: int = 100) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        cleaned = str(item).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
        if len(result) >= limit:
            break
    return result


class VirusTotalClient:
    """Client for querying file intelligence, behaviors, and network relations from VirusTotal v3."""

    def __init__(
        self,
        api_key: str,
        timeout: float = 30.0,
        base_url: str = VT_API_BASE_URL,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.timeout = timeout
        self.base_url = base_url.rstrip("/")
        self._external_client = http_client

    def _headers(self) -> dict[str, str]:
        return {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }

    async def _fetch_optional_json(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch secondary VT endpoints (behaviour/relations), degrading gracefully on errors."""
        try:
            response = await client.get(
                f"{self.base_url}{endpoint}",
                headers=self._headers(),
                params=params,
            )
            if response.status_code == 200:
                return response.json()
            logger.debug(
                "Endpoint opcional VirusTotal %s retornou HTTP %s",
                endpoint,
                response.status_code,
            )
        except httpx.HTTPError as exc:
            logger.warning("Falha ao consultar endpoint opcional %s: %s", endpoint, exc)
        return {}

    async def fetch_full_report(self, sha256: str) -> dict[str, Any]:
        """Query VirusTotal v3 for file metadata, behaviour summary, sandboxes, and network relations.

        Returns a unified raw JSON bundle suitable for persistence and the LangGraph triage agent.
        """
        if not self.api_key:
            raise VirusTotalAuthError(
                "VT_API_KEY não configurada. Defina VT_API_KEY no arquivo .env."
            )
        if not self.api_key.isascii():
            raise VirusTotalAuthError(
                "VT_API_KEY contém caracteres inválidos (não-ASCII). Verifique o arquivo .env."
            )

        async def _execute(client: httpx.AsyncClient) -> dict[str, Any]:
            try:
                file_resp = await client.get(
                    f"{self.base_url}/files/{sha256}",
                    headers=self._headers(),
                )
            except httpx.TimeoutException as exc:
                raise VirusTotalError(
                    "Timeout ao consultar a API do VirusTotal.",
                    status_code=504,
                ) from exc
            except httpx.HTTPError as exc:
                raise VirusTotalError(
                    f"Erro de comunicação com a API do VirusTotal: {exc}",
                    status_code=502,
                ) from exc

            if file_resp.status_code == 404:
                raise VirusTotalNotFoundError(sha256)
            if file_resp.status_code in (401, 403):
                raise VirusTotalAuthError()
            if file_resp.status_code == 429:
                raise VirusTotalRateLimitError()
            if file_resp.status_code >= 400:
                raise VirusTotalError(
                    f"Erro inesperado da API do VirusTotal (HTTP {file_resp.status_code}).",
                    status_code=502,
                )

            file_json = file_resp.json()

            (
                behaviour_summary,
                behaviours,
                contacted_domains,
                contacted_ips,
                contacted_urls,
            ) = await asyncio.gather(
                self._fetch_optional_json(client, f"/files/{sha256}/behaviour_summary"),
                self._fetch_optional_json(client, f"/files/{sha256}/behaviours", params={"limit": 10}),
                self._fetch_optional_json(client, f"/files/{sha256}/contacted_domains", params={"limit": 40}),
                self._fetch_optional_json(client, f"/files/{sha256}/contacted_ips", params={"limit": 40}),
                self._fetch_optional_json(client, f"/files/{sha256}/contacted_urls", params={"limit": 40}),
            )

            return {
                "sha256": sha256,
                "file_report": file_json,
                "behaviour_summary": behaviour_summary,
                "behaviours": behaviours,
                "relationships": {
                    "contacted_domains": contacted_domains,
                    "contacted_ips": contacted_ips,
                    "contacted_urls": contacted_urls,
                },
            }

        if self._external_client is not None:
            return await _execute(self._external_client)

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            return await _execute(client)

    async def fetch_c2_report(
        self,
        indicator: str,
        indicator_type: Literal["ip", "domain"],
    ) -> dict[str, Any]:
        """Query VirusTotal v3 for an IP address or domain, including Passive DNS and communicating files."""
        if not self.api_key:
            raise VirusTotalAuthError(
                "VT_API_KEY não configurada. Defina VT_API_KEY no arquivo .env."
            )
        if not self.api_key.isascii():
            raise VirusTotalAuthError(
                "VT_API_KEY contém caracteres inválidos (não-ASCII). Verifique o arquivo .env."
            )

        resource_prefix = "ip_addresses" if indicator_type == "ip" else "domains"

        async def _execute(client: httpx.AsyncClient) -> dict[str, Any]:
            try:
                main_resp = await client.get(
                    f"{self.base_url}/{resource_prefix}/{indicator}",
                    headers=self._headers(),
                )
            except httpx.TimeoutException as exc:
                raise VirusTotalError(
                    "Timeout ao consultar a API do VirusTotal.",
                    status_code=504,
                ) from exc
            except httpx.HTTPError as exc:
                raise VirusTotalError(
                    f"Erro de comunicação com a API do VirusTotal: {exc}",
                    status_code=502,
                ) from exc

            if main_resp.status_code == 404:
                raise VirusTotalNotFoundError(indicator)
            if main_resp.status_code in (401, 403):
                raise VirusTotalAuthError()
            if main_resp.status_code == 429:
                raise VirusTotalRateLimitError()
            if main_resp.status_code >= 400:
                raise VirusTotalError(
                    f"Erro inesperado da API do VirusTotal (HTTP {main_resp.status_code}).",
                    status_code=502,
                )

            main_json = main_resp.json()

            resolutions, communicating_files, referrer_files = await asyncio.gather(
                self._fetch_optional_json(
                    client, f"/{resource_prefix}/{indicator}/resolutions", params={"limit": 20}
                ),
                self._fetch_optional_json(
                    client, f"/{resource_prefix}/{indicator}/communicating_files", params={"limit": 15}
                ),
                self._fetch_optional_json(
                    client, f"/{resource_prefix}/{indicator}/referrer_files", params={"limit": 10}
                ),
            )

            return {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "object_report": main_json,
                "relationships": {
                    "resolutions": resolutions,
                    "communicating_files": communicating_files,
                    "referrer_files": referrer_files,
                },
            }

        if self._external_client is not None:
            return await _execute(self._external_client)

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            return await _execute(client)


def _extract_string_list(values: Any, candidate_keys: tuple[str, ...] = ()) -> list[str]:
    """Normalize heterogeneous VirusTotal behaviour arrays (strings or dicts) into strings."""
    if not isinstance(values, list):
        return []
    extracted: list[str] = []
    for item in values:
        if isinstance(item, str):
            extracted.append(item)
        elif isinstance(item, dict):
            for key in candidate_keys:
                val = item.get(key)
                if val:
                    extracted.append(str(val))
                    break
            else:
                # Fallback for registry_keys_set like {"key": "...", "value": "..."}
                if "key" in item:
                    key_str = str(item["key"])
                    if item.get("value") is not None:
                        extracted.append(f"{key_str} = {item['value']}")
                    else:
                        extracted.append(key_str)
                elif "path" in item:
                    extracted.append(str(item["path"]))
    return _dedupe_preserve_order(extracted)


def extract_vt_data(vt_raw: dict[str, Any]) -> VTExtractedData:
    """Extract relevant CTI fields from a raw VirusTotal v3 response bundle."""
    file_data = vt_raw.get("file_report", {}).get("data", {})
    attrs = file_data.get("attributes", {})
    sha256 = (attrs.get("sha256") or vt_raw.get("sha256") or "").lower()

    # Detection statistics & engines
    raw_stats = attrs.get("last_analysis_stats", {}) or {}
    stats = DetectionStats(
        malicious=int(raw_stats.get("malicious", 0) or 0),
        suspicious=int(raw_stats.get("suspicious", 0) or 0),
        undetected=int(raw_stats.get("undetected", 0) or 0),
        harmless=int(raw_stats.get("harmless", 0) or 0),
        timeout=int(raw_stats.get("timeout", 0) or 0),
        type_unsupported=int(raw_stats.get("type-unsupported", 0) or 0),
        failure=int(raw_stats.get("failure", 0) or 0),
    )

    raw_results = attrs.get("last_analysis_results", {}) or {}
    detections: list[DetectionEngine] = []
    for engine_name, details in raw_results.items():
        if not isinstance(details, dict):
            continue
        category = str(details.get("category", ""))
        result = details.get("result")
        if category in ("malicious", "suspicious") and result:
            detections.append(
                DetectionEngine(
                    engine=engine_name,
                    category=category,
                    result=str(result),
                )
            )
    detections.sort(key=lambda d: (0 if d.category == "malicious" else 1, d.engine.lower()))

    # Popular threat classification
    ptc = attrs.get("popular_threat_classification", {}) or {}
    suggested_label = ptc.get("suggested_threat_label")
    threat_categories = [
        str(item["value"])
        for item in (ptc.get("popular_threat_category") or [])
        if isinstance(item, dict) and item.get("value")
    ]
    threat_names = [
        str(item["value"])
        for item in (ptc.get("popular_threat_name") or [])
        if isinstance(item, dict) and item.get("value")
    ]

    # Behaviour summary + per-sandbox details
    behav_summary = vt_raw.get("behaviour_summary", {}).get("data", {}) or {}
    behaviours_list = vt_raw.get("behaviours", {}).get("data", []) or []

    sandboxes: list[str] = []
    verdicts: list[str] = list(behav_summary.get("verdicts") or [])
    mitre_raw: list[dict[str, str]] = []
    seen_mitre: set[str] = set()

    def _collect_mitre(entries: Any) -> None:
        if not isinstance(entries, list):
            return
        for entry in entries:
            if isinstance(entry, dict):
                tid = str(entry.get("id") or entry.get("technique_id") or "").strip()
                sig = str(entry.get("signature_description") or entry.get("description") or "").strip()
                if tid and f"{tid}|{sig}" not in seen_mitre:
                    seen_mitre.add(f"{tid}|{sig}")
                    mitre_raw.append({"id": tid, "description": sig})
            elif isinstance(entry, str) and entry.strip():
                tid = entry.strip()
                if tid not in seen_mitre:
                    seen_mitre.add(tid)
                    mitre_raw.append({"id": tid, "description": ""})

    _collect_mitre(behav_summary.get("mitre_attack_techniques"))

    extra_processes: list[str] = []
    extra_commands: list[str] = []
    extra_files_written: list[str] = []
    extra_files_dropped: list[str] = []
    extra_reg_set: list[str] = []
    extra_reg_opened: list[str] = []
    extra_modules: list[str] = []
    extra_mutexes: list[str] = []
    extra_dns: list[str] = []
    extra_ips: list[str] = []
    extra_urls: list[str] = []

    for sandbox_report in behaviours_list:
        if not isinstance(sandbox_report, dict):
            continue
        s_attrs = sandbox_report.get("attributes", {}) or {}
        sb_name = s_attrs.get("sandbox_name")
        if sb_name:
            sandboxes.append(str(sb_name))
        verdicts.extend([str(v) for v in (s_attrs.get("verdicts") or []) if v])
        _collect_mitre(s_attrs.get("mitre_attack_techniques"))
        extra_processes.extend(_extract_string_list(s_attrs.get("processes_created"), ("name", "cmd")))
        extra_commands.extend(_extract_string_list(s_attrs.get("command_executions")))
        extra_files_written.extend(_extract_string_list(s_attrs.get("files_written"), ("path",)))
        extra_files_dropped.extend(_extract_string_list(s_attrs.get("files_dropped"), ("path",)))
        extra_reg_set.extend(_extract_string_list(s_attrs.get("registry_keys_set"), ("key",)))
        extra_reg_opened.extend(_extract_string_list(s_attrs.get("registry_keys_opened"), ("key",)))
        extra_modules.extend(_extract_string_list(s_attrs.get("modules_loaded")))
        extra_mutexes.extend(_extract_string_list(s_attrs.get("mutexes_created")))
        extra_dns.extend(_extract_string_list(s_attrs.get("dns_lookups"), ("hostname",)))
        extra_ips.extend(_extract_string_list(s_attrs.get("ip_traffic"), ("destination_ip",)))
        extra_urls.extend(_extract_string_list(s_attrs.get("http_conversations"), ("url",)))

    behavior = BehaviorSummary(
        sandboxes=_dedupe_preserve_order(sandboxes),
        verdicts=_dedupe_preserve_order(verdicts),
        mitre_attack_techniques=mitre_raw,
        processes_created=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("processes_created"), ("name", "cmd"))
            + extra_processes
        ),
        command_executions=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("command_executions"))
            + extra_commands
        ),
        files_written=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("files_written"), ("path",))
            + extra_files_written
        ),
        files_dropped=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("files_dropped"), ("path",))
            + extra_files_dropped
        ),
        registry_keys_set=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("registry_keys_set"), ("key",))
            + extra_reg_set
        ),
        registry_keys_opened=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("registry_keys_opened"), ("key",))
            + extra_reg_opened
        ),
        modules_loaded=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("modules_loaded"))
            + extra_modules
        ),
        mutexes_created=_dedupe_preserve_order(
            _extract_string_list(behav_summary.get("mutexes_created"))
            + extra_mutexes
        ),
    )

    # Network relations (relationships endpoints + behaviour_summary telemetry)
    relationships = vt_raw.get("relationships", {}) or {}

    rel_domains = [
        str(item.get("id", ""))
        for item in (relationships.get("contacted_domains", {}).get("data") or [])
        if isinstance(item, dict) and item.get("id")
    ]
    rel_ips = [
        str(item.get("id", ""))
        for item in (relationships.get("contacted_ips", {}).get("data") or [])
        if isinstance(item, dict) and item.get("id")
    ]
    rel_urls = [
        str((item.get("attributes") or {}).get("url") or item.get("id") or "")
        for item in (relationships.get("contacted_urls", {}).get("data") or [])
        if isinstance(item, dict)
    ]

    summary_dns = _extract_string_list(behav_summary.get("dns_lookups"), ("hostname",)) + extra_dns
    summary_ips = _extract_string_list(behav_summary.get("ip_traffic"), ("destination_ip",)) + extra_ips
    summary_urls = _extract_string_list(behav_summary.get("http_conversations"), ("url",)) + extra_urls

    network = NetworkRelations(
        contacted_domains=_dedupe_preserve_order(rel_domains + summary_dns),
        contacted_ips=_dedupe_preserve_order(rel_ips + summary_ips),
        contacted_urls=_dedupe_preserve_order(rel_urls + summary_urls),
        dns_lookups=_dedupe_preserve_order(summary_dns),
    )

    tags = _dedupe_preserve_order(
        [str(t) for t in (attrs.get("tags") or [])]
        + [str(t) for t in (attrs.get("type_tags") or [])]
    )
    names = _dedupe_preserve_order([str(n) for n in (attrs.get("names") or [])], limit=25)

    return VTExtractedData(
        sha256=sha256,
        sha1=attrs.get("sha1"),
        md5=attrs.get("md5"),
        meaningful_name=attrs.get("meaningful_name") or (names[0] if names else None),
        names=names,
        file_type=attrs.get("type_description"),
        type_tag=attrs.get("type_tag"),
        type_extension=attrs.get("type_extension"),
        magic=attrs.get("magic"),
        size_bytes=attrs.get("size"),
        first_submission_date=_format_unix_timestamp(attrs.get("first_submission_date")),
        last_analysis_date=_format_unix_timestamp(attrs.get("last_analysis_date")),
        tags=tags,
        suggested_threat_label=suggested_label,
        popular_threat_categories=_dedupe_preserve_order(threat_categories),
        popular_threat_names=_dedupe_preserve_order(threat_names),
        detection_stats=stats,
        top_detections=detections[:30],
        behavior=behavior,
        network=network,
        vt_permalink=f"https://www.virustotal.com/gui/file/{sha256}" if sha256 else "",
    )


def extract_vt_c2_data(vt_raw: dict[str, Any]) -> VTC2ExtractedData:
    """Extract normalized IP/Domain infrastructure telemetry from raw VirusTotal v3 JSON."""
    indicator = str(vt_raw.get("indicator") or "").lower()
    indicator_type: Literal["ip", "domain"] = (
        "ip" if vt_raw.get("indicator_type") == "ip" else "domain"
    )
    obj_data = vt_raw.get("object_report", {}).get("data", {}) or {}
    attrs = obj_data.get("attributes", {}) or {}
    if not indicator and obj_data.get("id"):
        indicator = str(obj_data["id"]).lower()

    raw_stats = attrs.get("last_analysis_stats", {}) or {}
    stats = DetectionStats(
        malicious=int(raw_stats.get("malicious", 0) or 0),
        suspicious=int(raw_stats.get("suspicious", 0) or 0),
        undetected=int(raw_stats.get("undetected", 0) or 0),
        harmless=int(raw_stats.get("harmless", 0) or 0),
        timeout=int(raw_stats.get("timeout", 0) or 0),
        type_unsupported=int(raw_stats.get("type-unsupported", 0) or 0),
        failure=int(raw_stats.get("failure", 0) or 0),
    )

    raw_results = attrs.get("last_analysis_results", {}) or {}
    detections: list[DetectionEngine] = []
    for engine_name, details in raw_results.items():
        if not isinstance(details, dict):
            continue
        category = str(details.get("category", ""))
        result = details.get("result")
        if category in ("malicious", "suspicious") and result:
            detections.append(
                DetectionEngine(
                    engine=engine_name,
                    category=category,
                    result=str(result),
                )
            )
    detections.sort(key=lambda d: (0 if d.category == "malicious" else 1, d.engine.lower()))

    relationships = vt_raw.get("relationships", {}) or {}

    # Passive DNS resolutions
    resolutions_raw = relationships.get("resolutions", {}).get("data") or []
    resolutions: list[PassiveDNSResolution] = []
    seen_res: set[str] = set()
    for item in resolutions_raw:
        if not isinstance(item, dict):
            continue
        r_attrs = item.get("attributes", {}) or {}
        val = (
            r_attrs.get("host_name")
            if indicator_type == "ip"
            else r_attrs.get("ip_address")
        )
        if not val:
            continue
        val_str = str(val).strip().lower()
        if val_str in seen_res:
            continue
        seen_res.add(val_str)
        resolutions.append(
            PassiveDNSResolution(
                value=val_str,
                date=_format_unix_timestamp(r_attrs.get("date")),
            )
        )

    # Communicating malware files
    comm_raw = relationships.get("communicating_files", {}).get("data") or []
    comm_files: list[RelatedMalwareFile] = []
    for item in comm_raw:
        if not isinstance(item, dict):
            continue
        f_attrs = item.get("attributes", {}) or {}
        f_stats = f_attrs.get("last_analysis_stats", {}) or {}
        sha = str(f_attrs.get("sha256") or item.get("id") or "").lower()
        if not sha:
            continue
        comm_files.append(
            RelatedMalwareFile(
                sha256=sha,
                name=f_attrs.get("meaningful_name"),
                file_type=f_attrs.get("type_description"),
                malicious_count=int(f_stats.get("malicious", 0) or 0),
            )
        )
    comm_files.sort(key=lambda f: f.malicious_count, reverse=True)

    ref_raw = relationships.get("referrer_files", {}).get("data") or []

    raw_categories = attrs.get("categories") or {}
    categories = (
        _dedupe_preserve_order([str(v) for v in raw_categories.values()])
        if isinstance(raw_categories, dict)
        else []
    )
    tags = _dedupe_preserve_order([str(t) for t in (attrs.get("tags") or [])])

    gui_section = "ip-address" if indicator_type == "ip" else "domain"
    return VTC2ExtractedData(
        indicator=indicator,
        indicator_type=indicator_type,
        asn=attrs.get("asn"),
        as_owner=attrs.get("as_owner"),
        country=attrs.get("country"),
        network=attrs.get("network"),
        registrar=attrs.get("registrar"),
        creation_date=_format_unix_timestamp(attrs.get("creation_date")),
        reputation=int(attrs.get("reputation", 0) or 0),
        jarm=attrs.get("jarm"),
        tags=tags,
        categories=categories[:15],
        detection_stats=stats,
        top_detections=detections[:20],
        passive_dns_resolutions=resolutions[:20],
        communicating_files_count=len(comm_files),
        communicating_files=comm_files[:15],
        referrer_files_count=len(ref_raw),
        vt_permalink=f"https://www.virustotal.com/gui/{gui_section}/{indicator}" if indicator else "",
    )
