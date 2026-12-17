"""Deterministic sandbox noise filtering for cross-platform and benign telemetry."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from app.schemas import NoiseFilterEntry, VTExtractedData

WINDOWS_ARTIFACT_PATTERNS = (
    re.compile(r"^[a-z]:\\", re.IGNORECASE),
    re.compile(r"\\windows\\", re.IGNORECASE),
    re.compile(r"\\system32\\", re.IGNORECASE),
    re.compile(r"\\syswow64\\", re.IGNORECASE),
    re.compile(r"\\appdata\\", re.IGNORECASE),
    re.compile(r"\\programdata\\", re.IGNORECASE),
    re.compile(r"\\program files", re.IGNORECASE),
    re.compile(r"\b(hklm|hkcu|hkcr|hku|hkey_local_machine|hkey_current_user|hkey_classes_root)\\", re.IGNORECASE),
    re.compile(
        r"\b(cmd\.exe|powershell\.exe|pwsh\.exe|svchost\.exe|explorer\.exe|rundll32\.exe|"
        r"regsvr32\.exe|msiexec\.exe|wscript\.exe|cscript\.exe|conhost\.exe|taskhostw\.exe|"
        r"lsass\.exe|csrss\.exe|wininit\.exe|services\.exe|werfault\.exe|schtasks\.exe|"
        r"certutil\.exe|mshta\.exe|wmic\.exe|reg\.exe|sc\.exe)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\.(dll|exe|sys|mui|lnk|bat|ps1)\b", re.IGNORECASE),
)

MACOS_LINUX_ONLY_PATTERNS = (
    re.compile(r"^/system/library/", re.IGNORECASE),
    re.compile(r"^/library/launch(daemons|agents)/", re.IGNORECASE),
    re.compile(r"^/usr/libexec/", re.IGNORECASE),
    re.compile(r"\b(osascript|launchctl|xattr|mdls|dscl|security find-generic-password)\b", re.IGNORECASE),
    re.compile(r"\.(dylib|plist|macho|dmg|pkg)\b", re.IGNORECASE),
)

WINDOWS_SANDBOX_HINTS = (
    "windows",
    "win10",
    "win11",
    "win7",
    "sysinternals",
    "cape",
    "jujubox",
    "zenbox",
)

BENIGN_DOMAIN_SUFFIXES = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "bing.com",
    "live.com",
    "office.com",
    "digicert.com",
    "verisign.com",
    "sectigo.com",
    "letsencrypt.org",
    "globalsign.com",
    "entrust.net",
    "pki.goog",
    "apple.com",
    "apple-dns.net",
    "apple.map.fastly.net",
    "icloud.com",
    "icloud-content.com",
    "mzstatic.com",
    "aaplimg.com",
    "ubuntu.com",
    "canonical.com",
    "debian.org",
    "virustotal.com",
    "in-addr.arpa",
    "ip6.arpa",
    "localdomain",
    "localhost",
)

BENIGN_DOMAIN_PREFIXES = (
    "ocsp.",
    "crl.",
    "ctldl.",
    "time.",
    "ntp.",
    "captive.",
    "telemetry.",
    "settings-win.",
    "vortex.data.",
)

PUBLIC_DNS_RESOLVERS = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "208.67.222.222",
    "208.67.220.220",
}


def detect_target_platform(vt_data: VTExtractedData) -> tuple[str, str]:
    """Infer the real target platform of the binary from VirusTotal file metadata."""
    signals = " ".join(
        filter(
            None,
            [
                vt_data.file_type or "",
                vt_data.type_tag or "",
                vt_data.type_extension or "",
                vt_data.magic or "",
                " ".join(vt_data.tags),
            ],
        )
    ).lower()

    if any(token in signals for token in ("mach-o", "macho", "macos", "apple disk image", "dmg", "applescript", "universal binary")):
        if "dmg" in signals or "disk image" in signals:
            return "macos", "macOS (DMG/Mach-O)"
        return "macos", "macOS (Mach-O)"

    if any(token in signals for token in ("android", "apk", "dex", "dalvik")):
        return "android", "Android (APK/DEX)"

    if any(token in signals for token in ("elf", "linux", "shared object")):
        return "linux", "Linux (ELF)"

    if any(token in signals for token in ("pe32", "pe32+", "win32", "windows", "peexe", "pedll", "msi", "ms-dos")):
        return "windows", "Windows (PE)"

    return "generic", f"Genérica / Script ({vt_data.file_type or 'Desconhecido'})"


def _is_windows_artifact(value: str) -> bool:
    return any(pattern.search(value) for pattern in WINDOWS_ARTIFACT_PATTERNS)


def _is_macos_or_linux_artifact(value: str) -> bool:
    return any(pattern.search(value) for pattern in MACOS_LINUX_ONLY_PATTERNS)


def _is_benign_domain(domain: str) -> str | None:
    d = domain.strip().lower().rstrip(".")
    if not d:
        return "Domínio vazio."
    for prefix in BENIGN_DOMAIN_PREFIXES:
        if d.startswith(prefix):
            return f"Domínio de infraestrutura/OCSP/NTP benigno ({prefix}*)."
    for suffix in BENIGN_DOMAIN_SUFFIXES:
        if d == suffix or d.endswith(f".{suffix}"):
            return f"Domínio legítimo de telemetria/SO/CA ({suffix})."
    return None


APPLE_CORP_NETWORK = ipaddress.ip_network("17.0.0.0/8")

# Blocos de CDN compartilhada: bloquear o IP derruba serviços legítimos. O domínio, se suspeito, é mantido.
SHARED_CDN_NETWORKS = {
    "Fastly": [ipaddress.ip_network("151.101.0.0/16")],
    "Akamai": [ipaddress.ip_network(n) for n in ("23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11", "96.6.0.0/15", "96.16.0.0/15")],
}


def _is_noise_ip(ip_str: str, platform_key: str = "generic") -> str | None:
    cleaned = ip_str.strip()
    if cleaned in PUBLIC_DNS_RESOLVERS:
        return "Servidor DNS público padrão (ruído de resolução de sandbox)."
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None

    if ip_obj.is_loopback:
        return "Endereço de loopback local."
    if ip_obj.is_link_local:
        return "Endereço link-local de rede interna de sandbox."
    if ip_obj.is_multicast:
        return "Endereço multicast de rede local."
    if ip_obj.is_unspecified:
        return "Endereço IP não especificado (0.0.0.0 / ::)."
    if ip_obj.is_private:
        return "Endereço IP privado RFC1918/interno de sandbox."
    if platform_key == "macos" and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in APPLE_CORP_NETWORK:
        return "Bloco 17.0.0.0/8 pertencente à Apple Inc. (tráfego legítimo de SO/telemetria macOS em sandbox)."
    if isinstance(ip_obj, ipaddress.IPv4Address):
        for owner, networks in SHARED_CDN_NETWORKS.items():
            if any(ip_obj in n for n in networks):
                return f"CDN compartilhada ({owner}): bloquear o IP causaria falso positivo."
    return None


def filter_sandbox_noise(
    vt_data: VTExtractedData,
) -> tuple[str, str, dict[str, Any], list[NoiseFilterEntry]]:
    """Filter obvious sandbox noise from VirusTotal behavioral & network data.

    Specifically strips cross-platform noise (e.g., Windows registry/DLL/EXE noise on
    macOS Mach-O or Linux ELF samples) and benign OS/CA/sandbox network telemetry.
    """
    platform_key, platform_label = detect_target_platform(vt_data)
    noise_log: list[NoiseFilterEntry] = []

    def _record_noise(category: str, indicator: str, reason: str) -> None:
        noise_log.append(
            NoiseFilterEntry(
                category=category,
                indicator=indicator[:240],
                reason=reason,
            )
        )

    is_unix_like = platform_key in ("macos", "linux", "android")

    # 1. Sandboxes
    kept_sandboxes: list[str] = []
    for sb in vt_data.behavior.sandboxes:
        sb_lower = sb.lower()
        if is_unix_like and any(hint in sb_lower for hint in WINDOWS_SANDBOX_HINTS) and "linux" not in sb_lower and "mac" not in sb_lower:
            _record_noise(
                "sandbox",
                sb,
                f"Sandbox Windows incompatível com binário {platform_label}.",
            )
        else:
            kept_sandboxes.append(sb)

    # 2. Registry keys (meaningless on non-Windows binaries)
    kept_reg_set: list[str] = []
    kept_reg_opened: list[str] = []
    if is_unix_like:
        for key in vt_data.behavior.registry_keys_set:
            _record_noise(
                "registry",
                key,
                f"Chave de registro Windows descartada para binário {platform_label}.",
            )
        for key in vt_data.behavior.registry_keys_opened:
            _record_noise(
                "registry",
                key,
                f"Leitura de registro Windows descartada para binário {platform_label}.",
            )
    else:
        kept_reg_set = list(vt_data.behavior.registry_keys_set)
        kept_reg_opened = list(vt_data.behavior.registry_keys_opened)

    # 3. Processes, commands, files, modules, mutexes
    def _filter_host_list(items: list[str], category: str) -> list[str]:
        kept: list[str] = []
        for item in items:
            if is_unix_like and _is_windows_artifact(item):
                _record_noise(
                    category,
                    item,
                    f"Artefato Windows descartado por incompatibilidade com plataforma alvo {platform_label}.",
                )
            elif platform_key == "windows" and _is_macos_or_linux_artifact(item):
                _record_noise(
                    category,
                    item,
                    f"Artefato macOS/Linux descartado por incompatibilidade com binário {platform_label}.",
                )
            else:
                kept.append(item)
        return kept

    kept_processes = _filter_host_list(vt_data.behavior.processes_created, "process")
    kept_commands = _filter_host_list(vt_data.behavior.command_executions, "command")
    kept_files_written = _filter_host_list(vt_data.behavior.files_written, "file")
    kept_files_dropped = _filter_host_list(vt_data.behavior.files_dropped, "file")
    kept_modules = _filter_host_list(vt_data.behavior.modules_loaded, "module")
    kept_mutexes = _filter_host_list(vt_data.behavior.mutexes_created, "mutex")

    # 4. MITRE techniques from VT behaviour (filter Windows-only descriptions on non-Windows binaries)
    kept_mitre: list[dict[str, str]] = []
    for tech in vt_data.behavior.mitre_attack_techniques:
        desc = tech.get("description", "")
        tid = tech.get("id", "")
        if is_unix_like and any(
            kw in desc.lower()
            for kw in ("windows registry", "hklm", "hkcu", "powershell", "wmi", "pe header", "svchost")
        ):
            _record_noise(
                "mitre_behavior",
                f"{tid}: {desc}",
                f"Assinatura comportamental específica de Windows descartada para binário {platform_label}.",
            )
        else:
            kept_mitre.append(tech)

    # 5. Network indicators (domains, IPs, URLs)
    kept_domains: list[str] = []
    for domain in vt_data.network.contacted_domains:
        reason = _is_benign_domain(domain)
        if reason:
            _record_noise("domain", domain, reason)
        else:
            kept_domains.append(domain)

    kept_ips: list[str] = []
    for ip_addr in vt_data.network.contacted_ips:
        reason = _is_noise_ip(ip_addr, platform_key=platform_key)
        if reason:
            _record_noise("ip", ip_addr, reason)
        else:
            kept_ips.append(ip_addr)

    kept_urls: list[str] = []
    for url in vt_data.network.contacted_urls:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        host = (parsed.hostname or "").lower()
        domain_reason = _is_benign_domain(host) if host else None
        ip_reason = _is_noise_ip(host, platform_key=platform_key) if host else None
        if domain_reason:
            _record_noise("url", url, f"URL associada a domínio benigno: {domain_reason}")
        elif ip_reason:
            _record_noise("url", url, f"URL associada a IP de ruído: {ip_reason}")
        else:
            kept_urls.append(url)

    cleaned_telemetry: dict[str, Any] = {
        "file_metadata": {
            "sha256": vt_data.sha256,
            "sha1": vt_data.sha1,
            "md5": vt_data.md5,
            "meaningful_name": vt_data.meaningful_name,
            "names": vt_data.names[:15],
            "file_type": vt_data.file_type,
            "type_tag": vt_data.type_tag,
            "type_extension": vt_data.type_extension,
            "magic": vt_data.magic,
            "size_bytes": vt_data.size_bytes,
            "tags": vt_data.tags,
            "first_submission_date": vt_data.first_submission_date,
            "last_analysis_date": vt_data.last_analysis_date,
            "target_platform": platform_label,
        },
        "detections": {
            "stats": vt_data.detection_stats.model_dump(),
            "detection_ratio": vt_data.detection_stats.detection_ratio,
            "suggested_threat_label": vt_data.suggested_threat_label,
            "popular_threat_categories": vt_data.popular_threat_categories,
            "popular_threat_names": vt_data.popular_threat_names,
            "top_engines": [engine.model_dump() for engine in vt_data.top_detections[:25]],
        },
        "behavior_filtered": {
            "sandboxes": kept_sandboxes,
            "verdicts": vt_data.behavior.verdicts,
            "mitre_attack_techniques": kept_mitre[:30],
            "processes_created": kept_processes[:30],
            "command_executions": kept_commands[:30],
            "files_written": kept_files_written[:30],
            "files_dropped": kept_files_dropped[:30],
            "registry_keys_set": kept_reg_set[:25],
            "registry_keys_opened": kept_reg_opened[:25],
            "modules_loaded": kept_modules[:25],
            "mutexes_created": kept_mutexes[:20],
        },
        "network_filtered": {
            "contacted_domains": kept_domains[:40],
            "contacted_ips": kept_ips[:40],
            "contacted_urls": kept_urls[:40],
        },
        "noise_filtering_summary": {
            "total_filtered_items": len(noise_log),
            "sample_filtered_entries": [entry.model_dump() for entry in noise_log[:25]],
        },
    }

    return platform_key, platform_label, cleaned_telemetry, noise_log
