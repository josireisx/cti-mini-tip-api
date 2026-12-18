"""Shared pytest fixtures for mocked VirusTotal, Gemini, SQLite, and FastAPI tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.database import AnalysisRepository
from app.schemas import (
    ExtractedIoCs,
    MalwareFamilyAttribution,
    MitreAttackTTP,
    MitreD3fendMitigation,
    NoiseFilterEntry,
    TriageReport,
)



@pytest.fixture(autouse=True)
def _api_sem_chave_de_acesso(monkeypatch):
    """Os testes não dependem de uma API_ACCESS_KEY que esteja no .env local."""
    from app.config import get_settings

    monkeypatch.setenv("API_ACCESS_KEY", "")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


SAMPLE_SHA256 = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"


@pytest.fixture
def sample_vt_raw_macho() -> dict[str, Any]:
    """Realistic VirusTotal v3 JSON payload for a macOS Mach-O stealer with Windows sandbox noise."""
    return {
        "sha256": SAMPLE_SHA256,
        "file_report": {
            "data": {
                "id": SAMPLE_SHA256,
                "type": "file",
                "attributes": {
                    "sha256": SAMPLE_SHA256,
                    "sha1": "1111111111111111111111111111111111111111",
                    "md5": "22222222222222222222222222222222",
                    "meaningful_name": "Installer_Update",
                    "names": ["Installer_Update", "AtomicStealer.macho", "update_mac"],
                    "type_description": "Mach-O",
                    "type_tag": "macho",
                    "type_extension": "macho",
                    "magic": "Mach-O universal binary with 2 architectures: [x86_64] [arm64]",
                    "size": 1482912,
                    "first_submission_date": 1710000000,
                    "last_analysis_date": 1710100000,
                    "tags": ["macho", "64bits", "macos", "detect-debug-environment"],
                    "type_tags": ["executable", "macos"],
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.amos/pswdstealer",
                        "popular_threat_category": [{"value": "trojan", "count": 25}],
                        "popular_threat_name": [
                            {"value": "amos", "count": 14},
                            {"value": "pswdstealer", "count": 9},
                        ],
                    },
                    "last_analysis_stats": {
                        "malicious": 38,
                        "suspicious": 2,
                        "undetected": 24,
                        "harmless": 0,
                        "timeout": 0,
                        "type-unsupported": 4,
                        "failure": 0,
                    },
                    "last_analysis_results": {
                        "Kaspersky": {
                            "category": "malicious",
                            "result": "HEUR:Trojan-PSW.OSX.AMOS.a",
                        },
                        "SentinelOne": {
                            "category": "malicious",
                            "result": "Static AI - Malicious Mach-O",
                        },
                        "CrowdStrike": {
                            "category": "malicious",
                            "result": "OSX/AtomicStealer",
                        },
                        "ClamAV": {
                            "category": "undetected",
                            "result": None,
                        },
                    },
                },
            }
        },
        "behaviour_summary": {
            "data": {
                "verdicts": ["MALICIOUS"],
                "mitre_attack_techniques": [
                    {
                        "id": "T1059.002",
                        "signature_description": "Executes AppleScript via osascript to prompt user password",
                    },
                    {
                        "id": "T1547.001",
                        "signature_description": "Modifies Windows Registry Run key HKLM",
                    },
                ],
                "processes_created": [
                    "/usr/bin/osascript -e 'display dialog \"System Preferences requires your password\"'",
                    "C:\\Windows\\System32\\cmd.exe /c whoami",
                    "svchost.exe -k netsvcs",
                ],
                "command_executions": [
                    "osascript -e 'do shell script \"security find-generic-password\"'",
                    "powershell.exe -NoProfile -Command Get-Process",
                ],
                "files_written": [
                    "/tmp/out.zip",
                    "C:\\Users\\Admin\\AppData\\Local\\Temp\\noise.tmp",
                ],
                "files_dropped": [
                    "/Users/victim/Library/Caches/stage2.bin",
                ],
                "registry_keys_set": [
                    {
                        "key": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Noise",
                        "value": "C:\\Windows\\System32\\noise.exe",
                    }
                ],
                "registry_keys_opened": [
                    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
                ],
                "modules_loaded": [
                    "/usr/lib/libSystem.B.dylib",
                    "C:\\Windows\\System32\\ntdll.dll",
                ],
                "mutexes_created": [],
                "dns_lookups": [
                    {"hostname": "stealer-c2.example"},
                    {"hostname": "ocsp.digicert.com"},
                    {"hostname": "time.apple.com"},
                ],
                "ip_traffic": [
                    {"destination_ip": "185.199.110.42"},
                    {"destination_ip": "127.0.0.1"},
                    {"destination_ip": "8.8.8.8"},
                ],
                "http_conversations": [
                    {"url": "http://185.199.110.42/gate.php"},
                    {"url": "http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBT"},
                ],
            }
        },
        "behaviours": {
            "data": [
                {
                    "attributes": {
                        "sandbox_name": "Zenbox Windows",
                        "verdicts": ["SUSPICIOUS"],
                    }
                },
                {
                    "attributes": {
                        "sandbox_name": "macOS Sandbox",
                        "verdicts": ["MALICIOUS"],
                    }
                },
            ]
        },
        "relationships": {
            "contacted_domains": {
                "data": [
                    {"id": "stealer-c2.example"},
                    {"id": "windowsupdate.com"},
                ]
            },
            "contacted_ips": {
                "data": [
                    {"id": "185.199.110.42"},
                    {"id": "10.0.0.5"},
                ]
            },
            "contacted_urls": {
                "data": [
                    {"attributes": {"url": "http://185.199.110.42/gate.php"}},
                ]
            },
        },
    }


@pytest.fixture
def sample_triage_report() -> TriageReport:
    """Realistic structured TriageReport returned by mocked Gemini."""
    return TriageReport(
        verdict="malicious",
        severity="critical",
        risk_score=94,
        target_platform="macOS (Mach-O)",
        executive_summary=(
            "Amostra identificada como binário Mach-O universal malicioso compatível com a família "
            "Atomic macOS Stealer (AMOS), com alta taxa de detecção (38/64) e comportamento voltado "
            "ao roubo de credenciais e exfiltração para infraestrutura C2 externa."
        ),
        technical_analysis=(
            "O artefato é um executável Mach-O universal (x86_64/arm64) que utiliza AppleScript via "
            "osascript para solicitar credenciais do usuário e acessa o Keychain do macOS, compactando "
            "os dados coletados em /tmp/out.zip antes de exfiltrá-los via HTTP para 185.199.110.42/gate.php."
        ),
        malware_attribution=MalwareFamilyAttribution(
            family_name="AMOS (Atomic macOS Stealer)",
            category="Infostealer",
            confidence="high",
            reasoning=(
                "Múltiplos motores AV (Kaspersky, CrowdStrike) e popular_threat_classification apontam "
                "explicitamente para AMOS/AtomicStealer, corroborado por uso de osascript e exfiltração /tmp/out.zip."
            ),
        ),
        ttps=[
            MitreAttackTTP(
                technique_id="T1059.002",
                tactic="Execution",
                technique_name="AppleScript",
                evidence="Execução de /usr/bin/osascript para exibir prompt falso de senha.",
            ),
            MitreAttackTTP(
                technique_id="T1555.001",
                tactic="Credential Access",
                technique_name="Keychain",
                evidence="Invocação de 'security find-generic-password' via osascript.",
            ),
            MitreAttackTTP(
                technique_id="T1071.001",
                tactic="Command and Control",
                technique_name="Web Protocols",
                evidence="Comunicação HTTP observada com http://185.199.110.42/gate.php e domínio stealer-c2.example.",
            ),
        ],
        iocs=ExtractedIoCs(
            sha256=SAMPLE_SHA256,
            md5="22222222222222222222222222222222",
            sha1="1111111111111111111111111111111111111111",
            domains=["stealer-c2.example"],
            ips=["185.199.110.42"],
            urls=["http://185.199.110.42/gate.php"],
            file_paths=["/tmp/out.zip", "/Users/victim/Library/Caches/stage2.bin"],
            commands=[
                "osascript -e 'do shell script \"security find-generic-password\"'",
            ],
            registry_keys=[],
            mutexes=[],
        ),
        d3fend_mitigations=[
            MitreD3fendMitigation(
                d3fend_id="D3-PSA",
                tactic="Detect",
                technique_name="Process Spawn Analysis",
                recommendation=(
                    "Monitorar via EDR a execução de /usr/bin/osascript gerando caixas de diálogo "
                    "de senha ou invocando o binário 'security' para leitura do Keychain."
                ),
                mitigated_ttp_ids=["T1059.002", "T1555.001"],
            ),
            MitreD3fendMitigation(
                d3fend_id="D3-DNSDL",
                tactic="Isolate",
                technique_name="DNS Denylisting",
                recommendation="Bloquear resolução DNS para stealer-c2.example e tráfego HTTP de saída para 185.199.110.42.",
                mitigated_ttp_ids=["T1071.001"],
            ),
            MitreD3fendMitigation(
                d3fend_id="D3-EDL",
                tactic="Detect",
                technique_name="Executable Denylisting",
                recommendation="Aplicar Gatekeeper estrito, notarização obrigatória e bloqueio pelo SHA-256 no EDR.",
                mitigated_ttp_ids=["T1059.002"],
            ),
        ],
        filtered_noise=[
            NoiseFilterEntry(
                category="sandbox",
                indicator="Zenbox Windows",
                reason="Sandbox Windows irrelevante para amostra macOS Mach-O.",
            )
        ],
        analyst_recommendations=[
            "Realizar threat hunting em endpoints macOS buscando execuções de osascript e acessos ao /tmp/out.zip.",
            "Rotacionar credenciais de usuários e chaves de sessão potencialmente expostas no Keychain.",
            "Adicionar o hash SHA-256, domínio e IP C2 às listas de bloqueio do EDR e proxy corporativo.",
        ],
    )


@pytest.fixture
def temp_repo(tmp_path: Path) -> AnalysisRepository:
    """Isolated temporary SQLite3 repository for tests."""
    repo = AnalysisRepository(tmp_path / "test_cti.db")
    repo.init_db()
    return repo
