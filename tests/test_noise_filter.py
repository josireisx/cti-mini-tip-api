"""Unit tests for deterministic cross-platform and benign sandbox noise filtering."""

from __future__ import annotations

from typing import Any

from app.agent.noise_filter import detect_target_platform, filter_sandbox_noise
from app.schemas import BehaviorSummary, NetworkRelations, VTExtractedData
from app.services.virustotal import extract_vt_data
from tests.conftest import SAMPLE_SHA256


def test_filter_removes_windows_noise_from_macos_macho_binary(
    sample_vt_raw_macho: dict[str, Any],
) -> None:
    """Windows registry, DLLs, cmd/powershell, and benign telemetry are stripped from Mach-O telemetry."""
    vt_data = extract_vt_data(sample_vt_raw_macho)
    platform_key, platform_label, cleaned, noise_entries = filter_sandbox_noise(vt_data)

    assert platform_key == "macos"
    assert "macOS" in platform_label

    beh = cleaned["behavior_filtered"]
    net = cleaned["network_filtered"]

    # Windows registry noise must be completely removed
    assert beh["registry_keys_set"] == []
    assert beh["registry_keys_opened"] == []

    # Windows processes/commands/files/modules/sandboxes removed
    assert not any("cmd.exe" in p.lower() for p in beh["processes_created"])
    assert not any("svchost.exe" in p.lower() for p in beh["processes_created"])
    assert not any("powershell.exe" in c.lower() for c in beh["command_executions"])
    assert not any("appdata" in f.lower() for f in beh["files_written"])
    assert not any("ntdll.dll" in m.lower() for m in beh["modules_loaded"])
    assert "Zenbox Windows" not in beh["sandboxes"]

    # Real macOS malicious artifacts preserved
    assert any("osascript" in p for p in beh["processes_created"])
    assert any("security find-generic-password" in c for c in beh["command_executions"])
    assert "/tmp/out.zip" in beh["files_written"]
    assert "macOS Sandbox" in beh["sandboxes"]

    # Benign network noise stripped, real C2 indicators preserved
    assert net["contacted_domains"] == ["stealer-c2.example"]
    assert net["contacted_ips"] == ["185.199.110.42"]
    assert net["contacted_urls"] == ["http://185.199.110.42/gate.php"]

    # Noise audit log recorded all dropped categories
    categories = {entry.category for entry in noise_entries}
    assert {"sandbox", "registry", "process", "command", "file", "module", "domain", "ip", "url"}.issubset(
        categories
    )


def test_filter_preserves_windows_artifacts_for_pe_binary() -> None:
    """For genuine Windows PE binaries, Windows artifacts stay while stray macOS artifacts are dropped."""
    vt_pe = VTExtractedData(
        sha256=SAMPLE_SHA256,
        file_type="Win32 EXE",
        type_tag="peexe",
        tags=["peexe", "windows"],
        behavior=BehaviorSummary(
            processes_created=[
                "powershell.exe -enc SQBFAFgA",
                "/usr/bin/osascript -e 'beep'",
            ],
            registry_keys_set=[
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
            ],
            files_written=[
                "C:\\Users\\Public\\payload.exe",
                "/System/Library/LaunchDaemons/com.noise.plist",
            ],
        ),
        network=NetworkRelations(
            contacted_domains=["evil-c2.example", "msftconnecttest.com"],
            contacted_ips=["45.133.1.99", "192.168.1.10"],
        ),
    )

    platform_key, platform_label, cleaned, noise_entries = filter_sandbox_noise(vt_pe)
    assert platform_key == "windows"
    assert "Windows" in platform_label

    beh = cleaned["behavior_filtered"]
    assert len(beh["registry_keys_set"]) == 1
    assert any("powershell.exe" in p for p in beh["processes_created"])
    assert not any("osascript" in p for p in beh["processes_created"])
    assert "C:\\Users\\Public\\payload.exe" in beh["files_written"]
    assert not any("/System/Library/" in f for f in beh["files_written"])

    assert cleaned["network_filtered"]["contacted_domains"] == ["evil-c2.example"]
    assert cleaned["network_filtered"]["contacted_ips"] == ["45.133.1.99"]
    assert len(noise_entries) == 4


def test_detect_target_platform_elf_and_apk() -> None:
    elf = VTExtractedData(sha256=SAMPLE_SHA256, file_type="ELF", type_tag="elf", tags=["elf", "linux"])
    apk = VTExtractedData(sha256=SAMPLE_SHA256, file_type="Android", type_tag="apk", tags=["apk", "android"])

    assert detect_target_platform(elf)[0] == "linux"
    assert detect_target_platform(apk)[0] == "android"


def test_filter_strips_apple_corp_block_and_apple_fastly_on_macos() -> None:
    """Apple 17.0.0.0/8 IPs and *.apple.map.fastly.net are filtered on macOS binaries while AWS C2 IPs stay."""
    vt_mac = VTExtractedData(
        sha256=SAMPLE_SHA256,
        file_type="Mach-O",
        type_tag="macho",
        tags=["macho", "macos"],
        network=NetworkRelations(
            contacted_domains=["h3.apis.apple.map.fastly.net", "evil-c2.example"],
            contacted_ips=["17.253.7.201", "17.32.194.2", "3.139.131.151"],
        ),
    )

    _, _, cleaned, noise_entries = filter_sandbox_noise(vt_mac)
    assert cleaned["network_filtered"]["contacted_domains"] == ["evil-c2.example"]
    assert cleaned["network_filtered"]["contacted_ips"] == ["3.139.131.151"]
    assert len(noise_entries) == 3


def test_shared_cdn_ips_are_noise_but_cloud_ips_stay() -> None:
    """IPs reais da execução do desafio: Fastly e Akamai saem, AWS fica para análise."""
    vt_mac = VTExtractedData(
        sha256=SAMPLE_SHA256, file_type="Mach-O", type_tag="macho", tags=["macho"],
        network=NetworkRelations(contacted_ips=["151.101.3.6", "23.201.214.36", "23.36.69.251", "23.4.43.62", "96.7.218.234", "54.173.154.19"]),
    )
    _, _, cleaned, _ = filter_sandbox_noise(vt_mac)
    assert cleaned["network_filtered"]["contacted_ips"] == ["54.173.154.19"]
