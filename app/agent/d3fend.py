"""Catálogo de técnicas MITRE D3FEND aceitas nos relatórios (conferidas em d3fend.mitre.org, dez/2026).

O modelo erra códigos com facilidade: D3-FBA, por exemplo, existe, mas é Firmware Behavior Analysis.
Por isso ele escolhe daqui, e o que vier de fora é descartado.
"""

from __future__ import annotations

from typing import TypeVar

D3FEND: dict[str, tuple[str, str]] = {
    "D3-CH": ("Harden", "Credential Hardening"),
    "D3-MFA": ("Harden", "Multi-factor Authentication"),
    "D3-DA": ("Detect", "Dynamic Analysis"),
    "D3-DNSTA": ("Detect", "DNS Traffic Analysis"),
    "D3-FA": ("Detect", "File Analysis"),
    "D3-FCR": ("Detect", "File Content Rules"),
    "D3-FH": ("Detect", "File Hashing"),
    "D3-FIM": ("Detect", "File Integrity Monitoring"),
    "D3-NTA": ("Detect", "Network Traffic Analysis"),
    "D3-PLA": ("Detect", "Process Lineage Analysis"),
    "D3-PSA": ("Detect", "Process Spawn Analysis"),
    "D3-SEA": ("Detect", "Script Execution Analysis"),
    "D3-SJA": ("Detect", "Scheduled Job Analysis"),
    "D3-USICA": ("Detect", "User Session Init Config Analysis"),
    "D3-DNSDL": ("Isolate", "DNS Denylisting"),
    "D3-EAL": ("Isolate", "Executable Allowlisting"),
    "D3-EDL": ("Isolate", "Executable Denylisting"),
    "D3-ITF": ("Isolate", "Inbound Traffic Filtering"),
    "D3-OTF": ("Isolate", "Outbound Traffic Filtering"),
    "D3-CE": ("Evict", "Credential Eviction"),
    "D3-FEV": ("Evict", "File Eviction"),
}

PROMPT_CATALOG = "; ".join(f"{i} {name} ({tactic})" for i, (tactic, name) in D3FEND.items())

Mitigation = TypeVar("Mitigation")


def keep_known(mitigations: list[Mitigation]) -> tuple[list[Mitigation], list[str]]:
    """Mantém só códigos do catálogo, com tática e nome oficiais. Devolve também os descartados."""
    kept, dropped = [], []
    for m in mitigations:
        code = m.d3fend_id.strip().upper()
        if code in D3FEND:
            tactic, name = D3FEND[code]
            kept.append(m.model_copy(update={"d3fend_id": code, "tactic": tactic, "technique_name": name}))
        else:
            dropped.append(m.d3fend_id)
    return kept, dropped
