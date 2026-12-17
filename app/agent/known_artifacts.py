"""Artefatos de família já documentados em pesquisa pública.

Antivírus dão nomes diferentes à mesma família. Um arquivo ou canal de C2 descrito em relatório técnico
pesa mais que o rótulo, então ele entra na telemetria como evidência, sempre com a fonte.
"""

from __future__ import annotations

import json
from typing import Any

_OBJECTIVE_SEE = "Objective-See, The Mac Malware of 2025 (https://objective-see.org/blog/blog_0x84.html)"

KNOWN_ARTIFACTS: tuple[dict[str, str], ...] = (
    {"pattern": "gfskjsnghdjsvuxj", "family": "Phexia", "meaning": "AppleScript loader persistido via LaunchAgent", "source": _OBJECTIVE_SEE},
    {"pattern": "phefuckxiabot", "family": "Phexia", "meaning": "bot do Telegram usado como dead drop de C2", "source": _OBJECTIVE_SEE},
)


def match_known_artifacts(telemetry: dict[str, Any]) -> list[dict[str, str]]:
    """Procura os artefatos nos metadados, no comportamento e na rede já filtrados."""
    observed = {k: telemetry.get(k) for k in ("file_metadata", "behavior_filtered", "network_filtered")}
    haystack = json.dumps(observed, ensure_ascii=False).lower()
    return [dict(a) for a in KNOWN_ARTIFACTS if a["pattern"] in haystack]
