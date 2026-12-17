"""State definition for the LangGraph malware triage workflow."""

from __future__ import annotations

from typing import Any, TypedDict


class TriageAgentState(TypedDict, total=False):
    """State passed between nodes in the LangGraph triage StateGraph."""

    vt_raw: dict[str, Any]
    vt_extracted: dict[str, Any]
    target_platform_key: str
    target_platform: str
    cleaned_telemetry: dict[str, Any]
    filtered_noise: list[dict[str, str]]
    triage_report: dict[str, Any]
