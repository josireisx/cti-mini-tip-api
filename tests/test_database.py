"""Unit tests for SQLite3 persistence layer."""

from __future__ import annotations

from typing import Any

from app.database import AnalysisRepository
from app.schemas import TriageReport
from app.services.virustotal import extract_vt_data
from tests.conftest import SAMPLE_SHA256


def test_save_retrieve_upsert_and_list_history(
    temp_repo: AnalysisRepository,
    sample_vt_raw_macho: dict[str, Any],
    sample_triage_report: TriageReport,
) -> None:
    vt_data = extract_vt_data(sample_vt_raw_macho)

    saved = temp_repo.save_analysis(
        sha256=SAMPLE_SHA256,
        vt_raw=sample_vt_raw_macho,
        vt_data=vt_data,
        triage_report=sample_triage_report,
    )
    assert saved.sha256 == SAMPLE_SHA256
    assert saved.cached is False
    assert saved.report_url == f"/report/{SAMPLE_SHA256}"

    loaded = temp_repo.get_by_hash(SAMPLE_SHA256.upper())
    assert loaded is not None
    assert loaded.cached is True
    assert loaded.triage_report.malware_attribution.family_name == "AMOS (Atomic macOS Stealer)"

    # Upsert with updated risk_score keeps single row for same SHA-256
    updated_report = sample_triage_report.model_copy(update={"risk_score": 99})
    temp_repo.save_analysis(
        sha256=SAMPLE_SHA256,
        vt_raw=sample_vt_raw_macho,
        vt_data=vt_data,
        triage_report=updated_report,
    )

    total, items = temp_repo.list_history(limit=10, offset=0)
    assert total == 1
    assert len(items) == 1
    assert items[0].risk_score == 99
    assert items[0].detection_ratio == "38/64"


def test_get_by_hash_returns_none_when_missing(temp_repo: AnalysisRepository) -> None:
    assert temp_repo.get_by_hash("a" * 64) is None
