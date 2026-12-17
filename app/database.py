"""SQLite3 persistence layer for storing and retrieving CTI triage analyses."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.schemas import (
    AnalysisRecord,
    C2AnalysisRecord,
    C2HistoryItem,
    C2TriageReport,
    HistoryItem,
    TriageReport,
    VTC2ExtractedData,
    VTExtractedData,
)

CREATE_ANALYSES_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL UNIQUE,
    file_name TEXT,
    file_type TEXT,
    target_platform TEXT,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    malware_family TEXT NOT NULL,
    detection_ratio TEXT NOT NULL,
    vt_raw_json TEXT NOT NULL,
    vt_extracted_json TEXT NOT NULL,
    triage_report_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_analyses_updated_at ON analyses (updated_at DESC);

CREATE TABLE IF NOT EXISTS c2_analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL,
    as_owner TEXT,
    infrastructure_role TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    detection_ratio TEXT NOT NULL,
    vt_raw_json TEXT NOT NULL,
    vt_extracted_json TEXT NOT NULL,
    triage_report_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_c2_analyses_updated_at ON c2_analyses (updated_at DESC);
"""


class AnalysisRepository:
    """Repository wrapping Python's built-in sqlite3 for malware triage records."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def init_db(self) -> None:
        """Create tables and indexes if they do not exist."""
        with self._connect() as conn:
            conn.executescript(CREATE_ANALYSES_TABLE_SQL)
            conn.commit()

    def save_analysis(
        self,
        sha256: str,
        vt_raw: dict[str, Any],
        vt_data: VTExtractedData,
        triage_report: TriageReport,
    ) -> AnalysisRecord:
        """Insert or update an analysis record by SHA-256."""
        now_iso = datetime.now(timezone.utc).isoformat()
        normalized_hash = sha256.lower()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO analyses (
                    sha256,
                    file_name,
                    file_type,
                    target_platform,
                    verdict,
                    severity,
                    risk_score,
                    malware_family,
                    detection_ratio,
                    vt_raw_json,
                    vt_extracted_json,
                    triage_report_json,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    file_name = excluded.file_name,
                    file_type = excluded.file_type,
                    target_platform = excluded.target_platform,
                    verdict = excluded.verdict,
                    severity = excluded.severity,
                    risk_score = excluded.risk_score,
                    malware_family = excluded.malware_family,
                    detection_ratio = excluded.detection_ratio,
                    vt_raw_json = excluded.vt_raw_json,
                    vt_extracted_json = excluded.vt_extracted_json,
                    triage_report_json = excluded.triage_report_json,
                    updated_at = excluded.updated_at
                """,
                (
                    normalized_hash,
                    vt_data.meaningful_name,
                    vt_data.file_type,
                    triage_report.target_platform,
                    triage_report.verdict,
                    triage_report.severity,
                    triage_report.risk_score,
                    triage_report.malware_attribution.family_name,
                    vt_data.detection_stats.detection_ratio,
                    json.dumps(vt_raw, ensure_ascii=False),
                    vt_data.model_dump_json(),
                    triage_report.model_dump_json(),
                    now_iso,
                    now_iso,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM analyses WHERE sha256 = ?",
                (normalized_hash,),
            ).fetchone()

        assert row is not None
        return self._row_to_record(row, cached=False)

    def get_by_hash(self, sha256: str) -> AnalysisRecord | None:
        """Retrieve a full analysis record by SHA-256."""
        normalized_hash = sha256.lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM analyses WHERE sha256 = ?",
                (normalized_hash,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row, cached=True)

    def list_history(self, limit: int = 50, offset: int = 0) -> tuple[int, list[HistoryItem]]:
        """List saved analyses ordered from most recent to oldest."""
        with self._connect() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM analyses").fetchone()
            total = int(total_row["cnt"]) if total_row else 0
            rows = conn.execute(
                """
                SELECT
                    id,
                    sha256,
                    file_name,
                    file_type,
                    target_platform,
                    verdict,
                    severity,
                    risk_score,
                    malware_family,
                    detection_ratio,
                    updated_at
                FROM analyses
                ORDER BY updated_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        items = [
            HistoryItem(
                id=int(row["id"]),
                sha256=row["sha256"],
                file_name=row["file_name"],
                file_type=row["file_type"],
                target_platform=row["target_platform"],
                verdict=row["verdict"],
                severity=row["severity"],
                risk_score=int(row["risk_score"]),
                malware_family=row["malware_family"],
                detection_ratio=row["detection_ratio"],
                analyzed_at=datetime.fromisoformat(row["updated_at"]),
                report_url=f"/report/{row['sha256']}",
            )
            for row in rows
        ]
        return total, items

    @staticmethod
    def _row_to_record(row: sqlite3.Row, cached: bool) -> AnalysisRecord:
        vt_data = VTExtractedData.model_validate_json(row["vt_extracted_json"])
        triage_report = TriageReport.model_validate_json(row["triage_report_json"])
        return AnalysisRecord(
            id=int(row["id"]),
            sha256=row["sha256"],
            cached=cached,
            analyzed_at=datetime.fromisoformat(row["updated_at"]),
            vt_data=vt_data,
            triage_report=triage_report,
            report_url=f"/report/{row['sha256']}",
        )

    # ------------------------------------------------------------------
    # C2 Infrastructure Analyses (IP / Domain)
    # ------------------------------------------------------------------

    def save_c2_analysis(
        self,
        indicator: str,
        vt_raw: dict[str, Any],
        vt_data: VTC2ExtractedData,
        triage_report: C2TriageReport,
    ) -> C2AnalysisRecord:
        """Insert or update a C2 analysis record by normalized IP/domain."""
        now_iso = datetime.now(timezone.utc).isoformat()
        normalized = indicator.lower()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO c2_analyses (
                    indicator,
                    indicator_type,
                    as_owner,
                    infrastructure_role,
                    verdict,
                    severity,
                    risk_score,
                    detection_ratio,
                    vt_raw_json,
                    vt_extracted_json,
                    triage_report_json,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    indicator_type = excluded.indicator_type,
                    as_owner = excluded.as_owner,
                    infrastructure_role = excluded.infrastructure_role,
                    verdict = excluded.verdict,
                    severity = excluded.severity,
                    risk_score = excluded.risk_score,
                    detection_ratio = excluded.detection_ratio,
                    vt_raw_json = excluded.vt_raw_json,
                    vt_extracted_json = excluded.vt_extracted_json,
                    triage_report_json = excluded.triage_report_json,
                    updated_at = excluded.updated_at
                """,
                (
                    normalized,
                    vt_data.indicator_type,
                    vt_data.as_owner,
                    triage_report.infrastructure_role,
                    triage_report.verdict,
                    triage_report.severity,
                    triage_report.risk_score,
                    vt_data.detection_stats.detection_ratio,
                    json.dumps(vt_raw, ensure_ascii=False),
                    vt_data.model_dump_json(),
                    triage_report.model_dump_json(),
                    now_iso,
                    now_iso,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM c2_analyses WHERE indicator = ?",
                (normalized,),
            ).fetchone()

        assert row is not None
        return self._row_to_c2_record(row, cached=False)

    def get_c2_by_indicator(self, indicator: str) -> C2AnalysisRecord | None:
        """Retrieve a full C2 analysis record by normalized IP or domain."""
        normalized = indicator.lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM c2_analyses WHERE indicator = ?",
                (normalized,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_c2_record(row, cached=True)

    def list_c2_history(self, limit: int = 50, offset: int = 0) -> tuple[int, list[C2HistoryItem]]:
        """List saved C2 analyses ordered from most recent to oldest."""
        with self._connect() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM c2_analyses").fetchone()
            total = int(total_row["cnt"]) if total_row else 0
            rows = conn.execute(
                """
                SELECT
                    id,
                    indicator,
                    indicator_type,
                    as_owner,
                    infrastructure_role,
                    verdict,
                    severity,
                    risk_score,
                    detection_ratio,
                    updated_at
                FROM c2_analyses
                ORDER BY updated_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        items = [
            C2HistoryItem(
                id=int(row["id"]),
                indicator=row["indicator"],
                indicator_type=row["indicator_type"],
                as_owner=row["as_owner"],
                infrastructure_role=row["infrastructure_role"],
                verdict=row["verdict"],
                severity=row["severity"],
                risk_score=int(row["risk_score"]),
                detection_ratio=row["detection_ratio"],
                analyzed_at=datetime.fromisoformat(row["updated_at"]),
                report_url=f"/report/c2/{row['indicator']}",
            )
            for row in rows
        ]
        return total, items

    @staticmethod
    def _row_to_c2_record(row: sqlite3.Row, cached: bool) -> C2AnalysisRecord:
        vt_data = VTC2ExtractedData.model_validate_json(row["vt_extracted_json"])
        triage_report = C2TriageReport.model_validate_json(row["triage_report_json"])
        return C2AnalysisRecord(
            id=int(row["id"]),
            indicator=row["indicator"],
            indicator_type=row["indicator_type"],
            cached=cached,
            analyzed_at=datetime.fromisoformat(row["updated_at"]),
            vt_data=vt_data,
            triage_report=triage_report,
            report_url=f"/report/c2/{row['indicator']}",
        )
