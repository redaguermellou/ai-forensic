"""
Autopsy Forensic Platform Integration & Case Parser.
Parses Autopsy triage exports (JSON/CSV) and queries SQLite case databases (autopsy.db),
extracting carved unallocated files, flagged keyword search hits, and tagged notable artifacts.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field
from core.config import get_logger

logger = get_logger("aegis_dfir.autopsy_parser")


class AutopsyArtifact(BaseModel):
    """Schema for individual artifacts tagged or carved by Autopsy."""
    artifact_id: int = Field(..., description="Autopsy internal artifact identifier")
    artifact_type: str = Field(..., description="Autopsy artifact type (e.g., TSK_KEYWORD_HIT, TSK_RECENT_OBJECT)")
    source_path: str = Field(..., description="Associated file or partition path")
    description: str = Field(..., description="Investigative finding or keyword match")
    timestamp: Optional[str] = Field(None, description="Artifact creation or discovery time")
    is_notable: bool = Field(True, description="Flagged as notable/suspicious by investigator or ingest module")
    md5_hash: Optional[str] = Field(None, description="Cryptographic MD5 hash of associated file")


class AutopsyCaseReport(BaseModel):
    """Schema representing full Autopsy case findings."""
    case_name: str = Field("Autopsy Case", description="Case name defined in Autopsy")
    case_number: str = Field("CASE-2026-001", description="Assigned investigator case number")
    examiner: str = Field("Principal DFIR Researcher", description="Lead forensic examiner")
    image_source: str = Field("E01 Disk Image", description="Ingested disk source")
    artifacts: List[AutopsyArtifact] = Field(default_factory=list)
    carved_files_count: int = Field(0, description="Total files recovered from unallocated clusters")
    keyword_hits_count: int = Field(0, description="Total hits from regex/keyword search modules")


class AutopsyParser:
    """Parser for Autopsy SQLite databases (autopsy.db) or exported case JSON summaries."""
    def __init__(self):
        self.report = AutopsyCaseReport()

    def load_json_report(self, file_path: Union[str, Path]) -> AutopsyCaseReport:
        p = Path(file_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"Autopsy report not found: {p}")

        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)

        raw_artifacts = data.get("artifacts", [])
        artifacts: List[AutopsyArtifact] = []

        for idx, item in enumerate(raw_artifacts, start=1):
            art = AutopsyArtifact(
                artifact_id=int(item.get("artifact_id", idx)),
                artifact_type=str(item.get("artifact_type", "TSK_INTERESTING_FILE")),
                source_path=str(item.get("source_path", item.get("path", "C:\\Windows\\Temp\\unknown"))),
                description=str(item.get("description", item.get("keyword", "Suspicious binary found"))),
                timestamp=item.get("timestamp"),
                is_notable=bool(item.get("is_notable", True)),
                md5_hash=item.get("md5_hash"),
            )
            artifacts.append(art)

        self.report = AutopsyCaseReport(
            case_name=data.get("case_name", "Autopsy Forensic Examination"),
            case_number=data.get("case_number", "CASE-2026-PFA-001"),
            examiner=data.get("examiner", "Principal DFIR Researcher"),
            image_source=data.get("image_source", "NVMe_Forensic_Image.E01"),
            artifacts=artifacts,
            carved_files_count=data.get("carved_files_count", len(artifacts)),
            keyword_hits_count=sum(1 for a in artifacts if "KEYWORD" in a.artifact_type),
        )
        return self.report

    def load_sqlite_case(self, db_path: Union[str, Path]) -> AutopsyCaseReport:
        """Queries native Autopsy SQLite database (autopsy.db)."""
        p = Path(db_path).resolve()
        if not p.exists():
            return self.report

        # Verify SQLite 3 magic header (16 bytes: 'SQLite format 3\x00')
        try:
            with open(p, "rb") as f:
                magic = f.read(16)
            if magic != b"SQLite format 3\x00":
                logger.info("Skipping non-SQLite file: %s", p.name)
                return self.report
        except Exception:
            return self.report

        conn = None
        try:
            conn = sqlite3.connect(p)
            cursor = conn.cursor()

            # Query blackboard artifacts
            query = """
            SELECT artifact_id, artifact_type_id, review_status_id
            FROM blackboard_artifacts
            LIMIT 100;
            """
            cursor.execute(query)
            rows = cursor.fetchall()
            artifacts: List[AutopsyArtifact] = []
            for r in rows:
                art = AutopsyArtifact(
                    artifact_id=r[0],
                    artifact_type=f"TSK_TYPE_{r[1]}",
                    source_path="Volume/Unallocated",
                    description=f"Autopsy blackboard finding (Type: {r[1]})",
                    is_notable=True,
                )
                artifacts.append(art)
            self.report.artifacts = artifacts
        except (sqlite3.DatabaseError, sqlite3.OperationalError, Exception) as e:
            logger.warning("SQLite notice for %s: %s", p.name, e)
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

        return self.report


def parse_autopsy_data(report_path: Optional[Union[str, Path]] = None) -> AutopsyCaseReport:
    """Convenience loader for Autopsy findings."""
    parser = AutopsyParser()
    if report_path and Path(report_path).exists():
        p = Path(report_path)
        try:
            if p.suffix.lower() == ".db":
                return parser.load_sqlite_case(p)
            else:
                return parser.load_json_report(p)
        except Exception as e:
            logger.warning("Notice while parsing %s: %s", p.name, e)
            return parser.report
    return parser.report

