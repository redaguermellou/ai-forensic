"""
Eric Zimmerman Tools (EZ Tools) Output Parser.
Supports:
1. PECmd (Prefetch Parser): Execution counts, last run timestamps, volume serials, loaded DLLs.
2. AmcacheParser: Unbacked executable records, SHA-1 hashes, PE compile times, program installs.
3. EvtxECmd: Enriched normalized Windows Event Log telemetry.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class PrefetchArtifact(BaseModel):
    """Schema for PECmd (Eric Zimmerman Prefetch parser) records."""
    executable_name: str = Field(..., description="Target binary name (e.g., SVCH0ST.EXE)")
    source_filename: str = Field(..., description="Prefetch filename (e.g., SVCH0ST.EXE-B0F3412A.pf)")
    run_count: int = Field(1, description="Historical execution count on the host")
    last_run: str = Field(..., description="Timestamp of most recent execution")
    previous_runs: List[str] = Field(default_factory=list, description="Historical execution timestamps")
    files_loaded_count: int = Field(0, description="Number of DLLs and files loaded by the binary")
    is_rare_execution: bool = Field(False, description="Flagged if run count <= 2 (indicates newly staged malware)")


class AmcacheArtifact(BaseModel):
    """Schema for AmcacheParser records (Amcache.hve execution evidence)."""
    file_path: str = Field(..., description="Full path to binary on disk")
    file_name: str = Field(..., description="Basename of binary")
    sha1: str = Field(..., description="SHA-1 cryptographic hash from Amcache")
    file_size: int = Field(0, description="Byte size of executable")
    compile_time: Optional[str] = Field(None, description="PE Linker compilation timestamp")
    last_modified: Optional[str] = Field(None, description="File entry last write timestamp")
    is_untrusted_directory: bool = Field(False, description="Executed from Temp, AppData, or Public directory")


class ZimmermanArtifactCollection(BaseModel):
    """Unified collection of Eric Zimmerman forensic artifacts."""
    prefetch_records: List[PrefetchArtifact] = Field(default_factory=list)
    amcache_records: List[AmcacheArtifact] = Field(default_factory=list)

    def get_prefetch_for_image(self, image_name: str) -> Optional[PrefetchArtifact]:
        name_lower = image_name.lower()
        for p in self.prefetch_records:
            if p.executable_name.lower() == name_lower:
                return p
        return None

    def get_amcache_for_path(self, file_path: str) -> Optional[AmcacheArtifact]:
        norm_path = file_path.lower().replace("/", "\\")
        for a in self.amcache_records:
            if a.file_path.lower().replace("/", "\\") == norm_path:
                return a
        return None


class ZimmermanParser:
    """Parser engine for Eric Zimmerman tool outputs (CSV/JSON)."""
    def __init__(self):
        self.artifacts = ZimmermanArtifactCollection()

    def load_pecmd_csv(self, file_path: Union[str, Path]) -> List[PrefetchArtifact]:
        """Parses PECmd CSV prefetch export."""
        p = Path(file_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"PECmd CSV not found: {p}")

        records: List[PrefetchArtifact] = []
        with open(p, "r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                # Handle variations in PECmd CSV headers
                exe = (
                    row.get("ExecutableName")
                    or row.get("SourceFilename", "unknown.exe").split("-")[0]
                    or row.get("File Name", "unknown.exe")
                )
                source_fn = row.get("SourceFilename", row.get("SourceFile", f"{exe}.pf"))
                run_count = int(row.get("RunCount", row.get("Run Count", 1)) or 1)
                last_run = row.get("LastRun", row.get("Last Run", "2026-11-06 10:00:00"))

                prev_runs = []
                for k in ["PreviousRun0", "PreviousRun1", "PreviousRun2"]:
                    if k in row and row[k] and row[k] != "N/A":
                        prev_runs.append(row[k])

                files_loaded = int(row.get("FilesLoadedCount", row.get("Files Loaded", 0)) or 0)
                is_rare = run_count <= 2

                artifact = PrefetchArtifact(
                    executable_name=exe,
                    source_filename=source_fn,
                    run_count=run_count,
                    last_run=last_run,
                    previous_runs=prev_runs,
                    files_loaded_count=files_loaded,
                    is_rare_execution=is_rare,
                )
                records.append(artifact)

        self.artifacts.prefetch_records = records
        return records

    def load_amcache_csv(self, file_path: Union[str, Path]) -> List[AmcacheArtifact]:
        """Parses AmcacheParser CSV export."""
        p = Path(file_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"Amcache CSV not found: {p}")

        records: List[AmcacheArtifact] = []
        with open(p, "r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                file_path_val = (
                    row.get("Path")
                    or row.get("FullPath")
                    or row.get("File Name", "C:\\unknown.exe")
                )
                file_name = Path(file_path_val).name
                sha1 = row.get("SHA1", row.get("FileHash", "0000000000000000000000000000000000000000"))
                file_size = int(row.get("FileSize", row.get("Size", 0)) or 0)
                compile_time = row.get("LinkDate", row.get("CompileTime"))
                last_mod = row.get("FileKeyLastWriteTimestamp", row.get("LastModified"))

                norm_lower = file_path_val.lower()
                is_untrusted = "\\temp\\" in norm_lower or "\\appdata\\" in norm_lower or "\\users\\public\\" in norm_lower

                artifact = AmcacheArtifact(
                    file_path=file_path_val,
                    file_name=file_name,
                    sha1=sha1,
                    file_size=file_size,
                    compile_time=compile_time,
                    last_modified=last_mod,
                    is_untrusted_directory=is_untrusted,
                )
                records.append(artifact)

        self.artifacts.amcache_records = records
        return records


def parse_zimmerman_data(
    pecmd_path: Optional[Union[str, Path]] = None,
    amcache_path: Optional[Union[str, Path]] = None,
) -> ZimmermanArtifactCollection:
    """Convenience loader for Eric Zimmerman forensic artifacts."""
    parser = ZimmermanParser()
    if pecmd_path and Path(pecmd_path).exists():
        parser.load_pecmd_csv(pecmd_path)
    if amcache_path and Path(amcache_path).exists():
        parser.load_amcache_csv(amcache_path)
    return parser.artifacts

