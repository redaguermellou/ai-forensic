"""Unit tests for E01 disk parser, Zimmerman tools, and Autopsy integration."""
from pathlib import Path
import pytest

from core.e01_parser import E01Parser, create_sample_e01
from parsers.zimmerman_parser import parse_zimmerman_data, ZimmermanParser
from parsers.autopsy_parser import parse_autopsy_data, AutopsyParser


def test_e01_creation_and_parsing(tmp_path):
    test_e01 = tmp_path / "test_case.E01"
    create_sample_e01(
        test_e01,
        case_number="CASE-E01-TEST",
        evidence_number="EVD-01",
        examiner="Principal DFIR Examiner",
        description="Test E01 Disk Image",
    )

    parser = E01Parser(test_e01)
    summary = parser.get_summary()

    assert summary["is_valid_e01"] is True
    assert summary["stored_md5"] != "N/A"
    assert summary["sectors_per_chunk"] == 64
    assert summary["metadata"]["case_number"] == "CASE-E01-TEST"
    assert summary["metadata"]["examiner"] == "Principal DFIR Examiner"
    assert "header" in summary["sections"]
    assert "volume" in summary["sections"]
    assert "done" in summary["sections"]


def test_zimmerman_pecmd_and_amcache():
    pecmd_path = Path("sample_data/zimmerman_pecmd.csv")
    amcache_path = Path("sample_data/zimmerman_amcache.csv")

    assert pecmd_path.exists()
    assert amcache_path.exists()

    z = parse_zimmerman_data(pecmd_path, amcache_path)
    assert len(z.prefetch_records) >= 5
    assert len(z.amcache_records) >= 3

    # Check svch0st prefetch has run_count == 1
    pf = z.get_prefetch_for_image("SVCH0ST.EXE")
    assert pf is not None
    assert pf.run_count == 1
    assert pf.is_rare_execution is True

    # Check amcache has svch0st in untrusted directory
    am = z.get_amcache_for_path("C:\\Windows\\Temp\\svch0st.exe")
    assert am is not None
    assert am.is_untrusted_directory is True


def test_autopsy_case_parsing():
    autopsy_path = Path("sample_data/autopsy_case_export.json")
    assert autopsy_path.exists()

    report = parse_autopsy_data(autopsy_path)
    assert report.case_number == "CASE-2026-PFA-001"
    assert len(report.artifacts) >= 3
    assert report.carved_files_count > 0

    first_art = report.artifacts[0]
    assert first_art.is_notable is True
    assert "svch0st" in first_art.source_path

