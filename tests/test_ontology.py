"""Unit tests for CASE/UCO 2.0 ontology normalization."""
from pathlib import Path
import pytest

from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data
from ontology.case_converter import convert_to_case_bundle, validate_case_structure


def test_case_bundle_conversion():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    bundle = convert_to_case_bundle(events, mem_artifacts, case_id="CASE-PFA-TEST")
    validation = validate_case_structure(bundle)

    assert validation["valid"] is True
    assert validation["totalEntities"] > 15
    types = validation["typeDistribution"]
    assert "uco-observable:Process" in types
    assert "uco-observable:File" in types
    assert "uco-observable:MemoryFacet" in types
    assert "uco-observable:NetworkConnection" in types
    assert "uco-action:Action" in types

