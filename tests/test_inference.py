"""Unit tests for multi-stage inference orchestration and XAI attribution."""
import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

from pathlib import Path
import pytest

from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data
from models.inference_orchestrator import ForensicInferenceOrchestrator
from explainability.xai_engine import ForensicXAI, format_attribution_table


def test_inference_orchestrator_pipeline():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    orchestrator = ForensicInferenceOrchestrator()
    result = orchestrator.analyze(events, mem_artifacts, case_id="CASE-ORCH-TEST")

    assert result["total_events"] == len(events)
    assert result["critical_alerts"] > 0
    assert len(result["mitre_tactics"]) > 0
    assert len(result["incident_narrative"]) > 100

    # Verify that the malicious chain is detected as high/critical
    top_event = result["events"][0]
    assert top_event["severity"] in ("CRITICAL", "HIGH")
    assert top_event["risk_score"] > 0.40


def test_xai_explainability_attribution():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    orchestrator = ForensicInferenceOrchestrator()
    analysis = orchestrator.analyze(events, mem_artifacts, case_id="CASE-XAI-TEST")

    df_features = analysis["df_features"]
    top_event = analysis["events"][0]

    # Find row corresponding to top event
    target_pid = top_event["pid"]
    row_idx = next(i for i, e in enumerate(analysis["events"]) if e["pid"] == target_pid)
    row_vector = df_features.iloc[row_idx]

    xai = ForensicXAI(df_features)
    y_scores = [e["risk_score"] for e in analysis["events"]]
    import numpy as np
    xai.fit(df_features, np.array(y_scores))

    explanation = xai.explain_instance(row_vector, top_event)
    assert "attributions" in explanation
    assert len(explanation["attributions"]) > 0

    # Ensure forensic back-pointers exist
    first_attr = explanation["attributions"][0]
    assert "evidence_description" in first_attr
    assert "event_record_id" in first_attr

    table = format_attribution_table(explanation)
    assert len(table) > 0
    assert "Forensic Evidence Link" in table.columns

