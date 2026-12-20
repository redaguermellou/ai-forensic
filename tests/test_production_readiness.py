"""
Production readiness integration & regression tests:
- Empty telemetry graceful handling
- Row-aligned SHAP XAI attribution across sorted events & manifest features
- Two-tier Chroma SQLite RAG retrieval (including T1027, T1036, T1070 keyword fallback)
- Data-driven offline incident narrative (no hardcoded demo hallucination)
- Live dynamic Forensic Copilot query engine
- Custody ledger sealed summary & tamper detection
- CLI health & analyze commands
"""

import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

import json
import subprocess
import sys
from pathlib import Path

import networkx as nx
import numpy as np
import pytest

from core.config import load_config
from core.integrity import ForensicCustodyLedger
from explainability.xai_engine import ForensicXAI
from models.inference_orchestrator import (
    ChromaMitreRAGStore,
    ForensicInferenceOrchestrator,
)
from parsers.evtx_parser import ProcessCreationEvent, parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data


def test_empty_telemetry_graceful_handling():
    config = load_config()
    orch = ForensicInferenceOrchestrator(
        tabular_weights_path=config.tabular_weights_path,
        graph_weights_path=config.gnn_weights_path,
        rag_db_path=config.rag_db_path,
    )
    res = orch.analyze([], case_id="CASE-EMPTY-001")
    assert res["total_events"] == 0
    assert res["critical_alerts"] == 0
    assert res["high_alerts"] == 0
    assert res["graph"] is None
    assert res["events"] == []
    assert res["y_scores_aligned"] == []
    assert "model_metadata" in res


def test_rag_two_tier_retrieval_and_count():
    config = load_config()
    rag = ChromaMitreRAGStore(db_path=config.rag_db_path)
    assert rag.is_available()
    assert rag.get_technique_count() == 351

    # Techniques not directly present by ID should still resolve via semantic/tactic keywords
    for query in [
        ["T1027: Obfuscated/Encoded Information"],
        ["T1036.005: Masquerading (Typosquatting)"],
        ["T1070.001: Indicator Removal (Event Log Clearing)"],
    ]:
        hits = rag.search_techniques(query, top_k=3)
        assert len(hits) > 0, f"Expected RAG grounding hits for {query}"


def test_data_driven_narrative_and_dynamic_copilot_no_hardcoding():
    """Ensures non-sample telemetry (e.g., wevtutil log clearing) does not hallucinate sample WINWORD/svch0st data."""
    config = load_config()
    synthetic_events = [
        ProcessCreationEvent(
            event_record_id=9001,
            event_id=4688,
            timestamp="2026-12-20T10:00:00Z",
            pid=4242,
            ppid=1000,
            image=r"C:\Windows\System32\wevtutil.exe",
            image_name="wevtutil.exe",
            command_line="wevtutil.exe cl Security",
            parent_image=r"C:\Windows\System32\services.exe",
            parent_image_name="services.exe",
            user="CONTOSO\\admin",
        ),
        ProcessCreationEvent(
            event_record_id=9002,
            event_id=4688,
            timestamp="2026-12-20T10:00:05Z",
            pid=1000,
            ppid=4,
            image=r"C:\Windows\System32\services.exe",
            image_name="services.exe",
            command_line=r"C:\Windows\System32\services.exe",
            parent_image=None,
            parent_image_name=None,
            user="NT AUTHORITY\\SYSTEM",
        ),
    ]

    orch = ForensicInferenceOrchestrator(
        tabular_weights_path=config.tabular_weights_path,
        graph_weights_path=config.gnn_weights_path,
        rag_db_path=config.rag_db_path,
    )
    res = orch.analyze(synthetic_events, case_id="CASE-WEVTUTIL-ONLY")
    narrative = res["incident_narrative"]

    assert "wevtutil.exe" in narrative
    assert "WINWORD.EXE" not in narrative
    assert "svch0st.exe" not in narrative

    # Copilot must answer strictly from live analyzed telemetry
    ans = orch.stage_4c.answer_forensic_query("What did PID 4242 wevtutil run?", res)
    assert "wevtutil.exe" in ans["answer"]
    assert "9001" in ans["answer"]
    assert "svch0st.exe" not in ans["answer"]


def test_xai_row_alignment_and_manifest_feature_links():
    config = load_config()
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )
    orch = ForensicInferenceOrchestrator(
        tabular_weights_path=config.tabular_weights_path,
        graph_weights_path=config.gnn_weights_path,
        rag_db_path=config.rag_db_path,
    )
    res = orch.analyze(events, mem, case_id="CASE-XAI-ALIGN")

    df = res["df_features"]
    y_aligned = np.array(res["y_scores_aligned"])
    assert len(y_aligned) == len(df)

    # Confirm feature_row_idx maps each sorted event back to its exact score
    for ev in res["events"]:
        ridx = ev["feature_row_idx"]
        assert abs(y_aligned[ridx] - ev["risk_score"]) < 1e-6

    # Confirm ForensicXAI works cleanly even without calling fit() first
    top_ev = res["events"][0]
    row_vec = df.iloc[top_ev["feature_row_idx"]]
    xai_unfitted = ForensicXAI(df)
    exp_unfitted = xai_unfitted.explain_instance(row_vec, top_ev)
    assert len(exp_unfitted["attributions"]) > 0

    # Confirm fitted SHAP explainer links manifest features cleanly
    xai_fitted = ForensicXAI(df)
    xai_fitted.fit(df, y_aligned)
    exp_fitted = xai_fitted.explain_instance(row_vec, top_ev)
    assert len(exp_fitted["attributions"]) > 0
    assert exp_fitted["event_record_id"] == top_ev["event_record_id"]


def test_custody_ledger_cached_summary_and_tamper_detection(tmp_path):
    evidence = tmp_path / "evidence.log"
    evidence.write_text("initial forensic log record\n", encoding="utf-8")

    ledger = ForensicCustodyLedger(case_id="CASE-CUSTODY-PROD")
    ledger.register_evidence(evidence)
    ledger.seal_manifest()

    sealed = ledger.get_sealed_summary()
    assert sealed["allVerified"] is True
    assert sealed["totalAudited"] == 1

    # Tamper with file and verify full on-disk audit catches it
    evidence.write_text("tampered forensic log record\n", encoding="utf-8")
    audit = ledger.audit()
    assert audit["allVerified"] is False
    assert audit["items"][0]["status"] == "TAMPER_DETECTED"


def test_cli_health_and_analyze_commands(tmp_path):
    health_proc = subprocess.run(
        [sys.executable, "cli.py", "health", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert health_proc.returncode == 0, health_proc.stderr
    health_payload = json.loads(health_proc.stdout)
    assert health_payload["status"] == "HEALTHY"
    assert health_payload["stage_4a"]["is_custom_bundle"] is True
    assert health_payload["stage_4b"]["gnn_weights_loaded"] is True
    assert health_payload["stage_4c"]["rag_techniques_indexed"] == 351

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    analyze_proc = subprocess.run(
        [
            sys.executable,
            "cli.py",
            "analyze",
            "--dir",
            "sample_data",
            "--output",
            str(out_json),
            "--report-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert analyze_proc.returncode == 0, analyze_proc.stderr
    assert out_json.exists()
    assert out_md.exists()
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["total_events"] == 9
    assert len(data["rag_techniques"]) > 0
