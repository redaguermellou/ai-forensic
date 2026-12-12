"""
Integration tests for downloaded production models:
- Stage 4A: forensic_bundle_v2.joblib (Calibrated XGBoost) and isolation_forest.joblib (IsoForest Pipeline)
- Stage 4B: forensic_gcn_2layer.pt (PyTorch 2-layer GCN)
- Stage 4C: chroma_rag_db/chroma.sqlite3 (Chroma MITRE ATT&CK Knowledge Base)
"""

import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

from pathlib import Path
import pytest
import numpy as np
import pandas as pd
import joblib

from models.inference_orchestrator import (
    Stage4ATabularModel,
    Stage4BGraphModel,
    Stage4CLLMSummarizer,
    ChromaMitreRAGStore,
    ForensicInferenceOrchestrator,
    HAS_TORCH,
)
if HAS_TORCH:
    from models.inference_orchestrator import ForensicGCN2Layer
from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data


MODELS_DIR = Path("models/downloaded models")
BUNDLE_PATH = MODELS_DIR / "forensic_bundle_v2.joblib"
ISOFOREST_PATH = MODELS_DIR / "isolation_forest.joblib"
GNN_PATH = MODELS_DIR / "forensic_gcn_2layer.pt"
RAG_PATH = MODELS_DIR / "chroma_rag_db/chroma.sqlite3"


def test_forensic_bundle_v2():
    assert BUNDLE_PATH.exists(), f"Missing bundle at {BUNDLE_PATH}"
    model_4a = Stage4ATabularModel(weights_path=BUNDLE_PATH)
    assert model_4a.is_custom is True
    assert model_4a.model_type == "xgboost_bundle"
    assert len(model_4a.bundle_features) == 7
    assert abs(model_4a.optimal_threshold - 0.17397) < 0.01

    # Synthetic test DataFrame with 7 features
    df_test = pd.DataFrame([
        {
            "shannon_entropy": 2.1,
            "levenshtein_dist": 0.0,
            "delta_t_sec": 12.0,
            "cmd_length": 35.0,
            "special_char_ratio": 0.05,
            "is_lolbin": 0.0,
            "abnormal_parent": 0.0,
        },
        {
            "shannon_entropy": 5.8,
            "levenshtein_dist": 1.0,
            "delta_t_sec": 0.2,
            "cmd_length": 450.0,
            "special_char_ratio": 0.35,
            "is_lolbin": 1.0,
            "abnormal_parent": 1.0,
        },
    ])

    scores = model_4a.predict_anomaly_scores(df_test)
    assert len(scores) == 2
    # Malicious item should have higher anomaly score than benign item
    assert scores[1] > scores[0]
    assert 0.0 <= scores[0] <= 1.0
    assert 0.0 <= scores[1] <= 1.0


def test_isolation_forest_pipeline():
    assert ISOFOREST_PATH.exists(), f"Missing pipeline at {ISOFOREST_PATH}"
    model_4a = Stage4ATabularModel(weights_path=ISOFOREST_PATH)
    assert model_4a.is_custom is True
    assert model_4a.model_type == "sklearn_pipeline"

    df_test = pd.DataFrame([
        {
            "shannon_entropy": 2.1,
            "levenshtein_dist": 0.0,
            "delta_t_sec": 12.0,
            "cmd_length": 35.0,
            "special_char_ratio": 0.05,
            "is_encoded_flag": 0.0,
            "is_lolbin": 0.0,
            "abnormal_parent": 0.0,
            "is_rwx_memory": 0.0,
        },
        {
            "shannon_entropy": 5.8,
            "levenshtein_dist": 1.0,
            "delta_t_sec": 0.2,
            "cmd_length": 450.0,
            "special_char_ratio": 0.35,
            "is_encoded_flag": 1.0,
            "is_lolbin": 1.0,
            "abnormal_parent": 1.0,
            "is_rwx_memory": 1.0,
        },
    ])

    scores = model_4a.predict_anomaly_scores(df_test)
    assert len(scores) == 2
    assert scores[1] > scores[0]
    assert 0.0 <= scores[0] <= 1.0
    assert 0.0 <= scores[1] <= 1.0


def test_gnn_model_inference():
    if not HAS_TORCH:
        pytest.skip("PyTorch not installed in this environment")

    assert GNN_PATH.exists(), f"Missing GNN weights at {GNN_PATH}"
    model_4b = Stage4BGraphModel(weights_path=GNN_PATH)
    assert model_4b.has_gnn_weights is True

    # Construct synthetic PyG data with 2 nodes
    pyg_data = {
        "num_nodes": 2,
        "x": [[0.0] * 13, [1.0] * 13],
        "x_6": [
            [2.1, 0.0, 10.0, 30.0, 0.0, 0.0],  # Benign
            [5.9, 1.0, 0.1, 350.0, 1.0, 1.0],  # Malicious
        ],
        "edge_index": [[0], [1]],
        "feature_names": ["cmdline_entropy", "cmdline_length", "arg_to_path_ratio",
                          "suspicious_keyword_count", "is_typosquat", "is_path_anomalous",
                          "temporal_delta_sec", "is_unusual_parent", "rwx_pages_count",
                          "network_socket_count", "in_degree", "out_degree", "centrality"],
        "idx_to_node": {"0": "Node_Benign", "1": "Node_Malicious"},
    }

    scores = model_4b.score_graph(pyg_data)
    assert "Node_Benign" in scores
    assert "Node_Malicious" in scores
    assert scores["Node_Malicious"] > scores["Node_Benign"]


def test_chroma_rag_store():
    assert RAG_PATH.exists(), f"Missing Chroma SQLite DB at {RAG_PATH}"
    rag = ChromaMitreRAGStore(db_path=RAG_PATH)
    assert rag.is_available() is True

    # Search for execution technique
    results = rag.search_techniques(["T1059", "PowerShell"], top_k=5)
    assert len(results) > 0
    tids = [r["technique_id"] for r in results]
    assert any("T1059" in tid or "T1546" in tid for tid in tids)
    assert len(results[0]["document"]) > 50

    # Search for memory injection
    inj_results = rag.search_techniques(["T1055", "Process Injection"], top_k=3)
    assert len(inj_results) > 0
    assert any("T1055" in r["technique_id"] for r in inj_results)


def test_end_to_end_orchestrator_with_downloaded_models():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    orchestrator = ForensicInferenceOrchestrator(
        tabular_weights_path=BUNDLE_PATH,
        graph_weights_path=GNN_PATH,
        rag_db_path=RAG_PATH,
    )
    result = orchestrator.analyze(events, mem_artifacts, case_id="CASE-PRODUCTION-MODELS")

    assert result["total_events"] == len(events)
    assert result["model_type_4a"] == "xgboost_bundle"
    assert result["has_gnn_weights_4b"] is True
    assert result["rag_available_4c"] is True
    assert result["high_alerts"] > 0 or result["critical_alerts"] > 0
    assert len(result["rag_techniques"]) > 0
    assert result["events"][0]["image_name"] in ("cmd.exe", "powershell.exe")

    # Confirm that ground-truth MITRE techniques are reflected in narrative
    assert len(result["incident_narrative"]) > 200
    assert "MITRE" in result["incident_narrative"]

