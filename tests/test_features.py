"""Unit tests for tabular features and graph PyG builder."""
from pathlib import Path
import pytest

from features.tabular import (
    compute_shannon_entropy,
    compute_levenshtein_distance,
    detect_typosquatting,
    extract_tabular_features,
)
from features.graph_builder import ProcessDAGBuilder, export_pyg_tensors
from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data


def test_shannon_entropy():
    # Repetitive string has low entropy
    low = compute_shannon_entropy("AAAAAAAAAA")
    assert low == 0.0

    # Normal English string has moderate entropy
    mid = compute_shannon_entropy("C:\\Windows\\system32\\services.exe")
    assert 2.0 < mid < 4.5

    # Obfuscated Base64 string has elevated entropy
    base64_str = "JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ADsA"
    high = compute_shannon_entropy(base64_str)
    assert high > 3.8

    # High entropy random payload / shellcode
    random_payload = "a8F3$zL!9xQ@2vM#7kP&4wR*1yT^5uN%0oB~"
    assert compute_shannon_entropy(random_payload) > 4.5


def test_levenshtein_and_typosquatting():
    # Exact match distance is 0
    assert compute_levenshtein_distance("svchost.exe", "svchost.exe") == 0

    # svch0st.exe vs svchost.exe has distance 1
    dist = compute_levenshtein_distance("svch0st.exe", "svchost.exe")
    assert dist == 1

    min_dist, closest, sim = detect_typosquatting("svch0st.exe")
    assert min_dist == 1
    assert closest == "svchost.exe"
    assert sim > 0.85


def test_tabular_feature_extraction():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    df, backpointers = extract_tabular_features(events, mem_artifacts)
    assert len(df) == len(events)
    assert len(backpointers) == len(events)

    # Check that svch0st.exe row has is_typosquat == 1
    typo_idx = next(i for i, bp in enumerate(backpointers) if bp["image_name"] == "svch0st.exe")
    assert df.iloc[typo_idx]["is_typosquat"] == 1.0
    assert df.iloc[typo_idx]["is_path_anomalous"] == 1.0


def test_graph_and_pyg_tensors():
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    pyg_data = export_pyg_tensors(events, mem_artifacts)
    assert "x" in pyg_data
    assert "edge_index" in pyg_data
    assert pyg_data["num_nodes"] >= len(events)
    assert pyg_data["num_edges"] > 0
    assert len(pyg_data["edge_index"]) == 2  # [source_indices, target_indices]
    assert len(pyg_data["edge_index"][0]) == pyg_data["num_edges"]
    assert len(pyg_data["edge_index"][1]) == pyg_data["num_edges"]
