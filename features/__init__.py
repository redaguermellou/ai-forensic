"""Forensic feature engineering and graph representation package."""
from .tabular import (
    compute_shannon_entropy,
    compute_levenshtein_distance,
    detect_typosquatting,
    extract_tabular_features,
    KNOWN_SYSTEM_BINARIES,
)
from .graph_builder import (
    ProcessDAGBuilder,
    build_process_graph,
    export_pyg_tensors,
)

__all__ = [
    "compute_shannon_entropy",
    "compute_levenshtein_distance",
    "detect_typosquatting",
    "extract_tabular_features",
    "KNOWN_SYSTEM_BINARIES",
    "ProcessDAGBuilder",
    "build_process_graph",
    "export_pyg_tensors",
]

