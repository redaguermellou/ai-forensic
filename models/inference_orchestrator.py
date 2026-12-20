"""
Modular Multi-Stage Forensic Inference Orchestration Engine.
Coordinates:
- Stage 4A: Tabular anomaly detector (Calibrated XGBoost bundle / Isolation Forest pipeline / Baseline).
- Stage 4B: Process tree graph model loader (PyTorch GCN ForensicGCN2Layer / Heuristic topological fallback).
- Stage 4C: Forensic RAG / LLM incident narrative synthesizer (Chroma SQLite MITRE ATT&CK RAG + Ollama/vLLM client + Data-driven offline fallback).
"""

from __future__ import annotations

import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import IsolationForest

from core.config import (
    get_logger,
    resolve_project_path,
    suppress_serialization_warnings,
)

logger = get_logger("aegis_dfir.orchestrator")

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False

from parsers.evtx_parser import ProcessCreationEvent
from parsers.memory_parser import MemoryArtifactCollection
from features.tabular import extract_tabular_features
from features.graph_builder import ProcessDAGBuilder


# ---------------------------------------------------------------------------
# Stage 4B GNN Architecture (matches forensic_gcn_2layer.pt)
# ---------------------------------------------------------------------------
if HAS_TORCH:
    class ForensicGCN2Layer(nn.Module):
        """
        Two-layer Graph Convolutional Network matching forensic_gcn_2layer.pt state dict:
        - Layer 1: in_features=6, out_features=32
        - Layer 2: in_features=32, out_features=32
        - Classifier: Linear(32, 2)
        Forward computation:
            H^(1) = ReLU(A_in @ X @ W1 + b1)
            H^(2) = ReLU(A_in @ H^(1) @ W2 + b2)
            Out = H^(2) @ W_cls + b_cls
        where A_in = D_in^(-1) @ A_tilde (directed in-degree normalized adjacency with self-loops).
        """
        def __init__(self, in_features: int = 6, hidden_dim: int = 32, num_classes: int = 2):
            super().__init__()
            self.conv1 = nn.Module()
            self.conv1.lin = nn.Linear(in_features, hidden_dim, bias=False)
            self.conv1.bias = nn.Parameter(torch.zeros(hidden_dim))

            self.conv2 = nn.Module()
            self.conv2.lin = nn.Linear(hidden_dim, hidden_dim, bias=False)
            self.conv2.bias = nn.Parameter(torch.zeros(hidden_dim))

            self.classifier = nn.Linear(hidden_dim, num_classes)

        def forward(self, x: torch.Tensor, adj_norm: torch.Tensor) -> torch.Tensor:
            h1 = torch.matmul(adj_norm, self.conv1.lin(x)) + self.conv1.bias
            h1 = F.relu(h1)
            h2 = torch.matmul(adj_norm, self.conv2.lin(h1)) + self.conv2.bias
            h2 = F.relu(h2)
            return self.classifier(h2)
else:
    class ForensicGCN2Layer:  # type: ignore
        def __init__(self, *args, **kwargs):
            pass


# ---------------------------------------------------------------------------
# Stage 4C RAG Store (Direct SQLite interface over ChromaDB knowledge base)
# ---------------------------------------------------------------------------
MITRE_KEYWORD_ALIASES: Dict[str, List[str]] = {
    "T1027": ["obfuscated", "encoded", "stealth", "payload"],
    "T1036": ["masquerad", "stealth", "impersonat", "rename"],
    "T1070": ["defense-impairment", "event log", "indicator removal", "clear"],
    "T1059": ["powershell", "command", "scripting", "execution"],
    "T1055": ["process injection", "memory", "hollowing"],
    "T1071": ["command-and-control", "application layer", "http", "c2"],
    "T1555": ["credential", "password", "browser", "cookie"],
    "T1003": ["credential", "dump", "lsass", "memory"],
    "T1082": ["discovery", "system information"],
    "T1087": ["discovery", "account"],
    "T1218": ["signed binary", "proxy execution", "rundll32", "mshta"],
}

_STOP_WORDS = {
    "and", "or", "the", "for", "from", "with", "into", "that", "this", "what",
    "which", "how", "where", "when", "does", "did", "was", "were", "are",
    "info", "information", "system", "host", "layer", "protocol",
}


class ChromaMitreRAGStore:
    """
    Direct DFIR Knowledge Retrieval Store over pre-indexed MITRE ATT&CK SQLite Chroma database.
    Contains 351 indexed techniques with full descriptions, tactics, and mitigations.
    Zero external vector daemon or network connectivity required (air-gap compliant).
    """
    def __init__(self, db_path: Optional[Union[str, Path]] = None):
        self.db_path: Optional[Path] = None
        if db_path is not None:
            p = resolve_project_path(db_path)
            if p and p.exists():
                self.db_path = p
        else:
            candidates = [
                resolve_project_path("models/downloaded models/chroma_rag_db/chroma.sqlite3"),
                resolve_project_path("chroma_rag_db/chroma.sqlite3"),
            ]
            for c in candidates:
                if c and c.exists():
                    self.db_path = c
                    break

    def is_available(self) -> bool:
        return self.db_path is not None and self.db_path.exists()

    def get_technique_count(self) -> int:
        """Returns total number of MITRE ATT&CK techniques indexed in the local SQLite store."""
        if not self.is_available():
            return 0
        try:
            with sqlite3.connect(str(self.db_path)) as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(DISTINCT id) FROM embedding_metadata WHERE key = 'mitre_id'")
                row = cur.fetchone()
                return int(row[0]) if row else 0
        except Exception as e:
            logger.warning("Failed to count RAG techniques: %s", e)
            return 0

    def search_techniques(self, query_terms: List[str], top_k: int = 5) -> List[Dict[str, str]]:
        """
        Two-tier retrieval over indexed MITRE ATT&CK records:
        1. Exact / parent technique ID matches (e.g., T1059.001 -> T1059).
        2. Semantic keyword and full-text document search (including tactic aliases)
           when exact ID matches yield fewer than `top_k` results.
        """
        if not self.is_available() or not query_terms:
            return []

        id_candidates: List[str] = []
        keyword_candidates: List[str] = []

        for term in query_terms:
            term_clean = str(term).strip()
            if not term_clean:
                continue

            # Extract technique IDs if present
            id_matches = re.findall(r"T\d{4}(?:\.\d{3})?", term_clean)
            for tid in id_matches:
                if tid not in id_candidates:
                    id_candidates.append(tid)
                parent_tid = tid.split(".")[0]
                if parent_tid not in id_candidates:
                    id_candidates.append(parent_tid)
                for alias in MITRE_KEYWORD_ALIASES.get(parent_tid, []):
                    if alias not in keyword_candidates:
                        keyword_candidates.append(alias)

            # Extract descriptive keywords beyond the technique ID
            stripped = re.sub(r"T\d{4}(?:\.\d{3})?:?", " ", term_clean)
            tokens = re.findall(r"[A-Za-z][A-Za-z0-9_-]{3,}", stripped)
            for tok in tokens:
                tok_low = tok.lower()
                if tok_low not in _STOP_WORDS and tok_low not in keyword_candidates:
                    keyword_candidates.append(tok_low)

        base_select = """
            SELECT DISTINCT
                m_id.string_value AS mitre_id,
                m_name.string_value AS name,
                m_tactics.string_value AS tactics,
                m_doc.string_value AS document
            FROM embedding_metadata m_id
            JOIN embedding_metadata m_name ON m_id.id = m_name.id AND m_name.key = 'name'
            JOIN embedding_metadata m_tactics ON m_id.id = m_tactics.id AND m_tactics.key = 'tactics'
            JOIN embedding_metadata m_doc ON m_id.id = m_doc.id AND m_doc.key = 'chroma:document'
            WHERE m_id.key = 'mitre_id'
        """

        results: List[Dict[str, str]] = []
        seen_ids: set[str] = set()

        try:
            with sqlite3.connect(str(self.db_path)) as conn:
                cur = conn.cursor()

                # Tier 1: Exact / Parent MITRE ID lookup
                if id_candidates:
                    conds = ["m_id.string_value LIKE ?" for _ in id_candidates]
                    params: List[Any] = [f"%{tid}%" for tid in id_candidates] + [top_k]
                    sql = f"{base_select} AND ({' OR '.join(conds)}) LIMIT ?"
                    cur.execute(sql, params)
                    for row in cur.fetchall():
                        if row[0] not in seen_ids:
                            seen_ids.add(row[0])
                            results.append({
                                "technique_id": row[0],
                                "name": row[1],
                                "tactics": row[2],
                                "document": row[3],
                            })

                # Tier 2: Keyword search over technique name, tactics, and document body
                if len(results) < top_k and keyword_candidates:
                    remaining = top_k - len(results)
                    kw_subset = keyword_candidates[:10]
                    conds = [
                        "(m_name.string_value LIKE ? OR m_tactics.string_value LIKE ? OR m_doc.string_value LIKE ?)"
                        for _ in kw_subset
                    ]
                    params = []
                    for kw in kw_subset:
                        like_kw = f"%{kw}%"
                        params.extend([like_kw, like_kw, like_kw])
                    params.append(remaining + len(seen_ids))

                    sql = f"{base_select} AND ({' OR '.join(conds)}) LIMIT ?"
                    cur.execute(sql, params)
                    for row in cur.fetchall():
                        if row[0] not in seen_ids and len(results) < top_k:
                            seen_ids.add(row[0])
                            results.append({
                                "technique_id": row[0],
                                "name": row[1],
                                "tactics": row[2],
                                "document": row[3],
                            })
        except Exception as e:
            logger.warning("Error querying Chroma SQLite RAG DB: %s", e)

        return results[:top_k]


# ---------------------------------------------------------------------------
# Stage 4A Tabular Anomaly Model
# ---------------------------------------------------------------------------
class Stage4ATabularModel:
    """
    Stage 4A: Tabular Anomaly Detection Model.
    Supports:
    - Calibrated XGBoost Bundle dict (forensic_bundle_v2.joblib)
    - StandardScaler + IsolationForest Pipeline (isolation_forest.joblib)
    - Custom scikit-learn estimators (.joblib)
    - Default baseline IsolationForest
    """
    def __init__(self, weights_path: Optional[Union[str, Path]] = None, contamination: float = 0.25):
        self.weights_path = resolve_project_path(weights_path) if weights_path else None
        self.contamination = contamination
        self.model: Any = None
        self.raw_xgb_model: Any = None
        self.model_type: str = "default_isolation_forest"
        self.is_custom = False
        self.optimal_threshold: float = 0.17397567629814148
        self.bundle_metadata: Dict[str, Any] = {}
        self.bundle_features: List[str] = [
            "shannon_entropy", "levenshtein_dist", "delta_t_sec", "cmd_length",
            "special_char_ratio", "is_lolbin", "abnormal_parent"
        ]
        self._initialize_model()

    def _initialize_model(self):
        if self.weights_path and self.weights_path.exists():
            try:
                suppress_serialization_warnings()
                loaded = joblib.load(self.weights_path)
                if isinstance(loaded, dict) and "calibrated_model" in loaded:
                    self.model = loaded["calibrated_model"]
                    self.raw_xgb_model = loaded.get("raw_xgb_model")
                    meta = loaded.get("metadata", {})
                    self.bundle_metadata = dict(meta)
                    self.optimal_threshold = float(meta.get("optimal_threshold", 0.17397567629814148))
                    self.bundle_features = meta.get("feature_columns", meta.get("features", self.bundle_features))
                    self.model_type = "xgboost_bundle"
                    self.is_custom = True

                    # Scikit-Learn 1.9 compatibility: clear feature_names on underlying boosters
                    if hasattr(self.model, "calibrated_classifiers_"):
                        for cc in self.model.calibrated_classifiers_:
                            if hasattr(cc, "estimator") and hasattr(cc.estimator, "get_booster"):
                                try:
                                    cc.estimator.get_booster().feature_names = None
                                except Exception:
                                    pass
                    if self.raw_xgb_model and hasattr(self.raw_xgb_model, "get_booster"):
                        try:
                            self.raw_xgb_model.get_booster().feature_names = None
                        except Exception:
                            pass
                    logger.info("Stage 4A loaded calibrated XGBoost bundle: %s", self.weights_path.name)
                    return
                elif hasattr(loaded, "named_steps") or hasattr(loaded, "predict_proba") or hasattr(loaded, "decision_function"):
                    self.model = loaded
                    self.model_type = "sklearn_pipeline" if hasattr(loaded, "named_steps") else "sklearn_estimator"
                    self.is_custom = True
                    logger.info("Stage 4A loaded %s: %s", self.model_type, self.weights_path.name)
                    return
            except Exception as e:
                logger.warning("Failed to load custom weights from %s: %s. Falling back to default.", self.weights_path, e)

        self.model = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=42,
            n_jobs=1,
        )
        self.model_type = "default_isolation_forest"

    def get_metadata(self) -> Dict[str, Any]:
        """Returns active Stage 4A model diagnostics and feature importances."""
        importances: Dict[str, float] = {}
        if self.raw_xgb_model is not None and hasattr(self.raw_xgb_model, "feature_importances_"):
            for fname, imp in zip(self.bundle_features, self.raw_xgb_model.feature_importances_):
                importances[fname] = float(round(float(imp), 4))
        elif hasattr(self.model, "feature_importances_"):
            names = getattr(self.model, "feature_names_in_", [])
            for fname, imp in zip(names, self.model.feature_importances_):
                importances[str(fname)] = float(round(float(imp), 4))

        return {
            "model_type": self.model_type,
            "weights_path": str(self.weights_path) if self.weights_path else "In-Memory Baseline",
            "is_custom": self.is_custom,
            "optimal_threshold": float(self.optimal_threshold),
            "roc_auc": float(self.bundle_metadata["roc_auc"]) if "roc_auc" in self.bundle_metadata else None,
            "pr_auc": float(self.bundle_metadata["pr_auc"]) if "pr_auc" in self.bundle_metadata else None,
            "training_rows": int(self.bundle_metadata["training_rows"]) if "training_rows" in self.bundle_metadata else None,
            "model_version": self.bundle_metadata.get("model_version", self.model_type),
            "feature_columns": list(self.bundle_features),
            "feature_importances": importances,
        }

    def fit_baseline(self, X: pd.DataFrame):
        """Fits the baseline Isolation Forest on reference feature data."""
        self.model.fit(X)

    def predict_anomaly_scores(self, X: pd.DataFrame) -> np.ndarray:
        """
        Computes normalized anomaly risk scores in range [0.0, 1.0],
        where 0.0 is completely normal and 1.0 is critically anomalous.
        """
        if len(X) == 0:
            return np.array([], dtype=float)

        if self.model_type == "xgboost_bundle":
            feats = [f for f in self.bundle_features if f in X.columns]
            X_in = X[feats] if len(feats) == len(self.bundle_features) else X

            try:
                if hasattr(self.model, "predict_proba"):
                    probs = self.model.predict_proba(X_in)
                    raw_prob = probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
                elif self.raw_xgb_model and hasattr(self.raw_xgb_model, "predict_proba"):
                    probs = self.raw_xgb_model.predict_proba(X_in)
                    raw_prob = probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
                else:
                    raw_prob = np.zeros(len(X))

                thresh = self.optimal_threshold
                scores = np.where(
                    raw_prob >= thresh,
                    0.50 + 0.50 * ((raw_prob - thresh) / max(1.0 - thresh, 1e-6)),
                    0.50 * (raw_prob / max(thresh, 1e-6)),
                )
                return np.clip(scores, 0.0, 1.0)
            except Exception as e:
                logger.warning("Stage 4A bundle inference error (%s); engaging fallback.", e)

        elif self.model_type == "sklearn_pipeline":
            manifest_9 = [
                "shannon_entropy", "levenshtein_dist", "delta_t_sec", "cmd_length",
                "special_char_ratio", "is_encoded_flag", "is_lolbin", "abnormal_parent", "is_rwx_memory"
            ]
            X_in = X[manifest_9] if all(c in X.columns for c in manifest_9) else X

            if hasattr(self.model, "decision_function"):
                df_scores = self.model.decision_function(X_in)
                min_s, max_s = df_scores.min(), df_scores.max()
                if max_s - min_s > 1e-6:
                    norm = 1.0 - ((df_scores - min_s) / (max_s - min_s))
                else:
                    norm = np.where(df_scores < 0, 0.85, 0.15)
                return np.clip(norm, 0.0, 1.0)

        # Standard Scikit-Learn Estimator / Baseline
        if hasattr(self.model, "feature_names_in_"):
            expected = [c for c in self.model.feature_names_in_ if c in X.columns]
            X_eval = X[expected] if len(expected) == len(self.model.feature_names_in_) else X
        else:
            X_eval = X

        if hasattr(self.model, "score_samples"):
            raw_scores = self.model.score_samples(X_eval)
            min_s, max_s = raw_scores.min(), raw_scores.max()
            if max_s - min_s > 1e-6:
                norm_scores = 1.0 - ((raw_scores - min_s) / (max_s - min_s))
            else:
                norm_scores = np.full_like(raw_scores, 0.5)
            return np.clip(norm_scores, 0.0, 1.0)
        elif hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(X_eval)
            return proba[:, 1] if proba.shape[1] > 1 else proba[:, 0]
        else:
            preds = self.model.predict(X_eval)
            return np.where(preds == -1, 0.85, 0.15)


# ---------------------------------------------------------------------------
# Stage 4B Graph Model (Process Hierarchy GNN / GCN adapter)
# ---------------------------------------------------------------------------
class Stage4BGraphModel:
    """
    Stage 4B: Process Hierarchy Graph Model Loader (GNN / GCN adapter).
    Supports pure-PyTorch GCN state dict loading (forensic_gcn_2layer.pt)
    or falls back to graph-theoretic topological scoring.
    """
    def __init__(self, weights_path: Optional[Union[str, Path]] = None):
        self.weights_path = resolve_project_path(weights_path) if weights_path else None
        self.has_gnn_weights = False
        self.gnn_model: Optional[ForensicGCN2Layer] = None
        self.param_count: int = 0
        self._load_gnn_model()

    def _load_gnn_model(self):
        if not HAS_TORCH or not self.weights_path or not self.weights_path.exists():
            return

        try:
            sd = torch.load(str(self.weights_path), map_location="cpu", weights_only=False)
            if isinstance(sd, dict) and "conv1.lin.weight" in sd:
                model = ForensicGCN2Layer(in_features=6, hidden_dim=32, num_classes=2)
                model.load_state_dict(sd)
                model.eval()
                self.gnn_model = model
                self.has_gnn_weights = True
                self.param_count = sum(p.numel() for p in model.parameters())
                logger.info("Stage 4B loaded ForensicGCN2Layer (%d params): %s", self.param_count, self.weights_path.name)
            elif isinstance(sd, torch.nn.Module):
                self.gnn_model = sd
                self.gnn_model.eval()
                self.has_gnn_weights = True
                self.param_count = sum(p.numel() for p in sd.parameters())
        except Exception as e:
            logger.warning("Stage 4B GNN weights loader notice (%s); heuristic graph scorer active.", e)

    def get_metadata(self) -> Dict[str, Any]:
        return {
            "has_gnn_weights": self.has_gnn_weights,
            "architecture": "ForensicGCN2Layer (PyTorch 2-Layer Directed GCN)" if self.has_gnn_weights else "Topological Heuristic Scorer",
            "weights_path": str(self.weights_path) if self.weights_path else "Heuristic Fallback",
            "param_count": self.param_count,
        }

    def score_graph(self, pyg_data: Dict[str, Any]) -> Dict[str, float]:
        """
        Scores process nodes based on topological position in the execution DAG
        using PyTorch ForensicGCN2Layer if loaded, else topological heuristics.
        """
        num_nodes = pyg_data.get("num_nodes", 0)
        idx_to_node = pyg_data.get("idx_to_node", {})
        if num_nodes == 0:
            return {}

        if self.has_gnn_weights and self.gnn_model is not None and HAS_TORCH:
            try:
                if "x_6" in pyg_data and len(pyg_data["x_6"]) == num_nodes:
                    x_mat = np.array(pyg_data["x_6"], dtype=np.float32)
                else:
                    x_mat = np.zeros((num_nodes, 6), dtype=np.float32)

                mean = np.mean(x_mat, axis=0)
                std = np.std(x_mat, axis=0)
                std[std < 1e-6] = 1.0
                x_norm = (x_mat - mean) / std

                # Directed in-degree normalized adjacency matrix with self-loops (target d aggregates from parent s)
                A_tilde = np.eye(num_nodes, dtype=np.float32)
                edge_index = pyg_data["edge_index"]
                srcs, dsts = edge_index[0], edge_index[1]
                for s, d in zip(srcs, dsts):
                    if s < num_nodes and d < num_nodes:
                        A_tilde[d, s] = 1.0

                row_sums = np.sum(A_tilde, axis=1, keepdims=True)
                row_sums[row_sums == 0] = 1.0
                adj_norm = A_tilde / row_sums

                x_t = torch.from_numpy(x_norm).float()
                adj_t = torch.from_numpy(adj_norm).float()
                with torch.no_grad():
                    logits = self.gnn_model(x_t, adj_t)
                    probs = F.softmax(logits, dim=1).numpy()

                raw_risk = probs[:, 1]
                min_p, max_p = raw_risk.min(), raw_risk.max()
                if max_p - min_p > 1e-8:
                    norm_scores = 0.10 + 0.80 * ((raw_risk - min_p) / (max_p - min_p))
                else:
                    norm_scores = raw_risk

                node_scores: Dict[str, float] = {}
                for i in range(num_nodes):
                    node_key = idx_to_node.get(str(i), idx_to_node.get(i, f"Node_{i}"))
                    node_scores[node_key] = float(norm_scores[i])

                return node_scores
            except Exception as e:
                logger.warning("Stage 4B GNN forward pass exception (%s); engaging heuristic fallback.", e)

        # Graph Topological Heuristic Fallback
        node_scores = {}
        x = np.array(pyg_data["x"])
        edge_index = pyg_data["edge_index"]
        feature_names = pyg_data.get("feature_names", [])

        entropy_idx = feature_names.index("cmdline_entropy") if "cmdline_entropy" in feature_names else 0
        typo_idx = feature_names.index("is_typosquat") if "is_typosquat" in feature_names else 4
        unusual_parent_idx = feature_names.index("is_unusual_parent") if "is_unusual_parent" in feature_names else 7
        rwx_idx = feature_names.index("rwx_pages_count") if "rwx_pages_count" in feature_names else 8

        for idx in range(num_nodes):
            node_key = idx_to_node.get(str(idx), idx_to_node.get(idx, f"Node_{idx}"))
            vec = x[idx]

            score = 0.10
            if vec[entropy_idx] > 4.5:
                score += 0.30
            if vec[typo_idx] > 0.5:
                score += 0.35
            if vec[unusual_parent_idx] > 0.5:
                score += 0.30
            if vec[rwx_idx] > 0.0:
                score += 0.40

            node_scores[node_key] = float(min(1.0, score))

        srcs, dsts = edge_index[0], edge_index[1]
        for src, dst in zip(srcs, dsts):
            src_node = idx_to_node.get(src, idx_to_node.get(str(src), ""))
            dst_node = idx_to_node.get(dst, idx_to_node.get(str(dst), ""))
            if src_node in node_scores and dst_node in node_scores:
                if node_scores[src_node] > 0.6:
                    node_scores[dst_node] = float(min(1.0, node_scores[dst_node] + 0.20))

        return node_scores


# ---------------------------------------------------------------------------
# Stage 4C RAG & LLM Incident Synthesizer
# ---------------------------------------------------------------------------
class Stage4CLLMSummarizer:
    """
    Stage 4C: Forensic RAG / LLM Incident Narrative Synthesizer.
    Interfaces with local Ollama (/api/generate) or vLLM, retrieves MITRE ATT&CK
    techniques from Chroma SQLite RAG Store, and provides a data-driven deterministic
    offline narrative & interactive forensic copilot fallback.
    """
    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model_name: str = "llama3",
        timeout: int = 15,
        rag_db_path: Optional[Union[str, Path]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.timeout = timeout
        self.rag_store = ChromaMitreRAGStore(db_path=rag_db_path)

    def check_connection(self) -> bool:
        """Tests if the local LLM endpoint is active and responding."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=2)
            return resp.status_code == 200
        except Exception:
            return False

    def generate_incident_narrative(
        self,
        case_id: str,
        anomalous_events: List[Dict[str, Any]],
        mitre_tactics: List[str],
    ) -> Dict[str, Any]:
        """
        Synthesizes top-k retrieved anomalous events into an executive incident response narrative.
        """
        query_terms = list(mitre_tactics)
        if not query_terms and anomalous_events:
            query_terms = [e.get("image_name", "") for e in anomalous_events[:3]]
        rag_techniques = self.rag_store.search_techniques(query_terms, top_k=4)

        prompt = self._build_forensic_prompt(case_id, anomalous_events, mitre_tactics, rag_techniques)

        if self.check_connection():
            try:
                payload = {
                    "model": self.model_name,
                    "prompt": prompt,
                    "stream": False,
                }
                resp = requests.post(f"{self.base_url}/api/generate", json=payload, timeout=self.timeout)
                if resp.status_code == 200:
                    result = resp.json()
                    return {
                        "narrative": result.get("response", ""),
                        "generator": f"Local LLM ({self.model_name}) + Chroma RAG",
                        "status": "ONLINE_LLM_GENERATED",
                        "rag_techniques": rag_techniques,
                    }
            except Exception as e:
                logger.warning("Local LLM generation error (%s); engaging offline DFIR synthesizer.", e)

        offline_narrative = self._generate_offline_narrative(case_id, anomalous_events, mitre_tactics, rag_techniques)
        return {
            "narrative": offline_narrative,
            "generator": "DFIR Data-Driven Narrative Engine (Offline + Chroma RAG)",
            "status": "OFFLINE_RULE_SYNTHESIZED",
            "rag_techniques": rag_techniques,
        }

    def answer_forensic_query(
        self,
        query: str,
        analysis_results: Dict[str, Any],
        memory_artifacts: Optional[MemoryArtifactCollection] = None,
        zimmerman_artifacts: Optional[Any] = None,
        autopsy_artifacts: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Answers investigator queries dynamically against live analyzed telemetry,
        volatile memory, Zimmerman/Autopsy records, and Chroma MITRE RAG store.
        Uses local LLM when online, otherwise executes deterministic evidence search.
        """
        events = analysis_results.get("events", [])
        query_lower = query.lower().strip()
        tokens = [t for t in re.findall(r"[a-zA-Z0-9_.-]+", query_lower) if len(t) >= 3 and t not in _STOP_WORDS]

        # Match relevant events by PID, image name, command line, or keywords
        pid_matches = [int(p) for p in re.findall(r"\b\d{2,6}\b", query)]
        matched_events: List[Dict[str, Any]] = []
        for ev in events:
            img = str(ev.get("image_name", "")).lower()
            cmd = str(ev.get("command_line", "")).lower()
            parent = str(ev.get("parent_image", "")).lower()
            if ev.get("pid") in pid_matches:
                matched_events.append(ev)
            elif any(tok in img or tok in cmd or tok in parent for tok in tokens):
                matched_events.append(ev)

        # Query Chroma MITRE RAG for relevant threat intelligence
        rag_hits = self.rag_store.search_techniques([query] + analysis_results.get("mitre_tactics", []), top_k=3)

        # Attempt local LLM answer grounded in real matched evidence
        if self.check_connection():
            try:
                evidence_ctx = "\n".join(
                    f"- PID {e['pid']} ({e['image_name']}), Severity={e['severity']}, Risk={e['risk_score']:.2f}, "
                    f"EventRecordID={e['event_record_id']}, Parent={e.get('parent_image')}, Cmd={e['command_line'][:120]}"
                    for e in (matched_events or events)[:8]
                )
                rag_ctx = "\n".join(f"- [{r['technique_id']}] {r['name']} ({r['tactics']})" for r in rag_hits)
                prompt = (
                    f"You are a Principal DFIR Investigator answering a query for Case {analysis_results.get('case_id')}.\n"
                    f"Question: {query}\n\n"
                    f"Matched Case Telemetry:\n{evidence_ctx}\n\n"
                    f"MITRE ATT&CK Reference:\n{rag_ctx}\n\n"
                    "Answer concisely using only the observed evidence and cite PIDs and EventRecordIDs."
                )
                resp = requests.post(
                    f"{self.base_url}/api/generate",
                    json={"model": self.model_name, "prompt": prompt, "stream": False},
                    timeout=self.timeout,
                )
                if resp.status_code == 200:
                    return {
                        "answer": resp.json().get("response", ""),
                        "source": f"Local LLM ({self.model_name}) + Case Evidence",
                        "matched_count": len(matched_events),
                    }
            except Exception as e:
                logger.warning("Copilot LLM query failed (%s); using deterministic evidence search.", e)

        # Deterministic, 100% live evidence-backed response
        lines: List[str] = [f"**Forensic Evidence Response for:** *\"{query}\"*"]

        if any(k in query_lower for k in ("hollow", "inject", "rwx", "malfind", "memory", "ram", "netscan", "socket", "c2")):
            if memory_artifacts and (memory_artifacts.malfind or memory_artifacts.netscan):
                if memory_artifacts.malfind:
                    lines.append("\n**Volatile Memory Injections (`windows.malfind`):**")
                    for m in memory_artifacts.malfind[:5]:
                        lines.append(
                            f"- Target `{m.process_name}` (PID `{m.pid}`) at VAD `{m.vad_address}` "
                            f"(`{m.protection}`, CommitCharge={m.commit_charge})"
                        )
                if memory_artifacts.netscan:
                    lines.append("\n**Active Network Connections (`windows.netscan`):**")
                    for s in memory_artifacts.netscan[:5]:
                        lines.append(
                            f"- `{s.owner}` (PID `{s.pid}`): `{s.local_addr}:{s.local_port}` -> "
                            f"`{s.foreign_addr}:{s.foreign_port}` ({s.state})"
                        )
            else:
                lines.append("\n- No Volatility 3 `malfind`/`netscan` artifacts were ingested in this run.")

        if any(k in query_lower for k in ("amcache", "prefetch", "zimmerman", "pecmd", "cookie", "hash", "sha1")):
            if zimmerman_artifacts:
                untrusted = [a for a in zimmerman_artifacts.amcache_records if a.is_untrusted_directory]
                rare_pf = [p for p in zimmerman_artifacts.prefetch_records if p.is_rare_execution]
                lines.append(
                    f"\n**Eric Zimmerman Triage:** {len(zimmerman_artifacts.amcache_records)} Amcache entries "
                    f"({len(untrusted)} untrusted paths), {len(zimmerman_artifacts.prefetch_records)} Prefetch entries "
                    f"({len(rare_pf)} rare executions)."
                )
                for a in (untrusted or zimmerman_artifacts.amcache_records)[:5]:
                    lines.append(f"- Amcache: `{a.file_name}` | SHA-1: `{a.sha1}` | Path: `{a.file_path}`")
                for p in rare_pf[:5]:
                    lines.append(f"- Prefetch: `{p.executable_name}` | RunCount: `{p.run_count}` | LastRun: `{p.last_run}`")

        if any(k in query_lower for k in ("autopsy", "carved", "disk", "unallocated")):
            if autopsy_artifacts and autopsy_artifacts.artifacts:
                lines.append(f"\n**Autopsy Case Findings ({len(autopsy_artifacts.artifacts)} artifacts):**")
                for art in autopsy_artifacts.artifacts[:5]:
                    lines.append(f"- `[{art.artifact_type}]` `{art.source_path}` — {art.description}")

        if matched_events:
            lines.append(f"\n**Matched Process Telemetry ({len(matched_events)} matching events, showing top 5 by risk):**")
            for ev in matched_events[:5]:
                lines.append(
                    f"- **`{ev['image_name']}`** (PID `{ev['pid']}`, PPID `{ev['ppid']}`) | "
                    f"**{ev['severity']}** (Risk `{ev['risk_score']:.2f}`, Tabular `{ev['tabular_anomaly_score']:.2f}`, GNN `{ev['graph_anomaly_score']:.2f}`)\n"
                    f"  - Parent: `{ev.get('parent_image') or 'Unknown'}` | User: `{ev.get('user')}`\n"
                    f"  - Command: `{ev['command_line'][:140]}`\n"
                    f"  - Back-Pointer: `EventRecordID: {ev['event_record_id']}` | Offset: `{ev['physical_offset']}`"
                )
        elif events:
            top = events[:3]
            lines.append(
                f"\n**Case Overview ({analysis_results.get('total_events', 0)} events | "
                f"{analysis_results.get('critical_alerts', 0)} Critical, {analysis_results.get('high_alerts', 0)} High):**"
            )
            for ev in top:
                lines.append(
                    f"- Top Alert: **`{ev['image_name']}`** (PID `{ev['pid']}`, {ev['severity']}, Risk `{ev['risk_score']:.2f}`, "
                    f"EventRecordID `{ev['event_record_id']}`)"
                )
        else:
            lines.append("\n- No process creation events are currently loaded in this investigation.")

        if rag_hits:
            lines.append("\n**Correlated MITRE ATT&CK Knowledge Base Matches:**")
            for rt in rag_hits[:3]:
                lines.append(f"- **[{rt['technique_id']}] {rt['name']}** (*{rt['tactics']}*)")

        return {
            "answer": "\n".join(lines),
            "source": "Deterministic Evidence & Chroma RAG Query Engine",
            "matched_count": len(matched_events),
        }

    def _build_forensic_prompt(
        self,
        case_id: str,
        anomalous_events: List[Dict[str, Any]],
        mitre_tactics: List[str],
        rag_techniques: List[Dict[str, str]],
    ) -> str:
        events_summary = []
        for e in anomalous_events[:5]:
            events_summary.append(
                f"- Process: {e.get('image_name')} (PID: {e.get('pid')}, PPID: {e.get('ppid')})\n"
                f"  Command: {e.get('command_line')}\n"
                f"  User: {e.get('user')} | Anomaly Score: {e.get('risk_score', 0):.2f}\n"
                f"  Memory Injection: {e.get('rwx_detected')} | Offset: {e.get('physical_offset')}\n"
                f"  EventRecordID: {e.get('event_record_id')}"
            )

        rag_summary = [
            f"  * [{t['technique_id']}] {t['name']} (Tactics: {t['tactics']})"
            for t in rag_techniques
        ]
        rag_block = "\n".join(rag_summary) if rag_summary else "  * MITRE ATT&CK Enterprise Matrix"

        return (
            f"You are a Principal DFIR Researcher writing an executive incident response brief for Case: {case_id}.\n"
            f"MITRE ATT&CK Tactics Detected: {', '.join(mitre_tactics)}\n"
            f"Ground-Truth MITRE Knowledge Base References:\n{rag_block}\n\n"
            f"Top Forensic Evidence Artifacts:\n"
            + "\n".join(events_summary)
            + "\n\nDraft a concise executive incident narrative containing:\n"
            "1. Attack Chain Summary\n"
            "2. Initial Access & Defense Evasion Evidence\n"
            "3. Memory Injection & Lateral Impact\n"
            "4. Immediate Remediation & Containment Actions"
        )

    def _generate_offline_narrative(
        self,
        case_id: str,
        anomalous_events: List[Dict[str, Any]],
        mitre_tactics: List[str],
        rag_techniques: List[Dict[str, str]],
    ) -> str:
        """Data-driven DFIR incident narrative grounded strictly in observed telemetry & Chroma RAG."""
        high_sev = [e for e in anomalous_events if e.get("risk_score", 0) >= 0.45]
        crit_sev = [e for e in anomalous_events if e.get("risk_score", 0) >= 0.70]
        tactics_str = ", ".join(mitre_tactics) if mitre_tactics else "No high-confidence MITRE tactics mapped"

        macro_event = next(
            (e for e in anomalous_events if any(p in str(e.get("parent_image", "")).lower() for p in ("winword", "excel", "powerpnt"))),
            None,
        )
        lolbin_event = next(
            (e for e in anomalous_events if any(b in str(e.get("image_name", "")).lower() for b in ("powershell", "cmd.exe", "mshta", "wscript", "certutil"))),
            None,
        )
        typo_event = next((e for e in anomalous_events if e.get("is_typosquat", 0) == 1), None)
        log_clear_event = next((e for e in anomalous_events if "wevtutil" in str(e.get("image_name", "")).lower()), None)
        injection_event = next((e for e in anomalous_events if e.get("rwx_detected")), None)

        observed_phases: List[str] = []
        if macro_event:
            observed_phases.append("Office/macro child process spawning")
        if lolbin_event:
            observed_phases.append("Living-off-the-Land (LOLBin) script/interpreter execution")
        if typo_event:
            observed_phases.append("binary masquerading/typosquatting")
        if log_clear_event:
            observed_phases.append("anti-forensic event log manipulation (`wevtutil.exe`)")
        if injection_event:
            observed_phases.append("unbacked volatile memory RWX injection")

        phase_summary = (
            "Key observed behaviors include: " + "; ".join(observed_phases) + "."
            if observed_phases
            else "Automated scoring ranked process executions across tabular and topological lineage anomalies."
        )

        lines = [
            f"# FORENSIC INCIDENT INVESTIGATION REPORT: {case_id}",
            "**Classification:** TLP:AMBER | **Engine:** Aegis-DFIR Multi-Stage AI Pipeline",
            f"**Mapped MITRE ATT&CK Tactics:** {tactics_str}",
            "",
            "## 1. Executive Summary",
            f"Multi-stage analysis evaluated **{len(anomalous_events)}** process creation events, identifying "
            f"**{len(crit_sev)} Critical** and **{len(high_sev) - len(crit_sev)} High-Risk** alerts. {phase_summary}",
            "",
            "## 2. Observed Chronology & Evidentiary Traceability",
        ]

        chronology_added = False
        if macro_event:
            chronology_added = True
            lines.append(
                f"- **Initial Access / Macro Execution (T1059.005):** `{macro_event.get('parent_image')}` (PPID: {macro_event.get('ppid')}) "
                f"spawned `{macro_event.get('image_name')}` (PID: {macro_event.get('pid')}) at `{macro_event.get('timestamp')}`. "
                f"Forensic Pointer: `EventRecordID: {macro_event.get('event_record_id')}`."
            )

        if lolbin_event:
            chronology_added = True
            lines.append(
                f"- **Interpreter Execution & Obfuscation (T1059 / T1027):** Execution of `{lolbin_event.get('image_name')}` "
                f"(PID: {lolbin_event.get('pid')}, Shannon Entropy: {lolbin_event.get('cmdline_entropy', 0.0):.2f}, Risk: {lolbin_event.get('risk_score', 0.0):.2f}). "
                f"Forensic Pointer: `EventRecordID: {lolbin_event.get('event_record_id')}`."
            )

        if typo_event:
            chronology_added = True
            lines.append(
                f"- **Defense Evasion / Masquerading (T1036.005):** Binary `{typo_event.get('image_name')}` (PID: {typo_event.get('pid')}) "
                f"exhibits typosquatting proximity to legitimate `{typo_event.get('closest_legitimate_binary', 'system binary')}`. "
                f"Forensic Pointer: `EventRecordID: {typo_event.get('event_record_id')}`."
            )

        if log_clear_event:
            chronology_added = True
            lines.append(
                f"- **Indicator Removal / Log Tampering (T1070.001):** Execution of `wevtutil.exe` (PID: {log_clear_event.get('pid')}, "
                f"Risk: {log_clear_event.get('risk_score', 0.0):.2f}) at `{log_clear_event.get('timestamp')}`. "
                f"Forensic Pointer: `EventRecordID: {log_clear_event.get('event_record_id')}`."
            )

        if injection_event:
            chronology_added = True
            lines.append(
                f"- **Process Injection (T1055):** Memory analysis (`windows.malfind`) identified unbacked executable code in "
                f"`{injection_event.get('image_name')}` (PID: {injection_event.get('pid')}) at virtual address "
                f"`{injection_event.get('physical_offset')}` with `PAGE_EXECUTE_READWRITE` permissions."
            )

        if not chronology_added:
            for e in anomalous_events[:4]:
                lines.append(
                    f"- **Flagged Process (`{e.get('severity')}`):** `{e.get('image_name')}` (PID: {e.get('pid')}, Risk: {e.get('risk_score', 0.0):.2f}) "
                    f"at `{e.get('timestamp')}`. Forensic Pointer: `EventRecordID: {e.get('event_record_id')}`."
                )

        if rag_techniques:
            lines.extend([
                "",
                "## 3. Ground-Truth MITRE ATT&CK RAG Grounding",
                "The following threat intelligence records were correlated from the embedded SQLite Chroma Knowledge Base:",
            ])
            for rt in rag_techniques:
                lines.append(f"- **[{rt['technique_id']}] {rt['name']}** (Tactics: *{rt['tactics']}*)")
                doc_lines = rt["document"].split("\n")
                forensic_desc = next((l for l in doc_lines if l.startswith("Forensic Description:")), "")
                if forensic_desc:
                    lines.append(f"  > {forensic_desc[:250]}...")

        lines.extend([
            "",
            "## 4. Top Indicators of Compromise (IOCs)",
            "| Executable / PID | Severity | Composite Risk | Evidentiary Back-Pointer |",
            "| :--- | :--- | :--- | :--- |",
        ])

        ioc_source = high_sev[:8] if high_sev else anomalous_events[:5]
        for e in ioc_source:
            lines.append(
                f"| `{e.get('image_name')}` (PID: {e.get('pid')}) | **{e.get('severity')}** | "
                f"`{e.get('risk_score', 0.0):.2f}` | EventRecordID: `{e.get('event_record_id')}` |"
            )

        remediations = [
            "1. **Host Isolation:** Isolate affected endpoints and contain high-risk process trees listed in Section 4.",
            "2. **Forensic Preservation:** Retain sealed SHA-256/BLAKE3 custody manifests and read-only disk/RAM acquisitions per ISO/IEC 27037.",
        ]
        if injection_event:
            remediations.append("3. **Volatile Memory Carving:** Extract and disassemble injected VAD shellcode at the flagged RWX offsets before reboot.")
        if log_clear_event:
            remediations.append("3. **Event Log Audit:** Correlate `wevtutil.exe` invocations with SIEM forwarding logs and Event ID 1102/104 to assess audit log gaps.")
        if typo_event or lolbin_event:
            remediations.append("4. **Persistence Sweeping:** Audit Scheduled Tasks, Run keys, WMI subscriptions, and Amcache/Prefetch entries for staged binaries.")

        lines.extend(["", "## 5. Remediation & Forensic Containment Directives", *remediations])
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Master Inference Orchestrator
# ---------------------------------------------------------------------------
class ForensicInferenceOrchestrator:
    """
    Master multi-stage orchestrator unifying:
    - Stage 4A Tabular Anomaly Model (Calibrated XGBoost / IsolationForest / Baseline)
    - Stage 4B Graph Topology GNN Scorer (ForensicGCN2Layer / Topological Heuristic)
    - Stage 4C LLM Incident Narrator (Chroma SQLite RAG Store + Ollama/vLLM)
    """
    def __init__(
        self,
        tabular_weights_path: Optional[Union[str, Path]] = None,
        graph_weights_path: Optional[Union[str, Path]] = None,
        llm_base_url: str = "http://localhost:11434",
        llm_model_name: str = "llama3",
        rag_db_path: Optional[Union[str, Path]] = None,
    ):
        self.stage_4a = Stage4ATabularModel(weights_path=tabular_weights_path)
        self.stage_4b = Stage4BGraphModel(weights_path=graph_weights_path)
        self.stage_4c = Stage4CLLMSummarizer(
            base_url=llm_base_url,
            model_name=llm_model_name,
            rag_db_path=rag_db_path,
        )

    def get_model_metadata(self) -> Dict[str, Any]:
        return {
            "stage_4a": self.stage_4a.get_metadata(),
            "stage_4b": self.stage_4b.get_metadata(),
            "stage_4c": {
                "rag_available": self.stage_4c.rag_store.is_available(),
                "rag_techniques_indexed": self.stage_4c.rag_store.get_technique_count(),
                "rag_db_path": str(self.stage_4c.rag_store.db_path) if self.stage_4c.rag_store.db_path else "Not Configured",
                "llm_base_url": self.stage_4c.base_url,
                "llm_model_name": self.stage_4c.model_name,
            },
        }

    def analyze(
        self,
        events: List[ProcessCreationEvent],
        memory_artifacts: Optional[MemoryArtifactCollection] = None,
        case_id: str = "CASE-2026-PFA-001",
        zimmerman_artifacts: Optional[Any] = None,
        autopsy_artifacts: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Executes end-to-end multi-stage forensic analysis over ingested telemetry.
        """
        t_start = time.perf_counter()

        # 1. Feature Extraction
        df_features, backpointers = extract_tabular_features(
            events,
            memory_artifacts,
            zimmerman_artifacts=zimmerman_artifacts,
            autopsy_artifacts=autopsy_artifacts,
        )

        if len(df_features) == 0:
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            return {
                "case_id": case_id,
                "total_events": 0,
                "critical_alerts": 0,
                "high_alerts": 0,
                "medium_alerts": 0,
                "benign_events": 0,
                "mitre_tactics": [],
                "incident_narrative": (
                    f"No process creation events (Sysmon Event ID 1 / Security Event ID 4688) were "
                    f"detected in the provided telemetry for case **{case_id}**."
                ),
                "narrative_generator": "No Telemetry",
                "rag_techniques": [],
                "events": [],
                "df_features": df_features,
                "y_scores_aligned": [],
                "graph": None,
                "process_graph": None,
                "pyg_data": None,
                "tabular_feature_names": [],
                "model_type_4a": self.stage_4a.model_type,
                "has_gnn_weights_4b": self.stage_4b.has_gnn_weights,
                "rag_available_4c": self.stage_4c.rag_store.is_available(),
                "model_metadata": self.get_model_metadata(),
                "analysis_latency_ms": float(round(elapsed_ms, 2)),
            }

        # 2. Stage 4A: Tabular Anomaly Scoring
        if not self.stage_4a.is_custom:
            self.stage_4a.fit_baseline(df_features)
        tabular_scores = self.stage_4a.predict_anomaly_scores(df_features)

        # 3. Stage 4B: Graph Construction & Scoring
        dag_builder = ProcessDAGBuilder()
        graph = dag_builder.build_graph(events, memory_artifacts)
        pyg_data = dag_builder.export_pyg_data()
        graph_scores = self.stage_4b.score_graph(pyg_data)

        # 4. Synthesize Multi-Stage Risk Scores (preserving feature row alignment for XAI)
        analyzed_events: List[Dict[str, Any]] = []
        y_scores_aligned: List[float] = []

        for idx, bp in enumerate(backpointers):
            tab_score = float(tabular_scores[idx])
            node_key = f"PID:{bp['pid']}_{bp['image_name']}"
            g_score = float(graph_scores.get(node_key, tab_score))

            composite_score = float(round(0.55 * tab_score + 0.45 * g_score, 4))
            y_scores_aligned.append(composite_score)

            if composite_score >= 0.70:
                severity = "CRITICAL"
            elif composite_score >= 0.45:
                severity = "HIGH"
            elif composite_score >= 0.30:
                severity = "MEDIUM"
            else:
                severity = "BENIGN"

            event_dict = {
                **bp,
                "feature_row_idx": idx,
                "tabular_anomaly_score": tab_score,
                "graph_anomaly_score": g_score,
                "risk_score": composite_score,
                "severity": severity,
                "cmdline_entropy": float(df_features.iloc[idx].get("cmdline_entropy", 0.0)),
                "is_typosquat": float(df_features.iloc[idx].get("is_typosquat", 0.0)),
            }
            analyzed_events.append(event_dict)

        analyzed_events.sort(key=lambda x: x["risk_score"], reverse=True)

        # Identify detected MITRE ATT&CK Tactics
        mitre_tactics = self._map_mitre_tactics(analyzed_events)

        # 5. Stage 4C: Generate Forensic Narrative
        narrative_result = self.stage_4c.generate_incident_narrative(
            case_id=case_id,
            anomalous_events=analyzed_events,
            mitre_tactics=mitre_tactics,
        )

        elapsed_ms = (time.perf_counter() - t_start) * 1000.0

        return {
            "case_id": case_id,
            "total_events": len(analyzed_events),
            "critical_alerts": sum(1 for e in analyzed_events if e["severity"] == "CRITICAL"),
            "high_alerts": sum(1 for e in analyzed_events if e["severity"] == "HIGH"),
            "medium_alerts": sum(1 for e in analyzed_events if e["severity"] == "MEDIUM"),
            "benign_events": sum(1 for e in analyzed_events if e["severity"] == "BENIGN"),
            "events": analyzed_events,
            "df_features": df_features,
            "y_scores_aligned": y_scores_aligned,
            "pyg_data": pyg_data,
            "mitre_tactics": mitre_tactics,
            "incident_narrative": narrative_result["narrative"],
            "narrative_generator": narrative_result["generator"],
            "rag_techniques": narrative_result.get("rag_techniques", []),
            "graph": graph,
            "model_type_4a": self.stage_4a.model_type,
            "has_gnn_weights_4b": self.stage_4b.has_gnn_weights,
            "rag_available_4c": self.stage_4c.rag_store.is_available(),
            "model_metadata": self.get_model_metadata(),
            "analysis_latency_ms": float(round(elapsed_ms, 2)),
        }

    def _map_mitre_tactics(self, events: List[Dict[str, Any]]) -> List[str]:
        tactics = set()
        for e in events:
            if e["risk_score"] < 0.35:
                continue
            img = str(e.get("image_name", "")).lower()
            cmd = str(e.get("command_line", "")).lower()
            if "powershell" in img or "cmd.exe" in img or "wscript" in img or "cscript" in img:
                tactics.add("T1059: Command and Scripting Interpreter")
            if any(b in img for b in ("mshta", "rundll32", "regsvr32", "certutil")):
                tactics.add("T1218: System Binary Proxy Execution")
            if "wevtutil" in img or "clear-eventlog" in cmd:
                tactics.add("T1070.001: Indicator Removal (Event Log Clearing)")
            if any(k in img or k in cmd for k in ("cookie_exporter", "mimikatz", "lsass", "procdump")):
                tactics.add("T1555: Credentials from Password Stores")
            if any(b in img for b in ("whoami", "nltest", "net.exe", "net1.exe")):
                tactics.add("T1082: System & Account Discovery")
            if e.get("is_typosquat", 0) == 1:
                tactics.add("T1036.005: Masquerading (Typosquatting)")
            if e.get("rwx_detected"):
                tactics.add("T1055: Process Injection (Memory RWX)")
            if e.get("cmdline_entropy", 0) > 4.5:
                tactics.add("T1027: Obfuscated/Encoded Information")
            if e.get("network_active"):
                tactics.add("T1071: Application Layer Protocol (C2)")
        return sorted(list(tactics))
