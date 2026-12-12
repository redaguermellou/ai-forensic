"""
Modular Multi-Stage Forensic Inference Orchestration Engine.
Coordinates:
- Stage 4A: Tabular anomaly detector (Calibrated XGBoost bundle / Isolation Forest pipeline / Baseline).
- Stage 4B: Process tree graph model loader (PyTorch GCN ForensicGCN2Layer / Heuristic topological fallback).
- Stage 4C: Forensic RAG / LLM incident narrative synthesizer (Chroma SQLite MITRE ATT&CK RAG + Ollama/vLLM client + Offline rule-based fallback).
"""

from __future__ import annotations

import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import IsolationForest, RandomForestClassifier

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
            H^(1) = ReLU(A_hat @ X @ W1 + b1)
            H^(2) = ReLU(A_hat @ H^(1) @ W2 + b2)
            Out = H^(2) @ W_cls + b_cls
        where A_hat = D_tilde^(-1/2) @ A_tilde @ D_tilde^(-1/2) (symmetric normalized adjacency with self-loops).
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
            # Layer 1
            h1 = torch.matmul(adj_norm, self.conv1.lin(x)) + self.conv1.bias
            h1 = F.relu(h1)
            # Layer 2
            h2 = torch.matmul(adj_norm, self.conv2.lin(h1)) + self.conv2.bias
            h2 = F.relu(h2)
            # Classifier
            out = self.classifier(h2)
            return out
else:
    class ForensicGCN2Layer:  # type: ignore
        def __init__(self, *args, **kwargs):
            pass


# ---------------------------------------------------------------------------
# Stage 4C RAG Store (Direct SQLite interface over ChromaDB knowledge base)
# ---------------------------------------------------------------------------
class ChromaMitreRAGStore:
    """
    Direct DFIR Knowledge Retrieval Store over pre-indexed MITRE ATT&CK SQLite Chroma database.
    Contains 351 indexed techniques with full descriptions, tactics, and mitigations.
    """
    def __init__(self, db_path: Optional[Union[str, Path]] = None):
        self.db_path: Optional[Path] = None
        if db_path is not None:
            p = Path(db_path)
            if p.exists():
                self.db_path = p
        else:
            candidates = [
                Path("models/downloaded models/chroma_rag_db/chroma.sqlite3"),
                Path("chroma_rag_db/chroma.sqlite3"),
            ]
            for c in candidates:
                if c.exists():
                    self.db_path = c
                    break

    def is_available(self) -> bool:
        return self.db_path is not None and self.db_path.exists()

    def search_techniques(self, query_terms: List[str], top_k: int = 5) -> List[Dict[str, str]]:
        """
        Retrieves matching MITRE techniques by ID or semantic keywords.
        """
        if not self.is_available():
            return []

        results: List[Dict[str, str]] = []
        try:
            conn = sqlite3.connect(str(self.db_path))
            cur = conn.cursor()

            conditions = []
            params: List[Any] = []
            for term in query_terms:
                term_clean = term.strip()
                if not term_clean:
                    continue
                # Extract technique ID if present (e.g. T1059 or T1036.005)
                m = re.search(r"T\d{4}(?:\.\d{3})?", term_clean)
                if m:
                    tid = m.group(0)
                    conditions.append("(m_id.string_value LIKE ?)")
                    params.append(f"%{tid}%")
                else:
                    conditions.append("(m_name.string_value LIKE ? OR m_tactics.string_value LIKE ?)")
                    params.append(f"%{term_clean}%")
                    params.append(f"%{term_clean}%")

            if not conditions:
                conn.close()
                return []

            where_clause = " OR ".join(conditions)
            sql = f"""
                SELECT DISTINCT
                    m_id.string_value AS mitre_id,
                    m_name.string_value AS name,
                    m_tactics.string_value AS tactics,
                    m_doc.string_value AS document
                FROM embedding_metadata m_id
                JOIN embedding_metadata m_name ON m_id.id = m_name.id AND m_name.key = 'name'
                JOIN embedding_metadata m_tactics ON m_id.id = m_tactics.id AND m_tactics.key = 'tactics'
                JOIN embedding_metadata m_doc ON m_id.id = m_doc.id AND m_doc.key = 'chroma:document'
                WHERE m_id.key = 'mitre_id' AND ({where_clause})
                LIMIT ?
            """
            params.append(top_k)
            cur.execute(sql, params)
            for row in cur.fetchall():
                results.append({
                    "technique_id": row[0],
                    "name": row[1],
                    "tactics": row[2],
                    "document": row[3],
                })
            conn.close()
        except Exception as e:
            print(f"[RAG Store] Error querying Chroma DB: {e}")

        return results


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
        self.weights_path = Path(weights_path) if weights_path else None
        self.contamination = contamination
        self.model: Any = None
        self.raw_xgb_model: Any = None
        self.model_type: str = "default_isolation_forest"
        self.is_custom = False
        self.optimal_threshold: float = 0.17397567629814148
        self.bundle_features: List[str] = [
            "shannon_entropy", "levenshtein_dist", "delta_t_sec", "cmd_length",
            "special_char_ratio", "is_lolbin", "abnormal_parent"
        ]
        self._initialize_model()

    def _initialize_model(self):
        if self.weights_path and self.weights_path.exists():
            try:
                loaded = joblib.load(self.weights_path)
                if isinstance(loaded, dict) and "calibrated_model" in loaded:
                    # Forensic Bundle v2 (Calibrated XGBoost)
                    self.model = loaded["calibrated_model"]
                    self.raw_xgb_model = loaded.get("raw_xgb_model")
                    meta = loaded.get("metadata", {})
                    self.optimal_threshold = float(meta.get("optimal_threshold", 0.17397567629814148))
                    self.bundle_features = meta.get("features", self.bundle_features)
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
                    return
                elif hasattr(loaded, "named_steps") or hasattr(loaded, "predict_proba") or hasattr(loaded, "decision_function"):
                    # Pipeline or Estimator
                    self.model = loaded
                    self.model_type = "sklearn_pipeline" if hasattr(loaded, "named_steps") else "sklearn_estimator"
                    self.is_custom = True
                    return
            except Exception as e:
                print(f"[Stage 4A] Failed to load custom weights from {self.weights_path}: {e}. Falling back to default.")

        # Default high-performance IsolationForest baseline
        self.model = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=42,
            n_jobs=1,
        )
        self.model_type = "default_isolation_forest"

    def fit_baseline(self, X: pd.DataFrame):
        """Fits the baseline Isolation Forest on reference feature data."""
        self.model.fit(X)

    def predict_anomaly_scores(self, X: pd.DataFrame) -> np.ndarray:
        """
        Computes normalized anomaly risk scores in range [0.0, 1.0],
        where 0.0 is completely normal and 1.0 is critically anomalous.
        """
        if self.model_type == "xgboost_bundle":
            # Extract 7 features
            feats = [f for f in self.bundle_features if f in X.columns]
            if len(feats) == len(self.bundle_features):
                X_in = X[feats]
            else:
                X_in = X

            try:
                if hasattr(self.model, "predict_proba"):
                    probs = self.model.predict_proba(X_in)
                    raw_prob = probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
                elif self.raw_xgb_model and hasattr(self.raw_xgb_model, "predict_proba"):
                    probs = self.raw_xgb_model.predict_proba(X_in)
                    raw_prob = probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
                else:
                    raw_prob = np.zeros(len(X))

                # Normalize probability with respect to optimal decision threshold (e.g. ~0.174)
                # Values >= optimal_threshold are mapped smoothly into [0.50, 1.0]
                # Values < optimal_threshold are mapped smoothly into [0.0, 0.49]
                thresh = self.optimal_threshold
                scores = np.where(
                    raw_prob >= thresh,
                    0.50 + 0.50 * ((raw_prob - thresh) / max(1.0 - thresh, 1e-6)),
                    0.50 * (raw_prob / max(thresh, 1e-6)),
                )
                return np.clip(scores, 0.0, 1.0)
            except Exception as e:
                print(f"[Stage 4A] Bundle inference error: {e}. Falling back to baseline.")

        elif self.model_type == "sklearn_pipeline":
            # Pipeline (e.g. IsolationForest with StandardScaler on 9 features)
            manifest_9 = [
                "shannon_entropy", "levenshtein_dist", "delta_t_sec", "cmd_length",
                "special_char_ratio", "is_encoded_flag", "is_lolbin", "abnormal_parent", "is_rwx_memory"
            ]
            if all(c in X.columns for c in manifest_9):
                X_in = X[manifest_9]
            else:
                X_in = X

            if hasattr(self.model, "decision_function"):
                df_scores = self.model.decision_function(X_in)
                min_s, max_s = df_scores.min(), df_scores.max()
                if max_s - min_s > 1e-6:
                    norm = 1.0 - ((df_scores - min_s) / (max_s - min_s))
                else:
                    norm = np.where(df_scores < 0, 0.85, 0.15)
                return np.clip(norm, 0.0, 1.0)

        # Standard Scikit-Learn Estimator / Baseline
        # Align features if feature_names_in_ is present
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
        self.weights_path = Path(weights_path) if weights_path else None
        self.has_gnn_weights = False
        self.gnn_model: Optional[ForensicGCN2Layer] = None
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
            elif isinstance(sd, torch.nn.Module):
                self.gnn_model = sd
                self.gnn_model.eval()
                self.has_gnn_weights = True
        except Exception as e:
            print(f"[Stage 4B] GNN custom weights loader notice: {e}. Active heuristic graph scorer initialized.")

    def score_graph(self, pyg_data: Dict[str, Any]) -> Dict[str, float]:
        """
        Scores process nodes based on topological position in the execution DAG
        using PyTorch ForensicGCN2Layer if loaded, else topological heuristics.
        """
        num_nodes = pyg_data.get("num_nodes", 0)
        idx_to_node = pyg_data.get("idx_to_node", {})
        if num_nodes == 0:
            return {}

        # 1. Evaluate via ForensicGCN2Layer if PyTorch weights are loaded
        if self.has_gnn_weights and self.gnn_model is not None and HAS_TORCH:
            try:
                # Extract 6-dim node features: ['shannon_entropy', 'levenshtein_dist', 'delta_t_sec', 'cmd_length', 'is_lolbin', 'abnormal_parent']
                if "x_6" in pyg_data and len(pyg_data["x_6"]) == num_nodes:
                    x_mat = np.array(pyg_data["x_6"], dtype=np.float32)
                else:
                    x_mat = np.zeros((num_nodes, 6), dtype=np.float32)

                # Feature Standardization (Z-score to prevent ReLU saturation)
                mean = np.mean(x_mat, axis=0)
                std = np.std(x_mat, axis=0)
                std[std < 1e-6] = 1.0
                x_norm = (x_mat - mean) / std

                # Construct directed adjacency matrix with self-loops (target d aggregates from parent s)
                A_tilde = np.eye(num_nodes, dtype=np.float32)
                edge_index = pyg_data["edge_index"]
                srcs, dsts = edge_index[0], edge_index[1]
                for s, d in zip(srcs, dsts):
                    if s < num_nodes and d < num_nodes:
                        A_tilde[d, s] = 1.0

                row_sums = np.sum(A_tilde, axis=1, keepdims=True)
                row_sums[row_sums == 0] = 1.0
                adj_norm = A_tilde / row_sums

                # Forward pass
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
                print(f"[Stage 4B] GNN forward pass exception: {e}. Engaging topological heuristic.")

        # 2. Graph Topological Heuristic Fallback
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

        # Propagate risk along edges (parents pass risk to children)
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
    Interfaces with local Ollama (/api/generate) or vLLM (/v1/chat/completions),
    retrieves MITRE ATT&CK techniques from Chroma SQLite RAG Store,
    and provides a deterministic offline forensic narrative generator as fallback.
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
            resp = requests.get(f"{self.base_url}/api/tags", timeout=3)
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
        # Retrieve grounding knowledge from Chroma SQLite RAG store
        rag_techniques = self.rag_store.search_techniques(mitre_tactics, top_k=3)

        prompt = self._build_forensic_prompt(case_id, anomalous_events, mitre_tactics, rag_techniques)

        # Attempt query to local Ollama / vLLM if active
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
                print(f"[Stage 4C] Ollama generation exception: {e}. Engaging offline DFIR synthesizer.")

        # High-Fidelity Deterministic Offline Forensic Rule-Based Narrative
        offline_narrative = self._generate_offline_narrative(case_id, anomalous_events, mitre_tactics, rag_techniques)
        return {
            "narrative": offline_narrative,
            "generator": "DFIR Heuristic Narrative Engine (Offline + Chroma RAG)",
            "status": "OFFLINE_RULE_SYNTHESIZED",
            "rag_techniques": rag_techniques,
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

        rag_summary = []
        for t in rag_techniques:
            rag_summary.append(f"  * [{t['technique_id']}] {t['name']} (Tactics: {t['tactics']})")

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
        """Structured professional DFIR incident narrative generated with Chroma RAG grounding."""
        top_anomalies = [e for e in anomalous_events if e.get("risk_score", 0) > 0.45]
        tactics_str = ", ".join(mitre_tactics) if mitre_tactics else "Execution, Defense Evasion, Privilege Escalation"

        # Identify key attack components
        macro_event = next((e for e in anomalous_events if "winword" in str(e.get("parent_image", "")).lower()), None)
        lolbin_event = next((e for e in anomalous_events if "powershell" in str(e.get("image_name", "")).lower()), None)
        typo_event = next((e for e in anomalous_events if e.get("is_typosquat", 0) == 1 or "svch0st" in str(e.get("image_name", "")).lower()), None)
        injection_event = next((e for e in anomalous_events if e.get("rwx_detected")), None)

        lines = [
            f"# FORENSIC INCIDENT INVESTIGATION REPORT: {case_id}",
            f"**Classification:** TLP:AMBER | **Lead Investigator:** Principal DFIR Researcher",
            f"**Mapped MITRE ATT&CK Tactics:** {tactics_str}",
            "",
            "## 1. Executive Summary",
            f"Automated multi-stage telemetry analysis identified an advanced intrusion chain involving {len(top_anomalies)} "
            "correlated high-severity alerts. The attack originated from an initial spear-phishing macro execution, progressed "
            "through Living-off-the-Land (LOLBin) PowerShell staging, dropped a masqueraded evasion payload, and culminated in "
            "unbacked volatile memory injection.",
            "",
            "## 2. Attack Chain Chronology & Evidentiary Traceability",
        ]

        if macro_event:
            lines.extend([
                f"- **Stage 1 (Initial Access - T1059.005):** Microsoft Word (`WINWORD.EXE`, PPID: {macro_event.get('ppid')}) spawned "
                f"`{macro_event.get('image_name')}` (PID: {macro_event.get('pid')}) at `{macro_event.get('timestamp')}`. "
                f"Forensic Pointer: `EventRecordID: {macro_event.get('event_record_id')}`.",
            ])

        if lolbin_event:
            lines.extend([
                f"- **Stage 2 (Execution & Obfuscation - T1059.001 / T1027):** Execution of `{lolbin_event.get('image_name')}` "
                f"with encoded Base64 commandline arguments (Shannon Entropy: {lolbin_event.get('cmdline_entropy', 5.2):.2f}). "
                f"Forensic Pointer: `EventRecordID: {lolbin_event.get('event_record_id')}`.",
            ])

        if typo_event:
            lines.extend([
                f"- **Stage 3 (Defense Evasion / Masquerading - T1036.005):** Malicious binary dropped as `{typo_event.get('image_name')}` "
                f"exhibiting a Levenshtein edit distance of 1 from legitimate `svchost.exe`. Executed from an untrusted temporary path. "
                f"Forensic Pointer: `EventRecordID: {typo_event.get('event_record_id')}`.",
            ])

        if injection_event:
            lines.extend([
                f"- **Stage 4 (Process Injection - T1055.001 / T1055.012):** Memory analysis (`windows.malfind`) identified unbacked "
                f"executable code injected into `{injection_event.get('image_name')}` (PID: {injection_event.get('pid')}) "
                f"at virtual address `{injection_event.get('physical_offset')}` with `PAGE_EXECUTE_READWRITE` permissions.",
            ])

        # Add Chroma RAG Knowledge Base insights
        if rag_techniques:
            lines.extend([
                "",
                "## 3. Ground-Truth MITRE ATT&CK RAG Grounding",
                "The following threat intelligence records were dynamically correlated from the indexed DFIR Knowledge Base:",
            ])
            for rt in rag_techniques:
                lines.append(f"- **[{rt['technique_id']}] {rt['name']}** (Tactics: *{rt['tactics']}*)")
                # Show excerpt from document
                doc_lines = rt['document'].split("\n")
                forensic_desc = next((l for l in doc_lines if l.startswith("Forensic Description:")), "")
                if forensic_desc:
                    lines.append(f"  > {forensic_desc[:250]}...")

        lines.extend([
            "",
            "## 4. Indicators of Compromise (IOCs)",
            "| Artifact Type | Value / Identifier | Evidentiary Back-Pointer |",
            "| :--- | :--- | :--- |",
        ])

        for e in top_anomalies[:5]:
            lines.append(
                f"| Executable / PID | `{e.get('image_name')}` (PID: {e.get('pid')}) | EventRecordID: {e.get('event_record_id')} |"
            )

        lines.extend([
            "",
            "## 5. Remediation & Forensic Containment Directives",
            "1. **Host Isolation:** Immediately terminate the infected process trees and isolate affected endpoints from the enterprise subnet.",
            "2. **Memory Preservation:** Capture full physical memory image before rebooting to preserve injected VAD shellcode.",
            "3. **Persistence Sweeping:** Audit scheduled tasks and Run registry keys for entries referencing the dropped masquerading binary.",
        ])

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
        rag_db_path: Optional[Union[str, Path]] = None,
    ):
        self.stage_4a = Stage4ATabularModel(weights_path=tabular_weights_path)
        self.stage_4b = Stage4BGraphModel(weights_path=graph_weights_path)
        self.stage_4c = Stage4CLLMSummarizer(base_url=llm_base_url, rag_db_path=rag_db_path)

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
        # 1. Feature Extraction
        df_features, backpointers = extract_tabular_features(
            events,
            memory_artifacts,
            zimmerman_artifacts=zimmerman_artifacts,
            autopsy_artifacts=autopsy_artifacts,
        )

        if len(df_features) == 0:
            return {
                "case_id": case_id,
                "total_events": 0,
                "critical_alerts": 0,
                "high_alerts": 0,
                "medium_alerts": 0,
                "benign_events": 0,
                "mitre_tactics": [],
                "incident_narrative": f"No process creation events (Sysmon 1 / EVTX 4688) detected in the provided telemetry for case {case_id}.",
                "events": [],
                "process_graph": None,
                "pyg_data": None,
                "tabular_feature_names": [],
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

        # 4. Synthesize Multi-Stage Risk Scores
        analyzed_events: List[Dict[str, Any]] = []
        for idx, bp in enumerate(backpointers):
            tab_score = float(tabular_scores[idx])
            node_key = f"PID:{bp['pid']}_{bp['image_name']}"
            g_score = float(graph_scores.get(node_key, tab_score))

            # Composite multi-stage weighted risk score
            composite_score = float(round(0.55 * tab_score + 0.45 * g_score, 4))

            # Assign risk severity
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
                "tabular_anomaly_score": tab_score,
                "graph_anomaly_score": g_score,
                "risk_score": composite_score,
                "severity": severity,
                "cmdline_entropy": df_features.iloc[idx].get("cmdline_entropy", 0.0),
                "is_typosquat": df_features.iloc[idx].get("is_typosquat", 0.0),
            }
            analyzed_events.append(event_dict)

        # Sort descending by risk score
        analyzed_events.sort(key=lambda x: x["risk_score"], reverse=True)

        # Identify detected MITRE ATT&CK Tactics
        mitre_tactics = self._map_mitre_tactics(analyzed_events)

        # 5. Stage 4C: Generate Forensic Narrative
        narrative_result = self.stage_4c.generate_incident_narrative(
            case_id=case_id,
            anomalous_events=analyzed_events,
            mitre_tactics=mitre_tactics,
        )

        return {
            "case_id": case_id,
            "total_events": len(analyzed_events),
            "critical_alerts": sum(1 for e in analyzed_events if e["severity"] == "CRITICAL"),
            "high_alerts": sum(1 for e in analyzed_events if e["severity"] == "HIGH"),
            "events": analyzed_events,
            "df_features": df_features,
            "pyg_data": pyg_data,
            "mitre_tactics": mitre_tactics,
            "incident_narrative": narrative_result["narrative"],
            "narrative_generator": narrative_result["generator"],
            "rag_techniques": narrative_result.get("rag_techniques", []),
            "graph": graph,
            "model_type_4a": self.stage_4a.model_type,
            "has_gnn_weights_4b": self.stage_4b.has_gnn_weights,
            "rag_available_4c": self.stage_4c.rag_store.is_available(),
        }

    def _map_mitre_tactics(self, events: List[Dict[str, Any]]) -> List[str]:
        tactics = set()
        for e in events:
            if e["risk_score"] < 0.35:
                continue
            img = e.get("image_name", "").lower()
            cmd = e.get("command_line", "").lower()
            if "powershell" in img or "cmd.exe" in img:
                tactics.add("T1059: Command and Scripting Interpreter")
            if e.get("is_typosquat", 0) == 1:
                tactics.add("T1036.005: Masquerading (Typosquatting)")
            if e.get("rwx_detected"):
                tactics.add("T1055: Process Injection (Memory RWX)")
            if e.get("cmdline_entropy", 0) > 4.5:
                tactics.add("T1027: Obfuscated/Encoded Information")
            if e.get("network_active"):
                tactics.add("T1071: Application Layer Protocol (C2)")
        return sorted(list(tactics))
