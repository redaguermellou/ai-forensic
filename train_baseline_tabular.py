"""
Baseline Tabular Model Training & Benchmark Pipeline.
Trains a production Random Forest / Isolation Forest classifier on reference forensic features,
evaluates performance metrics, and exports the model to 'models/custom_weights.joblib'
for drop-in loading into Stage 4A of the Aegis-DFIR platform.
"""

from __future__ import annotations

import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score

from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data
from parsers.zimmerman_parser import parse_zimmerman_data
from parsers.autopsy_parser import parse_autopsy_data
from features.tabular import extract_tabular_features


def generate_synthetic_benign_features(n_samples: int = 150) -> pd.DataFrame:
    """Generates synthetic baseline benign process telemetry for training."""
    np.random.seed(42)
    benign_data = {
        "cmdline_entropy": np.random.normal(3.2, 0.4, n_samples).clip(1.5, 4.2),
        "image_entropy": np.random.normal(3.0, 0.3, n_samples).clip(1.5, 3.8),
        "cmdline_length": np.random.exponential(35, n_samples).clip(15, 120),
        "arg_to_path_ratio": np.random.uniform(1.0, 2.5, n_samples),
        "suspicious_keyword_count": np.zeros(n_samples),
        "typosquat_min_dist": np.random.choice([0, 5, 8], n_samples, p=[0.7, 0.2, 0.1]),
        "typosquat_similarity": np.random.uniform(0.1, 0.4, n_samples),
        "is_typosquat": np.zeros(n_samples),
        "is_path_anomalous": np.random.choice([0.0, 1.0], n_samples, p=[0.95, 0.05]),
        "temporal_delta_sec": np.random.exponential(120, n_samples),
        "is_unusual_parent": np.zeros(n_samples),
        "is_system_user": np.random.choice([0.0, 1.0], n_samples, p=[0.4, 0.6]),
        "rwx_pages_count": np.zeros(n_samples),
        "has_memory_injection": np.zeros(n_samples),
        "network_socket_count": np.random.poisson(0.5, n_samples),
        "prefetch_is_rare": np.zeros(n_samples),
        "amcache_untrusted": np.zeros(n_samples),
        "autopsy_flagged": np.zeros(n_samples),
    }
    return pd.DataFrame(benign_data)


def train_and_export():
    print("[1/4] Ingesting forensic sample telemetry...")
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )
    z_artifacts = parse_zimmerman_data(
        "sample_data/zimmerman_pecmd.csv",
        "sample_data/zimmerman_amcache.csv",
    )
    a_artifacts = parse_autopsy_data("sample_data/autopsy_case_export.json")

    df_malicious, _ = extract_tabular_features(
        events,
        mem_artifacts,
        zimmerman_artifacts=z_artifacts,
        autopsy_artifacts=a_artifacts,
    )
    # High risk events in sample are indices corresponding to cmd, powershell, svch0st
    y_malicious = np.array([
        0,  # services.exe
        0,  # svchost.exe
        0,  # explorer.exe
        0,  # winword.exe
        1,  # cmd.exe
        1,  # powershell.exe
        1,  # svch0st.exe
        1,  # whoami.exe
        1,  # net.exe
    ])

    print("[2/4] Generating benign reference baseline dataset...")
    df_benign = generate_synthetic_benign_features(n_samples=200)
    y_benign = np.zeros(len(df_benign), dtype=int)

    # Combine datasets
    X_train = pd.concat([df_benign, df_malicious], ignore_index=True)
    y_train = np.concatenate([y_benign, y_malicious])

    print(f"[3/4] Training Random Forest Forensic Classifier on {len(X_train)} samples...")
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=6,
        random_state=42,
        class_weight="balanced",
        n_jobs=1,
    )
    clf.fit(X_train, y_train)

    train_preds = clf.predict(X_train)
    train_proba = clf.predict_proba(X_train)[:, 1]
    auc = roc_auc_score(y_train, train_proba)
    print(f"      Training ROC-AUC: {auc:.4f}")
    print(classification_report(y_train, train_preds, target_names=["Benign", "Malicious"]))

    # Output feature importances
    print("Top Predictive Forensic Features:")
    importances = pd.Series(clf.feature_importances_, index=X_train.columns).sort_values(ascending=False)
    for feat, imp in importances.head(6).items():
        print(f"  - {feat:25s}: {imp:.4f}")

    # Export weights
    out_dir = Path("models")
    out_dir.mkdir(exist_ok=True)
    out_file = out_dir / "custom_weights.joblib"
    joblib.dump(clf, out_file)
    print(f"[4/4] Model weights exported successfully to: {out_file.resolve()}")
    print("      Ready to load via Aegis-DFIR dashboard sidebar!")


if __name__ == "__main__":
    train_and_export()

