"""
Centralized Production Configuration & Structured Logging for Aegis-DFIR.
Resolves model artifacts, environment variables, and logging handlers cleanly
regardless of working directory or container deployment context.
"""

from __future__ import annotations

import logging
import os
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Enforce deterministic single-threaded BLAS/OpenMP execution to prevent threadpool deadlocks
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_ROOT / "models"
DOWNLOADED_MODELS_DIR = MODELS_DIR / "downloaded models"
SAMPLE_DATA_DIR = PROJECT_ROOT / "sample_data"
REPORTS_DIR = PROJECT_ROOT / "reports"


def resolve_project_path(path_value: Optional[str | Path]) -> Optional[Path]:
    """Resolves a path relative to cwd first, falling back to PROJECT_ROOT."""
    if not path_value:
        return None
    p = Path(path_value)
    if p.exists():
        return p
    alt = PROJECT_ROOT / p
    if alt.exists():
        return alt
    return p


def suppress_serialization_warnings() -> None:
    """Suppresses known benign unpickling version notices for pre-trained model bundles."""
    try:
        from sklearn.exceptions import InconsistentVersionWarning
        warnings.filterwarnings("ignore", category=InconsistentVersionWarning)
    except Exception:
        pass
    warnings.filterwarnings(
        "ignore",
        message=r".*serialized model.*XGBoost.*",
        category=UserWarning,
    )


def get_logger(name: str = "aegis_dfir") -> logging.Logger:
    """Returns a consistently formatted structured logger for Aegis-DFIR."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        level_name = os.environ.get("AEGIS_LOG_LEVEL", "INFO").upper()
        level = getattr(logging, level_name, logging.INFO)
        logger.setLevel(level)

        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(level)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.propagate = False
    return logger


@dataclass(frozen=True)
class AegisConfig:
    """Immutable runtime configuration loaded from environment variables and defaults."""
    app_version: str = "2.1.0-production"
    default_case_id: str = os.environ.get("AEGIS_CASE_ID", "CASE-2026-DFIR-001")
    llm_base_url: str = (
        os.environ.get("AEGIS_LLM_URL")
        or os.environ.get("LLM_ENDPOINT")
        or "http://localhost:11434"
    )
    llm_model_name: str = os.environ.get("AEGIS_LLM_MODEL", "llama3")
    tabular_weights_path: str = os.environ.get(
        "AEGIS_TABULAR_WEIGHTS",
        str(DOWNLOADED_MODELS_DIR / "forensic_bundle_v2.joblib"),
    )
    isoforest_weights_path: str = os.environ.get(
        "AEGIS_ISOFOREST_WEIGHTS",
        str(DOWNLOADED_MODELS_DIR / "isolation_forest.joblib"),
    )
    custom_weights_path: str = os.environ.get(
        "AEGIS_CUSTOM_WEIGHTS",
        str(MODELS_DIR / "custom_weights.joblib"),
    )
    gnn_weights_path: str = os.environ.get(
        "AEGIS_GNN_WEIGHTS",
        str(DOWNLOADED_MODELS_DIR / "forensic_gcn_2layer.pt"),
    )
    rag_db_path: str = os.environ.get(
        "AEGIS_RAG_DB",
        str(DOWNLOADED_MODELS_DIR / "chroma_rag_db" / "chroma.sqlite3"),
    )
    uploads_dir: str = os.environ.get("AEGIS_UPLOADS_DIR", str(PROJECT_ROOT / "uploads"))


def load_config() -> AegisConfig:
    """Returns active runtime configuration."""
    return AegisConfig()
