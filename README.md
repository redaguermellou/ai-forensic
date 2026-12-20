# Aegis-DFIR: Production-Ready Multi-Stage AI Forensic Analysis Platform

[![Forensic Integrity](https://img.shields.io/badge/Integrity-ISO%2FIEC%2027037-blue.svg)](https://www.iso.org/standard/44381.html)
[![Ontology](https://img.shields.io/badge/Ontology-CASE%2FUCO%202.0-green.svg)](https://caseontology.org/)
[![Stage 4A](https://img.shields.io/badge/Stage%204A-Calibrated%20XGBoost%203.1.0-orange.svg)](https://xgboost.readthedocs.io/)
[![Stage 4B](https://img.shields.io/badge/Stage%204B-PyTorch%20Directed%20GCN-red.svg)](https://pytorch.org/)
[![Stage 4C](https://img.shields.io/badge/Stage%204C-Air--Gapped%20MITRE%20RAG-purple.svg)](https://attack.mitre.org/)

A production-grade, air-gap-ready multi-stage Artificial Intelligence platform for Digital Forensics and Incident Response (DFIR).

Aegis-DFIR unifies cryptographic evidence custody (ISO/IEC 27037), multi-source forensic ingestion (E01 disk images, raw `.mem` RAM dumps, Windows EVTX/Sysmon, Volatility 3, Eric Zimmerman EZ Tools, and Autopsy), CASE/UCO 2.0 ontology normalization, a three-stage AI detection stack, row-aligned SHAP explainability with ground-truth `EventRecordID`/VAD back-pointers, and an enterprise Streamlit investigative dashboard & headless CLI.

---

## 1. Multi-Stage AI Architecture

```mermaid
flowchart LR
    subgraph Ingestion["1. Evidence Ingestion & Custody (ISO/IEC 27037)"]
        E01["Disk Image (.E01)"]
        MEM["RAM Dump (.MEM / Volatility 3)"]
        EVTX["Windows EVTX (Sysmon 1 / EID 4688)"]
        EZ["Eric Zimmerman (PECmd, Amcache) & Autopsy"]
        Ledger["Dual SHA-256 + BLAKE3 Sealed Ledger"]
    end

    subgraph Features["2. Feature Engineering & CASE/UCO 2.0"]
        Tab["27-Dim Tabular Matrix<br/>(9 Manifest + 18 Extended)"]
        DAG["Directed Process Execution DAG<br/>(6 Node Features + Memory Edges)"]
    end

    subgraph Inference["3. Multi-Stage Inference Engine"]
        S4A["Stage 4A: Tabular<br/>Calibrated XGBoost 3.1.0 (tau=0.174)<br/>+ IsoForest Pipeline Fallback"]
        S4B["Stage 4B: Graph GNN<br/>PyTorch ForensicGCN2Layer (1,346 params)<br/>Directed In-Degree Normalization"]
        Fusion["Composite Threat Fusion<br/>0.55 * Tabular + 0.45 * GNN"]
        S4C["Stage 4C: RAG & Synthesis<br/>Embedded SQLite Chroma DB (351 ATT&CK)<br/>Local Ollama / Air-Gapped Offline Engine"]
    end

    subgraph Output["4. XAI & Investigative UI / CLI"]
        XAI["Row-Aligned SHAP TreeExplainer"]
        UI["Streamlit Dashboard & Headless CLI"]
    end

    Ingestion --> Ledger --> Features
    Tab --> S4A --> Fusion
    DAG --> S4B --> Fusion
    Fusion --> S4C --> Output
    Fusion --> XAI --> UI
```

---

## 2. Production Model Stack & Empirical Benchmarks

Validated against real-world forensic evidence (`1.46 GB` E01 disk image, `657` real Windows Security Event ID 4688 process events, and `96` Zimmerman Amcache binary records):

| Stage | Artifact | Core Architecture | Empirical Performance |
| :--- | :--- | :--- | :--- |
| **Stage 4A (Supervised)** | `models/downloaded models/forensic_bundle_v2.joblib` | Isotonically Calibrated XGBoost 3.1.0 (400k training rows, $\tau^* = 0.174$) | **43.0 µs/event** (23,256 events/sec); 88.64% benign system noise suppression |
| **Stage 4A (Unsupervised)** | `models/downloaded models/isolation_forest.joblib` | `StandardScaler + IsolationForest` (200 trees, 9 manifest features) | **51.3 µs/event**; $r = 0.5631$ cross-model correlation with XGBoost |
| **Stage 4B (Graph GNN)** | `models/downloaded models/forensic_gcn_2layer.pt` | `ForensicGCN2Layer` (PyTorch 2-layer Directed GCN, 1,346 params) | **6.3 µs/node** (159,996 nodes/sec) on CPU |
| **Stage 4C (Knowledge RAG)** | `models/downloaded models/chroma_rag_db/chroma.sqlite3` | Embedded SQLite Chroma Store (`SecBERT`, 351 MITRE ATT&CK techniques) | **1.45 ms avg** two-tier SQL retrieval; **0 KB** network dependency |

See the full IEEE technical report at [`reports/model_implementation_report.tex`](reports/model_implementation_report.tex) and empirical JSON metrics at [`reports/real_telemetry_benchmark_results.json`](reports/real_telemetry_benchmark_results.json).

---

## 3. Directory Structure

```
ai_forensic/
├── core/
│   ├── config.py              # Centralized environment configuration & structured logging
│   ├── integrity.py           # Dual SHA-256/BLAKE3 custody ledger & read-only boundary checks
│   ├── e01_parser.py          # Pure-Python Expert Witness (.E01 / EVF) header & digest parser
│   └── memory_engine.py       # Dynamic Volatility 3 CLI integration wrapper
├── parsers/
│   ├── evtx_parser.py         # Binary .evtx & JSON parser (Sysmon 1 / Security 4688)
│   ├── memory_parser.py       # Volatility 3 pslist, malfind (RWX), netscan parser
│   ├── zimmerman_parser.py    # Eric Zimmerman PECmd & AmcacheParser CSV parser
│   └── autopsy_parser.py      # Autopsy JSON & validated SQLite case parser
├── features/
│   ├── tabular.py             # Shannon entropy, Levenshtein distance, LOLBin, temporal & triage features
│   └── graph_builder.py       # NetworkX process DAG & PyTorch Geometric tensor exporter
├── models/
│   ├── inference_orchestrator.py # Stage 4A, Stage 4B (ForensicGCN2Layer), Stage 4C (RAG + Copilot)
│   ├── custom_weights.joblib  # Baseline custom classifier weights
│   └── downloaded models/     # Production XGBoost bundle, IsoForest pipeline, PyTorch GCN, Chroma RAG
├── explainability/
│   └── xai_engine.py          # Row-aligned SHAP TreeExplainer with EventRecordID & VAD back-pointers
├── ontology/
│   └── case_converter.py      # CASE/UCO 2.0 JSON-LD knowledge graph builder
├── reports/                   # IEEE LaTeX technical report & empirical benchmark results
├── tests/                     # Automated unit & integration test suite
├── app.py                     # Enterprise Streamlit investigative dashboard (air-gap ready)
├── cli.py                     # Headless SOC/DFIR CLI (health, analyze, verify)
├── Dockerfile                 # Hardened non-root production container with healthcheck
├── docker-compose.yml         # Multi-service deployment (Aegis-DFIR + optional Ollama)
└── requirements.txt           # Pinned production dependencies (xgboost==3.1.0, torch, etc.)
```

---

## 4. Quickstart & Easy Install

### ⚡ 1-Click Easy Install (Recommended)

**Windows:**
1. Clone the repository and double-click **`install.bat`** (auto-detects Python 3.10+, creates `.venv`, installs all dependencies, and verifies all AI models).
2. Double-click **`start.bat`** anytime to launch the dashboard at `http://localhost:8501`.

**Linux / macOS:**
```bash
chmod +x install.sh start.sh
./install.sh
./start.sh
```

**Manual / Editable Package Install:**
```bash
pip install -r requirements.txt
# Or install as a package with the `aegis-dfir` CLI command:
pip install -e .
```

### 4.2 Production Health Check
Verify all model artifacts, GNN weights, Chroma SQLite RAG index, and runtime dependencies:
```bash
python cli.py health
```

### 4.3 Running the Automated Verification Suite
```bash
python -m pytest tests -v
```

### 4.4 Headless CLI Forensics Pipeline
Auto-discover all artifacts in an evidence directory (EVTX, E01, Volatility JSONs, Zimmerman CSVs, Autopsy):
```bash
python cli.py analyze \
  --dir sample_data \
  --case-id CASE-2026-PROD-001 \
  --export-case case_bundle.jsonld \
  --report-md incident_report.md \
  --output incident_analysis.json
```

Verify cryptographic chain of custody of evidence files:
```bash
python cli.py verify sample_data/evtx_sample.json sample_data/forensic_sample.E01 --export-manifest custody.jsonld
```

### 4.5 Launching the Streamlit Investigative Dashboard
```bash
python -m streamlit run app.py --server.port 8501
```
Open `http://localhost:8501`. For multi-gigabyte `.E01` disk images or `.MEM` RAM dumps (>1 GB), use **Direct Local Path Binding** or **Specify Local Evidence Directory** in the sidebar to bind files on disk instantaneously without browser WebSocket upload limits.

### 4.6 Docker Production Deployment
```bash
docker compose up --build -d
```
- **Dashboard:** `http://localhost:8501` (Health endpoint: `http://localhost:8501/_stcore/health`)
- **Optional Local LLM:** Pull a model into the bundled Ollama container (`docker exec -it aegis_ollama ollama pull llama3`) or run completely air-gapped using the built-in offline narrative & RAG copilot engine.

---

## 5. Configuration Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AEGIS_CASE_ID` | `CASE-2026-DFIR-001` | Default investigative case identifier |
| `AEGIS_LLM_URL` | `http://localhost:11434` | Local Ollama/vLLM endpoint URL (falls back to `LLM_ENDPOINT`) |
| `AEGIS_LLM_MODEL` | `llama3` | Local LLM model tag |
| `AEGIS_TABULAR_WEIGHTS` | `models/downloaded models/forensic_bundle_v2.joblib` | Default Stage 4A tabular bundle |
| `AEGIS_GNN_WEIGHTS` | `models/downloaded models/forensic_gcn_2layer.pt` | Default Stage 4B PyTorch GCN weights |
| `AEGIS_RAG_DB` | `models/downloaded models/chroma_rag_db/chroma.sqlite3` | Embedded Chroma SQLite MITRE ATT&CK DB |
| `AEGIS_LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `OMP_NUM_THREADS` | `1` | Enforced single-threaded BLAS/OpenMP safety |
