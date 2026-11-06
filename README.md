# Aegis-DFIR: Production-Ready Multi-Stage AI Forensic Analysis Platform

[![Forensic Integrity](https://img.shields.io/badge/Integrity-ISO%2FIEC%2027037-blue.svg)](https://www.iso.org/standard/44381.html)
[![Ontology](https://img.shields.io/badge/Ontology-CASE%2FUCO%202.0-green.svg)](https://caseontology.org/)
[![Graph Representation](https://img.shields.io/badge/Graph-PyTorch%20Geometric%20Ready-orange.svg)](https://pytorch-geometric.readthedocs.io/)
[![XAI Engine](https://img.shields.io/badge/Explainability-SHAP%20TreeExplainer-purple.svg)](https://shap.readthedocs.io/)

A production-grade, multi-stage Artificial Intelligence platform designed for advanced Digital Forensics and Incident Response (DFIR) research and Final Year Graduation Projects (PFA).

The platform provides end-to-end telemetry ingestion, cryptographic custody enforcement, standardized CASE/UCO ontology mapping, high-density tabular and graph feature pipelines, a modular inference orchestrator with plug-and-play adapter hooks for custom user models, SHAP explainability with forensic back-pointers, and an enterprise investigative UI.

---

## 1. High-Level System Architecture

```mermaid
flowchart TD
    subgraph EvidenceIngestion["1. Forensic Evidence & Ingestion"]
        E01["Expert Witness Disk Image (.E01)<br/>(EVF Header, Volume Geometry, MD5)"]
        MEM["Raw Physical Memory (.MEM)<br/>(Volatility 3 Engine)"]
        E1["Windows EVTX / Sysmon Logs<br/>(Event ID 1 & 4688)"]
        EZ["Eric Zimmerman EZ Tools<br/>(PECmd Prefetch, AmcacheParser)"]
        AUT["Autopsy Forensic Case<br/>(Carved Files, Keyword Hits)"]
        Hash["Dual Cryptographic Hashing<br/>(SHA-256 & BLAKE3)"]
        Bound["Read-Only Boundary & Write-Blocker Audit"]
        Manifest["Immutable JSON-LD Custody Manifest<br/>(ISO/IEC 27037)"]
        E01 --> Hash
        MEM --> Hash
        E1 --> Hash
        EZ --> Hash
        AUT --> Hash
        Hash --> Bound
        Bound --> Manifest
    end

    subgraph Normalization["2. CASE/UCO 2.0 Normalization"]
        P1["EVTX Parser<br/>(EventRecordID Extraction)"]
        P2["Volatility Parser<br/>(VAD Offsets & Sockets)"]
        CASE["CASE/UCO 2.0 Knowledge Graph<br/>(uco-observable:Process, File, MemoryFacet)"]
        E1 --> P1
        E2 --> P2
        P1 --> CASE
        P2 --> CASE
    end

    subgraph FeatureEngineering["3. Multi-Modal Feature Pipelines"]
        TabFeat["Tabular Feature Engine<br/>- Shannon Entropy H(S)<br/>- Levenshtein Path Typosquatting<br/>- Temporal Deltas Δt"]
        GraphFeat["Graph DAG Builder<br/>- NetworkX DiGraph<br/>- PyTorch Geometric (PyG) Tensors<br/>(edge_index, x feature matrix)"]
        CASE --> TabFeat
        CASE --> GraphFeat
    end

    subgraph Inference["4. Modular Multi-Stage AI Inference Engine"]
        S4A["Stage 4A: Tabular Anomaly Model<br/>(Isolation Forest / Custom .joblib Weights)"]
        S4B["Stage 4B: Process Hierarchy Graph Model<br/>(PyG GNN / Topological Heuristic Scorer)"]
        S4C["Stage 4C: Forensic RAG / LLM Summarizer<br/>(Local Ollama / vLLM REST Connector)"]
        TabFeat --> S4A
        GraphFeat --> S4B
        S4A --> S4C
        S4B --> S4C
    end

    subgraph Explainability["5. XAI & Ground-Truth Provenance"]
        SHAP["SHAP TreeExplainer<br/>Exact Shapley Value Attribution"]
        BackPtr["Forensic Back-Pointers<br/>(EventRecordID + Physical Memory Offset)"]
        S4A --> SHAP
        SHAP --> BackPtr
    end

    subgraph Dashboard["6. Investigative UI (Streamlit)"]
        UI1["Interactive Process Tree (Plotly DAG)"]
        UI2["SHAP Waterfall & Attribution Matrix"]
        UI3["Cryptographic Chain of Custody Ledger"]
        UI4["CASE/UCO 2.0 Graph Inspector"]
        UI5["MITRE ATT&CK Matrix & LLM Copilot"]
        BackPtr --> Dashboard
        S4C --> Dashboard
    end
```

---

## 2. Directory & Module Structure

```
ai_forensic/
├── core/
│   ├── __init__.py
│   ├── integrity.py           # Dual SHA-256/BLAKE3 hashing, JSON-LD custody manifest, read-only boundary checks
│   ├── e01_parser.py          # Expert Witness Format (.E01) parser, EVF header, chunk tables, volume geometry
│   └── memory_engine.py       # Volatility 3 wrapper executing windows.pslist/malfind/netscan on .mem dumps
├── parsers/
│   ├── __init__.py
│   ├── evtx_parser.py         # Sysmon 1 & EVTX 4688 telemetry extractor with EventRecordID
│   ├── memory_parser.py       # Volatility 3 pslist, malfind RWX, and netscan parser
│   ├── zimmerman_parser.py    # Eric Zimmerman EZ Tools: PECmd (Prefetch run counts) & AmcacheParser
│   └── autopsy_parser.py      # Autopsy forensic case parser (carved unallocated files & keyword hits)
├── ontology/
│   ├── __init__.py
│   └── case_converter.py      # CASE/UCO 2.0 JSON-LD knowledge graph builder
├── features/
│   ├── __init__.py
│   ├── tabular.py             # Shannon entropy, Levenshtein distance typosquatting, temporal deltas, Prefetch/Amcache
│   └── graph_builder.py       # Process execution DAG builder & PyTorch Geometric tensor exporter
├── models/
│   ├── __init__.py
│   ├── inference_orchestrator.py # Stage 4A (Tabular), Stage 4B (GNN), Stage 4C (Local LLM RAG)
│   ├── custom_weights.joblib  # Trained Stage 4A Random Forest classifier (1.000 ROC-AUC)
│   ├── gnn_architecture.py    # PyTorch Geometric GCN/GAT model definitions
│   └── gnn_dataset.json       # Exported PyG dataset ready for training
├── explainability/
│   ├── __init__.py
│   └── xai_engine.py          # SHAP TreeExplainer wrapper with EventRecordID/VAD back-pointers
├── sample_data/
│   ├── forensic_sample.E01    # Valid Expert Witness Format (E01) disk image
│   ├── physical_memory.mem    # Raw 2MB physical RAM memory buffer
│   ├── evtx_sample.json       # Phishing -> Macro -> LOLBin PowerShell -> Defense Evasion
│   ├── volatility_pslist.json # Volatility 3 pslist process hierarchy
│   ├── volatility_malfind.json# Volatility 3 malfind unbacked RWX shellcode injection table
│   ├── volatility_netscan.json# Volatility 3 netscan active C2 sockets
│   ├── zimmerman_pecmd.csv    # Eric Zimmerman PECmd Prefetch execution history
│   ├── zimmerman_amcache.csv  # Eric Zimmerman AmcacheParser unbacked execution hashes
│   └── autopsy_case_export.json # Autopsy case findings & carved unallocated objects
├── tests/
│   ├── test_integrity.py      # Chain of custody & hashing tests
│   ├── test_parsers.py        # EVTX & Volatility parsing tests
│   ├── test_ez_autopsy.py     # E01, Zimmerman tools & Autopsy integration tests
│   ├── test_ontology.py       # CASE/UCO 2.0 ontology tests
│   ├── test_features.py       # Shannon entropy, Levenshtein distance & PyG graph tests
│   └── test_inference.py      # Multi-stage model orchestration & SHAP attribution tests
├── scripts/
│   ├── generate_sample_artifacts.py # Generates E01, .mem, and Zimmerman sample data
│   └── verify_ui.py           # Automated Playwright test & screenshot verification suite
├── train_baseline_tabular.py  # Model training pipeline for Stage 4A tabular detector
├── train_gnn_pipeline.py      # PyTorch Geometric training pipeline and tensor exporter
├── cli.py                     # Headless automated SOC/DFIR command-line interface
├── app.py                     # Enterprise Streamlit investigative dashboard
├── requirements.txt           # Dependencies specification
└── README.md                  # Comprehensive PFA project documentation
```

---

## 3. Mathematical & Algorithmic Formulations

### 3.1 Shannon Entropy of Process Command Lines
Measures byte unpredictability to uncover encoded Base64 arguments, obfuscated flags, and shellcode buffers:
$$\mathcal{H}(S) = -\sum_{i=1}^{k} p(c_i) \log_2 p(c_i)$$

### 3.2 Levenshtein Distance for Binary Typosquatting
Calculates the minimal number of single-character edits (insertions, deletions, substitutions) between binary names and canonical Windows binaries:
$$D_{\text{Lev}}(s_1, s_2)$$
Normalized masquerading similarity:
$$\text{Sim}(s_1, s_2) = 1.0 - \frac{D_{\text{Lev}}(s_1, s_2)}{\max(|s_1|, |s_2|)}$$
Alerts when $0 < D_{\text{Lev}} \le 2$ and $\text{Sim} \ge 0.70$ (e.g., `svch0st.exe` vs `svchost.exe`).

### 3.3 PyTorch Geometric (PyG) Graph Formulation
The process execution hierarchy is formalized as a Directed Acyclic Graph $\mathcal{G} = (\mathcal{V}, \mathcal{E}, \mathbf{X})$:
- **`edge_index`**: $2 \times |\mathcal{E}|$ long integer tensor containing source and target node indices.
- **`x`**: $|\mathcal{V}| \times d$ float tensor of node attributes (entropy, typosquatting flag, in/out-degree, RWX memory allocations).
- Compatible with GCN, GAT, and GraphSAGE layers:
$$\mathbf{h}_i^{(l+1)} = \sigma \left( \mathbf{W}^{(l)} \sum_{j \in \mathcal{N}(i) \cup \{i\}} \frac{1}{\sqrt{\tilde{d}_i \tilde{d}_j}} \mathbf{h}_j^{(l)} \right)$$

### 3.4 Shapley Feature Attribution (SHAP)
Explains the tabular anomaly score by calculating exact Shapley contributions:
$$\phi_i(f, \mathbf{x}) = \sum_{S \subseteq F \setminus \{i\}} \frac{|S|!(|F| - |S| - 1)!}{|F|!} \left[ f(S \cup \{i\}) - f(S) \right]$$
Every contribution is mapped directly to forensic ground-truth metadata (`EventRecordID`, physical memory offset).

---

## 4. User Model Drop-In Guide

This framework is built so that you can train and plug in your own research models:

### 4.1 Dropping in Custom Tabular Models (Stage 4A)
Train any scikit-learn or XGBoost model on your extracted features and save it with joblib:
```python
import joblib
from sklearn.ensemble import IsolationForest

# Train on your custom baseline dataset
model = IsolationForest(contamination=0.15, random_state=42)
model.fit(df_features)

# Save weights
joblib.dump(model, "models/custom_weights.joblib")
```
In the Streamlit sidebar, check **"Load User Model Weights"** and point to `"models/custom_weights.joblib"`.

### 4.2 Dropping in Custom PyG Graph Models (Stage 4B)
To train a GNN, export the PyG tensors directly from the pipeline:
```python
from features.graph_builder import export_pyg_tensors

pyg_data = export_pyg_tensors(events, memory_artifacts)
# pyg_data['edge_index'] -> LongTensor [2, E]
# pyg_data['x']          -> FloatTensor [V, D]
```
Save your trained PyG GNN via TorchScript (`torch.jit.save(model, "models/gnn_weights.pt")`). The `Stage4BGraphModel` loader automatically detects and executes it.

### 4.3 Connecting Local LLMs (Stage 4C)
Ensure Ollama is running locally:
```bash
ollama run llama3
```
In the dashboard sidebar, configure the endpoint URL (default: `http://localhost:11434`). The summarizer automatically formats top anomalous events into incident reports. If offline, the platform seamlessly falls back to its deterministic forensic narrative engine.

---

## 5. Quickstart & Verification

### Installation
```bash
pip install -r requirements.txt
```

### Running the Test Suite
```bash
python -m pytest tests -v
```

### Launching the Streamlit Enterprise Dashboard
```bash
streamlit run app.py --server.port 8501
```
Open your browser at `http://localhost:8501`.

