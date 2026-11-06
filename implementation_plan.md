# Implementation Plan: Modular Multi-Stage AI-Driven DFIR Analysis Platform

## 1. Executive Summary & Project Purpose
This platform is an advanced, production-ready, multi-stage Digital Forensics and Incident Response (DFIR) analysis framework designed for a Final Year Graduation Project (PFA). It bridges the gap between raw forensic telemetry and state-of-the-art Artificial Intelligence:
1. **Strict Forensic Integrity**: Ensures legal admissibility and non-repudiation using dual SHA-256 and BLAKE3 hashing, immutable JSON-LD custody manifests, and read-only mount boundary verification.
2. **Unified Forensic Ontology**: Ingests Windows Sysmon/EVTX event logs and volatile memory dumps (Volatility 3), normalizing them into standardized CASE/UCO (Cyber-investigation Analysis Standard Expression) 2.0 JSON-LD objects.
3. **Multi-Modal AI Feature Pipelines**:
   - **Tabular**: Shannon entropy of command lines, path Levenshtein distance for typosquatting detection (e.g., `svch0st.exe`), temporal execution velocity, and LOLBin flag density.
   - **Graph Representation**: Parent-child execution Directed Acyclic Graphs (DAGs) exported directly into PyTorch Geometric (PyG) tensors (`edge_index` and node feature matrix `x`).
4. **Modular Multi-Stage Inference Engine**:
   - **Stage 4A (Tabular)**: Isolation Forest / Random Forest anomaly detector with plug-and-play adapter for custom user weights.
   - **Stage 4B (Graph)**: GNN / GCN adapter for process tree graph models with heuristic topological fallback.
   - **Stage 4C (LLM/RAG Narrative)**: Forensic incident summarizer interface compatible with local Ollama / vLLM endpoints.
5. **XAI with Forensic Back-Pointers**: SHAP attribution wrapper providing exact Shapley values coupled with forensic back-pointers (`EventRecordID`, physical memory offset) for evidentiary provenance.
6. **Investigative Streamlit UI**: Enterprise SOC/DFIR dashboard with chain-of-custody ledgers, interactive Plotly DAG visualizations, SHAP waterfall charts, MITRE ATT&CK matrix mappings, and LLM copilot querying.

---

## 2. System Architecture & Component Breakdown

```
ai_forensic_platform/
├── core/
│   ├── __init__.py
│   └── integrity.py           # Dual SHA-256/BLAKE3 hashing, custody manifest, read-only boundary checks
├── parsers/
│   ├── __init__.py
│   ├── evtx_parser.py         # Sysmon 1 & EVTX 4688 telemetry extractor
│   └── memory_parser.py       # Volatility 3 pslist, malfind RWX pages, netscan parser
├── ontology/
│   ├── __init__.py
│   └── case_converter.py      # Normalizes parsed records into CASE/UCO 2.0 JSON-LD bundle
├── features/
│   ├── __init__.py
│   ├── tabular.py             # Shannon entropy, Levenshtein path typosquatting, temporal deltas
│   └── graph_builder.py       # Process execution DAG builder, NetworkX, PyG tensor exporter
├── models/
│   ├── __init__.py
│   └── inference_orchestrator.py # Stage 4A (Tabular), Stage 4B (GNN), Stage 4C (Local LLM RAG)
├── explainability/
│   ├── __init__.py
│   └── xai_engine.py          # SHAP TreeExplainer wrapper with EventRecordID/offset back-pointers
├── sample_data/
│   ├── evtx_sample.json       # Phishing -> Macro -> LOLBin PowerShell -> Defense Evasion
│   ├── volatility_pslist.json # Volatility 3 pslist table
│   ├── volatility_malfind.json# Volatility 3 malfind RWX shellcode injection table
│   └── volatility_netscan.json# Volatility 3 netscan C2 beaconing connections
├── tests/
│   ├── test_integrity.py      # Chain of custody & hashing tests
│   ├── test_parsers.py        # EVTX & Volatility parsing tests
│   ├── test_ontology.py       # CASE/UCO conversion tests
│   ├── test_features.py       # Shannon entropy, Levenshtein, and PyG graph tests
│   └── test_inference.py      # Multi-stage model orchestration & SHAP attribution tests
├── app.py                     # Streamlit enterprise investigative dashboard
├── requirements.txt           # Dependencies specification
├── README.md                  # PFA project documentation, architecture diagrams, user model drop-in guide
└── implementation_plan.md     # Engineering roadmap & design documentation
```

---

## 3. Mathematical & Algorithmic Formulations

### 3.1 Shannon Entropy of Process Command Lines
Measures information density and character unpredictability to detect Base64, obfuscated PowerShell flags, and encrypted payloads:
$$\mathcal{H}(S) = -\sum_{i=1}^{k} p(c_i) \log_2 p(c_i)$$

### 3.2 Levenshtein Distance for Binary Typosquatting
Computes edit distance between an observed binary $b$ and known legitimate Windows system binaries $\mathcal{B}_{\text{sys}}$:
$$D_{\text{Lev}}(s_1, s_2)$$
Detects masquerading anomalies: e.g., `svch0st.exe` ($D=1$ to `svchost.exe`), `lsasss.exe` ($D=1$ to `lsass.exe`), `csrs.exe` ($D=1$ to `csrss.exe`).

### 3.3 Graph Topology & PyTorch Geometric (PyG) Formulation
The process execution hierarchy is formalized as a Directed Acyclic Graph $\mathcal{G} = (\mathcal{V}, \mathcal{E}, \mathbf{X})$:
- **Vertices $\mathcal{V}$**: Set of processes $v_i$, indexed uniquely by $(PID_i, t_{\text{create}})$.
- **Directed Edges $\mathcal{E}$**:
  - Spawn edges: $(v_i, v_j) \in \mathcal{E}_{\text{spawn}}$ where $v_i$ is PPID of $v_j$.
  - Injection edges: $(v_i, v_k) \in \mathcal{E}_{\text{inject}}$ identified via volatile memory RWX descriptors.
- **Node Feature Matrix $\mathbf{X} \in \mathbb{R}^{|\mathcal{V}| \times d}$**:
  - Normalized feature vectors for every process node.
- **PyG Tensors**:
  - `edge_index`: $2 \times |\mathcal{E}|$ long tensor of source/target node indices.
  - `x`: $|\mathcal{V}| \times d$ float tensor of node attributes.

### 3.4 Shapley Feature Attribution (SHAP)
Explains the tabular anomaly score $f(\mathbf{x})$ by distributing credit across features using classical cooperative game theory:
$$\phi_i(f, \mathbf{x}) = \sum_{S \subseteq F \setminus \{i\}} \frac{|S|!(|F| - |S| - 1)!}{|F|!} \left[ f(S \cup \{i\}) - f(S) \right]$$
Every Shapley value $\phi_i$ is mapped directly to forensic evidence metadata (`EventRecordID`, offset).

