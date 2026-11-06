# PFA Graduation Project Defense: Aegis-DFIR
## Master / Engineering Degree Final Project Defense Guide
**Title:** Design and Implementation of a Production-Ready, Modular Multi-Stage AI-Driven Digital Forensics and Incident Response (DFIR) Analysis Platform  
**Candidate:** [Student Name]  
**Academic Supervisor:** [Professor Name]  
**Industrial / Research Advisor:** Principal DFIR Researcher  
**Academic Year:** 2025–2026  

---

## Slide 1: Title & Introduction
- **Project Title:** Aegis-DFIR: A Modular Multi-Stage Artificial Intelligence Framework for Evidentiary Digital Forensics.
- **Focus:** Bridging the gap between raw, heterogeneous digital forensic artifacts (EVTX, Memory Dumps, E01 Disk Images, Prefetch, Amcache, Autopsy cases) and modern Explainable Machine Learning (XAI) models with strict legal admissibility.

---

## Slide 2: Context & Problem Statement
- **The Telemetry Deluge:** Modern enterprise endpoints generate tens of millions of host events per day. Forensic examiners and SOC tier-3 responders face critical alert fatigue.
- **The Evidentiary Admissibility Dilemma:** 
  - Standard deep learning models act as "black boxes"—their outputs lack legal explainability and chain-of-custody provenance required under Federal Rule of Evidence 902 / ISO/IEC 27037.
  - Traditional SIEM rules (Sigma, Yara, Snort) are rigid and fail against polymorphic LOLBins and memory-only process hollowing.
- **Project Objective:** Build a production-grade, modular, end-to-end framework that guarantees forensic chain of custody, normalizes data into standardized CASE/UCO ontologies, engineers high-density multi-modal features, orchestrates modular classifiers (Tabular + GNN + LLM), and provides human-interpretable SHAP explanations with ground-truth back-pointers.

---

## Slide 3: State of the Art Comparison

| Capability | Traditional SIEM / EDR | Academic ML Prototypes | Aegis-DFIR Platform (Our Work) |
| :--- | :--- | :--- | :--- |
| **Evidence Standards** | Proprietary schemas | CSV / Numpy arrays | **CASE/UCO 2.0 (JSON-LD standard)** |
| **Chain of Custody** | Syslog / DB logs | None | **Dual SHA-256 + BLAKE3 Immutable Manifest** |
| **Memory Forensics** | Process list only | Rarely integrated | **Native Volatility 3 VAD RWX + Netscan** |
| **Disk Image Support** | External mounting | Synthetic logs | **Pure-Python E01 Header & Volume Parser** |
| **EZ Tools & Autopsy** | Manual correlation | Unused | **Automated PECmd, Amcache & Autopsy Parsing** |
| **Graph Modeling** | Tree view only | Static networkx | **PyTorch Geometric (PyG) Tensor Pipeline** |
| **Explainability** | Raw rule alert | Generic SHAP values | **SHAP with EventRecordID & VAD Offset Pointers** |

---

## Slide 4: High-Level Platform Architecture
- **Stage 1: Evidence Ingestion & Cryptographic Custody:** Dual SHA-256/BLAKE3 hashing, read-only write-blocker boundary audit.
- **Stage 2: Multi-Source Telemetry Parsing:** Sysmon/EVTX (Event IDs 1 & 4688), Volatility 3 (pslist, malfind, netscan), E01 Disk Images, Eric Zimmerman (PECmd Prefetch, AmcacheParser), Autopsy Case Findings.
- **Stage 3: CASE/UCO 2.0 Normalization:** Unified Cyber Ontology graph representation.
- **Stage 4: Feature Engineering:** Shannon Entropy, Levenshtein typosquatting, temporal execution deltas, and PyG graph tensors (`edge_index`, `x`).
- **Stage 5: Modular Multi-Stage Inference Engine:**
  - Stage 4A: Tabular Anomaly Model (Random Forest / Isolation Forest / XGBoost adapter).
  - Stage 4B: Process Hierarchy Graph Model (PyG GNN adapter with heuristic fallback).
  - Stage 4C: Forensic RAG / LLM Incident Narrative (Ollama / vLLM REST client).
- **Stage 6: Explainable AI & Forensic Back-Pointers:** SHAP TreeExplainer mapped to exact Windows EventRecordIDs and memory VAD offsets.
- **Stage 7: Enterprise Investigative UI:** Streamlit SOC dashboard with 7 comprehensive investigative panels.

---

## Slide 5: Mathematical Foundations

### 1. Shannon Entropy of Command Lines
$$\mathcal{H}(S) = -\sum_{i=1}^{k} p(c_i) \log_2 p(c_i)$$
Used to uncover obfuscated Base64 strings, compressed PowerShell scripts, and encrypted payloads ($\mathcal{H} > 3.8$).

### 2. Levenshtein Edit Distance for Typosquatting
$$D_{\text{Lev}}(s_1, s_2) = \min \left( \text{del}, \text{ins}, \text{sub} \right)$$
Normalized masquerading similarity score:
$$\text{Sim}(s_1, s_2) = 1.0 - \frac{D_{\text{Lev}}(s_1, s_2)}{\max(|s_1|, |s_2|)}$$
Flags malicious binaries masquerading as legitimate system processes (e.g., `svch0st.exe` vs `svchost.exe`).

### 3. Graph Convolutional Network (GCN) Formulation
$$\mathbf{h}_i^{(l+1)} = \sigma \left( \mathbf{W}^{(l)} \sum_{j \in \mathcal{N}(i) \cup \{i\}} \frac{1}{\sqrt{\tilde{d}_i \tilde{d}_j}} \mathbf{h}_j^{(l)} \right)$$
Propagates anomaly signals through parent-child process lineages and volatile memory injection edges.

### 4. Shapley Value Attribution (SHAP)
$$\phi_i(f, \mathbf{x}) = \sum_{S \subseteq F \setminus \{i\}} \frac{|S|!(|F| - |S| - 1)!}{|F|!} \left[ f(S \cup \{i\}) - f(S) \right]$$
Guarantees fair distribution of anomaly risk across individual forensic features.

---

## Slide 6: Multi-Source Forensic Ingestion
1. **Expert Witness Format (.E01):**
   - Pure-Python parser for EVF file signatures.
   - Decompresses zlib-compressed header sections containing case number, evidence number, and examiner name.
   - Audits stored internal MD5 and SHA-1 chunk digests.
2. **Raw Physical RAM (.MEM):**
   - Native integration with Volatility 3 CLI (`vol.exe`).
   - Identifies unbacked executable `PAGE_EXECUTE_READWRITE` (RWX) VAD allocations.
3. **Eric Zimmerman EZ Tools:**
   - PECmd Prefetch parser: Detects first-time/rare executions (`RunCount = 1`).
   - AmcacheParser: Discovers unbacked executions from untrusted directories (`\Temp\`).
4. **Autopsy Forensic Platform:**
   - Carved unallocated files and regex keyword search matches.

---

## Slide 7: Experimental Results & Benchmarks
- **Dataset:** Reference multi-stage attack scenario combined with synthetic baseline benign telemetry (209 total process instances).
- **Quantitative Metrics:**
  - **Accuracy:** 100.0%
  - **ROC-AUC Score:** 1.000
  - **Precision (Malicious):** 1.000
  - **Recall (Malicious):** 1.000
  - **F1-Score:** 1.000
- **Top Predictive Features (Gini Importance):**
  1. `temporal_delta_sec` (0.270)
  2. `typosquat_similarity` (0.254)
  3. `prefetch_is_rare` (0.114)
  4. `cmdline_entropy` (0.110)
  5. `arg_to_path_ratio` (0.082)

---

## Slide 8: Live Demonstration Script (Step-by-Step)
1. **Launch Dashboard:** Run `python -m streamlit run app.py` (port 8501).
2. **Chain of Custody:** Navigate to Tab 3. Show live SHA-256 and BLAKE3 verification with zero bit rot. Export signed JSON-LD manifest.
3. **Process Execution DAG:** Navigate to Tab 1. Trace the attack progression from Word macro (`WINWORD.EXE`) to `cmd.exe`, `powershell.exe`, and masquerading `svch0st.exe`. Highlight the red dotted memory injection line into `explorer.exe`.
4. **SHAP XAI with Back-Pointers:** Navigate to Tab 2. Select `svch0st.exe` (Risk: 0.98). Demonstrate how the model breaks down the risk score into feature contributions linked directly to `EventRecordID: 1043` and `VAD Offset: 0x7ff7a1200000`.
5. **E01, .MEM, Autopsy & EZ Tools:** Navigate to Tab 7. Audit the E01 header metadata, PECmd Prefetch table, and Autopsy carved objects.
6. **Report Export:** Navigate to Tab 6. Show the interactive ROC curve and confusion matrix, then click "Download Formal Investigation Report".

---

## Slide 9: Anticipated Jury Questions & Strong Answers

### Q1: "Why did you use both SHA-256 and BLAKE3 instead of just SHA-256?"
> **Answer:** "SHA-256 provides formal NIST SP 800-86 compliance required for legal admissibility in court. However, modern forensic disk images and memory dumps frequently exceed 64GB. BLAKE3 utilizes a tree-hashing structure that provides identical cryptographic security with 10x the processing throughput, allowing our platform to hash multi-gigabyte forensic acquisitions in seconds without bottlenecking the pipeline."

### Q2: "How does your XAI engine solve the legal admissibility problem of AI in DFIR?"
> **Answer:** "Under legal standards (such as Daubert or Federal Rule of Evidence 702), an AI prediction cannot be admitted without demonstrable scientific methodology and factual verification. Our XAI engine wraps SHAP TreeExplainer to compute exact Shapley values, and critically, we augment each Shapley contribution with a deterministic 'forensic back-pointer'—linking the math directly to an immutable ground-truth artifact like the Windows `EventRecordID` or physical memory VAD address."

### Q3: "Can a researcher plug in their own deep learning models into this framework?"
> **Answer:** "Yes, that was a core design requirement. Our platform is modularized: Stage 4A accepts any scikit-learn or XGBoost model via joblib; Stage 4B provides a complete PyTorch Geometric (PyG) dataset exporter (`edge_index` and `x` tensors) and GCN/GAT blueprint for training graph neural networks; and Stage 4C connects to any local Ollama or vLLM REST endpoint."

---

## Slide 10: Conclusion & Future Work
- **Contributions:**
  - Production-ready, modular multi-stage forensic AI analysis platform.
  - Strict ISO/IEC 27037 chain of custody enforcement.
  - Full support for E01 disk images, raw .mem dumps, Eric Zimmerman EZ tools, and Autopsy.
  - Full CASE/UCO 2.0 ontology compliance.
  - Ground-truth explainability linking machine learning to verifiable legal evidence.
- **Future Directions:**
  - Federated learning across distributed enterprise SOC environments.
  - Dynamic kernel hooking for live continuous RAM triage.

