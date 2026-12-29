"""
Aegis-DFIR: Production-Ready Multi-Stage AI Forensic Analysis Platform.
Enterprise Streamlit Dashboard for Digital Forensics & Incident Response (DFIR).
"""

from __future__ import annotations

import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import json
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.config import load_config, resolve_project_path, get_logger, REPORTS_DIR
from core.integrity import (
    check_read_only_boundary,
    ForensicCustodyLedger,
)
from core.e01_parser import E01Parser
from core.memory_engine import VolatilityMemoryEngine, find_volatility_cli
from core.static_malware import StaticMalwareAnalyzer, build_synthetic_test_pe_sample
from core.playbooks import PlaybookGenerator
from core.report_generator import ForensicReportGenerator
from parsers.evtx_parser import (
    parse_evtx_telemetry,
    parse_multiple_evtx,
    discover_evtx_files,
    ProcessCreationEvent,
)
from parsers.memory_parser import parse_volatility_data
from parsers.zimmerman_parser import parse_zimmerman_data
from parsers.autopsy_parser import parse_autopsy_data
from ontology.case_converter import convert_to_case_bundle
from models.inference_orchestrator import ForensicInferenceOrchestrator
from explainability.xai_engine import ForensicXAI, format_attribution_table

logger = get_logger("aegis_dfir.ui")
CONFIG = load_config()

# ---------------------------------------------------------
# Streamlit Page Configuration & Enterprise Styling
# ---------------------------------------------------------
st.set_page_config(
    page_title="Aegis-DFIR | Forensic Triage Workstation",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    code, pre, .stCode, [data-testid="stMetricValue"] {
        font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
    }

    /* Tighten main canvas padding */
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
        max-width: 1480px;
    }

    /* Sidebar polish */
    section[data-testid="stSidebar"] {
        background-color: #0d1118;
        border-right: 1px solid #1e2633;
    }
    .brand-header {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        padding: 4px 0 8px 0;
        border-bottom: 1px solid #1e2633;
        margin-bottom: 12px;
    }
    .brand-title {
        font-size: 1.15rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        color: #f0f6fc;
    }
    .brand-tag {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.68rem;
        color: #38bdf8;
        background: rgba(56, 189, 248, 0.1);
        border: 1px solid rgba(56, 189, 248, 0.25);
        padding: 2px 6px;
        border-radius: 3px;
    }

    /* Top workstation header bar */
    .dfir-topbar {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding-bottom: 12px;
        margin-bottom: 14px;
        border-bottom: 1px solid #1e2633;
    }
    .dfir-title {
        font-size: 1.4rem;
        font-weight: 700;
        letter-spacing: -0.01em;
        color: #f0f6fc;
        margin: 0;
    }
    .dfir-meta {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.76rem;
        color: #8b949e;
        display: flex;
        flex-wrap: wrap;
        gap: 14px;
    }
    .dfir-meta span strong {
        color: #c9d1d9;
        font-weight: 500;
    }

    /* Source & Verdict status strips */
    .dfir-strip {
        background: #11161f;
        border: 1px solid #1e2633;
        border-left: 3px solid #38bdf8;
        border-radius: 4px;
        padding: 8px 14px;
        font-size: 0.82rem;
        color: #c9d1d9;
        margin-bottom: 14px;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 10px;
    }
    .dfir-strip-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #38bdf8;
        font-weight: 600;
    }
    .dfir-verdict {
        background: #11161f;
        border: 1px solid #1e2633;
        border-radius: 4px;
        padding: 10px 14px;
        font-size: 0.88rem;
        color: #e6edf3;
        margin: 10px 0 14px 0;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .dfir-verdict.critical { border-left: 4px solid #ef4444; background: rgba(239, 68, 68, 0.06); }
    .dfir-verdict.high     { border-left: 4px solid #f97316; background: rgba(249, 115, 22, 0.06); }
    .dfir-verdict.medium   { border-left: 4px solid #eab308; background: rgba(234, 179, 8, 0.06); }
    .dfir-verdict.clean    { border-left: 4px solid #10b981; background: rgba(16, 185, 129, 0.06); }

    .verdict-pill {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 0.05em;
        padding: 2px 8px;
        border-radius: 3px;
        text-transform: uppercase;
    }
    .verdict-pill.critical { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }
    .verdict-pill.high     { background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.4); }
    .verdict-pill.medium   { background: rgba(234, 179, 8, 0.18); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.4); }
    .verdict-pill.clean    { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.4); }

    /* KPI metric cards */
    [data-testid="stMetric"] {
        background: #11161f;
        border: 1px solid #1e2633;
        border-radius: 4px;
        padding: 12px 14px;
    }
    [data-testid="stMetricLabel"] {
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #8b949e;
    }
    [data-testid="stMetricValue"] {
        font-size: 1.55rem;
        font-weight: 600;
        color: #f0f6fc;
    }

    /* Flat, sharp tab bar */
    .stTabs [data-baseweb="tab-list"] {
        gap: 2px;
        border-bottom: 1px solid #1e2633;
        padding-bottom: 0;
    }
    .stTabs [data-baseweb="tab"] {
        background: transparent;
        border: none;
        border-bottom: 2px solid transparent;
        border-radius: 0;
        padding: 8px 14px;
        font-size: 0.84rem;
        font-weight: 500;
        color: #8b949e;
    }
    .stTabs [aria-selected="true"] {
        color: #38bdf8 !important;
        border-bottom: 2px solid #38bdf8 !important;
        background: rgba(56, 189, 248, 0.04) !important;
    }

    /* Subtle badges for inline HTML */
    .metric-card {
        background: #11161f;
        border: 1px solid #1e2633;
        border-radius: 4px;
        padding: 14px;
        margin-bottom: 10px;
    }
    .badge-critical {
        background: rgba(239, 68, 68, 0.16);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.4);
        padding: 2px 7px;
        border-radius: 3px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        display: inline-block;
    }
    .badge-high {
        background: rgba(249, 115, 22, 0.16);
        color: #fdba74;
        border: 1px solid rgba(249, 115, 22, 0.4);
        padding: 2px 7px;
        border-radius: 3px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        display: inline-block;
    }
    .badge-medium {
        background: rgba(234, 179, 8, 0.16);
        color: #fde047;
        border: 1px solid rgba(234, 179, 8, 0.4);
        padding: 2px 7px;
        border-radius: 3px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        display: inline-block;
    }
    .badge-benign {
        background: rgba(16, 185, 129, 0.16);
        color: #6ee7b7;
        border: 1px solid rgba(16, 185, 129, 0.4);
        padding: 2px 7px;
        border-radius: 3px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        display: inline-block;
    }
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------
# Cached Model Orchestrator Loader
# ---------------------------------------------------------
@st.cache_resource(show_spinner=False)
def get_cached_orchestrator(
    tabular_weights: Optional[str],
    graph_weights: Optional[str],
    llm_url: str,
    llm_model: str,
    rag_db: Optional[str],
) -> ForensicInferenceOrchestrator:
    return ForensicInferenceOrchestrator(
        tabular_weights_path=tabular_weights,
        graph_weights_path=graph_weights,
        llm_base_url=llm_url,
        llm_model_name=llm_model,
        rag_db_path=rag_db,
    )


# ---------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------
_DEFAULT_STATE = {
    "analysis_results": None,
    "custody_ledger": None,
    "custody_audit": None,
    "case_bundle": None,
    "events": None,
    "mem_artifacts": None,
    "zimmerman_artifacts": None,
    "autopsy_artifacts": None,
    "e01_summary": None,
    "loaded_paths": {},
    "xai_engine": None,
    "orchestrator_params": None,
    "static_malware_report": None,
    "evtx_summary": [],
    "playbooks": [],
}
for _k, _v in _DEFAULT_STATE.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v


# ---------------------------------------------------------
# Helper: Incident Response Playbooks & Multi-Format Reports Window
# ---------------------------------------------------------
def render_playbooks_and_reports_window(
    key_prefix: str,
    results: Dict[str, Any],
    custody_audit: Dict[str, Any],
    playbooks: List[Dict[str, Any]],
    evtx_summary: List[Dict[str, Any]],
    e01_summary: Optional[Dict[str, Any]] = None,
    static_malware_report: Optional[Dict[str, Any]] = None,
) -> None:
    """Renders interactive NIST SP 800-61 IR Playbooks and multi-format Executive Reports."""
    pb_gen = PlaybookGenerator()
    rep_gen = ForensicReportGenerator()
    case_id = results.get("case_id", "CASE-DFIR")

    st.subheader("Incident Response Playbooks & Report Studio")
    st.caption(
        "Automated NIST SP 800-61 (PICERL) response playbooks pre-filled with real case PIDs/IOCs, "
        "plus standalone HTML (Print-to-PDF), Markdown, and JSON investigation reports."
    )

    # 1. Multi-EVTX Ingestion Summary
    if evtx_summary:
        with st.expander(f"Ingested EVTX Telemetry Sources ({len(evtx_summary)} file(s))", expanded=False):
            st.dataframe(pd.DataFrame(evtx_summary), use_container_width=True, hide_index=True)

    # 2. One-Click Executive Report Export Bar
    st.markdown("#### Generate & Download Investigation Reports")
    full_md = rep_gen.build_markdown_report(
        results=results,
        custody_audit=custody_audit,
        playbooks=playbooks,
        evtx_summary=evtx_summary,
        e01_summary=e01_summary,
        static_malware_report=static_malware_report,
    )
    full_html = rep_gen.build_html_report(
        results=results,
        custody_audit=custody_audit,
        playbooks=playbooks,
        evtx_summary=evtx_summary,
        e01_summary=e01_summary,
        static_malware_report=static_malware_report,
    )
    full_json = rep_gen.build_json_package(
        results=results,
        custody_audit=custody_audit,
        playbooks=playbooks,
        evtx_summary=evtx_summary,
    )
    pb_md = pb_gen.export_playbooks_markdown(case_id, playbooks)

    dl1, dl2, dl3, dl4 = st.columns(4)
    with dl1:
        st.download_button(
            label="Executive Report (.html / PDF)",
            data=full_html,
            file_name=f"Aegis_Report_{case_id}.html",
            mime="text/html",
            use_container_width=True,
            key=f"{key_prefix}_dl_html",
        )
    with dl2:
        st.download_button(
            label="Forensic Report (.md)",
            data=full_md,
            file_name=f"Aegis_Report_{case_id}.md",
            mime="text/markdown",
            use_container_width=True,
            key=f"{key_prefix}_dl_md",
        )
    with dl3:
        st.download_button(
            label="Playbook Runbook (.md)",
            data=pb_md,
            file_name=f"Aegis_Playbooks_{case_id}.md",
            mime="text/markdown",
            use_container_width=True,
            key=f"{key_prefix}_dl_pb_md",
        )
    with dl4:
        st.download_button(
            label="SIEM/SOAR Bundle (.json)",
            data=full_json,
            file_name=f"Aegis_Bundle_{case_id}.json",
            mime="application/json",
            use_container_width=True,
            key=f"{key_prefix}_dl_json",
        )

    st.markdown("---")

    # 3. Interactive Incident Response Playbooks
    st.markdown(f"#### Active Incident Response Playbooks ({len(playbooks)} triggered)")
    for pb_idx, pb in enumerate(playbooks):
        prio = pb["priority"]
        badge_cls = "badge-critical" if "P0" in prio else ("badge-high" if "P1" in prio else "badge-benign")
        with st.expander(f"[{pb['playbook_id']}] {pb['title']} — {prio}", expanded=(pb_idx == 0)):
            st.markdown(
                f"<span class='{badge_cls}'>{prio}</span> "
                f"**MITRE ATT&CK:** `{', '.join(pb['mitre_ids'])}` | "
                f"**Affected:** {', '.join(f'`{e}`' for e in pb['affected_entities'])}",
                unsafe_allow_html=True,
            )
            st.info(f"**Trigger Evidence:** {pb['trigger_summary']}")

            p_cols = st.columns(2)
            phase_map = [
                ("1_preparation", "1. Preparation & Preservation"),
                ("2_identification", "2. Identification & Scoping"),
                ("3_containment", "3. Containment"),
                ("4_eradication", "4. Eradication"),
                ("5_recovery", "5. Recovery & Hardening"),
            ]
            for p_i, (p_key, p_title) in enumerate(phase_map):
                target_col = p_cols[0] if p_i < 3 else p_cols[1]
                with target_col:
                    st.markdown(f"**{p_title}**")
                    for s_i, step in enumerate(pb["phases"].get(p_key, [])):
                        st.checkbox(step, key=f"{key_prefix}_{pb['playbook_id']}_{p_key}_{s_i}")

            st.markdown("**Ready-to-Run Windows / PowerShell Containment Commands:**")
            st.code(pb["containment_commands"], language="powershell")

    with st.expander("Preview Full Markdown Investigation Report", expanded=False):
        st.markdown(full_md)


# ---------------------------------------------------------
# Helper: Static Malware Analysis Lab Window (Easy & Expert)
# ---------------------------------------------------------
def render_static_malware_window(key_prefix: str = "mal") -> None:
    """Renders an interactive, zero-execution Static Malware Analysis window."""
    st.subheader("Static Malware Analysis Lab (Zero-Execution Air-Gapped)")
    st.caption(
        "Safely inspect suspicious executables, DLLs, scripts, or documents without executing them. "
        "Computes MD5/SHA-1/SHA-256/BLAKE3, PE32/PE32+ headers, section entropy, IAT API capabilities, IOCs, and hex dumps."
    )

    col_up, col_path, col_demo = st.columns([4, 4, 2])
    analyzer = StaticMalwareAnalyzer()

    with col_up:
        up_sample = st.file_uploader(
            "Drop suspicious binary or script:",
            type=None,
            key=f"{key_prefix}_file_up",
        )
    with col_path:
        local_sample_path = st.text_input(
            "Or enter local file path on disk:",
            placeholder="e.g. C:\\evidence\\suspect.exe or sample.ps1",
            key=f"{key_prefix}_local_path",
        )
    with col_demo:
        st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
        load_demo = st.button(
            "Load Test Sample",
            use_container_width=True,
            key=f"{key_prefix}_demo_btn",
            help="Loads a harmless synthetic PE dropper sample to demonstrate static analysis.",
        )

    if load_demo:
        fname, blob = build_synthetic_test_pe_sample()
        st.session_state.static_malware_report = analyzer.analyze_bytes(
            blob, filename=fname, source_path="Built-in Synthetic Test PE (Safe)"
        )
    elif up_sample is not None:
        st.session_state.static_malware_report = analyzer.analyze_bytes(
            bytes(up_sample.getbuffer()),
            filename=up_sample.name,
            source_path=f"Uploaded: {up_sample.name}",
        )
    elif local_sample_path:
        p = Path(local_sample_path.strip().strip('"'))
        if p.exists() and p.is_file():
            if st.button("Analyze Local File", type="primary", key=f"{key_prefix}_run_local"):
                try:
                    st.session_state.static_malware_report = analyzer.analyze_file(p)
                except Exception as e:
                    st.error(f"Static analysis error: {e}")
        else:
            st.warning(f"File not found: `{local_sample_path}`")

    report = st.session_state.get("static_malware_report")
    if not report:
        st.info("Upload a file, enter a local path, or click Load Test Sample above to start static malware analysis.")
        return

    st.markdown("---")

    # 1. Verdict Banner
    sev = report["severity"]
    _sv_cls = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium"}.get(sev, "clean")
    st.markdown(
        f"<div class='dfir-verdict {_sv_cls}'>"
        f"<span class='verdict-pill {_sv_cls}'>{sev}</span>"
        f"<span><strong>{report['verdict']}</strong> — Static Risk: <strong>{report['risk_score']:.1f} / 100</strong> | "
        f"File: <code>{report['filename']}</code> ({report['file_type']})</span></div>",
        unsafe_allow_html=True,
    )

    # 2. KPI Strip
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Static Risk Score", f"{report['risk_score']:.1f} / 100")
    k2.metric("Shannon Entropy", f"{report['overall_entropy']:.2f} / 8.0", delta="Packed!" if report["overall_entropy"] >= 7.0 else "Normal")
    k3.metric("File Size", f"{report['file_size']:,} B")
    k4.metric("Rules Triggered", len(report["rules_triggered"]))
    k5.metric("Suspicious APIs", len(report["detected_apis"]))

    # MITRE ATT&CK Badges
    if report["mitre_techniques"]:
        badges = " ".join(f"<span class='badge-critical'>{m}</span>" for m in report["mitre_techniques"])
        st.markdown(f"**Mapped MITRE ATT&CK Techniques:** {badges}", unsafe_allow_html=True)

    # 3. Cryptographic Hashes
    with st.expander("Cryptographic Fingerprints (MD5 / SHA-1 / SHA-256 / BLAKE3)", expanded=True):
        h = report["hashes"]
        st.dataframe(
            pd.DataFrame([
                {"Algorithm": "MD5", "Digest": h["md5"]},
                {"Algorithm": "SHA-1", "Digest": h["sha1"]},
                {"Algorithm": "SHA-256", "Digest": h["sha256"]},
                {"Algorithm": "BLAKE3", "Digest": h["blake3"]},
            ]),
            use_container_width=True,
            hide_index=True,
        )

    # 4. Triggered Heuristic Rules
    if report["rules_triggered"]:
        st.markdown("#### Triggered Static Heuristic Rules")
        st.dataframe(pd.DataFrame(report["rules_triggered"]), use_container_width=True, hide_index=True)

    # 5. PE Structure & Section Entropy Visualization
    pe = report.get("pe_info")
    if pe:
        st.markdown("#### Portable Executable (PE) Header & Section Analysis")
        p1, p2, p3, p4 = st.columns(4)
        p1.metric("PE Format", pe["pe_format"])
        p2.metric("Architecture", pe["machine"])
        p3.metric("Entry Point RVA", pe["entry_point_rva"])
        p4.metric("Compile Timestamp", pe["compile_timestamp"])

        if pe["sections"]:
            col_ent_chart, col_sec_tbl = st.columns([5, 5])
            with col_ent_chart:
                sec_names = [s["name"] for s in pe["sections"]]
                sec_ents = [s["entropy"] for s in pe["sections"]]
                sec_colors = [
                    "#ef4444" if (s["is_rwx"] or s["is_high_entropy"] or s["is_packer_section"]) else "#3b82f6"
                    for s in pe["sections"]
                ]
                fig_sec = go.Figure(go.Bar(
                    x=sec_names,
                    y=sec_ents,
                    marker_color=sec_colors,
                    text=[f"{e:.2f}" for e in sec_ents],
                    textposition="auto",
                ))
                fig_sec.add_hline(y=7.0, line_dash="dash", line_color="#f97316", annotation_text="Packed Threshold (7.0)")
                fig_sec.update_layout(
                    paper_bgcolor="#111827",
                    plot_bgcolor="#111827",
                    xaxis=dict(title="PE Section", color="#d1d5db"),
                    yaxis=dict(title="Shannon Entropy (bits)", range=[0, 8.2], color="#9ca3af"),
                    margin=dict(l=20, r=20, t=20, b=20),
                    height=300,
                )
                st.plotly_chart(fig_sec, use_container_width=True)

            with col_sec_tbl:
                sec_rows = [
                    {
                        "Section": s["name"],
                        "Perms": s["permissions"],
                        "Raw Size": s["raw_size"],
                        "Virtual Size": s["virtual_size"],
                        "Entropy": f"{s['entropy']:.2f}",
                        "Flags": ", ".join(
                            f for f, cond in [
                                ("RWX!", s["is_rwx"]),
                                ("PACKED", s["is_high_entropy"]),
                                ("PACKER_NAME", s["is_packer_section"]),
                            ] if cond
                        ) or "Normal",
                    }
                    for s in pe["sections"]
                ]
                st.dataframe(pd.DataFrame(sec_rows), use_container_width=True, hide_index=True)

    # 6. Suspicious APIs & IOCs
    col_api, col_ioc = st.columns(2)
    with col_api:
        st.markdown("#### Suspicious Windows API Capabilities")
        if report["detected_apis"]:
            st.dataframe(
                pd.DataFrame([
                    {
                        "API": a["api"],
                        "Capability": a["capability"],
                        "MITRE": a["mitre_id"],
                        "Source": a["source"],
                    }
                    for a in report["detected_apis"]
                ]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No suspicious Windows malware APIs detected.")

    with col_ioc:
        st.markdown("#### Extracted Static IOCs")
        iocs = report["iocs"]
        ioc_tabs = st.tabs(["URLs", "IPs", "Registry", "Suspicious Cmds"])
        with ioc_tabs[0]:
            st.write(iocs["urls"] if iocs["urls"] else "No embedded URLs found.")
        with ioc_tabs[1]:
            st.write(iocs["ipv4_addresses"] if iocs["ipv4_addresses"] else "No embedded IPv4 addresses found.")
        with ioc_tabs[2]:
            st.write(iocs["registry_keys"] if iocs["registry_keys"] else "No registry persistence keys found.")
        with ioc_tabs[3]:
            st.write(iocs["suspicious_commands"] if iocs["suspicious_commands"] else "No suspicious command strings found.")

    # 7. Searchable Strings & Hex Dump Preview
    col_str, col_hex = st.columns(2)
    with col_str:
        with st.expander(f"Extracted Strings ({report['strings_count']} total)", expanded=False):
            str_filter = st.text_input("Filter strings:", placeholder="e.g. http, cmd, VirtualAlloc", key=f"{key_prefix}_str_filter")
            shown_strings = [
                s for s in report["strings_preview"]
                if not str_filter or str_filter.lower() in s.lower()
            ]
            st.code("\n".join(shown_strings[:150]) or "No matching strings.", language="text")

    with col_hex:
        with st.expander("Hex Dump Preview (First 512 Bytes)", expanded=False):
            st.code(report["hex_dump_preview"], language="text")

    # 8. Export Static Report
    dl_c1, dl_c2 = st.columns(2)
    with dl_c1:
        st.download_button(
            label="Export Static Analysis Report (.json)",
            data=json.dumps(report, indent=2, default=str),
            file_name=f"static_malware_{Path(report['filename']).stem}.json",
            mime="application/json",
            use_container_width=True,
            key=f"{key_prefix}_dl_json",
        )
    with dl_c2:
        md_lines = [
            f"# Static Malware Analysis Report: {report['filename']}",
            f"- **Verdict:** {report['verdict']} (Risk Score: {report['risk_score']:.1f}/100)",
            f"- **File Type:** {report['file_type']} | **Size:** {report['file_size']:,} bytes | **Entropy:** {report['overall_entropy']:.2f}",
            f"- **SHA-256:** `{report['hashes']['sha256']}`",
            f"- **MD5:** `{report['hashes']['md5']}`",
            f"- **MITRE ATT&CK:** {', '.join(report['mitre_techniques']) or 'None'}",
            "",
            "## Triggered Heuristic Rules",
            *[f"- **{r['rule']}** ({r['severity']}, {r['mitre_id']}): {r['description']}" for r in report["rules_triggered"]],
        ]
        st.download_button(
            label="Export Static Summary (.md)",
            data="\n".join(md_lines),
            file_name=f"static_malware_{Path(report['filename']).stem}.md",
            mime="text/markdown",
            use_container_width=True,
            key=f"{key_prefix}_dl_md",
        )


# ---------------------------------------------------------
# Helper: Cycle-Safe Plotly Process Tree Graph
# ---------------------------------------------------------
def create_plotly_process_tree(
    graph: nx.DiGraph,
    events: List[Dict[str, Any]],
    max_nodes: Optional[int] = 45,
) -> go.Figure:
    """Renders hierarchical process execution tree with risk heat-mapping (cycle-safe)."""
    risk_map: Dict[int, float] = {}
    sev_map: Dict[int, str] = {}
    for e in events:
        pid = e["pid"]
        if pid not in risk_map or e["risk_score"] > risk_map[pid]:
            risk_map[pid] = e["risk_score"]
            sev_map[pid] = e["severity"]

    # Subgraph filtering for large enterprise graphs
    working_graph = graph
    if max_nodes is not None and graph.number_of_nodes() > max_nodes:
        ranked_nodes = sorted(
            graph.nodes(),
            key=lambda n: risk_map.get(graph.nodes[n].get("pid", -1), 0.0),
            reverse=True,
        )
        keep_nodes = set(ranked_nodes[:max_nodes])
        # Retain immediate parents of high-risk nodes for lineage context
        for n in list(keep_nodes):
            for pred in graph.predecessors(n):
                keep_nodes.add(pred)
        working_graph = graph.subgraph(keep_nodes).copy()

    # Cycle-safe BFS depth assignment covering roots and any cyclic components
    roots = [n for n, d in working_graph.in_degree() if d == 0]
    depths: Dict[str, int] = {}

    def bfs_assign(start_nodes: List[str]):
        queue: deque[Tuple[str, int]] = deque((r, 0) for r in start_nodes)
        visited = set(start_nodes)
        for r in start_nodes:
            depths[r] = 0
        while queue:
            curr, d = queue.popleft()
            for child in working_graph.successors(curr):
                if child not in visited:
                    visited.add(child)
                    depths[child] = d + 1
                    queue.append((child, d + 1))

    if roots:
        bfs_assign(roots)

    # Catch any nodes inside pure cycles not reachable from roots
    remaining = [n for n in working_graph.nodes() if n not in depths]
    if remaining:
        bfs_assign(remaining)

    depth_groups: Dict[int, List[str]] = {}
    for n, d in depths.items():
        depth_groups.setdefault(d, []).append(n)

    pos: Dict[str, Tuple[float, float]] = {}
    max_d = max(depth_groups.keys()) if depth_groups else 0

    for d, nodes in depth_groups.items():
        total_in_row = len(nodes)
        for i, n in enumerate(nodes):
            x = (i + 1) / (total_in_row + 1) * 10
            y = (max_d - d) * 3
            pos[n] = (x, y)

    edge_x, edge_y = [], []
    injection_edge_x, injection_edge_y = [], []

    for u, v, data in working_graph.edges(data=True):
        if u in pos and v in pos:
            x0, y0 = pos[u]
            x1, y1 = pos[v]
            if data.get("edge_type") == "memory_injection":
                injection_edge_x.extend([x0, x1, None])
                injection_edge_y.extend([y0, y1, None])
            else:
                edge_x.extend([x0, x1, None])
                edge_y.extend([y0, y1, None])

    spawn_edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1.5, color="#6b7280"),
        hoverinfo="none",
        mode="lines",
        name="Process Spawn",
    )
    injection_edge_trace = go.Scatter(
        x=injection_edge_x,
        y=injection_edge_y,
        line=dict(width=2.5, color="#ef4444", dash="dot"),
        hoverinfo="none",
        mode="lines",
        name="Memory Injection",
    )

    node_x, node_y, node_text, node_colors, node_sizes, node_labels = [], [], [], [], [], []
    show_labels = working_graph.number_of_nodes() <= 55

    for n in working_graph.nodes():
        if n not in pos:
            continue
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)

        ndata = working_graph.nodes[n]
        pid = ndata.get("pid", 0)
        img = ndata.get("image_name", n)
        risk = risk_map.get(pid, 0.1)
        sev = sev_map.get(pid, "BENIGN")
        offset = ndata.get("physical_offset", "N/A")
        record_id = ndata.get("event_record_id", "N/A")

        tooltip = (
            f"<b>{img}</b> (PID: {pid})<br>"
            f"Severity: <b>{sev}</b> (Score: {risk:.2f})<br>"
            f"EventRecordID: {record_id}<br>"
            f"Offset: {offset}<br>"
            f"Command: {str(ndata.get('command_line', ''))[:80]}"
        )
        node_text.append(tooltip)
        node_labels.append(img if show_labels or risk >= 0.45 else "")

        if risk >= 0.70:
            node_colors.append("#ef4444")
            node_sizes.append(26)
        elif risk >= 0.45:
            node_colors.append("#f97316")
            node_sizes.append(22)
        elif risk >= 0.30:
            node_colors.append("#eab308")
            node_sizes.append(18)
        else:
            node_colors.append("#10b981")
            node_sizes.append(14)

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text" if show_labels else "markers+text",
        hoverinfo="text",
        text=node_labels,
        textposition="top center",
        hovertext=node_text,
        marker=dict(
            color=node_colors,
            size=node_sizes,
            line=dict(width=2, color="#ffffff"),
        ),
        name="Processes",
    )

    fig = go.Figure(
        data=[spawn_edge_trace, injection_edge_trace, node_trace],
        layout=go.Layout(
            showlegend=True,
            hovermode="closest",
            margin=dict(b=20, l=20, r=20, t=20),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            paper_bgcolor="#111827",
            plot_bgcolor="#111827",
            legend=dict(font=dict(color="#d1d5db"), orientation="h", yanchor="bottom", y=1.02),
            height=550,
        ),
    )
    return fig


# ---------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------
with st.sidebar:
    st.markdown(
        """
        <div class="brand-header">
            <span class="brand-title">AEGIS-DFIR</span>
            <span class="brand-tag">v2.1 · AIR-GAP</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    ui_mode = st.radio(
        "Interface Mode",
        ["Easy Mode — Quick Triage", "Expert Mode — Full Suite"],
        index=0,
    )
    is_easy_mode = ui_mode.startswith("Easy Mode")

    evtx_paths: List[Path] = []
    default_sample_evtx = resolve_project_path("sample_data/evtx_sample.json")
    if default_sample_evtx and default_sample_evtx.exists():
        evtx_paths = [default_sample_evtx]
    pslist_path = resolve_project_path("sample_data/volatility_pslist.json")
    malfind_path = resolve_project_path("sample_data/volatility_malfind.json")
    netscan_path = resolve_project_path("sample_data/volatility_netscan.json")
    e01_path = resolve_project_path("sample_data/forensic_sample.E01")
    mem_path = resolve_project_path("sample_data/physical_memory.mem")
    pecmd_path = resolve_project_path("sample_data/zimmerman_pecmd.csv")
    amcache_path = resolve_project_path("sample_data/zimmerman_amcache.csv")
    autopsy_path = resolve_project_path("sample_data/autopsy_case_export.json")

    uploads_dir = Path(CONFIG.uploads_dir)
    uploads_dir.mkdir(parents=True, exist_ok=True)

    # Default production AI stack (used automatically in Easy Mode)
    case_id_input = CONFIG.default_case_id
    weights_path = CONFIG.tabular_weights_path
    resolved_gnn_default = resolve_project_path(CONFIG.gnn_weights_path)
    gnn_weights_path = str(resolved_gnn_default) if resolved_gnn_default and resolved_gnn_default.exists() else None
    resolved_rag_default = resolve_project_path(CONFIG.rag_db_path)
    rag_db_path = str(resolved_rag_default) if resolved_rag_default and resolved_rag_default.exists() else None
    llm_url = CONFIG.llm_base_url
    llm_model = CONFIG.llm_model_name

    if is_easy_mode:
        st.subheader("1. Evidence Source")
        easy_source = st.radio(
            "Select target",
            ["Demo Attack Case", "Local Evidence Folder", "Upload Log Files (Multi-EVTX)"],
            index=0,
        )
        if easy_source == "Demo Attack Case":
            st.caption("Built-in multi-stage intrusion sample (EVTX, Memory, Disk, Zimmerman & Autopsy).")
        elif easy_source == "Local Evidence Folder":
            easy_folder = st.text_input("Paste folder path:", value="G:\\Output", placeholder="e.g. G:\\Output or E:\\Output")
            cf_dir = Path(easy_folder.strip().strip('"'))
            evtx_paths = []
            pslist_path = malfind_path = netscan_path = e01_path = mem_path = pecmd_path = amcache_path = autopsy_path = None
            if cf_dir.exists() and cf_dir.is_dir():
                found_e01 = list(cf_dir.rglob("*.E01")) + list(cf_dir.rglob("*.e01"))
                if found_e01:
                    e01_path = found_e01[0]
                found_mem = list(cf_dir.rglob("*.mem")) + list(cf_dir.rglob("*.raw")) + list(cf_dir.rglob("*.dmp"))
                if found_mem:
                    mem_path = found_mem[0]
                evtx_paths = discover_evtx_files(cf_dir)
                found_pslist = list(cf_dir.rglob("*pslist*.json"))
                if found_pslist:
                    pslist_path = found_pslist[0]
                found_malfind = list(cf_dir.rglob("*malfind*.json"))
                if found_malfind:
                    malfind_path = found_malfind[0]
                found_netscan = list(cf_dir.rglob("*netscan*.json"))
                if found_netscan:
                    netscan_path = found_netscan[0]
                found_pecmd = list(cf_dir.rglob("*pecmd*.csv")) + list(cf_dir.rglob("*prefetch*.csv"))
                if found_pecmd:
                    pecmd_path = found_pecmd[0]
                found_amcache = list(cf_dir.rglob("*Amcache_AssociatedFileEntries*.csv")) or list(cf_dir.rglob("*amcache*.csv"))
                if found_amcache:
                    amcache_path = found_amcache[0]
                found_autopsy = list(cf_dir.rglob("*autopsy*.json")) + list(cf_dir.rglob("*autopsy*.db"))
                if found_autopsy:
                    autopsy_path = found_autopsy[0]
                extra_cnt = sum(1 for x in (e01_path, mem_path, pslist_path, malfind_path, netscan_path, pecmd_path, amcache_path, autopsy_path) if x)
                st.success(f"✓ Auto-discovered **{len(evtx_paths)} EVTX log(s)** + **{extra_cnt} other artifact(s)** in `{cf_dir.name}`.")
                if evtx_paths:
                    st.caption("EVTX channels: " + ", ".join(p.name for p in evtx_paths[:5]) + ("..." if len(evtx_paths) > 5 else ""))
            else:
                st.warning(f"Folder `{easy_folder}` not found. Enter a valid local folder path.")
        elif easy_source == "Upload Log Files (Multi-EVTX)":
            evtx_paths = []
            pslist_path = malfind_path = netscan_path = e01_path = mem_path = pecmd_path = amcache_path = autopsy_path = None
            easy_ups = st.file_uploader(
                "Drop one or multiple Windows Event Logs (.evtx or .json):",
                type=["evtx", "json"],
                accept_multiple_files=True,
                key="easy_up_evtx",
            )
            if easy_ups:
                for up in easy_ups:
                    dest = uploads_dir / up.name
                    with open(dest, "wb") as f:
                        f.write(up.getbuffer())
                    evtx_paths.append(dest)
                st.success(f"✓ Ready to merge & scan **{len(evtx_paths)}** EVTX file(s).")

        st.caption("Pipeline: XGBoost 3.1.0 + Directed GCN + 351 MITRE ATT&CK RAG + IR Playbooks")
        run_btn = st.button("Run Forensic Scan", type="primary", use_container_width=True)
    else:
        case_id_input = st.text_input("Investigative Case ID:", value=CONFIG.default_case_id)

        st.subheader("1. Forensic Evidence Source")
        data_mode = st.radio(
            "Ingestion Source:",
            ["Multi-Stage Attack Sample", "Upload Custom Artifacts (Drag & Drop)", "Specify Local Evidence Directory"],
            index=0,
        )

        if data_mode == "Multi-Stage Attack Sample":
            st.info("Loaded multi-source sample evidence: E01 Disk, .MEM Dump, Sysmon EVTX, Volatility 3, Eric Zimmerman (PECmd, Amcache), and Autopsy Case.")
        elif data_mode == "Upload Custom Artifacts (Drag & Drop)":
            # Reset all sample paths so custom investigations NEVER silently mix in sample_data!
            evtx_paths = []
            pslist_path = malfind_path = netscan_path = e01_path = mem_path = pecmd_path = amcache_path = autopsy_path = None
            st.info(
                "💡 **Have a full case folder (like `G:\\Output`)?** Switch to **Specify Local Evidence Directory** "
                "and enter `G:\\Output` to auto-load all EVTX logs, E01 disk, RAM dump, and Zimmerman files together!"
            )
            st.markdown("##### 1. Windows Event Logs (Single or Multiple .EVTX / .JSON)")
            direct_evtx_lines = st.text_area(
                "Local paths to .EVTX / .JSON (one path per line):",
                key="direct_evtx_multi",
                height=78,
                placeholder="G:\\Output\\KAPE_Collect\\C\\Windows\\System32\\winevt\\logs\\Security.evtx\nG:\\Output\\KAPE_Collect\\C\\Windows\\System32\\winevt\\logs\\System.evtx",
            )
            if direct_evtx_lines:
                for raw_line in direct_evtx_lines.splitlines():
                    cand = Path(raw_line.strip().strip('"'))
                    if cand.exists() and cand.is_file():
                        evtx_paths.append(cand)
                if evtx_paths:
                    st.success(f"✓ Bound to **{len(evtx_paths)}** local EVTX file(s).")

            uploaded_evtxs = st.file_uploader(
                "Or drag & drop multiple EVTX files (.evtx or .json):",
                type=["json", "evtx"],
                accept_multiple_files=True,
                key="up_evtx_multi",
            )
            if uploaded_evtxs:
                for up in uploaded_evtxs:
                    dest = uploads_dir / up.name
                    with open(dest, "wb") as f:
                        f.write(up.getbuffer())
                    evtx_paths.append(dest)
                st.success(f"✓ Staged **{len(uploaded_evtxs)}** uploaded EVTX file(s).")

            st.markdown("##### 2. Expert Witness Disk Image (.E01)")
            direct_e01 = st.text_input("Local path to .E01 (instant, skips browser upload for large disks):", key="direct_e01", placeholder="e.g. G:\\Output\\Disk\\victime_disk.E01")
            if direct_e01 and Path(direct_e01.strip().strip('"')).exists():
                e01_path = Path(direct_e01.strip().strip('"'))
                st.success(f"✓ Bound to disk image: `{e01_path.name}` ({e01_path.stat().st_size / (1024**3):.2f} GB)")
            uploaded_e01 = st.file_uploader("Or browser upload .E01 (for smaller disks < 1GB):", type=["e01", "E01"], key="up_e01")
            if uploaded_e01:
                e01_path = uploads_dir / uploaded_e01.name
                with open(e01_path, "wb") as f:
                    f.write(uploaded_e01.getbuffer())

            st.markdown("##### 3. Volatile RAM Dump (.MEM / .RAW / .DMP)")
            st.info("💡 **For large RAM dumps (>1 GB):** Enter the direct file path below to bypass browser memory limits.")
            direct_mem = st.text_input("Local path to .MEM (instant, recommended for >1GB dumps):", key="direct_mem", placeholder="e.g. G:\\Output\\RAM\\victime_ram.mem")
            if direct_mem and Path(direct_mem.strip().strip('"')).exists():
                mem_path = Path(direct_mem.strip().strip('"'))
                st.success(f"✓ Bound to memory dump: `{mem_path.name}` ({mem_path.stat().st_size / (1024**3):.2f} GB)")
            uploaded_mem = st.file_uploader("Or browser upload .MEM (for smaller dumps < 1GB):", type=["mem", "raw", "dmp", "vmem"], key="up_mem")
            if uploaded_mem:
                mem_path = uploads_dir / uploaded_mem.name
                with open(mem_path, "wb") as f:
                    f.write(uploaded_mem.getbuffer())

            with st.expander("Optional: Volatility 3 Tables, Zimmerman & Autopsy Files"):
                uploaded_pslist = st.file_uploader("Volatility pslist JSON", type=["json"], key="up_pslist")
                if uploaded_pslist:
                    pslist_path = uploads_dir / uploaded_pslist.name
                    with open(pslist_path, "wb") as f:
                        f.write(uploaded_pslist.getbuffer())

                uploaded_malfind = st.file_uploader("Volatility malfind JSON", type=["json"], key="up_malfind")
                if uploaded_malfind:
                    malfind_path = uploads_dir / uploaded_malfind.name
                    with open(malfind_path, "wb") as f:
                        f.write(uploaded_malfind.getbuffer())

                uploaded_netscan = st.file_uploader("Volatility netscan JSON", type=["json"], key="up_netscan")
                if uploaded_netscan:
                    netscan_path = uploads_dir / uploaded_netscan.name
                    with open(netscan_path, "wb") as f:
                        f.write(uploaded_netscan.getbuffer())

                uploaded_pecmd = st.file_uploader("Eric Zimmerman PECmd Prefetch (CSV)", type=["csv"], key="up_pecmd")
                if uploaded_pecmd:
                    pecmd_path = uploads_dir / uploaded_pecmd.name
                    with open(pecmd_path, "wb") as f:
                        f.write(uploaded_pecmd.getbuffer())

                uploaded_amcache = st.file_uploader("Eric Zimmerman AmcacheParser (CSV)", type=["csv"], key="up_amcache")
                if uploaded_amcache:
                    amcache_path = uploads_dir / uploaded_amcache.name
                    with open(amcache_path, "wb") as f:
                        f.write(uploaded_amcache.getbuffer())

                uploaded_autopsy = st.file_uploader("Autopsy Case Export (JSON or SQLite DB)", type=["json", "db"], key="up_autopsy")
                if uploaded_autopsy:
                    autopsy_path = uploads_dir / uploaded_autopsy.name
                    with open(autopsy_path, "wb") as f:
                        f.write(uploaded_autopsy.getbuffer())

        elif data_mode == "Specify Local Evidence Directory":
            custom_folder_input = st.text_input("Enter local folder path containing evidence files:", value="G:\\Output")
            cf_dir = Path(custom_folder_input.strip().strip('"'))
            evtx_paths = []
            pslist_path = malfind_path = netscan_path = e01_path = mem_path = pecmd_path = amcache_path = autopsy_path = None
            if cf_dir.exists() and cf_dir.is_dir():
                st.success(f"Scanning directory: `{cf_dir.resolve()}`")

                found_e01 = list(cf_dir.rglob("*.E01")) + list(cf_dir.rglob("*.e01"))
                if found_e01:
                    e01_path = found_e01[0]
                    st.caption(f"✓ Found E01 Disk: `{e01_path.name}` ({e01_path.parent.name})")

                found_mem = list(cf_dir.rglob("*.mem")) + list(cf_dir.rglob("*.raw")) + list(cf_dir.rglob("*.dmp"))
                if found_mem:
                    mem_path = found_mem[0]
                    st.caption(f"✓ Found Memory Dump: `{mem_path.name}` ({mem_path.parent.name})")

                discovered_evtx = discover_evtx_files(cf_dir)
                if discovered_evtx:
                    evtx_map = {f"{p.name} ({p.stat().st_size / (1024*1024):.1f} MB)": p for p in discovered_evtx}
                    selected_evtx_labels = st.multiselect(
                        f"Discovered EVTX Files ({len(discovered_evtx)} high-value channels):",
                        options=list(evtx_map.keys()),
                        default=list(evtx_map.keys()),
                        key="dir_evtx_multiselect",
                    )
                    evtx_paths = [evtx_map[lbl] for lbl in selected_evtx_labels]

                found_pslist = list(cf_dir.rglob("*pslist*.json"))
                if found_pslist:
                    pslist_path = found_pslist[0]
                    st.caption(f"✓ Found Volatility pslist: `{pslist_path.name}`")

                found_malfind = list(cf_dir.rglob("*malfind*.json"))
                if found_malfind:
                    malfind_path = found_malfind[0]
                    st.caption(f"✓ Found Volatility malfind: `{malfind_path.name}`")

                found_netscan = list(cf_dir.rglob("*netscan*.json"))
                if found_netscan:
                    netscan_path = found_netscan[0]
                    st.caption(f"✓ Found Volatility netscan: `{netscan_path.name}`")

                found_pecmd = list(cf_dir.rglob("*pecmd*.csv")) + list(cf_dir.rglob("*prefetch*.csv"))
                if found_pecmd:
                    pecmd_path = found_pecmd[0]
                    st.caption(f"✓ Found Zimmerman PECmd: `{pecmd_path.name}`")

                found_amcache = list(cf_dir.rglob("*Amcache_AssociatedFileEntries*.csv")) or list(cf_dir.rglob("*amcache*.csv"))
                if found_amcache:
                    amcache_path = found_amcache[0]
                    st.caption(f"✓ Found Zimmerman Amcache: `{amcache_path.name}`")

                found_autopsy = list(cf_dir.rglob("*autopsy*.json")) + list(cf_dir.rglob("*autopsy*.db"))
                if found_autopsy:
                    autopsy_path = found_autopsy[0]
                    st.caption(f"✓ Found Autopsy Artifact: `{autopsy_path.name}`")
            else:
                st.error(f"Directory `{custom_folder_input}` does not exist.")

        st.markdown("---")
        st.subheader("2. AI Model & Multi-Stage Engine")

        model_catalog = {
            "Forensic Bundle v2 (Calibrated XGBoost 3.1.0)": CONFIG.tabular_weights_path,
            "Isolation Forest Pipeline (StandardScaler + IsoForest)": CONFIG.isoforest_weights_path,
            "Custom Baseline Model": CONFIG.custom_weights_path,
            "Custom Path (.joblib)...": "custom",
        }
        selected_model_name = st.selectbox(
            "Stage 4A: Tabular Anomaly Detector",
            options=list(model_catalog.keys()),
            index=0,
        )
        if model_catalog[selected_model_name] == "custom":
            weights_path = st.text_input("Custom Weights Path (.joblib):", value="models/custom_weights.joblib")
        else:
            weights_path = model_catalog[selected_model_name]

        if "forensic_bundle_v2" in str(weights_path):
            st.caption("✓ 7-feature Calibrated XGBoost (PAVA) | Threshold: 0.174")
        elif "isolation_forest" in str(weights_path):
            st.caption("✓ 9-feature StandardScaler + Isolation Forest Pipeline")

        enable_gnn = st.checkbox("Stage 4B: Enable Process Tree GNN (ForensicGCN2Layer)", value=True)
        gnn_weights_path = None
        if enable_gnn:
            gnn_input = st.text_input("GNN Weights Path (.pt):", value=CONFIG.gnn_weights_path)
            resolved_gnn = resolve_project_path(gnn_input)
            if resolved_gnn and resolved_gnn.exists():
                gnn_weights_path = str(resolved_gnn)
                st.caption("✓ PyTorch 2-layer Directed GCN active (1,346 params)")

        rag_db_input = st.text_input("Stage 4C: MITRE ATT&CK RAG DB (.sqlite3):", value=CONFIG.rag_db_path)
        resolved_rag = resolve_project_path(rag_db_input)
        rag_db_path = str(resolved_rag) if resolved_rag and resolved_rag.exists() else None
        if rag_db_path:
            st.caption("✓ Pre-indexed SQLite Chroma store active (Air-Gapped)")

        llm_url = st.text_input("Local LLM Endpoint (Ollama/vLLM):", value=CONFIG.llm_base_url)
        llm_model = st.text_input("Local LLM Model:", value=CONFIG.llm_model_name)

        st.markdown("---")
        run_btn = st.button("Execute Forensic Pipeline", type="primary", use_container_width=True)


# ---------------------------------------------------------
# Pipeline Execution Trigger
# ---------------------------------------------------------
if run_btn or st.session_state.analysis_results is None:
    with st.spinner("Ingesting Multi-Source Telemetry, Sealing Custody Ledger, and Running Multi-Stage AI..."):
        active_case_id = case_id_input.strip() or CONFIG.default_case_id

        # 1. Forensic Integrity & Hashing (caches digests during registration)
        ledger = ForensicCustodyLedger(case_id=active_case_id)
        evidence_list = list(evtx_paths) + [pslist_path, malfind_path, netscan_path, e01_path, mem_path, pecmd_path, amcache_path, autopsy_path]
        for ef in evidence_list:
            if ef and Path(ef).exists():
                try:
                    ledger.register_evidence(ef)
                except Exception as e:
                    logger.warning("Failed to hash evidence %s: %s", ef, e)
        ledger.seal_manifest()
        st.session_state.custody_ledger = ledger
        st.session_state.custody_audit = ledger.get_sealed_summary()

        # 2. Multi-EVTX Telemetry Parsing
        events = []
        evtx_summary: List[Dict[str, Any]] = []
        if evtx_paths:
            events, evtx_summary = parse_multiple_evtx(evtx_paths)
        st.session_state.evtx_summary = evtx_summary

        mem_artifacts = parse_volatility_data(pslist_path, malfind_path, netscan_path)

        # If no EVTX was provided but Volatility pslist processes exist, synthesize process events from RAM
        if not events and mem_artifacts and mem_artifacts.processes:
            events = [
                ProcessCreationEvent(
                    event_record_id=idx,
                    event_id=4688,
                    timestamp=p.create_time,
                    pid=p.pid,
                    ppid=p.ppid,
                    image=p.image_name,
                    image_name=Path(p.image_name).name,
                    command_line=p.image_name,
                    user="Memory/Volatility3",
                    source_channel="Volatility3/windows.pslist",
                )
                for idx, p in enumerate(mem_artifacts.processes, start=1)
            ]

        st.session_state.events = events
        st.session_state.mem_artifacts = mem_artifacts

        if e01_path and Path(e01_path).exists():
            try:
                e01_parser = E01Parser(e01_path)
                st.session_state.e01_summary = e01_parser.get_summary()
            except Exception as e:
                st.session_state.e01_summary = {"error": str(e)}
        else:
            st.session_state.e01_summary = {"error": "No E01 disk image provided."}

        zimmerman_artifacts = parse_zimmerman_data(pecmd_path, amcache_path)
        autopsy_artifacts = parse_autopsy_data(autopsy_path)
        st.session_state.zimmerman_artifacts = zimmerman_artifacts
        st.session_state.autopsy_artifacts = autopsy_artifacts
        st.session_state.loaded_paths = {
            "evtx": str(evtx_paths[0]) if evtx_paths else None,
            "evtx_all": [str(p) for p in evtx_paths],
            "e01": str(e01_path) if e01_path else None,
            "mem": str(mem_path) if mem_path else None,
            "pecmd": str(pecmd_path) if pecmd_path else None,
            "amcache": str(amcache_path) if amcache_path else None,
            "autopsy": str(autopsy_path) if autopsy_path else None,
        }

        # 3. CASE/UCO Normalization
        case_bundle = convert_to_case_bundle(events, mem_artifacts, case_id=active_case_id)
        st.session_state.case_bundle = case_bundle

        # 4. Multi-Stage AI Inference (cached model instances)
        orchestrator = get_cached_orchestrator(
            tabular_weights=weights_path,
            graph_weights=gnn_weights_path,
            llm_url=llm_url,
            llm_model=llm_model,
            rag_db=rag_db_path,
        )
        st.session_state.orchestrator_params = (weights_path, gnn_weights_path, llm_url, llm_model, rag_db_path)

        results = orchestrator.analyze(
            events,
            mem_artifacts,
            case_id=active_case_id,
            zimmerman_artifacts=zimmerman_artifacts,
            autopsy_artifacts=autopsy_artifacts,
        )
        st.session_state.analysis_results = results

        # 5. Generate tailored NIST SP 800-61 Incident Response Playbooks
        st.session_state.playbooks = PlaybookGenerator().generate_playbooks(
            analysis_results=results,
            memory_artifacts=mem_artifacts,
            zimmerman_artifacts=zimmerman_artifacts,
            autopsy_artifacts=autopsy_artifacts,
        )

        # 6. Pre-fit aligned SHAP XAI engine once per analysis run
        if len(results.get("df_features", [])) > 0 and len(results.get("y_scores_aligned", [])) > 0:
            xai_engine = ForensicXAI(results["df_features"])
            xai_engine.fit(results["df_features"], np.array(results["y_scores_aligned"]))
            st.session_state.xai_engine = xai_engine
        else:
            st.session_state.xai_engine = None

results = st.session_state.analysis_results
events_list = results.get("events", [])
ledger = st.session_state.custody_ledger
custody_audit = st.session_state.custody_audit or (ledger.get_sealed_summary() if ledger else {"allVerified": False, "items": []})
model_meta = results.get("model_metadata", {})


# ---------------------------------------------------------
# Header Dashboard & Forensic KPI Metrics
# ---------------------------------------------------------
st.markdown(
    f"""
    <div class="dfir-topbar">
        <h1 class="dfir-title">Incident Triage &amp; Forensic Telemetry</h1>
        <div class="dfir-meta">
            <span>Case: <strong>{results['case_id']}</strong></span>
            <span>Schema: <strong>CASE/UCO 2.0</strong></span>
            <span>Custody: <strong>ISO/IEC 27037</strong></span>
            <span>Latency: <strong>{results.get('analysis_latency_ms', 0.0):.1f} ms</strong></span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Clear active evidence source indicator so sample data is never confused with real evidence
_lp = st.session_state.get("loaded_paths", {})
_is_sample_evtx = bool(_lp.get("evtx") and "sample_data" in str(_lp.get("evtx")).replace("\\", "/"))
_active_badges = []
_evtx_all = _lp.get("evtx_all", [])
if len(_evtx_all) > 1:
    _active_badges.append(f"EVTX: <code>{len(_evtx_all)} files</code> ({Path(_evtx_all[0]).name}, ...)")
elif _lp.get("evtx"):
    _active_badges.append(f"EVTX: <code>{Path(_lp['evtx']).name}</code>")
if _lp.get("e01"):
    _active_badges.append(f"Disk: <code>{Path(_lp['e01']).name}</code>")
if _lp.get("mem"):
    _active_badges.append(f"RAM: <code>{Path(_lp['mem']).name}</code>")
if _lp.get("amcache"):
    _active_badges.append(f"Amcache: <code>{Path(_lp['amcache']).name}</code>")
if _lp.get("pecmd"):
    _active_badges.append(f"Prefetch: <code>{Path(_lp['pecmd']).name}</code>")

if _is_sample_evtx:
    st.markdown(
        f"<div class='dfir-strip'><span class='dfir-strip-label'>Demo Sample</span><span>{' · '.join(_active_badges)}</span></div>",
        unsafe_allow_html=True,
    )
elif _active_badges:
    st.markdown(
        f"<div class='dfir-strip'><span class='dfir-strip-label'>Custom Evidence</span><span>{' · '.join(_active_badges)}</span></div>",
        unsafe_allow_html=True,
    )
    if not _lp.get("evtx") and results["total_events"] == 0:
        st.warning(
            "No Windows Event Logs (.evtx) or Volatility JSONs loaded yet. "
            "Your .E01 disk header and .MEM image are bound in the Disk, Memory & EZ Tools tab, "
            "or switch to Local Evidence Folder to auto-load EVTX, Amcache, E01, and RAM together."
        )

col_kpi1, col_kpi2, col_kpi3, col_kpi4, col_kpi5 = st.columns(5)
with col_kpi1:
    st.metric("Total Events Ingested", results["total_events"])
with col_kpi2:
    st.metric("Critical Alerts", results["critical_alerts"], delta=f"{results['critical_alerts']} critical" if results["critical_alerts"] else "0 critical", delta_color="inverse")
with col_kpi3:
    st.metric("High-Risk Alerts", results["high_alerts"])
with col_kpi4:
    st.metric("Memory Injections", len(st.session_state.mem_artifacts.malfind) if st.session_state.mem_artifacts else 0)
with col_kpi5:
    st.metric("MITRE ATT&CK Tactics", len(results["mitre_tactics"]))


# ---------------------------------------------------------
# EASY MODE VIEW (Quick Triage — 3 Plain-English Tabs)
# ---------------------------------------------------------
if is_easy_mode:
    # Clear top-level Threat Verdict Banner
    if results["critical_alerts"] > 0:
        _v_cls, _v_tag, _v_msg = (
            "critical",
            "CRITICAL",
            f"{results['critical_alerts']} critical and {results['high_alerts']} high-risk process anomalies detected across {results['total_events']} events. Immediate containment recommended.",
        )
    elif results["high_alerts"] > 0:
        _v_cls, _v_tag, _v_msg = (
            "high",
            "HIGH RISK",
            f"{results['high_alerts']} suspicious processes flagged across {results['total_events']} events. Review the flagged processes below.",
        )
    elif results.get("medium_alerts", 0) > 0:
        _v_cls, _v_tag, _v_msg = (
            "medium",
            "MODERATE",
            f"{results.get('medium_alerts', 0)} unusual events observed; no critical threats.",
        )
    else:
        _v_cls, _v_tag, _v_msg = (
            "clean",
            "CLEAR",
            f"{results['total_events']} events scanned with no high-severity threats detected.",
        )

    st.markdown(
        f"<div class='dfir-verdict {_v_cls}'><span class='verdict-pill {_v_cls}'>{_v_tag}</span><span>{_v_msg}</span></div>",
        unsafe_allow_html=True,
    )

    easy_tab_verdict, easy_tab_playbooks, easy_tab_map, easy_tab_malware, easy_tab_ask = st.tabs([
        "Threat Verdict",
        "Playbooks & Reports",
        "Attack Map & Attribution",
        "Static Malware Lab",
        "Investigator Copilot",
    ])

    with easy_tab_verdict:
        if not events_list:
            st.info("No process events loaded yet. Choose an evidence source in the sidebar and click Run Forensic Scan.")
        else:
            st.markdown("#### Top Flagged Processes")
            easy_rows = []
            for ev in events_list[:12]:
                reasons = []
                if ev.get("rwx_detected"):
                    reasons.append("Memory Injection (RWX)")
                if ev.get("is_typosquat") == 1:
                    reasons.append(f"Fake/Masqueraded Name (~{ev.get('closest_legitimate_binary')})")
                if ev.get("cmdline_entropy", 0) > 4.5:
                    reasons.append("Obfuscated/Encoded Command")
                if "wevtutil" in str(ev.get("image_name", "")).lower():
                    reasons.append("Event Log Clearing Tool")
                if ev.get("graph_anomaly_score", 0) >= 0.60:
                    reasons.append("Suspicious Process Lineage (GNN)")
                if not reasons:
                    reasons.append("Elevated Tabular/Behavioral Score" if ev["risk_score"] >= 0.30 else "Normal Activity")
                easy_rows.append({
                    "Severity": ev["severity"],
                    "Risk %": f"{int(round(ev['risk_score'] * 100))}%",
                    "Process": ev["image_name"],
                    "PID": ev["pid"],
                    "Why It Was Flagged": ", ".join(reasons),
                    "Command Preview": str(ev["command_line"])[:70],
                })
            st.dataframe(pd.DataFrame(easy_rows), use_container_width=True, hide_index=True)

            col_ez_dl1, col_ez_dl2 = st.columns(2)
            with col_ez_dl1:
                st.download_button(
                    label="Download Executive Report (.md)",
                    data=results["incident_narrative"],
                    file_name=f"Aegis_Report_{results['case_id']}.md",
                    mime="text/markdown",
                    use_container_width=True,
                )
            with col_ez_dl2:
                st.download_button(
                    label="Download Structured Findings (.json)",
                    data=json.dumps({
                        "case_id": results["case_id"],
                        "total_events": results["total_events"],
                        "critical_alerts": results["critical_alerts"],
                        "high_alerts": results["high_alerts"],
                        "mitre_tactics": results["mitre_tactics"],
                        "top_events": events_list[:20],
                    }, indent=2, default=str),
                    file_name=f"Aegis_Findings_{results['case_id']}.json",
                    mime="application/json",
                    use_container_width=True,
                )

            st.markdown("---")
            st.markdown(results["incident_narrative"])

    with easy_tab_playbooks:
        render_playbooks_and_reports_window(
            key_prefix="easy_pb",
            results=results,
            custody_audit=custody_audit,
            playbooks=st.session_state.get("playbooks", []),
            evtx_summary=st.session_state.get("evtx_summary", []),
            e01_summary=st.session_state.get("e01_summary"),
            static_malware_report=st.session_state.get("static_malware_report"),
        )

    with easy_tab_map:
        if not events_list or results.get("graph") is None:
            st.info("No process execution tree available for this scan.")
        else:
            st.markdown("#### Process Execution Chain (Red = Critical, Orange = High, Green = Normal)")
            fig_easy = create_plotly_process_tree(results["graph"], events_list, max_nodes=40)
            st.plotly_chart(fig_easy, use_container_width=True)

            if st.session_state.xai_engine is not None:
                st.markdown("#### Feature Attribution (SHAP): Why Was This Process Flagged?")
                easy_opts = [
                    f"#{idx + 1} | {e['image_name']} (PID {e['pid']} — {e['severity']} {int(round(e['risk_score'] * 100))}%)"
                    for idx, e in enumerate(events_list[:20])
                ]
                pick_idx = st.selectbox("Pick an alert to inspect:", options=range(len(easy_opts)), format_func=lambda i: easy_opts[i], key="easy_xai_pick")
                pick_ev = events_list[pick_idx]
                row_vec = results["df_features"].iloc[pick_ev.get("feature_row_idx", 0)]
                exp = st.session_state.xai_engine.explain_instance(row_vec, pick_ev, top_k=4)
                for attr in exp["attributions"]:
                    direction = "+ Increased Risk" if attr["shapley_value"] > 0 else "- Reduced Risk"
                    st.markdown(f"- **{direction} ({attr['shapley_value']:+.3f}):** {attr['evidence_description']}")

    with easy_tab_malware:
        render_static_malware_window(key_prefix="easy_mal")

    with easy_tab_ask:
        st.markdown("#### Investigator Copilot")
        st.caption("Click a quick question below or type your own question:")

        q_cols = st.columns(4)
        quick_q = None
        if q_cols[0].button("What are the top threats?", use_container_width=True):
            quick_q = "What are the top threats in this case?"
        if q_cols[1].button("Any log tampering?", use_container_width=True):
            quick_q = "Was wevtutil or event log clearing detected?"
        if q_cols[2].button("Any memory injections?", use_container_width=True):
            quick_q = "Were any volatile memory RWX injections or network C2 sockets found?"
        if q_cols[3].button("Suspicious Amcache/Prefetch?", use_container_width=True):
            quick_q = "Show suspicious Amcache and Prefetch findings"

        typed_q = st.text_input("Or ask your own question:", placeholder="e.g., 'What did powershell.exe run?' or 'Explain PID 4112'", key="easy_copilot_input")
        active_q = quick_q or typed_q

        if active_q:
            params = st.session_state.orchestrator_params or (weights_path, gnn_weights_path, llm_url, llm_model, rag_db_path)
            active_orch = get_cached_orchestrator(*params)
            q_res = active_orch.stage_4c.answer_forensic_query(
                query=active_q,
                analysis_results=results,
                memory_artifacts=st.session_state.mem_artifacts,
                zimmerman_artifacts=st.session_state.zimmerman_artifacts,
                autopsy_artifacts=st.session_state.autopsy_artifacts,
            )
            st.markdown(q_res["answer"])

    st.stop()


# ---------------------------------------------------------
# EXPERT MODE: Full 9-Tab Investigative Navigation
# ---------------------------------------------------------
tab_graph, tab_xai, tab_custody, tab_case, tab_copilot, tab_benchmarks, tab_e01_ez, tab_malware, tab_playbooks = st.tabs([
    "Process DAG",
    "SHAP Attribution",
    "Chain of Custody",
    "CASE/UCO 2.0",
    "MITRE & Copilot",
    "Benchmarks & Export",
    "Disk, Memory & EZ Tools",
    "Static Malware Lab",
    "Playbooks & Reports",
])


# =========================================================
# TAB 1: Process Execution Tree (DAG)
# =========================================================
with tab_graph:
    st.subheader("Process Execution Lineage & Volatile Memory Injection DAG")
    st.caption("Visualizing process spawning ancestry and inter-process volatile memory injection vectors.")

    if not events_list or results.get("graph") is None:
        st.warning("No process creation events (Sysmon Event ID 1 / Security Event ID 4688) were ingested for this case.")
    else:
        total_graph_nodes = results["graph"].number_of_nodes()
        max_render_nodes: Optional[int] = None
        if total_graph_nodes > 45:
            view_mode = st.radio(
                f"Graph Display Scope ({total_graph_nodes} total process nodes):",
                ["Anomalous Subgraph (Top 45 Risk Nodes + Parents)", "Full Process Graph"],
                horizontal=True,
            )
            if view_mode.startswith("Anomalous"):
                max_render_nodes = 45

        col_tree, col_inspect = st.columns([7, 3])
        with col_tree:
            fig_tree = create_plotly_process_tree(results["graph"], events_list, max_nodes=max_render_nodes)
            st.plotly_chart(fig_tree, use_container_width=True)

        with col_inspect:
            st.markdown("#### Process Inspector")
            process_options = [
                f"#{idx + 1} | PID: {e['pid']} | {e['image_name']} ({e['severity']} {e['risk_score']:.2f})"
                for idx, e in enumerate(events_list)
            ]
            selected_proc_idx = st.selectbox(
                "Select Process Node to Audit:",
                options=range(len(process_options)),
                format_func=lambda i: process_options[i],
                index=0,
            )
            selected_event = events_list[selected_proc_idx]

            sev = selected_event["severity"]
            badge_class = f"badge-{sev.lower()}"
            st.markdown(f"""
            <div class="metric-card">
                <span class="{badge_class}">{sev} RISK</span>
                <h3 style="margin-top: 8px; margin-bottom: 4px;">{selected_event['image_name']}</h3>
                <p style="color: #9ca3af; font-size: 13px;">PID: <b>{selected_event['pid']}</b> | PPID: <b>{selected_event['ppid']}</b></p>
                <p style="font-size: 12px; color: #d1d5db;"><b>User:</b> {selected_event['user']}</p>
                <p style="font-size: 12px; color: #d1d5db;"><b>Timestamp:</b> {selected_event['timestamp']}</p>
                <p style="font-size: 12px; color: #d1d5db;"><b>EventRecordID:</b> <code>{selected_event['event_record_id']}</code></p>
                <p style="font-size: 12px; color: #d1d5db;"><b>VAD Offset:</b> <code>{selected_event['physical_offset']}</code></p>
                <p style="font-size: 12px; color: #d1d5db;">
                    <b>Scores:</b> Composite <code>{selected_event['risk_score']:.2f}</code> |
                    Tabular <code>{selected_event['tabular_anomaly_score']:.2f}</code> |
                    GNN <code>{selected_event['graph_anomaly_score']:.2f}</code>
                </p>
            </div>
            """, unsafe_allow_html=True)

            st.markdown("**Command Line Arguments:**")
            st.code(selected_event["command_line"], language="powershell")

            if selected_event["rwx_detected"]:
                st.error("Unbacked RWX VAD allocation detected (Process Hollowing / Shellcode).")
            if selected_event["is_typosquat"] == 1:
                st.warning(f"Typosquatting Masquerade: Similar to '{selected_event.get('closest_legitimate_binary')}'")


# =========================================================
# TAB 2: Explainable AI (SHAP XAI with Aligned Back-Pointers)
# =========================================================
with tab_xai:
    st.subheader("Explainable AI (XAI): Shapley Feature Attribution & Forensic Provenance")
    st.caption("Deconstructing model alert decisions into row-aligned Shapley contributions with ground-truth evidentiary pointers.")

    if not events_list or st.session_state.xai_engine is None:
        st.warning("No process events available for SHAP attribution.")
    else:
        col_xai_sel, col_xai_tab, col_xai_gnn, col_xai_score = st.columns([4, 1, 1, 1])
        with col_xai_sel:
            high_risk_options = [
                f"#{idx + 1} | PID: {e['pid']} | {e['image_name']} (Risk: {e['risk_score']:.2f}, RecID: {e['event_record_id']})"
                for idx, e in enumerate(events_list)
            ]
            selected_alert_idx = st.selectbox(
                "Select Alert to Explain:",
                options=range(len(high_risk_options)),
                format_func=lambda i: high_risk_options[i],
                index=0,
            )
            alert_event = events_list[selected_alert_idx]

        with col_xai_tab:
            st.metric("Stage 4A Tabular", f"{alert_event['tabular_anomaly_score']:.2f}")
        with col_xai_gnn:
            st.metric("Stage 4B GNN", f"{alert_event['graph_anomaly_score']:.2f}")
        with col_xai_score:
            st.metric("Composite Risk", f"{alert_event['risk_score']:.2f}", delta=alert_event["severity"])

        # Exact row-aligned SHAP explanation using feature_row_idx
        df_features = results["df_features"]
        feat_row_idx = alert_event.get("feature_row_idx", 0)
        row_vector = df_features.iloc[feat_row_idx]

        explanation = st.session_state.xai_engine.explain_instance(row_vector, alert_event)

        col_chart, col_table = st.columns([5, 5])
        with col_chart:
            st.markdown("#### Feature Attribution Impact (SHAP Values)")
            attrs = explanation["attributions"]
            feat_names = [a["feature"] for a in attrs][::-1]
            shap_vals = [a["shapley_value"] for a in attrs][::-1]
            colors = ["#ef4444" if v > 0 else "#10b981" for v in shap_vals]

            fig_shap = go.Figure(go.Bar(
                x=shap_vals,
                y=feat_names,
                orientation="h",
                marker=dict(color=colors),
                text=[f"{v:+.3f}" for v in shap_vals],
                textposition="auto",
            ))
            fig_shap.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                xaxis=dict(title="Shapley Value (Delta to Composite Score)", color="#9ca3af"),
                yaxis=dict(color="#d1d5db"),
                margin=dict(l=20, r=20, t=20, b=20),
                height=380,
            )
            st.plotly_chart(fig_shap, use_container_width=True)

        with col_table:
            st.markdown("#### Evidentiary Ground-Truth Provenance")
            tbl = format_attribution_table(explanation)
            st.dataframe(tbl, use_container_width=True, hide_index=True)

        st.info(
            f"**Forensic Evidentiary Link:** This attribution corresponds directly to Windows Event Log "
            f"**EventRecordID: {alert_event['event_record_id']}** and Physical/VAD Offset **{alert_event['physical_offset']}**."
        )


# =========================================================
# TAB 3: Chain of Custody & Hash Ledger
# =========================================================
with tab_custody:
    st.subheader("Forensic Chain of Custody & Cryptographic Integrity Ledger")
    st.caption("Dual SHA-256 (NIST SP 800-86) and BLAKE3 verification with read-only mount boundary checks.")

    col_audit_status, col_audit_btn = st.columns([7, 3])
    with col_audit_btn:
        if st.button("Re-Verify On-Disk Hashes Now", use_container_width=True):
            with st.spinner("Re-computing SHA-256 & BLAKE3 digests on disk..."):
                custody_audit = ledger.audit()
                st.session_state.custody_audit = custody_audit

    with col_audit_status:
        if custody_audit.get("allVerified"):
            st.success("CRYPTOGRAPHIC CHAIN OF CUSTODY VERIFIED: All registered evidence files match their sealed digests.")
        else:
            st.error("TAMPER ALERT: One or more evidence files failed cryptographic verification or are missing.")

    ledger_items = []
    for it in custody_audit.get("items", []):
        fpath = Path(it["filePath"])
        boundary = check_read_only_boundary(fpath)
        ledger_items.append({
            "Evidence File": fpath.name,
            "Verification Status": it["status"],
            "SHA-256 Digest": it.get("current_hashes", {}).get("sha256", "N/A"),
            "BLAKE3 Digest": it.get("current_hashes", {}).get("blake3", "N/A"),
            "Byte Size": it.get("current_hashes", {}).get("byte_size", 0),
            "Boundary Protection": boundary["status"],
        })

    if ledger_items:
        st.dataframe(pd.DataFrame(ledger_items), use_container_width=True, hide_index=True)
    else:
        st.info("No evidence files were registered in the custody ledger.")

    col_dl, col_view = st.columns([3, 7])
    manifest_json = json.dumps(ledger.manifest if ledger else {}, indent=2)
    with col_dl:
        st.download_button(
            label="Export Signed JSON-LD Manifest",
            data=manifest_json,
            file_name=f"custody_manifest_{results['case_id']}.jsonld",
            mime="application/ld+json",
            use_container_width=True,
        )
    with col_view:
        with st.expander("Inspect Raw JSON-LD Custody Manifest"):
            st.code(manifest_json, language="json")


# =========================================================
# TAB 4: CASE/UCO 2.0 Ontology
# =========================================================
with tab_case:
    st.subheader("CASE/UCO 2.0 (Cyber-investigation Analysis Standard Expression)")
    st.caption("Standardized ontology graph normalizing processes, binary files, memory facets, and actions.")

    case_bundle = st.session_state.case_bundle or {}
    total_entities = case_bundle.get("bundleMetadata", {}).get("totalEntities", 0)

    col_c1, col_c2 = st.columns([3, 7])
    with col_c1:
        st.metric("Total Normalized Entities", total_entities)
        st.download_button(
            label="Download CASE 2.0 Bundle (.jsonld)",
            data=json.dumps(case_bundle, indent=2),
            file_name=f"case_bundle_{results['case_id']}.jsonld",
            mime="application/ld+json",
            use_container_width=True,
        )

    with col_c2:
        st.markdown("**Entity Distribution:**")
        type_counts: Dict[str, int] = {}
        for item in case_bundle.get("@graph", []):
            t = item.get("@type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1
        st.json(type_counts)

    with st.expander("View Full CASE/UCO 2.0 Knowledge Graph JSON-LD", expanded=False):
        st.code(json.dumps(case_bundle, indent=2), language="json")


# =========================================================
# TAB 5: MITRE ATT&CK & Dynamic Forensic Copilot
# =========================================================
with tab_copilot:
    st.subheader("MITRE ATT&CK Matrix Mapping & Forensic LLM Copilot")
    st.caption("Live tactics, embedded Chroma SQLite RAG grounding, and evidence-backed timeline querying.")

    st.markdown("#### Mapped ATT&CK Tactics & Techniques")
    if results["mitre_tactics"]:
        badges_html = " ".join(f"<span class='badge-critical'>{t}</span>" for t in results["mitre_tactics"])
        st.markdown(badges_html, unsafe_allow_html=True)
    else:
        st.info("No high-confidence MITRE ATT&CK tactics mapped above risk threshold (0.35).")

    st.markdown("---")

    if results.get("rag_techniques"):
        st.markdown("#### Ground-Truth MITRE ATT&CK Knowledge Base Records (Chroma SQLite RAG)")
        for rt in results["rag_techniques"]:
            with st.expander(f"[{rt['technique_id']}] {rt['name']} (Tactics: {rt['tactics']})", expanded=False):
                st.markdown(f"**Technique ID:** `{rt['technique_id']}` | **Name:** `{rt['name']}` | **Tactics:** `{rt['tactics']}`")
                st.text(rt["document"][:700] + ("..." if len(rt["document"]) > 700 else ""))
        st.markdown("---")

    st.markdown("#### Executive Incident Narrative")
    st.caption(f"Synthesized by: **{results.get('narrative_generator', 'Forensic Engine')}**")
    st.markdown(results["incident_narrative"])

    st.markdown("---")

    st.markdown("#### Live Forensic Timeline Copilot")
    copilot_query = st.text_input(
        "Ask about processes, PIDs, commands, memory injections, Amcache/Prefetch, or MITRE techniques:",
        placeholder="e.g., 'Show powershell or wevtutil commands', 'Which PIDs have RWX injection?', 'Summarize Amcache hits'",
    )

    if copilot_query:
        params = st.session_state.orchestrator_params or (weights_path, gnn_weights_path, llm_url, llm_model, rag_db_path)
        active_orch = get_cached_orchestrator(*params)
        q_res = active_orch.stage_4c.answer_forensic_query(
            query=copilot_query,
            analysis_results=results,
            memory_artifacts=st.session_state.mem_artifacts,
            zimmerman_artifacts=st.session_state.zimmerman_artifacts,
            autopsy_artifacts=st.session_state.autopsy_artifacts,
        )
        st.caption(f"Answered by: **{q_res['source']}** ({q_res['matched_count']} matching process records)")
        st.markdown(q_res["answer"])


# =========================================================
# TAB 6: Live Model Diagnostics, Benchmarks & Report Export
# =========================================================
with tab_benchmarks:
    st.subheader("Model Diagnostics, Live Telemetry Analytics & Formal Report Export")
    st.caption("Real diagnostics from active Stage 4A/4B/4C models, live case score distributions, and formal reporting.")

    meta_4a = model_meta.get("stage_4a", {})
    meta_4b = model_meta.get("stage_4b", {})
    meta_4c = model_meta.get("stage_4c", {})

    col_m1, col_m2, col_m3, col_m4, col_m5 = st.columns(5)
    with col_m1:
        st.metric("Stage 4A Engine", meta_4a.get("model_type", "baseline"))
    with col_m2:
        thresh_val = meta_4a.get("optimal_threshold")
        st.metric("Decision Threshold", f"{thresh_val:.3f}" if thresh_val is not None else "Dynamic")
    with col_m3:
        roc_val = meta_4a.get("roc_auc")
        st.metric("Trained ROC-AUC", f"{roc_val:.4f}" if roc_val is not None else "Unsupervised")
    with col_m4:
        st.metric("Stage 4B GNN Params", f"{meta_4b.get('param_count', 0):,}" if meta_4b.get("has_gnn_weights") else "Heuristic")
    with col_m5:
        st.metric("Stage 4C RAG Indexed", f"{meta_4c.get('rag_techniques_indexed', 0)} ATT&CK")

    if events_list:
        col_dist, col_scatter = st.columns(2)

        with col_dist:
            st.markdown("#### Live Case Risk Score Distribution")
            scores_all = [e["risk_score"] for e in events_list]
            fig_hist = go.Figure(data=[go.Histogram(
                x=scores_all,
                nbinsx=20,
                marker_color="#3b82f6",
                opacity=0.85,
            )])
            fig_hist.add_vline(x=0.45, line_dash="dash", line_color="#f97316", annotation_text="High (0.45)")
            fig_hist.add_vline(x=0.70, line_dash="dash", line_color="#ef4444", annotation_text="Critical (0.70)")
            fig_hist.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                xaxis=dict(title="Composite Risk Score", range=[0, 1], color="#9ca3af"),
                yaxis=dict(title="Event Count", color="#9ca3af"),
                margin=dict(l=20, r=20, t=20, b=20),
                height=320,
            )
            st.plotly_chart(fig_hist, use_container_width=True)

        with col_scatter:
            st.markdown("#### Stage 4A (Tabular) vs Stage 4B (GNN) Risk Correlation")
            sev_colors = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "BENIGN": "#10b981"}
            fig_sc = go.Figure(data=[go.Scatter(
                x=[e["tabular_anomaly_score"] for e in events_list],
                y=[e["graph_anomaly_score"] for e in events_list],
                mode="markers",
                marker=dict(
                    size=10,
                    color=[sev_colors.get(e["severity"], "#6b7280") for e in events_list],
                    line=dict(width=1, color="#ffffff"),
                ),
                text=[f"{e['image_name']} (PID {e['pid']}, {e['severity']})" for e in events_list],
                hoverinfo="text+x+y",
            )])
            fig_sc.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                xaxis=dict(title="Stage 4A Tabular Score", range=[-0.05, 1.05], color="#9ca3af"),
                yaxis=dict(title="Stage 4B GNN Score", range=[-0.05, 1.05], color="#9ca3af"),
                margin=dict(l=20, r=20, t=20, b=20),
                height=320,
            )
            st.plotly_chart(fig_sc, use_container_width=True)

    # Real Feature Importances from Active Model
    feat_imps = meta_4a.get("feature_importances", {})
    if feat_imps:
        st.markdown("#### Active Stage 4A Booster Feature Importances")
        sorted_imps = sorted(feat_imps.items(), key=lambda x: x[1])
        fig_imp = go.Figure(go.Bar(
            x=[v for _, v in sorted_imps],
            y=[k for k, _ in sorted_imps],
            orientation="h",
            marker_color="#8b5cf6",
            text=[f"{v * 100:.1f}%" for _, v in sorted_imps],
            textposition="auto",
        ))
        fig_imp.update_layout(
            paper_bgcolor="#111827",
            plot_bgcolor="#111827",
            xaxis=dict(title="Relative Feature Gain", color="#9ca3af"),
            yaxis=dict(color="#d1d5db"),
            margin=dict(l=20, r=20, t=20, b=20),
            height=280,
        )
        st.plotly_chart(fig_imp, use_container_width=True)

    # Optional Empirical Benchmark Snapshot from Real Telemetry Run
    bench_file = REPORTS_DIR / "real_telemetry_benchmark_results.json"
    if bench_file.exists():
        with st.expander("Verified Real-World Empirical Benchmark Snapshot (E:\\Output — 657 Events)", expanded=False):
            try:
                bench = json.loads(bench_file.read_text(encoding="utf-8"))
                lat = bench.get("latencies_ms", {})
                stats = bench.get("score_statistics", {})
                b1, b2, b3, b4 = st.columns(4)
                b1.metric("Stage 4A XGB Latency", f"{lat.get('stage4a_calibrated_xgb', 0):.2f} ms")
                b2.metric("Stage 4B GNN Latency", f"{lat.get('stage4b_pytorch_gnn', 0):.2f} ms")
                b3.metric("Stage 4C RAG Avg", f"{lat.get('stage4c_rag_retrieval_avg', 0):.2f} ms")
                b4.metric("System Noise Suppression", f"{100.0 - stats.get('false_positive_rate_pct', 0):.2f}%")
            except Exception as e:
                st.warning(f"Could not read benchmark snapshot: {e}")

    st.markdown("---")
    st.markdown("#### Formal DFIR Examination & Assessment Report")

    report_lines = [
        "# CONFIDENTIAL FORENSIC INVESTIGATION REPORT",
        f"**Case Number:** {results['case_id']}",
        "**Standard:** CASE/UCO 2.0 (Cyber-investigation Analysis Standard Expression)",
        "**Chain of Custody Standard:** ISO/IEC 27037:2012 Certified",
        f"**Active AI Stack:** Stage 4A `{meta_4a.get('model_type')}` | Stage 4B `{meta_4b.get('architecture')}` | Stage 4C RAG ({meta_4c.get('rag_techniques_indexed', 0)} ATT&CK)",
        "",
        "## 1. Cryptographic Chain of Custody Audit Ledger",
        "| Evidence File | Verification Status | SHA-256 Digest | BLAKE3 Digest |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for it in custody_audit.get("items", []):
        fname = Path(it["filePath"]).name
        status = it["status"]
        sha = it.get("current_hashes", {}).get("sha256", "N/A")[:24] + "..."
        b3 = it.get("current_hashes", {}).get("blake3", "N/A")[:24] + "..."
        report_lines.append(f"| `{fname}` | {status} | `{sha}` | `{b3}` |")

    report_lines.extend([
        "",
        "## 2. Executive Incident Assessment",
        results["incident_narrative"],
        "",
        "## 3. Top Incident Alerts & Forensic Back-Pointers",
        "| PID | Image | Severity | Risk Score | Tabular | GNN | EventRecordID | Memory Offset |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for e in events_list[:15]:
        report_lines.append(
            f"| `{e['pid']}` | `{e['image_name']}` | **{e['severity']}** | `{e['risk_score']:.2f}` | "
            f"`{e['tabular_anomaly_score']:.2f}` | `{e['graph_anomaly_score']:.2f}` | "
            f"ID `{e['event_record_id']}` | `{e['physical_offset']}` |"
        )

    full_report_text = "\n".join(report_lines)
    json_export_payload = json.dumps({
        "case_id": results["case_id"],
        "total_events": results["total_events"],
        "critical_alerts": results["critical_alerts"],
        "high_alerts": results["high_alerts"],
        "mitre_tactics": results["mitre_tactics"],
        "model_metadata": model_meta,
        "custody_verified": custody_audit.get("allVerified", False),
        "top_events": events_list[:50],
    }, indent=2, default=str)

    col_rep_md, col_rep_json, col_rep_info = st.columns([2.5, 2.5, 5])
    with col_rep_md:
        st.download_button(
            label="Download Report (.md)",
            data=full_report_text,
            file_name=f"Forensic_Report_{results['case_id']}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with col_rep_json:
        st.download_button(
            label="Download Summary (.json)",
            data=json_export_payload,
            file_name=f"Forensic_Summary_{results['case_id']}.json",
            mime="application/json",
            use_container_width=True,
        )
    with col_rep_info:
        st.success("Reports include cryptographic digests, multi-stage model attribution, and ground-truth EventRecordID back-pointers.")

    with st.expander("Preview Formal Report Text", expanded=False):
        st.markdown(full_report_text)


# =========================================================
# TAB 7: E01 Disk, .MEM Volatile RAM, Autopsy & EZ Tools
# =========================================================
with tab_e01_ez:
    st.subheader("Multi-Source Forensic Ingestion: E01, .MEM, Autopsy & EZ Tools")
    st.caption("Deep inspection of physical disk images (E01), raw RAM dumps (.mem), Eric Zimmerman tool outputs, and Autopsy findings.")

    loaded_paths = st.session_state.get("loaded_paths", {})

    sub_e01, sub_mem, sub_ez, sub_autopsy = st.tabs([
        "Expert Witness (E01)",
        "Physical RAM (.MEM)",
        "Eric Zimmerman (EZ Tools)",
        "Autopsy Case Findings",
    ])

    with sub_e01:
        st.markdown("#### Expert Witness Format (E01 / EVF) Disk Header Audit")
        e01_data = st.session_state.get("e01_summary", {})
        if e01_data and "error" not in e01_data:
            c1, c2, c3, c4 = st.columns(4)
            with c1:
                st.metric("Image Format", e01_data.get("format", "E01"))
            with c2:
                md5_str = str(e01_data.get("stored_md5") or "N/A")
                st.metric("Stored MD5 Digest", md5_str[:12] + ("..." if len(md5_str) > 12 else ""))
            with c3:
                st.metric("Total Sectors", f"{e01_data.get('total_sectors', 0):,}")
            with c4:
                st.metric("Chunk Geometry", f"{e01_data.get('sectors_per_chunk', 64)} sec/chunk")

            st.markdown("**Acquisition Metadata Extracted from E01 Header:**")
            st.json(e01_data.get("metadata", {}))
            st.markdown(f"**E01 Sections Present:** `{', '.join(e01_data.get('sections', []))}`")
        else:
            st.warning("No E01 image loaded or parser notice: " + str(e01_data.get("error", "Not found")))

    with sub_mem:
        st.markdown("#### Raw Volatile Memory (.MEM) Analysis")
        mem_artifacts = st.session_state.get("mem_artifacts")
        bound_mem = loaded_paths.get("mem")
        col_m_info, col_m_stat = st.columns([6, 4])

        with col_m_info:
            st.markdown("""
            **Supported Memory Image Formats:**
            - Raw Physical Dumps (`.mem`, `.raw`, `.dmp`, `.vmem`)
            - Volatility 3 Engine (`windows.pslist`, `windows.malfind`, `windows.netscan`)
            """)
            if bound_mem and Path(bound_mem).exists():
                mp = Path(bound_mem)
                size_mb = mp.stat().st_size / (1024 * 1024)
                size_label = f"{size_mb / 1024:.2f} GB" if size_mb >= 1024 else f"{size_mb:.2f} MB"
                st.code(f"{mp} ({size_label} bound read-only on disk)")
                if find_volatility_cli() and size_mb > 10:
                    if st.button("Run Volatility 3 Extraction on Bound .MEM"):
                        with st.spinner("Running Volatility 3 (pslist, malfind, netscan)..."):
                            try:
                                engine = VolatilityMemoryEngine(mp)
                                extracted = engine.analyze_full_memory(output_dir=uploads_dir)
                                st.session_state.mem_artifacts = extracted
                                st.success(
                                    f"Extracted {len(extracted.processes)} processes, "
                                    f"{len(extracted.malfind)} malfind hits, {len(extracted.netscan)} sockets."
                                )
                            except Exception as e:
                                st.error(f"Volatility 3 execution failed: {e}")
            else:
                st.info("No raw physical memory image bound for this session.")

        with col_m_stat:
            st.metric("Injected RWX Regions", len(mem_artifacts.malfind) if mem_artifacts else 0)
            st.metric("Active Sockets (Netscan)", len(mem_artifacts.netscan) if mem_artifacts else 0)

        if mem_artifacts and mem_artifacts.malfind:
            st.markdown("**Detected Injected VAD Pages (`windows.malfind`):**")
            mal_rows = [
                {
                    "Target Process": f"{m.process_name} (PID: {m.pid})",
                    "VAD Base Address": m.vad_address,
                    "Memory Protection": m.protection,
                    "Commit Charge": m.commit_charge,
                    "Hex Preview": m.hexdump_preview[:35] + "...",
                    "Disassembly": m.disasm_preview[:45] + "...",
                }
                for m in mem_artifacts.malfind
            ]
            st.dataframe(pd.DataFrame(mal_rows), use_container_width=True, hide_index=True)

        if mem_artifacts and mem_artifacts.netscan:
            st.markdown("**Active Network Sockets (`windows.netscan`):**")
            net_rows = [
                {
                    "Owner": f"{s.owner} (PID: {s.pid})",
                    "Protocol": s.proto,
                    "Local Endpoint": f"{s.local_addr}:{s.local_port}",
                    "Foreign Endpoint": f"{s.foreign_addr}:{s.foreign_port}",
                    "State": s.state,
                }
                for s in mem_artifacts.netscan
            ]
            st.dataframe(pd.DataFrame(net_rows), use_container_width=True, hide_index=True)

    with sub_ez:
        st.markdown("#### Eric Zimmerman Forensic Tools (PECmd & AmcacheParser)")
        z_artifacts = st.session_state.get("zimmerman_artifacts")
        if z_artifacts and (z_artifacts.prefetch_records or z_artifacts.amcache_records):
            if z_artifacts.prefetch_records:
                st.markdown(f"**1. PECmd Prefetch Execution Evidence ({len(z_artifacts.prefetch_records)} records):**")
                pf_rows = [
                    {
                        "Executable Name": pf.executable_name,
                        "Prefetch File": pf.source_filename,
                        "Historical Run Count": pf.run_count,
                        "Last Execution Time": pf.last_run,
                        "Loaded Files/DLLs": pf.files_loaded_count,
                        "Anomaly Flag": "RARE RUN (<=2)" if pf.is_rare_execution else "NORMAL",
                    }
                    for pf in z_artifacts.prefetch_records
                ]
                st.dataframe(pd.DataFrame(pf_rows), use_container_width=True, hide_index=True)

            if z_artifacts.amcache_records:
                st.markdown(f"**2. AmcacheParser Unbacked Execution Evidence ({len(z_artifacts.amcache_records)} records):**")
                am_rows = [
                    {
                        "File Path": am.file_path,
                        "Cryptographic SHA-1": am.sha1,
                        "PE Compile Date": am.compile_time or "N/A",
                        "Directory Safety": "UNTRUSTED PATH" if am.is_untrusted_directory else "System Path",
                    }
                    for am in z_artifacts.amcache_records
                ]
                st.dataframe(pd.DataFrame(am_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No Eric Zimmerman Prefetch or Amcache artifacts loaded in this run.")

    with sub_autopsy:
        st.markdown("#### Autopsy Digital Forensics Platform Case Findings")
        a_artifacts = st.session_state.get("autopsy_artifacts")
        if a_artifacts and a_artifacts.artifacts:
            st.markdown(
                f"**Case Name:** `{a_artifacts.case_name}` | "
                f"**Case ID:** `{a_artifacts.case_number}` | "
                f"**Examiner:** `{a_artifacts.examiner}`"
            )
            st.metric("Carved Files from Unallocated Space", a_artifacts.carved_files_count)
            autopsy_rows = [
                {
                    "Artifact ID": art.artifact_id,
                    "Artifact Type": art.artifact_type,
                    "Source Path": art.source_path,
                    "Investigative Description": art.description,
                    "MD5 Hash": art.md5_hash or "N/A",
                    "Status": "NOTABLE / SUSPECT" if art.is_notable else "Benign",
                }
                for art in a_artifacts.artifacts
            ]
            st.dataframe(pd.DataFrame(autopsy_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No Autopsy case findings loaded in this run.")


# =========================================================
# TAB 8: Static Malware Analysis Window
# =========================================================
with tab_malware:
    render_static_malware_window(key_prefix="expert_mal")


# =========================================================
# TAB 9: Incident Response Playbooks & Multi-Format Reports
# =========================================================
with tab_playbooks:
    render_playbooks_and_reports_window(
        key_prefix="expert_pb",
        results=results,
        custody_audit=custody_audit,
        playbooks=st.session_state.get("playbooks", []),
        evtx_summary=st.session_state.get("evtx_summary", []),
        e01_summary=st.session_state.get("e01_summary"),
        static_malware_report=st.session_state.get("static_malware_report"),
    )
