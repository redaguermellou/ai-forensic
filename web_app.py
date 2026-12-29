"""
Aegis-DFIR: Native FastAPI Web Application (No Streamlit).
Serves a clean, fast, easy-to-use DFIR triage interface backed by the full
multi-stage AI forensic pipeline.
"""

from __future__ import annotations

import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import json
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
import numpy as np
from pydantic import BaseModel

from core.config import get_logger, load_config, resolve_project_path
from core.e01_parser import E01Parser
from core.integrity import ForensicCustodyLedger, check_read_only_boundary
from core.playbooks import PlaybookGenerator
from core.report_generator import ForensicReportGenerator
from core.static_malware import StaticMalwareAnalyzer, build_synthetic_test_pe_sample
from explainability.xai_engine import ForensicXAI
from models.inference_orchestrator import ForensicInferenceOrchestrator
from ontology.case_converter import convert_to_case_bundle
from parsers.autopsy_parser import parse_autopsy_data
from parsers.evtx_parser import (
    ProcessCreationEvent,
    discover_evtx_files,
    parse_multiple_evtx,
)
from parsers.memory_parser import parse_volatility_data
from parsers.zimmerman_parser import parse_zimmerman_data


CONFIG = load_config()
LOGGER = get_logger("aegis_dfir.web")
BASE_DIR = Path(__file__).resolve().parent
REACT_DIST_DIR = BASE_DIR / "frontend" / "dist"
WEB_DIR = BASE_DIR / "web"
MAX_MALWARE_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB

app = FastAPI(title="Aegis-DFIR", version="2.1", docs_url="/api/docs", redoc_url=None)
if (REACT_DIST_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(REACT_DIST_DIR / "assets")), name="assets")
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def _sanitize_filename(raw_name: Optional[str], default: str = "upload.bin") -> str:
    name = Path(raw_name or default).name.strip()
    if not name or name in {".", ".."}:
        return default
    return name


# ---------------------------------------------------------
# In-Memory Application State (Thread-Safe Workstation)
# ---------------------------------------------------------
class WorkstationState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.orchestrator: Optional[ForensicInferenceOrchestrator] = None
        self.analysis_results: Optional[Dict[str, Any]] = None
        self.xai_engine: Optional[ForensicXAI] = None
        self.playbooks: List[Dict[str, Any]] = []
        self.custody_ledger: Optional[ForensicCustodyLedger] = None
        self.custody_audit: Dict[str, Any] = {"allVerified": False, "items": []}
        self.evtx_summary: List[Dict[str, Any]] = []
        self.e01_summary: Dict[str, Any] = {}
        self.mem_artifacts: Any = None
        self.zimmerman_artifacts: Any = None
        self.autopsy_artifacts: Any = None
        self.case_bundle: Dict[str, Any] = {}
        self.loaded_paths: Dict[str, Any] = {}
        self.static_malware_report: Optional[Dict[str, Any]] = None


STATE = WorkstationState()


def _get_orchestrator() -> ForensicInferenceOrchestrator:
    if STATE.orchestrator is None:
        resolved_gnn = resolve_project_path(CONFIG.gnn_weights_path)
        gnn_path = str(resolved_gnn) if resolved_gnn and resolved_gnn.exists() else None
        resolved_rag = resolve_project_path(CONFIG.rag_db_path)
        rag_path = str(resolved_rag) if resolved_rag and resolved_rag.exists() else None
        STATE.orchestrator = ForensicInferenceOrchestrator(
            tabular_weights_path=CONFIG.tabular_weights_path,
            graph_weights_path=gnn_path,
            llm_base_url=CONFIG.llm_base_url,
            llm_model_name=CONFIG.llm_model_name,
            rag_db_path=rag_path,
        )
    return STATE.orchestrator


def _run_pipeline(
    case_id: str,
    evtx_paths: List[Path],
    pslist_path: Optional[Path] = None,
    malfind_path: Optional[Path] = None,
    netscan_path: Optional[Path] = None,
    e01_path: Optional[Path] = None,
    mem_path: Optional[Path] = None,
    pecmd_path: Optional[Path] = None,
    amcache_path: Optional[Path] = None,
    autopsy_path: Optional[Path] = None,
) -> Dict[str, Any]:
    # 1. Chain of Custody
    ledger = ForensicCustodyLedger(case_id=case_id)
    for ep in evtx_paths:
        if ep.exists():
            ledger.register_evidence(ep)
    for p in (
        pslist_path,
        malfind_path,
        netscan_path,
        e01_path,
        mem_path,
        pecmd_path,
        amcache_path,
        autopsy_path,
    ):
        if p and Path(p).exists():
            ledger.register_evidence(p)

    STATE.custody_ledger = ledger
    STATE.custody_audit = ledger.get_sealed_summary()

    # 2. Telemetry Parsing
    events: List[ProcessCreationEvent] = []
    evtx_summary: List[Dict[str, Any]] = []
    if evtx_paths:
        events, evtx_summary = parse_multiple_evtx(evtx_paths)
    STATE.evtx_summary = evtx_summary

    mem_artifacts = parse_volatility_data(pslist_path, malfind_path, netscan_path)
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
    STATE.mem_artifacts = mem_artifacts

    if e01_path and Path(e01_path).exists():
        try:
            STATE.e01_summary = E01Parser(e01_path).get_summary()
        except Exception as e:
            STATE.e01_summary = {"error": str(e)}
    else:
        STATE.e01_summary = {"error": "No E01 disk image provided."}

    zimmerman_artifacts = parse_zimmerman_data(pecmd_path, amcache_path)
    autopsy_artifacts = parse_autopsy_data(autopsy_path)
    STATE.zimmerman_artifacts = zimmerman_artifacts
    STATE.autopsy_artifacts = autopsy_artifacts
    STATE.loaded_paths = {
        "evtx": str(evtx_paths[0]) if evtx_paths else None,
        "evtx_all": [str(p) for p in evtx_paths],
        "e01": str(e01_path) if e01_path else None,
        "mem": str(mem_path) if mem_path else None,
        "pecmd": str(pecmd_path) if pecmd_path else None,
        "amcache": str(amcache_path) if amcache_path else None,
        "autopsy": str(autopsy_path) if autopsy_path else None,
    }

    # 3. CASE/UCO Normalization
    STATE.case_bundle = convert_to_case_bundle(events, mem_artifacts, case_id=case_id)

    # 4. Multi-Stage Inference
    orchestrator = _get_orchestrator()
    results = orchestrator.analyze(
        events,
        mem_artifacts,
        case_id=case_id,
        zimmerman_artifacts=zimmerman_artifacts,
        autopsy_artifacts=autopsy_artifacts,
    )
    STATE.analysis_results = results

    # 5. Playbooks
    STATE.playbooks = PlaybookGenerator().generate_playbooks(
        analysis_results=results,
        memory_artifacts=mem_artifacts,
        zimmerman_artifacts=zimmerman_artifacts,
        autopsy_artifacts=autopsy_artifacts,
    )

    # 6. SHAP XAI
    if len(results.get("df_features", [])) > 0 and len(results.get("y_scores_aligned", [])) > 0:
        xai_engine = ForensicXAI(results["df_features"])
        xai_engine.fit(results["df_features"], np.array(results["y_scores_aligned"]))
        STATE.xai_engine = xai_engine
    else:
        STATE.xai_engine = None

    return _serialize_state()


def _serialize_graph(results: Dict[str, Any]) -> Dict[str, Any]:
    g = results.get("graph")
    if g is None:
        return {"nodes": [], "edges": []}

    events_by_node = {
        f"{ev.get('pid')}_{ev.get('timestamp')}": ev
        for ev in results.get("events", [])
    }

    nodes = []
    for nid, attrs in g.nodes(data=True):
        ev = events_by_node.get(nid, {})
        nodes.append({
            "id": str(nid),
            "label": str(attrs.get("image_name") or ev.get("image_name") or nid),
            "pid": int(attrs.get("pid") or ev.get("pid") or 0),
            "ppid": int(attrs.get("ppid") or ev.get("ppid") or 0),
            "severity": str(ev.get("severity", "BENIGN")),
            "risk_score": float(ev.get("risk_score", 0.0)),
            "command_line": str(ev.get("command_line", attrs.get("command_line", ""))),
            "rwx_detected": bool(ev.get("rwx_detected", False)),
            "is_typosquat": int(ev.get("is_typosquat", 0)),
        })

    edges = []
    for u, v, attrs in g.edges(data=True):
        edges.append({
            "source": str(u),
            "target": str(v),
            "edge_type": str(attrs.get("edge_type", "spawn")),
        })

    return {"nodes": nodes[:80], "edges": edges}


def _serialize_state() -> Dict[str, Any]:
    res = STATE.analysis_results or {}
    events = res.get("events", [])
    is_demo = bool(
        STATE.loaded_paths.get("evtx")
        and "sample_data" in str(STATE.loaded_paths.get("evtx")).replace("\\", "/")
    )

    custody_items = []
    for it in STATE.custody_audit.get("items", []):
        fp = Path(it["filePath"])
        boundary = check_read_only_boundary(fp)
        custody_items.append({
            "file": fp.name,
            "label": it.get("label", ""),
            "sha256": it.get("sha256", ""),
            "blake3": it.get("blake3", ""),
            "size_bytes": it.get("sizeBytes", 0),
            "read_only": boundary.get("is_read_only", False),
        })

    return {
        "case_id": res.get("case_id", CONFIG.default_case_id),
        "is_demo": is_demo,
        "loaded_paths": STATE.loaded_paths,
        "evtx_summary": STATE.evtx_summary,
        "analysis_latency_ms": round(float(res.get("analysis_latency_ms", 0.0)), 1),
        "total_events": int(res.get("total_events", 0)),
        "critical_alerts": int(res.get("critical_alerts", 0)),
        "high_alerts": int(res.get("high_alerts", 0)),
        "medium_alerts": int(res.get("medium_alerts", 0)),
        "memory_injections": len(STATE.mem_artifacts.malfind) if STATE.mem_artifacts else 0,
        "mitre_tactics": res.get("mitre_tactics", []),
        "incident_narrative": res.get("incident_narrative", ""),
        "events": events[:200],
        "graph": _serialize_graph(res),
        "playbooks": STATE.playbooks,
        "custody": {
            "all_verified": bool(STATE.custody_audit.get("allVerified", False)),
            "items": custody_items,
        },
        "rag_techniques": res.get("rag_techniques", []),
        "model_metadata": res.get("model_metadata", {}),
    }


def _run_demo_case() -> Dict[str, Any]:
    evtx_p = resolve_project_path("sample_data/evtx_sample.json")
    return _run_pipeline(
        case_id=CONFIG.default_case_id,
        evtx_paths=[evtx_p] if evtx_p and evtx_p.exists() else [],
        pslist_path=resolve_project_path("sample_data/volatility_pslist.json"),
        malfind_path=resolve_project_path("sample_data/volatility_malfind.json"),
        netscan_path=resolve_project_path("sample_data/volatility_netscan.json"),
        e01_path=resolve_project_path("sample_data/forensic_sample.E01"),
        mem_path=resolve_project_path("sample_data/physical_memory.mem"),
        pecmd_path=resolve_project_path("sample_data/zimmerman_pecmd.csv"),
        amcache_path=resolve_project_path("sample_data/zimmerman_amcache.csv"),
        autopsy_path=resolve_project_path("sample_data/autopsy_case_export.json"),
    )


# ---------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------
class FolderScanRequest(BaseModel):
    folder_path: str
    case_id: Optional[str] = None


class ExplainRequest(BaseModel):
    event_index: int


class CopilotRequest(BaseModel):
    query: str


class MalwarePathRequest(BaseModel):
    file_path: str


# ---------------------------------------------------------
# Routes
# ---------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def serve_index():
    react_index = REACT_DIST_DIR / "index.html"
    if react_index.exists():
        return HTMLResponse(content=react_index.read_text(encoding="utf-8"))
    index_file = WEB_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Frontend bundle not found")
    return HTMLResponse(content=index_file.read_text(encoding="utf-8"))


@app.get("/api/health")
def api_health():
    return {"status": "ok", "ui": "fastapi-native", "has_analysis": STATE.analysis_results is not None}


@app.get("/api/state")
def api_state():
    with STATE.lock:
        if STATE.analysis_results is None:
            return _run_demo_case()
        return _serialize_state()


@app.post("/api/scan/demo")
def api_scan_demo():
    with STATE.lock:
        return _run_demo_case()


@app.post("/api/scan/folder")
def api_scan_folder(req: FolderScanRequest):
    cf_dir = Path(req.folder_path.strip().strip('"'))
    if not cf_dir.exists() or not cf_dir.is_dir():
        raise HTTPException(status_code=400, detail=f"Folder not found: {req.folder_path}")

    found_e01 = list(cf_dir.rglob("*.E01")) + list(cf_dir.rglob("*.e01"))
    found_mem = list(cf_dir.rglob("*.mem")) + list(cf_dir.rglob("*.raw")) + list(cf_dir.rglob("*.dmp"))
    evtx_paths = discover_evtx_files(cf_dir)
    found_pslist = list(cf_dir.rglob("*pslist*.json"))
    found_malfind = list(cf_dir.rglob("*malfind*.json"))
    found_netscan = list(cf_dir.rglob("*netscan*.json"))
    found_pecmd = list(cf_dir.rglob("*pecmd*.csv")) + list(cf_dir.rglob("*prefetch*.csv"))
    found_amcache = list(cf_dir.rglob("*Amcache_AssociatedFileEntries*.csv")) or list(cf_dir.rglob("*amcache*.csv"))
    found_autopsy = list(cf_dir.rglob("*autopsy*.json")) + list(cf_dir.rglob("*autopsy*.db"))

    with STATE.lock:
        try:
            return _run_pipeline(
                case_id=req.case_id or f"CASE-{cf_dir.name}",
                evtx_paths=evtx_paths,
                pslist_path=found_pslist[0] if found_pslist else None,
                malfind_path=found_malfind[0] if found_malfind else None,
                netscan_path=found_netscan[0] if found_netscan else None,
                e01_path=found_e01[0] if found_e01 else None,
                mem_path=found_mem[0] if found_mem else None,
                pecmd_path=found_pecmd[0] if found_pecmd else None,
                amcache_path=found_amcache[0] if found_amcache else None,
                autopsy_path=found_autopsy[0] if found_autopsy else None,
            )
        except Exception as exc:
            LOGGER.exception("Folder scan failed")
            raise HTTPException(status_code=500, detail=f"Folder scan failed: {exc}")


@app.post("/api/scan/upload")
async def api_scan_upload(files: List[UploadFile] = File(...)):
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")
    uploads_dir = Path(CONFIG.uploads_dir)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    saved: List[Path] = []
    for up in files:
        safe_name = _sanitize_filename(up.filename, "uploaded.evtx")
        dest = uploads_dir / safe_name
        content = await up.read()
        if not content:
            raise HTTPException(status_code=400, detail=f"Uploaded file '{safe_name}' is empty.")
        dest.write_bytes(content)
        saved.append(dest)
    with STATE.lock:
        try:
            return _run_pipeline(case_id="CASE-UPLOAD", evtx_paths=saved)
        except Exception as exc:
            LOGGER.exception("Upload scan failed")
            raise HTTPException(status_code=500, detail=f"Upload scan failed: {exc}")


@app.post("/api/xai/explain")
def api_xai_explain(req: ExplainRequest):
    with STATE.lock:
        if STATE.analysis_results is None or STATE.xai_engine is None:
            raise HTTPException(status_code=400, detail="No active analysis or XAI model available.")
        events = STATE.analysis_results.get("events", [])
        if req.event_index < 0 or req.event_index >= len(events):
            raise HTTPException(status_code=400, detail="Invalid event_index")
        ev = events[req.event_index]
        row_vec = STATE.analysis_results["df_features"].iloc[ev.get("feature_row_idx", 0)]
        exp = STATE.xai_engine.explain_instance(row_vec, ev, top_k=6)
        return {
            "event": ev,
            "base_value": exp.get("base_value", 0.0),
            "attributions": exp.get("attributions", []),
        }


@app.post("/api/copilot/ask")
def api_copilot_ask(req: CopilotRequest):
    query = req.query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="Query cannot be empty.")
    with STATE.lock:
        if STATE.analysis_results is None:
            _run_demo_case()
        orch = _get_orchestrator()
        res = orch.stage_4c.answer_forensic_query(
            query=query,
            analysis_results=STATE.analysis_results,
            memory_artifacts=STATE.mem_artifacts,
            zimmerman_artifacts=STATE.zimmerman_artifacts,
            autopsy_artifacts=STATE.autopsy_artifacts,
        )
        return {"answer": res.get("answer", ""), "techniques": res.get("techniques", [])}


@app.post("/api/malware/demo")
def api_malware_demo():
    fname, blob = build_synthetic_test_pe_sample()
    report = StaticMalwareAnalyzer().analyze_bytes(
        blob, filename=fname, source_path="Built-in Synthetic Test PE (Safe)"
    )
    with STATE.lock:
        STATE.static_malware_report = report
    return report


@app.post("/api/malware/upload")
async def api_malware_upload(file: UploadFile = File(...)):
    safe_name = _sanitize_filename(file.filename, "sample.bin")
    blob = await file.read()
    if not blob:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(blob) > MAX_MALWARE_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 100 MB static lab limit.")
    report = StaticMalwareAnalyzer().analyze_bytes(
        blob, filename=safe_name, source_path=f"Uploaded: {safe_name}"
    )
    with STATE.lock:
        STATE.static_malware_report = report
    return report


@app.post("/api/malware/path")
def api_malware_path(req: MalwarePathRequest):
    p = Path(req.file_path.strip().strip('"'))
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=400, detail=f"File not found: {req.file_path}")
    report = StaticMalwareAnalyzer().analyze_file(p)
    with STATE.lock:
        STATE.static_malware_report = report
    return report


@app.get("/api/custody/verify")
def api_custody_verify():
    with STATE.lock:
        if STATE.custody_ledger is None:
            return {"all_verified": False, "items": []}
        STATE.custody_audit = STATE.custody_ledger.verify_all()
        return _serialize_state()["custody"]


@app.get("/api/report/{fmt}")
def api_report_download(fmt: str):
    with STATE.lock:
        if STATE.analysis_results is None:
            _run_demo_case()
        res = STATE.analysis_results or {}
        case_id = res.get("case_id", "CASE-DFIR")
        rep_gen = ForensicReportGenerator()

        if fmt == "html":
            data = rep_gen.build_html_report(
                results=res,
                custody_audit=STATE.custody_audit,
                playbooks=STATE.playbooks,
                evtx_summary=STATE.evtx_summary,
                e01_summary=STATE.e01_summary,
                static_malware_report=STATE.static_malware_report,
            )
            return Response(
                content=data,
                media_type="text/html",
                headers={"Content-Disposition": f'attachment; filename="Aegis_Report_{case_id}.html"'},
            )
        if fmt == "md":
            data = rep_gen.build_markdown_report(
                results=res,
                custody_audit=STATE.custody_audit,
                playbooks=STATE.playbooks,
                evtx_summary=STATE.evtx_summary,
                e01_summary=STATE.e01_summary,
                static_malware_report=STATE.static_malware_report,
            )
            return Response(
                content=data,
                media_type="text/markdown",
                headers={"Content-Disposition": f'attachment; filename="Aegis_Report_{case_id}.md"'},
            )
        if fmt == "json":
            data = rep_gen.build_json_package(
                results=res,
                custody_audit=STATE.custody_audit,
                playbooks=STATE.playbooks,
                evtx_summary=STATE.evtx_summary,
            )
            return Response(
                content=data,
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="Aegis_Bundle_{case_id}.json"'},
            )
        if fmt == "playbooks_md":
            data = PlaybookGenerator().export_playbooks_markdown(case_id, STATE.playbooks)
            return Response(
                content=data,
                media_type="text/markdown",
                headers={"Content-Disposition": f'attachment; filename="Aegis_Playbooks_{case_id}.md"'},
            )
        raise HTTPException(status_code=400, detail=f"Unsupported report format: {fmt}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("web_app:app", host="0.0.0.0", port=8501, reload=False)
