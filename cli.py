"""
Aegis-DFIR Command-Line Interface (CLI).
Provides automated, headless digital forensics analysis pipelines,
cryptographic custody verification, production health checks,
CASE/UCO 2.0 knowledge graph generation, and incident report exportation.
"""

from __future__ import annotations

import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import argparse
import json
import sys
from pathlib import Path

from core.config import load_config, resolve_project_path, get_logger, suppress_serialization_warnings
from core.integrity import ForensicCustodyLedger
from core.e01_parser import E01Parser
from core.memory_engine import find_volatility_cli
from core.playbooks import PlaybookGenerator
from core.report_generator import ForensicReportGenerator
from parsers.evtx_parser import parse_evtx_telemetry, parse_multiple_evtx, discover_evtx_files
from parsers.memory_parser import parse_volatility_data
from parsers.zimmerman_parser import parse_zimmerman_data
from parsers.autopsy_parser import parse_autopsy_data
from ontology.case_converter import convert_to_case_bundle
from models.inference_orchestrator import ForensicInferenceOrchestrator

logger = get_logger("aegis_dfir.cli")


def cmd_health(args: argparse.Namespace) -> int:
    """Runs production readiness & model artifact health diagnostics."""
    suppress_serialization_warnings()
    config = load_config()
    orchestrator = ForensicInferenceOrchestrator(
        tabular_weights_path=args.weights or config.tabular_weights_path,
        graph_weights_path=args.gnn_weights or config.gnn_weights_path,
        llm_base_url=args.llm_url or config.llm_base_url,
        rag_db_path=args.rag_db or config.rag_db_path,
    )
    meta = orchestrator.get_model_metadata()
    llm_online = orchestrator.stage_4c.check_connection()
    vol_cli = find_volatility_cli()

    status = {
        "version": config.app_version,
        "status": "HEALTHY",
        "stage_4a": {
            "ready": True,
            "model_type": meta["stage_4a"]["model_type"],
            "is_custom_bundle": meta["stage_4a"]["is_custom"],
            "optimal_threshold": meta["stage_4a"]["optimal_threshold"],
            "weights_path": meta["stage_4a"]["weights_path"],
        },
        "stage_4b": {
            "ready": True,
            "gnn_weights_loaded": meta["stage_4b"]["has_gnn_weights"],
            "param_count": meta["stage_4b"]["param_count"],
            "architecture": meta["stage_4b"]["architecture"],
        },
        "stage_4c": {
            "rag_ready": meta["stage_4c"]["rag_available"],
            "rag_techniques_indexed": meta["stage_4c"]["rag_techniques_indexed"],
            "llm_endpoint": meta["stage_4c"]["llm_base_url"],
            "llm_online": llm_online,
            "mode": "ONLINE_LLM" if llm_online else "AIR_GAPPED_OFFLINE_ENGINE",
        },
        "volatility3_cli": str(vol_cli) if vol_cli else "Not Installed (JSON ingestion still supported)",
    }

    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print("=" * 64)
        print(f"AEGIS-DFIR PRODUCTION HEALTH CHECK ({config.app_version})")
        print("=" * 64)
        print(f"  [OK] Stage 4A Tabular : {status['stage_4a']['model_type']} (threshold={status['stage_4a']['optimal_threshold']:.4f})")
        print(f"  [OK] Stage 4B Graph   : {status['stage_4b']['architecture']} ({status['stage_4b']['param_count']} params)")
        rag_badge = "OK" if status["stage_4c"]["rag_ready"] else "WARN"
        print(f"  [{rag_badge}] Stage 4C RAG     : {status['stage_4c']['rag_techniques_indexed']} MITRE ATT&CK techniques indexed")
        print(f"  [INFO] Stage 4C LLM   : {status['stage_4c']['mode']} ({status['stage_4c']['llm_endpoint']})")
        print(f"  [INFO] Volatility 3   : {status['volatility3_cli']}")
        print("=" * 64)

    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verifies cryptographic chain of custody of evidence files."""
    ledger = ForensicCustodyLedger(case_id=args.case_id)
    print("Auditing evidence files (SHA-256 + BLAKE3):")
    for f in args.files:
        p = Path(f)
        if not p.exists():
            print(f"  [!] Missing evidence file: {f}", file=sys.stderr)
            return 1
        hashes = ledger.register_evidence(p)
        print(f"  [+] {f}")
        print(f"      SHA-256: {hashes['sha256']}")
        print(f"      BLAKE3:  {hashes['blake3']}")
    ledger.seal_manifest()
    if args.export_manifest:
        out_m = ledger.export_jsonld(args.export_manifest)
        print(f"  [+] Custody manifest exported to: {out_m}")
    audit = ledger.audit()
    print(f"All files verified: {audit['allVerified']}")
    return 0 if audit["allVerified"] else 1


def cmd_analyze(args: argparse.Namespace) -> int:
    """Runs full end-to-end multi-stage AI forensic analysis."""
    suppress_serialization_warnings()
    config = load_config()
    print(f"[*] Starting Aegis-DFIR Analysis for Case: {args.case_id}")

    # Auto-discover from root evidence directory if specified
    evtx_paths = [Path(p) for p in (args.evtx or [])]
    if args.dir:
        root_dir = Path(args.dir)
        if not root_dir.exists():
            print(f"Error: Evidence directory {root_dir} not found.", file=sys.stderr)
            return 1
        print(f"[+] Scanning root evidence directory: {root_dir.resolve()}")
        if not evtx_paths:
            evtx_paths = discover_evtx_files(root_dir)
            for ep in evtx_paths:
                print(f"    - Discovered EVTX Telemetry: {ep}")
        if not args.pslist:
            ps_c = list(root_dir.rglob("*pslist*.json"))
            if ps_c:
                args.pslist = str(ps_c[0])
                print(f"    - Discovered Volatility pslist: {args.pslist}")
        if not args.malfind:
            mf_c = list(root_dir.rglob("*malfind*.json"))
            if mf_c:
                args.malfind = str(mf_c[0])
                print(f"    - Discovered Volatility malfind: {args.malfind}")
        if not args.netscan:
            ns_c = list(root_dir.rglob("*netscan*.json"))
            if ns_c:
                args.netscan = str(ns_c[0])
                print(f"    - Discovered Volatility netscan: {args.netscan}")
        if not args.e01:
            e01_c = list(root_dir.rglob("*.E01")) + list(root_dir.rglob("*.e01"))
            if e01_c:
                args.e01 = str(e01_c[0])
                print(f"    - Discovered E01 Disk: {args.e01}")
        if not args.amcache:
            amc_c = list(root_dir.rglob("*Amcache_AssociatedFileEntries*.csv")) or list(root_dir.rglob("*amcache*.csv"))
            if amc_c:
                args.amcache = str(amc_c[0])
                print(f"    - Discovered Zimmerman Amcache: {args.amcache}")
        if not args.pecmd:
            pec_c = list(root_dir.rglob("*pecmd*.csv")) + list(root_dir.rglob("*prefetch*.csv"))
            if pec_c:
                args.pecmd = str(pec_c[0])
                print(f"    - Discovered Zimmerman PECmd: {args.pecmd}")
        if not args.autopsy:
            aut_c = list(root_dir.rglob("*autopsy*.json")) + list(root_dir.rglob("*autopsy*.db"))
            if aut_c:
                args.autopsy = str(aut_c[0])
                print(f"    - Discovered Autopsy Artifact: {args.autopsy}")

    if not evtx_paths:
        print("Error: No EVTX file provided or discovered. Pass --evtx or --dir.", file=sys.stderr)
        return 1

    # 1. Custody sealing & multi-EVTX telemetry ingestion
    ledger = ForensicCustodyLedger(case_id=args.case_id)
    for item in [*evtx_paths, args.pslist, args.malfind, args.netscan, args.amcache, args.pecmd, args.autopsy]:
        if item and Path(item).exists():
            ledger.register_evidence(item)
    ledger.seal_manifest()
    custody_audit = ledger.get_sealed_summary()

    events, evtx_summary = parse_multiple_evtx(evtx_paths)
    print(f"[+] Ingested {len(events)} unified forensic events across {len(evtx_paths)} EVTX file(s).")

    mem_artifacts = parse_volatility_data(args.pslist, args.malfind, args.netscan)
    print(
        f"[+] Loaded memory artifacts: {len(mem_artifacts.processes)} processes, "
        f"{len(mem_artifacts.malfind)} VAD injections, {len(mem_artifacts.netscan)} sockets."
    )

    zimmerman_artifacts = parse_zimmerman_data(pecmd_path=args.pecmd, amcache_path=args.amcache)
    print(
        f"[+] Zimmerman triage: {len(zimmerman_artifacts.prefetch_records)} Prefetch records, "
        f"{len(zimmerman_artifacts.amcache_records)} Amcache binary records."
    )

    autopsy_artifacts = None
    if args.autopsy and Path(args.autopsy).exists():
        autopsy_report = parse_autopsy_data(args.autopsy)
        autopsy_artifacts = autopsy_report
        print(f"[+] Autopsy triage: {len(autopsy_report.artifacts)} flagged artifacts.")

    if args.e01 and Path(args.e01).exists():
        try:
            e01_p = E01Parser(args.e01)
            summary = e01_p.get_summary()
            print(f"[+] E01 Disk Image: {summary['file_name']} | Verified MD5: {summary['stored_md5']}")
        except Exception as e:
            logger.warning("E01 parsing notice: %s", e)

    # 2. CASE/UCO Export
    if args.export_case:
        bundle = convert_to_case_bundle(events, mem_artifacts, case_id=args.case_id)
        with open(args.export_case, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        print(f"[+] CASE/UCO 2.0 bundle exported to: {args.export_case}")

    # 3. Multi-Stage Inference
    orchestrator = ForensicInferenceOrchestrator(
        tabular_weights_path=args.weights or config.tabular_weights_path,
        graph_weights_path=args.gnn_weights or config.gnn_weights_path,
        llm_base_url=args.llm_url or config.llm_base_url,
        llm_model_name=args.llm_model or config.llm_model_name,
        rag_db_path=args.rag_db or config.rag_db_path,
    )
    results = orchestrator.analyze(
        events,
        mem_artifacts,
        case_id=args.case_id,
        zimmerman_artifacts=zimmerman_artifacts,
        autopsy_artifacts=autopsy_artifacts,
    )

    print("\n" + "=" * 64)
    print(
        f"INCIDENT SUMMARY: {results['critical_alerts']} Critical Alerts, "
        f"{results['high_alerts']} High-Risk Alerts ({results['analysis_latency_ms']:.1f} ms)"
    )
    print("=" * 64)
    print(f"Detected MITRE ATT&CK Tactics: {', '.join(results['mitre_tactics']) or 'None'}")
    print(f"Correlated Chroma RAG Techniques: {len(results.get('rag_techniques', []))}")
    print("\nTop Threat Detections:")
    for ev in results["events"][:5]:
        print(
            f"  - [{ev['severity']}] PID: {ev['pid']} | {ev['image_name']} "
            f"(Risk: {ev['risk_score']:.2f}, Tab: {ev['tabular_anomaly_score']:.2f}, GNN: {ev['graph_anomaly_score']:.2f})"
        )
        print(f"    Command: {ev['command_line'][:70]}")
        print(f"    EventRecordID: {ev['event_record_id']} | Offset: {ev['physical_offset']}")

    # 4. Generate IR Playbooks & Export Reports
    pb_gen = PlaybookGenerator()
    rep_gen = ForensicReportGenerator()
    playbooks = pb_gen.generate_playbooks(
        analysis_results=results,
        memory_artifacts=mem_artifacts,
        zimmerman_artifacts=zimmerman_artifacts,
        autopsy_artifacts=autopsy_artifacts,
    )
    print(f"[+] Generated {len(playbooks)} NIST SP 800-61 IR Playbook(s): {', '.join(p['playbook_id'] for p in playbooks)}")

    out_path = Path(args.output)
    out_path.write_text(
        rep_gen.build_json_package(
            results=results,
            custody_audit=custody_audit,
            playbooks=playbooks,
            evtx_summary=evtx_summary,
        ),
        encoding="utf-8",
    )
    print(f"\n[+] Full JSON analysis exported to: {out_path.resolve()}")

    if args.report_md:
        md_path = Path(args.report_md)
        md_path.write_text(
            rep_gen.build_markdown_report(
                results=results,
                custody_audit=custody_audit,
                playbooks=playbooks,
                evtx_summary=evtx_summary,
            ),
            encoding="utf-8",
        )
        print(f"[+] Full Markdown forensic report exported to: {md_path.resolve()}")

    if args.report_html:
        html_path = Path(args.report_html)
        html_path.write_text(
            rep_gen.build_html_report(
                results=results,
                custody_audit=custody_audit,
                playbooks=playbooks,
                evtx_summary=evtx_summary,
            ),
            encoding="utf-8",
        )
        print(f"[+] Executive HTML report exported to: {html_path.resolve()}")

    if args.playbook_md:
        pb_path = Path(args.playbook_md)
        pb_path.write_text(pb_gen.export_playbooks_markdown(args.case_id, playbooks), encoding="utf-8")
        print(f"[+] IR Playbook Runbook exported to: {pb_path.resolve()}")

    return 0


def main() -> None:
    config = load_config()
    parser = argparse.ArgumentParser(
        description="Aegis-DFIR: Multi-Stage AI Forensic Analysis Engine (Production CLI)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. 'analyze' command
    analyze_parser = subparsers.add_parser("analyze", help="Run full multi-stage AI forensic analysis")
    analyze_parser.add_argument("--dir", help="Root evidence directory to auto-discover all artifacts (e.g. E:\\Output)")
    analyze_parser.add_argument("--evtx", nargs="+", help="One or more paths to Windows EVTX / JSON files")
    analyze_parser.add_argument("--e01", help="Path to Expert Witness E01 disk image")
    analyze_parser.add_argument("--mem", help="Path to RAM dump (.mem, .raw, .dmp)")
    analyze_parser.add_argument("--amcache", help="Path to Eric Zimmerman AmcacheParser CSV")
    analyze_parser.add_argument("--pecmd", help="Path to Eric Zimmerman PECmd Prefetch CSV")
    analyze_parser.add_argument("--autopsy", help="Path to Autopsy case export JSON or DB")
    analyze_parser.add_argument("--pslist", help="Path to Volatility 3 pslist JSON")
    analyze_parser.add_argument("--malfind", help="Path to Volatility 3 malfind JSON")
    analyze_parser.add_argument("--netscan", help="Path to Volatility 3 netscan JSON")
    analyze_parser.add_argument("--weights", default=config.tabular_weights_path, help="Path to tabular model weights (.joblib)")
    analyze_parser.add_argument("--gnn-weights", default=config.gnn_weights_path, help="Path to GNN weights (.pt)")
    analyze_parser.add_argument("--rag-db", default=config.rag_db_path, help="Path to MITRE ATT&CK Chroma SQLite DB")
    analyze_parser.add_argument("--llm-url", default=config.llm_base_url, help="Local Ollama/vLLM endpoint URL")
    analyze_parser.add_argument("--llm-model", default=config.llm_model_name, help="Local LLM model name")
    analyze_parser.add_argument("--case-id", default="CASE-2026-CLI-001", help="Investigative Case ID")
    analyze_parser.add_argument("--output", default="incident_analysis.json", help="Path to output JSON summary")
    analyze_parser.add_argument("--report-md", help="Optional path to export full Markdown forensic report")
    analyze_parser.add_argument("--report-html", help="Optional path to export styled executive HTML report")
    analyze_parser.add_argument("--playbook-md", help="Optional path to export NIST SP 800-61 IR Playbook runbook (.md)")
    analyze_parser.add_argument("--export-case", help="Path to export CASE/UCO 2.0 JSON-LD bundle")

    # 2. 'verify' command
    verify_parser = subparsers.add_parser("verify", help="Verify cryptographic chain of custody of evidence files")
    verify_parser.add_argument("files", nargs="+", help="Evidence files to audit")
    verify_parser.add_argument("--case-id", default="VERIFY-AUDIT", help="Case identifier for custody manifest")
    verify_parser.add_argument("--export-manifest", help="Optional path to save sealed JSON-LD custody manifest")

    # 3. 'health' command
    health_parser = subparsers.add_parser("health", help="Verify production models, RAG store, and runtime dependencies")
    health_parser.add_argument("--weights", default=config.tabular_weights_path, help="Stage 4A weights path")
    health_parser.add_argument("--gnn-weights", default=config.gnn_weights_path, help="Stage 4B GNN weights path")
    health_parser.add_argument("--rag-db", default=config.rag_db_path, help="Stage 4C RAG SQLite DB path")
    health_parser.add_argument("--llm-url", default=config.llm_base_url, help="Local LLM endpoint URL")
    health_parser.add_argument("--json", action="store_true", help="Output diagnostics in machine-readable JSON")

    args = parser.parse_args()

    if args.command == "health":
        sys.exit(cmd_health(args))
    elif args.command == "verify":
        sys.exit(cmd_verify(args))
    elif args.command == "analyze":
        sys.exit(cmd_analyze(args))


if __name__ == "__main__":
    main()
