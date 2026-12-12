"""
Aegis-DFIR Command-Line Interface (CLI).
Provides automated, headless digital forensics analysis pipelines,
CASE/UCO 2.0 knowledge graph generation, and incident report exportation.
"""

from __future__ import annotations

import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

import argparse
import json
import sys
from pathlib import Path

from core.integrity import ForensicCustodyLedger
from core.e01_parser import E01Parser
from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data
from parsers.zimmerman_parser import parse_zimmerman_data
from parsers.autopsy_parser import parse_autopsy_data
from ontology.case_converter import convert_to_case_bundle
from models.inference_orchestrator import ForensicInferenceOrchestrator


def main():
    parser = argparse.ArgumentParser(
        description="Aegis-DFIR: Multi-Stage AI Forensic Analysis Engine (CLI)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. 'analyze' command
    analyze_parser = subparsers.add_parser("analyze", help="Run full multi-stage AI forensic analysis")
    analyze_parser.add_argument("--dir", help="Root evidence directory to auto-discover all artifacts (e.g. E:\\Output)")
    analyze_parser.add_argument("--evtx", help="Path to Windows Sysmon / Security EVTX (.evtx or .json)")
    analyze_parser.add_argument("--e01", help="Path to Expert Witness E01 disk image")
    analyze_parser.add_argument("--mem", help="Path to RAM dump (.mem, .raw, .dmp)")
    analyze_parser.add_argument("--amcache", help="Path to Eric Zimmerman AmcacheParser CSV")
    analyze_parser.add_argument("--pecmd", help="Path to Eric Zimmerman PECmd Prefetch CSV")
    analyze_parser.add_argument("--autopsy", help="Path to Autopsy case export JSON or DB")
    analyze_parser.add_argument("--pslist", help="Path to Volatility 3 pslist JSON")
    analyze_parser.add_argument("--malfind", help="Path to Volatility 3 malfind JSON")
    analyze_parser.add_argument("--netscan", help="Path to Volatility 3 netscan JSON")
    analyze_parser.add_argument("--weights", default="models/downloaded models/forensic_bundle_v2.joblib", help="Path to tabular model weights (.joblib)")
    analyze_parser.add_argument("--gnn-weights", default="models/downloaded models/forensic_gcn_2layer.pt", help="Path to GNN weights (.pt)")
    analyze_parser.add_argument("--rag-db", default="models/downloaded models/chroma_rag_db/chroma.sqlite3", help="Path to MITRE ATT&CK Chroma SQLite DB")
    analyze_parser.add_argument("--case-id", default="CASE-2026-CLI-001", help="Investigative Case ID")
    analyze_parser.add_argument("--output", default="incident_analysis.json", help="Path to output JSON summary")
    analyze_parser.add_argument("--export-case", help="Path to export CASE/UCO 2.0 JSON-LD bundle")

    # 2. 'verify' command
    verify_parser = subparsers.add_parser("verify", help="Verify cryptographic chain of custody of evidence files")
    verify_parser.add_argument("files", nargs="+", help="Evidence files to audit")
    verify_parser.add_argument("--manifest", help="Path to manifest JSON-LD to verify against")

    args = parser.parse_args()

    if args.command == "verify":
        ledger = ForensicCustodyLedger(case_id="VERIFY-AUDIT")
        print("Auditing evidence files:")
        for f in args.files:
            hashes = ledger.register_evidence(f)
            print(f"  [+] {f}")
            print(f"      SHA-256: {hashes['sha256']}")
            print(f"      BLAKE3:  {hashes['blake3']}")
        manifest = ledger.seal_manifest()
        audit = ledger.audit()
        print(f"All files verified: {audit['allVerified']}")
        sys.exit(0 if audit["allVerified"] else 1)

    elif args.command == "analyze":
        print(f"[*] Starting Aegis-DFIR Analysis for Case: {args.case_id}")

        # Auto-discover from root evidence directory if specified
        if args.dir:
            root_dir = Path(args.dir)
            if not root_dir.exists():
                print(f"Error: Evidence directory {root_dir} not found.")
                sys.exit(1)
            print(f"[+] Scanning root evidence directory: {root_dir.resolve()}")
            if not args.evtx:
                sysmon_candidates = list(root_dir.rglob("*sysmon*.evtx"))
                security_candidates = list(root_dir.rglob("Security.evtx"))
                if sysmon_candidates:
                    sysmon_candidates.sort(key=lambda p: p.stat().st_size, reverse=True)
                    args.evtx = str(sysmon_candidates[0])
                    print(f"    - Discovered Sysmon Telemetry: {args.evtx}")
                elif security_candidates:
                    security_candidates.sort(key=lambda p: p.stat().st_size, reverse=True)
                    args.evtx = str(security_candidates[0])
                    print(f"    - Discovered Security Telemetry (EID 4688): {args.evtx}")
                else:
                    all_evtx = list(root_dir.rglob("*.evtx")) + list(root_dir.rglob("*evtx*.json"))
                    if all_evtx:
                        all_evtx.sort(key=lambda p: p.stat().st_size, reverse=True)
                        args.evtx = str(all_evtx[0])
                        print(f"    - Discovered Event Telemetry: {args.evtx}")
            if not args.e01:
                e01_c = list(root_dir.rglob("*.E01")) + list(root_dir.rglob("*.e01"))
                if e01_c:
                    args.e01 = str(e01_c[0])
                    print(f"    - Discovered E01 Disk: {args.e01}")
            if not args.amcache:
                amc_c = list(root_dir.rglob("*amcache*.csv"))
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

        if not args.evtx:
            print("Error: No EVTX file provided or discovered. Pass --evtx or --dir.")
            sys.exit(1)

        # 1. Ingest telemetry
        evtx_path = Path(args.evtx)
        if not evtx_path.exists():
            print(f"Error: EVTX file {evtx_path} not found.")
            sys.exit(1)

        events = parse_evtx_telemetry(evtx_path)
        print(f"[+] Ingested {len(events)} process creation events.")

        mem_artifacts = parse_volatility_data(args.pslist, args.malfind, args.netscan)
        print(f"[+] Loaded memory artifacts: {len(mem_artifacts.processes)} processes, "
              f"{len(mem_artifacts.malfind)} VAD injections, {len(mem_artifacts.netscan)} sockets.")

        # Ingest Zimmerman artifacts (Amcache & PECmd)
        zimmerman_artifacts = parse_zimmerman_data(pecmd_path=args.pecmd, amcache_path=args.amcache)
        print(f"[+] Zimmerman triage: {len(zimmerman_artifacts.prefetch_records)} Prefetch records, "
              f"{len(zimmerman_artifacts.amcache_records)} Amcache binary records.")

        # Ingest Autopsy artifacts
        autopsy_artifacts = None
        if args.autopsy and Path(args.autopsy).exists():
            autopsy_report = parse_autopsy_data(args.autopsy)
            autopsy_artifacts = autopsy_report
            print(f"[+] Autopsy triage: {len(autopsy_report.artifacts)} flagged artifacts.")

        # Ingest & Verify E01
        if args.e01 and Path(args.e01).exists():
            e01_p = E01Parser(args.e01)
            summary = e01_p.get_summary()
            print(f"[+] E01 Disk Image: {summary['file_name']} | Verified MD5: {summary['stored_md5']}")

        # 2. CASE/UCO Export
        if args.export_case:
            bundle = convert_to_case_bundle(events, mem_artifacts, case_id=args.case_id)
            with open(args.export_case, "w", encoding="utf-8") as f:
                json.dump(bundle, f, indent=2)
            print(f"[+] CASE/UCO 2.0 bundle exported to: {args.export_case}")

        # 3. Multi-Stage Inference
        orchestrator = ForensicInferenceOrchestrator(
            tabular_weights_path=args.weights,
            graph_weights_path=args.gnn_weights,
            rag_db_path=args.rag_db,
        )
        results = orchestrator.analyze(
            events,
            mem_artifacts,
            case_id=args.case_id,
            zimmerman_artifacts=zimmerman_artifacts,
            autopsy_artifacts=autopsy_artifacts,
        )

        print("\n" + "=" * 60)
        print(f"INCIDENT SUMMARY: {results['critical_alerts']} Critical Alerts, {results['high_alerts']} High-Risk Alerts")
        print("=" * 60)
        print(f"Detected MITRE ATT&CK Tactics: {', '.join(results['mitre_tactics'])}")
        print("\nTop Threat Detections:")
        for ev in results["events"][:5]:
            print(f"  - [{ev['severity']}] PID: {ev['pid']} | {ev['image_name']} (Risk: {ev['risk_score']:.2f})")
            print(f"    Command: {ev['command_line'][:65]}...")
            print(f"    EventRecordID: {ev['event_record_id']} | Offset: {ev['physical_offset']}")

        # 4. Save results
        out_path = Path(args.output)
        clean_results = {
            "case_id": results["case_id"],
            "total_events": results["total_events"],
            "critical_alerts": results["critical_alerts"],
            "high_alerts": results["high_alerts"],
            "mitre_tactics": results["mitre_tactics"],
            "incident_narrative": results["incident_narrative"],
            "top_threats": results["events"][:10],
        }
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(clean_results, f, indent=2)
        print(f"\n[+] Full analysis exported to: {out_path.resolve()}")


if __name__ == "__main__":
    main()

