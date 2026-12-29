"""
Multi-Format Executive & Technical Forensic Report Generator.
Produces court-ready DFIR investigation packages in:
- Markdown (.md)
- Standalone Executive HTML (.html — opens in any browser, print-to-PDF ready)
- Structured SIEM/SOAR JSON (.json)
Incorporates multi-EVTX ingestion manifests, ISO/IEC 27037 custody digests,
multi-stage AI detections, MITRE ATT&CK RAG grounding, and active IR playbooks.
"""

from __future__ import annotations

import datetime
import html
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class ForensicReportGenerator:
    """Builds complete, standalone forensic investigation reports across multiple formats."""

    def build_markdown_report(
        self,
        results: Dict[str, Any],
        custody_audit: Optional[Dict[str, Any]] = None,
        playbooks: Optional[List[Dict[str, Any]]] = None,
        evtx_summary: Optional[List[Dict[str, Any]]] = None,
        e01_summary: Optional[Dict[str, Any]] = None,
        static_malware_report: Optional[Dict[str, Any]] = None,
    ) -> str:
        now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        case_id = results.get("case_id", "CASE-DFIR")
        events = results.get("events", [])
        meta = results.get("model_metadata", {})
        meta_4a = meta.get("stage_4a", {})
        meta_4b = meta.get("stage_4b", {})
        meta_4c = meta.get("stage_4c", {})

        lines = [
            f"# CONFIDENTIAL FORENSIC INVESTIGATION REPORT — {case_id}",
            f"**Generated:** {now_utc} | **Classification:** TLP:AMBER",
            "**Ontology Standard:** CASE/UCO 2.0 | **Chain of Custody:** ISO/IEC 27037:2012",
            (
                f"**AI Pipeline:** Stage 4A `{meta_4a.get('model_type', 'N/A')}` | "
                f"Stage 4B `{meta_4b.get('architecture', 'N/A')}` | "
                f"Stage 4C Chroma RAG (`{meta_4c.get('rag_techniques_indexed', 0)}` MITRE ATT&CK)"
            ),
            "",
            "## 1. Executive Summary & Threat Metrics",
            f"- **Total Events Analyzed:** {results.get('total_events', 0)}",
            f"- **Critical Alerts:** {results.get('critical_alerts', 0)}",
            f"- **High-Risk Alerts:** {results.get('high_alerts', 0)}",
            f"- **Medium Alerts:** {results.get('medium_alerts', 0)}",
            f"- **Mapped MITRE ATT&CK Tactics:** {', '.join(results.get('mitre_tactics', [])) or 'None'}",
            f"- **End-to-End Inference Latency:** {results.get('analysis_latency_ms', 0.0):.1f} ms",
            "",
        ]

        if evtx_summary:
            lines.extend([
                "## 2. Multi-EVTX Telemetry Ingestion Manifest",
                "| Log File | Size (MB) | Extracted Events | Status |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for row in evtx_summary:
                lines.append(
                    f"| `{row.get('file_name')}` | {row.get('size_mb', 0):.2f} | "
                    f"{row.get('events_extracted', 0)} | {row.get('status', 'OK')} |"
                )
            lines.append("")

        if custody_audit and custody_audit.get("items"):
            lines.extend([
                "## 3. Cryptographic Chain of Custody Ledger (ISO/IEC 27037)",
                f"**Overall Verification:** `{'VERIFIED' if custody_audit.get('allVerified') else 'TAMPER ALERT'}`",
                "",
                "| Evidence File | Status | SHA-256 Digest | BLAKE3 Digest |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for it in custody_audit["items"]:
                fname = Path(it["filePath"]).name
                sha = it.get("current_hashes", {}).get("sha256", "N/A")[:24] + "..."
                b3 = it.get("current_hashes", {}).get("blake3", "N/A")[:24] + "..."
                lines.append(f"| `{fname}` | {it['status']} | `{sha}` | `{b3}` |")
            lines.append("")

        if e01_summary and "error" not in e01_summary:
            lines.extend([
                "## 4. Expert Witness Disk Image (E01) Audit",
                f"- **Image:** `{e01_summary.get('file_name')}` ({e01_summary.get('format')})",
                f"- **Stored MD5:** `{e01_summary.get('stored_md5')}` | **Case Number:** `{e01_summary.get('metadata', {}).get('case_number', 'N/A')}`",
                "",
            ])

        lines.extend([
            "## 5. AI Incident Narrative & MITRE RAG Grounding",
            results.get("incident_narrative", ""),
            "",
            "## 6. Top Anomalous Detections & Evidentiary Back-Pointers",
            "| PID | Image | EventID | Severity | Composite | Tabular | GNN | EventRecordID | Command Preview |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for e in events[:20]:
            cmd_clean = str(e.get("command_line", "")).replace("|", "\\|").replace("\n", " ")[:60]
            lines.append(
                f"| `{e['pid']}` | `{e['image_name']}` | `{e.get('event_id', 1)}` | **{e['severity']}** | "
                f"`{e['risk_score']:.2f}` | `{e['tabular_anomaly_score']:.2f}` | `{e['graph_anomaly_score']:.2f}` | "
                f"`{e['event_record_id']}` | `{cmd_clean}` |"
            )

        if static_malware_report:
            lines.extend([
                "",
                "## 7. Static Malware Lab Analysis Finding",
                f"- **Sample:** `{static_malware_report['filename']}` ({static_malware_report['file_type']})",
                f"- **Verdict:** **{static_malware_report['verdict']}** (Risk: `{static_malware_report['risk_score']}/100`, Entropy: `{static_malware_report['overall_entropy']:.2f}`)",
                f"- **SHA-256:** `{static_malware_report['hashes']['sha256']}`",
            ])

        if playbooks:
            lines.extend([
                "",
                "## 8. Recommended Incident Response Playbooks (NIST SP 800-61)",
            ])
            for pb in playbooks:
                lines.append(f"### [{pb['playbook_id']}] {pb['title']} ({pb['priority']})")
                lines.append(f"- **Trigger:** {pb['trigger_summary']}")
                lines.append(f"- **MITRE ATT&CK:** {', '.join(pb['mitre_ids'])}")
                for step in pb["phases"].get("3_containment", []):
                    lines.append(f"  - [ ] **Containment:** {step}")
                for step in pb["phases"].get("4_eradication", []):
                    lines.append(f"  - [ ] **Eradication:** {step}")
                lines.append("")

        return "\n".join(lines)

    def build_html_report(
        self,
        results: Dict[str, Any],
        custody_audit: Optional[Dict[str, Any]] = None,
        playbooks: Optional[List[Dict[str, Any]]] = None,
        evtx_summary: Optional[List[Dict[str, Any]]] = None,
        e01_summary: Optional[Dict[str, Any]] = None,
        static_malware_report: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Generates a self-contained, styled executive HTML report (browser & Print-to-PDF ready)."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        case_id = html.escape(str(results.get("case_id", "CASE-DFIR")))
        events = results.get("events", [])
        tactics = results.get("mitre_tactics", [])

        sev_badge = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "BENIGN": "#10b981",
        }

        evtx_rows_html = ""
        if evtx_summary:
            for r in evtx_summary:
                evtx_rows_html += (
                    f"<tr><td><code>{html.escape(str(r.get('file_name')))}</code></td>"
                    f"<td>{r.get('size_mb', 0):.2f} MB</td>"
                    f"<td>{r.get('events_extracted', 0)}</td>"
                    f"<td>{html.escape(str(r.get('status', 'OK')))}</td></tr>"
                )

        custody_rows_html = ""
        if custody_audit and custody_audit.get("items"):
            for it in custody_audit["items"]:
                fname = html.escape(Path(it["filePath"]).name)
                sha = html.escape(it.get("current_hashes", {}).get("sha256", "N/A")[:32] + "...")
                b3 = html.escape(it.get("current_hashes", {}).get("blake3", "N/A")[:32] + "...")
                custody_rows_html += (
                    f"<tr><td><code>{fname}</code></td><td><b>{html.escape(it['status'])}</b></td>"
                    f"<td><code>{sha}</code></td><td><code>{b3}</code></td></tr>"
                )

        event_rows_html = ""
        for e in events[:25]:
            color = sev_badge.get(e["severity"], "#6b7280")
            event_rows_html += (
                f"<tr><td><code>{e['pid']}</code></td>"
                f"<td><b>{html.escape(str(e['image_name']))}</b></td>"
                f"<td><span class='badge' style='background:{color}'>{html.escape(e['severity'])}</span></td>"
                f"<td><code>{e['risk_score']:.2f}</code></td>"
                f"<td><code>{e['tabular_anomaly_score']:.2f}</code> / <code>{e['graph_anomaly_score']:.2f}</code></td>"
                f"<td><code>{e['event_record_id']}</code></td>"
                f"<td><code>{html.escape(str(e.get('command_line', ''))[:90])}</code></td></tr>"
            )

        playbook_html = ""
        if playbooks:
            for pb in playbooks:
                steps_li = "".join(
                    f"<li>{html.escape(s)}</li>"
                    for ph in ("2_identification", "3_containment", "4_eradication")
                    for s in pb["phases"].get(ph, [])
                )
                playbook_html += f"""
                <div class="card">
                    <h3>[{html.escape(pb['playbook_id'])}] {html.escape(pb['title'])}
                        <span class="badge" style="background:#ef4444">{html.escape(pb['priority'])}</span>
                    </h3>
                    <p><b>Trigger:</b> {html.escape(pb['trigger_summary'])}</p>
                    <p><b>MITRE ATT&CK:</b> <code>{html.escape(', '.join(pb['mitre_ids']))}</code></p>
                    <ul>{steps_li}</ul>
                    <pre>{html.escape(pb['containment_commands'])}</pre>
                </div>
                """

        tactics_html = " ".join(
            f"<span class='badge' style='background:#dc2626'>{html.escape(t)}</span>" for t in tactics
        ) or "<i>None mapped</i>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Aegis-DFIR Investigation Report — {case_id}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .header {{ border-bottom: 2px solid #334155; padding-bottom: 16px; margin-bottom: 24px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; }}
  .kpi-val {{ font-size: 28px; font-weight: 800; color: #38bdf8; }}
  .kpi-lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 18px; margin-bottom: 18px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 13px; }}
  th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #1e293b; color: #cbd5e1; }}
  code {{ background: #0b1120; padding: 2px 5px; border-radius: 4px; color: #93c5fd; font-size: 12px; }}
  pre {{ background: #0b1120; padding: 12px; border-radius: 6px; overflow-x: auto; color: #a7f3d0; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; color: #fff; font-size: 11px; font-weight: 700; margin: 2px; }}
  @media print {{ body {{ background: #fff; color: #111; }} .card, .kpi, th {{ background: #f8fafc; color: #111; }} code, pre {{ background: #f1f5f9; color: #111; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🛡️ Aegis-DFIR Executive Forensic Investigation Report</h1>
    <p><b>Case ID:</b> <code>{case_id}</code> | <b>Generated:</b> {now_utc} | <b>Classification:</b> TLP:AMBER | <b>Standards:</b> CASE/UCO 2.0 &amp; ISO/IEC 27037</p>
    <div>{tactics_html}</div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-lbl">Total Events Analyzed</div><div class="kpi-val">{results.get('total_events', 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">Critical Alerts</div><div class="kpi-val" style="color:#ef4444">{results.get('critical_alerts', 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">High-Risk Alerts</div><div class="kpi-val" style="color:#f97316">{results.get('high_alerts', 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">Active IR Playbooks</div><div class="kpi-val" style="color:#10b981">{len(playbooks or [])}</div></div>
  </div>

  {f"<h2>1. Multi-EVTX Telemetry Sources</h2><table><tr><th>EVTX File</th><th>Size</th><th>Events</th><th>Status</th></tr>{evtx_rows_html}</table>" if evtx_rows_html else ""}

  {f"<h2>2. Cryptographic Chain of Custody (ISO/IEC 27037)</h2><table><tr><th>File</th><th>Status</th><th>SHA-256</th><th>BLAKE3</th></tr>{custody_rows_html}</table>" if custody_rows_html else ""}

  <h2>3. Top Threat Detections &amp; Forensic Back-Pointers</h2>
  <table>
    <tr><th>PID</th><th>Process</th><th>Severity</th><th>Risk</th><th>Tab / GNN</th><th>EventRecordID</th><th>Command Preview</th></tr>
    {event_rows_html}
  </table>

  <h2>4. Incident Response Playbooks (NIST SP 800-61)</h2>
  {playbook_html or "<p>No playbooks generated.</p>"}
</div>
</body>
</html>"""

    def build_json_package(
        self,
        results: Dict[str, Any],
        custody_audit: Optional[Dict[str, Any]] = None,
        playbooks: Optional[List[Dict[str, Any]]] = None,
        evtx_summary: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Builds a complete machine-readable SIEM/SOAR JSON bundle."""
        payload = {
            "case_id": results.get("case_id"),
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_events": results.get("total_events", 0),
            "metrics": {
                "total_events": results.get("total_events", 0),
                "critical_alerts": results.get("critical_alerts", 0),
                "high_alerts": results.get("high_alerts", 0),
                "medium_alerts": results.get("medium_alerts", 0),
                "analysis_latency_ms": results.get("analysis_latency_ms", 0.0),
            },
            "evtx_sources": evtx_summary or [],
            "custody_verified": bool(custody_audit.get("allVerified")) if custody_audit else False,
            "mitre_tactics": results.get("mitre_tactics", []),
            "rag_techniques": results.get("rag_techniques", []),
            "model_metadata": results.get("model_metadata", {}),
            "playbooks": playbooks or [],
            "top_events": results.get("events", [])[:50],
        }
        return json.dumps(payload, indent=2, default=str)
