"""
Automated Incident Response (IR) Playbook Engine.
Generates NIST SP 800-61 (PICERL) operational response playbooks dynamically
tailored to the actual threats, PIDs, MITRE ATT&CK techniques, memory injections,
and Zimmerman/Autopsy artifacts detected in the current investigation.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional


class PlaybookGenerator:
    """
    Synthesizes actionable, evidence-bound Incident Response Playbooks
    with pre-filled containment & eradication commands.
    """

    def generate_playbooks(
        self,
        analysis_results: Dict[str, Any],
        memory_artifacts: Optional[Any] = None,
        zimmerman_artifacts: Optional[Any] = None,
        autopsy_artifacts: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        events = analysis_results.get("events", [])
        tactics = analysis_results.get("mitre_tactics", [])
        case_id = analysis_results.get("case_id", "CASE-DFIR")
        playbooks: List[Dict[str, Any]] = []

        # 1. Volatile Memory Injection / Process Hollowing (T1055)
        rwx_events = [e for e in events if e.get("rwx_detected")]
        malfind_hits = list(memory_artifacts.malfind) if memory_artifacts and getattr(memory_artifacts, "malfind", None) else []
        if rwx_events or malfind_hits:
            pids = sorted({int(e["pid"]) for e in rwx_events} | {int(m.pid) for m in malfind_hits})
            pid_csv = ", ".join(str(p) for p in pids)
            kill_cmds = "\n".join(f"Stop-Process -Id {p} -Force -ErrorAction SilentlyContinue" for p in pids[:6])
            playbooks.append({
                "playbook_id": "PB-IR-T1055",
                "title": "Process Injection & Unbacked RWX Memory Containment",
                "priority": "P0 CRITICAL",
                "mitre_ids": ["T1055", "T1055.001", "T1055.012"],
                "trigger_summary": f"Detected {len(malfind_hits) or len(rwx_events)} unbacked PAGE_EXECUTE_READWRITE memory injection(s) targeting PID(s): {pid_csv}.",
                "affected_entities": [f"PID {p}" for p in pids[:8]],
                "phases": {
                    "1_preparation": [
                        f"Open incident ticket for Case `{case_id}` and notify SOC Tier-3 / DFIR Lead.",
                        "Verify forensic write-blocker / isolated evidence share is mounted for volatile RAM preservation.",
                    ],
                    "2_identification": [
                        f"Extract injected VAD memory pages for PID(s) `{pid_csv}` using Volatility 3 `windows.malfind --dump`.",
                        "Submit dumped shellcode/PE payloads to Aegis-DFIR Static Malware Lab for entropy, IAT, and C2 IOC extraction.",
                    ],
                    "3_containment": [
                        "Isolate the endpoint from the corporate network immediately (do NOT reboot before RAM capture).",
                        "Capture full physical RAM image if not already acquired, then terminate injected process trees.",
                    ],
                    "4_eradication": [
                        "Identify and remove the injector binary and any parent loader staged in `%TEMP%` or `%APPDATA%`.",
                        "Sweep EDR/SIEM across the fleet for matching SHA-256 / BLAKE3 hashes.",
                    ],
                    "5_recovery": [
                        "Rebuild or reimage compromised host from known-good golden image if SYSTEM-level injection occurred.",
                        "Enable Attack Surface Reduction (ASR) rules blocking credential stealing and process creation from Office/scripts.",
                    ],
                },
                "containment_commands": (
                    "# 1. Network-isolate host (example: Windows Firewall lockdown)\n"
                    "Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Block\n\n"
                    "# 2. Terminate injected process PIDs AFTER memory acquisition\n"
                    f"{kill_cmds}"
                ),
            })

        # 2. Anti-Forensics / Event Log Clearing (T1070.001)
        log_clear_events = [
            e for e in events
            if "wevtutil" in str(e.get("image_name", "")).lower()
            or e.get("event_id") in (1102, 104)
            or "clear-eventlog" in str(e.get("command_line", "")).lower()
        ]
        if log_clear_events:
            pids = sorted({int(e["pid"]) for e in log_clear_events})
            users = sorted({str(e.get("user", "Unknown")) for e in log_clear_events})
            playbooks.append({
                "playbook_id": "PB-IR-T1070",
                "title": "Anti-Forensics & Windows Event Log Tampering Response",
                "priority": "P0 CRITICAL",
                "mitre_ids": ["T1070.001"],
                "trigger_summary": f"Observed {len(log_clear_events)} event log clearing action(s) (`wevtutil` / EID 1102/104) by user(s): {', '.join(users[:4])}.",
                "affected_entities": [f"PID {p} ({u})" for p, u in zip(pids[:6], users[:6] or ["Unknown"] * len(pids))],
                "phases": {
                    "1_preparation": [
                        "Immediately preserve upstream SIEM / Windows Event Forwarding (WEF) copies before retention rollover.",
                        "Acquire `$MFT`, `$LogFile`, and `$UsnJrnl` to reconstruct deleted/overwritten `.evtx` activity.",
                    ],
                    "2_identification": [
                        "Correlate Event ID 1102 (Security) and Event ID 104 (System) timestamps against preceding logon sessions (EID 4624).",
                        "Inspect Prefetch (`PECmd`) and Amcache records to recover binaries executed during the wiped log window.",
                    ],
                    "3_containment": [
                        f"Disable or force-reset credentials for accounts involved in log clearing: `{', '.join(users[:4])}`.",
                        "Restrict remote administrative access (WinRM, SMB, RDP) to the host.",
                    ],
                    "4_eradication": [
                        "Audit local Administrators group and recently created services/scheduled tasks for attacker backdoors.",
                    ],
                    "5_recovery": [
                        "Enforce centralized real-time log forwarding (WEF / Sysmon-to-SIEM) and tighten ACLs on `%SystemRoot%\\System32\\winevt\\Logs`.",
                    ],
                },
                "containment_commands": (
                    "# 1. Export remaining Security/System/Sysmon logs to forensic share\n"
                    "wevtutil epl Security C:\\Forensics\\Security_backup.evtx\n"
                    "wevtutil epl System C:\\Forensics\\System_backup.evtx\n\n"
                    "# 2. Check recent log clear events (EID 1102 / 104)\n"
                    "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 10 | Format-List TimeCreated, Message"
                ),
            })

        # 3. Credential Theft / Browser Infostealer (T1555 / T1003)
        cred_events = [
            e for e in events
            if any(k in str(e.get("image_name", "")).lower() or k in str(e.get("command_line", "")).lower()
                   for k in ("cookie_exporter", "mimikatz", "lsass", "procdump", "lazagne", "sekurlsa"))
        ]
        cred_amcache = []
        if zimmerman_artifacts and getattr(zimmerman_artifacts, "amcache_records", None):
            cred_amcache = [
                a for a in zimmerman_artifacts.amcache_records
                if any(k in a.file_name.lower() for k in ("cookie_exporter", "mimikatz", "dump", "stealer"))
                or a.is_untrusted_directory
            ]
        if cred_events or cred_amcache:
            hashes = [a.sha1 for a in cred_amcache[:4] if a.sha1]
            names = sorted({e["image_name"] for e in cred_events} | {a.file_name for a in cred_amcache[:4]})
            playbooks.append({
                "playbook_id": "PB-IR-T1555",
                "title": "Credential Harvesting & Session Cookie Infostealer Containment",
                "priority": "P0 CRITICAL",
                "mitre_ids": ["T1555", "T1555.003", "T1003"],
                "trigger_summary": f"Credential/cookie theft or untrusted binary execution detected: {', '.join(names[:5])}.",
                "affected_entities": names[:6] + [f"SHA1:{h[:16]}..." for h in hashes[:3]],
                "phases": {
                    "1_preparation": [
                        "Alert Identity & Access Management (IAM) team for emergency session revocation.",
                    ],
                    "2_identification": [
                        "Identify all browser profiles (Edge/Chrome/Firefox) and Windows Credential Manager vaults accessed on the host.",
                        "Cross-check outbound network logs for data exfiltration following binary execution.",
                    ],
                    "3_containment": [
                        "Revoke all active OAuth/SAML/SSO refresh tokens and invalidate browser session cookies across IdP (Entra ID / Okta / AD).",
                        "Force immediate password resets for all accounts logged into the affected endpoint.",
                    ],
                    "4_eradication": [
                        "Quarantine and hash-block flagged binaries across EDR/AppLocker/WDAC.",
                    ],
                    "5_recovery": [
                        "Enforce FIDO2/hardware-bound MFA and Chrome/Edge App-Bound Encryption policies.",
                    ],
                },
                "containment_commands": (
                    "# 1. Revoke Kerberos tickets on host\n"
                    "klist purge\n\n"
                    "# 2. Audit suspicious Amcache/untrusted binaries on disk\n"
                    + "\n".join(f"Get-FileHash -Algorithm SHA256 -Path '{a.file_path}' -ErrorAction SilentlyContinue" for a in cred_amcache[:3])
                ),
            })

        # 4. LOLBin / Obfuscated PowerShell & Script Execution (T1059 / T1027)
        lolbin_events = [
            e for e in events
            if e.get("risk_score", 0) >= 0.45 and (
                any(b in str(e.get("image_name", "")).lower() for b in ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "certutil"))
                or e.get("event_id") == 4104
                or e.get("cmdline_entropy", 0) > 4.5
            )
        ]
        if lolbin_events:
            pids = sorted({int(e["pid"]) for e in lolbin_events[:6]})
            playbooks.append({
                "playbook_id": "PB-IR-T1059",
                "title": "Obfuscated Script / Living-off-the-Land (LOLBin) Execution Response",
                "priority": "P1 HIGH",
                "mitre_ids": ["T1059.001", "T1059.003", "T1027"],
                "trigger_summary": f"Detected {len(lolbin_events)} high-risk script/LOLBin execution(s) (e.g. {', '.join(sorted({e['image_name'] for e in lolbin_events[:4]}))}).",
                "affected_entities": [f"PID {p}" for p in pids],
                "phases": {
                    "1_preparation": [
                        "Collect `Microsoft-Windows-PowerShell%4Operational.evtx` (EID 4104) and PowerShell ConsoleHost_history.txt.",
                    ],
                    "2_identification": [
                        "Base64-decode obfuscated `-enc` / `-EncodedCommand` payloads in an isolated sandbox to extract C2 URLs and dropped filenames.",
                        "Trace parent process lineage (e.g., Office macros `WINWORD.EXE` / `EXCEL.EXE`) via Tab 1 Process Execution DAG.",
                    ],
                    "3_containment": [
                        f"Terminate active suspicious interpreter PIDs: {', '.join(str(p) for p in pids)}.",
                        "Block extracted payload download domains/IPs at egress firewall and DNS sinkhole.",
                    ],
                    "4_eradication": [
                        "Remove malicious Office macro attachments from mail gateways and quarantine dropped scripts.",
                    ],
                    "5_recovery": [
                        "Enforce PowerShell Constrained Language Mode, ScriptBlock Logging, and AMSI.",
                    ],
                },
                "containment_commands": (
                    "# 1. Inspect PowerShell command history across user profiles\n"
                    "Get-ChildItem C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt -ErrorAction SilentlyContinue | Get-Content\n\n"
                    "# 2. Terminate flagged interpreter processes\n"
                    + "\n".join(f"Stop-Process -Id {p} -Force -ErrorAction SilentlyContinue" for p in pids[:5])
                ),
            })

        # 5. Masquerading / Persistence (T1036.005 / T1543.003 / T1053.005)
        typo_or_persist = [
            e for e in events
            if e.get("is_typosquat", 0) == 1 or e.get("event_id") in (7045, 4697, 4698)
        ]
        if typo_or_persist:
            names = sorted({e["image_name"] for e in typo_or_persist[:6]})
            playbooks.append({
                "playbook_id": "PB-IR-T1036",
                "title": "Binary Masquerading & Persistence Eradication",
                "priority": "P1 HIGH",
                "mitre_ids": ["T1036.005", "T1543.003", "T1053.005"],
                "trigger_summary": f"Detected {len(typo_or_persist)} masqueraded binary or persistence creation event(s): {', '.join(names)}.",
                "affected_entities": names,
                "phases": {
                    "1_preparation": [
                        "Snapshot Autoruns, Scheduled Tasks (`C:\\Windows\\System32\\Tasks`), and Services registry keys prior to cleanup.",
                    ],
                    "2_identification": [
                        "Verify Authenticode digital signatures of all flagged binaries executing outside `C:\\Windows\\System32`.",
                        "Inspect Autopsy carved artifacts and Zimmerman PECmd rare executions (`RunCount <= 2`).",
                    ],
                    "3_containment": [
                        "Stop and disable unauthorized services or scheduled tasks created during the intrusion window.",
                    ],
                    "4_eradication": [
                        "Delete confirmed masquerading payloads after preserving SHA-256 / BLAKE3 evidence copies.",
                    ],
                    "5_recovery": [
                        "Deploy Windows Defender Application Control (WDAC) / AppLocker to block unsigned executables in `%TEMP%` and `%APPDATA%`.",
                    ],
                },
                "containment_commands": (
                    "# 1. Audit unsigned executables in Temp / AppData\n"
                    "Get-ChildItem C:\\Windows\\Temp\\*.exe, C:\\Users\\*\\AppData\\Local\\Temp\\*.exe -ErrorAction SilentlyContinue | Get-AuthenticodeSignature\n\n"
                    "# 2. Enumerate non-Microsoft scheduled tasks\n"
                    "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft*'} | Select-Object TaskName, State, TaskPath"
                ),
            })

        # 6. C2 Network Beaconing (T1071)
        net_hits = list(memory_artifacts.netscan) if memory_artifacts and getattr(memory_artifacts, "netscan", None) else []
        if net_hits:
            remote_eps = sorted({f"{s.foreign_addr}:{s.foreign_port}" for s in net_hits if s.foreign_addr not in ("0.0.0.0", "127.0.0.1", "::")})
            if remote_eps:
                playbooks.append({
                    "playbook_id": "PB-IR-T1071",
                    "title": "Command & Control (C2) Network Isolation & Sinkholing",
                    "priority": "P1 HIGH",
                    "mitre_ids": ["T1071", "T1071.001"],
                    "trigger_summary": f"Volatility `netscan` identified {len(remote_eps)} active external socket(s): {', '.join(remote_eps[:5])}.",
                    "affected_entities": remote_eps[:8],
                    "phases": {
                        "1_preparation": ["Preserve firewall, proxy, and DNS query logs for the past 30 days."],
                        "2_identification": [f"Pivot across enterprise perimeter logs for any other hosts communicating with `{', '.join(remote_eps[:4])}`."],
                        "3_containment": ["Push emergency egress block rules on perimeter firewalls and EDR network containment."],
                        "4_eradication": ["Terminate owning processes and remove any C2 beacon persistence."],
                        "5_recovery": ["Monitor DNS/TLS JA3 telemetry for secondary fallback C2 channels."],
                    },
                    "containment_commands": "\n".join(
                        f"New-NetFirewallRule -DisplayName 'Aegis-Block-{ep}' -Direction Outbound -RemoteAddress {ep.split(':')[0]} -Action Block"
                        for ep in remote_eps[:4]
                    ),
                })

        # Baseline fallback playbook if no critical/high threat playbooks triggered
        if not playbooks:
            playbooks.append({
                "playbook_id": "PB-IR-BASELINE",
                "title": "Standard Forensic Triage & Continuous Monitoring Playbook",
                "priority": "P2 STANDARD",
                "mitre_ids": tactics[:4] if tactics else ["TA0001"],
                "trigger_summary": f"Baseline triage completed across {analysis_results.get('total_events', 0)} events with no critical intrusion signatures triggered.",
                "affected_entities": [case_id],
                "phases": {
                    "1_preparation": ["Archive sealed ISO/IEC 27037 JSON-LD custody manifest."],
                    "2_identification": ["Review medium-risk outliers and verify against change-management tickets."],
                    "3_containment": ["No immediate host isolation required."],
                    "4_eradication": ["Document false-positive baselines for future model tuning."],
                    "5_recovery": ["Close triage ticket and retain CASE/UCO 2.0 bundle per legal retention policy."],
                },
                "containment_commands": "# No emergency containment commands required for baseline triage.",
            })

        return playbooks

    def export_playbooks_markdown(self, case_id: str, playbooks: List[Dict[str, Any]]) -> str:
        """Formats all active IR playbooks as a standalone Markdown operational runbook."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines = [
            f"# INCIDENT RESPONSE PLAYBOOK RUNBOOK — {case_id}",
            f"**Generated:** {now_utc} | **Framework:** NIST SP 800-61 (PICERL) | **Active Playbooks:** {len(playbooks)}",
            "",
            "---",
        ]
        for pb in playbooks:
            lines.extend([
                f"## [{pb['playbook_id']}] {pb['title']}",
                f"- **Priority:** `{pb['priority']}` | **MITRE ATT&CK:** `{', '.join(pb['mitre_ids'])}`",
                f"- **Trigger Evidence:** {pb['trigger_summary']}",
                f"- **Affected Entities:** {', '.join(f'`{e}`' for e in pb['affected_entities'])}",
                "",
            ])
            phase_labels = [
                ("1_preparation", "### 1. Preparation"),
                ("2_identification", "### 2. Identification & Scoping"),
                ("3_containment", "### 3. Containment"),
                ("4_eradication", "### 4. Eradication"),
                ("5_recovery", "### 5. Recovery & Hardening"),
            ]
            for key, heading in phase_labels:
                lines.append(heading)
                for step in pb["phases"].get(key, []):
                    lines.append(f"- [ ] {step}")
                lines.append("")
            lines.extend([
                "### Ready-to-Run Containment Commands (PowerShell / Windows)",
                "```powershell",
                pb["containment_commands"],
                "```",
                "",
                "---",
            ])
        return "\n".join(lines)
