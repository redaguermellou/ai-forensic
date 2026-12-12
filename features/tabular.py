"""
High-Density Tabular Feature Extraction for Forensic Anomaly Detection.
Computes:
1. Shannon Entropy of command lines and payloads.
2. Levenshtein Distance & path anomaly scoring (detecting typosquatting like svch0st.exe).
3. Temporal deltas between parent-child process executions and sliding window burst velocities.
4. LOLBin execution flags, suspicious argument density, and volatile memory injection features.
"""

from __future__ import annotations

import collections
import datetime
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd

from parsers.evtx_parser import ProcessCreationEvent
from parsers.memory_parser import MemoryArtifactCollection

try:
    from parsers.zimmerman_parser import ZimmermanArtifactCollection
    from parsers.autopsy_parser import AutopsyCaseReport
except ImportError:
    ZimmermanArtifactCollection = Any
    AutopsyCaseReport = Any

# Canonical legitimate Windows core binaries
KNOWN_SYSTEM_BINARIES = [
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "taskhostw.exe",
    "explorer.exe",
    "conhost.exe",
    "spoolsv.exe",
    "rundll32.exe",
    "powershell.exe",
    "cmd.exe",
    "msiexec.exe",
]

KNOWN_LOLBINS = {
    "powershell.exe",
    "cmd.exe",
    "certutil.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "csc.exe",
    "installutil.exe",
    "cvtres.exe",
    "reg.exe",
    "wevtutil.exe",
    "schtasks.exe",
    "msbuild.exe",
}

SUSPICIOUS_CLI_KEYWORDS = [
    r"-enc",
    r"-encodedcommand",
    r"-nop",
    r"-w\s+hidden",
    r"downloadstring",
    r"invoke-expression",
    r"iex",
    r"bypass",
    r"mimikatz",
    r"vssadmin\s+delete\s+shadows",
    r"certutil\s+-urlcache",
    r"bitsadmin\s+/transfer",
    r"reg\s+add",
    r"wmic\s+process\s+call\s+create",
]


def compute_shannon_entropy(text: Optional[str]) -> float:
    """
    Computes Shannon Entropy:
        H(S) = -sum( p(c_i) * log2( p(c_i) ) )
    Detects obfuscated Base64, encrypted scripts, and shellcode buffers.
    """
    if not text:
        return 0.0
    length = len(text)
    if length == 0:
        return 0.0

    counts = collections.Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(round(entropy, 4))


def compute_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Computes Levenshtein edit distance between two strings using dynamic programming.
    """
    s1, s2 = s1.lower(), s2.lower()
    m, n = len(s1), len(s2)
    dp = [[0] * (n + 1) for _ in range(m + 1)]

    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if s1[i - 1] == s2[j - 1]:
                dp[i][j] = dp[i - 1][j - 1]
            else:
                dp[i][j] = 1 + min(
                    dp[i - 1][j],      # deletion
                    dp[i][j - 1],      # insertion
                    dp[i - 1][j - 1],  # substitution
                )
    return dp[m][n]


def detect_typosquatting(binary_name: str, known_list: Optional[List[str]] = None) -> Tuple[int, str, float]:
    """
    Evaluates whether binary_name is typosquatting a legitimate system binary.
    Returns:
        (min_distance, closest_binary, similarity_score [0.0 - 1.0])
    """
    known = known_list or KNOWN_SYSTEM_BINARIES
    clean_name = Path(binary_name).name.lower()

    if clean_name in known:
        return 0, clean_name, 1.0

    min_dist = 999
    closest = ""
    for target in known:
        dist = compute_levenshtein_distance(clean_name, target)
        if dist < min_dist:
            min_dist = dist
            closest = target

    max_len = max(len(clean_name), len(closest)) if closest else 1
    sim_score = max(0.0, 1.0 - (min_dist / max_len))
    return min_dist, closest, float(round(sim_score, 4))


def check_path_anomaly(image_path: str, binary_name: str) -> int:
    r"""
    Checks if a system binary is running from an unexpected location
    (e.g., svchost.exe running from C:\Windows\Temp or User AppData instead of System32).
    Returns 1 if anomalous path, 0 if normal.
    """
    norm_path = image_path.lower().replace("/", "\\")
    name = binary_name.lower()

    # System binaries that must execute from System32 or SysWOW64
    strict_system32 = {"svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe"}
    if name in strict_system32:
        if "\\system32\\" not in norm_path and "\\syswow64\\" not in norm_path:
            return 1

    # Any executable running from Temp or AppData is inherently higher risk
    if "\\temp\\" in norm_path or "\\appdata\\local\\temp\\" in norm_path:
        return 1

    return 0


def _parse_iso_time(time_str: str) -> Optional[datetime.datetime]:
    """Parses ISO 8601 UTC timestamp."""
    try:
        clean = time_str.replace("Z", "+00:00")
        return datetime.datetime.fromisoformat(clean)
    except Exception:
        return None


def extract_tabular_features(
    events: List[ProcessCreationEvent],
    memory_artifacts: Optional[MemoryArtifactCollection] = None,
    zimmerman_artifacts: Optional[Any] = None,
    autopsy_artifacts: Optional[Any] = None,
) -> Tuple[pd.DataFrame, List[Dict[str, Any]]]:
    """
    Extracts high-density tabular features for anomaly detection models.

    Returns:
        X (pd.DataFrame): Pure numeric feature matrix ready for ML models.
        forensic_backpointers (List[dict]): Evidentiary back-pointers containing EventRecordID,
            physical offsets, raw command lines, and process metadata for each row in X.
    """
    rows: List[Dict[str, float]] = []
    backpointers: List[Dict[str, Any]] = []

    # Map timestamps for temporal delta calculations
    pid_time_map: Dict[int, datetime.datetime] = {}
    for ev in events:
        dt = _parse_iso_time(ev.timestamp)
        if dt:
            pid_time_map[ev.pid] = dt

    # Memory lookups
    injected_pids = set()
    rwx_counts: Dict[int, int] = collections.defaultdict(int)
    net_counts: Dict[int, int] = collections.defaultdict(int)
    offset_map: Dict[int, str] = {}

    if memory_artifacts:
        for m in memory_artifacts.malfind:
            injected_pids.add(m.pid)
            if m.is_suspicious_rwx:
                rwx_counts[m.pid] += 1
            offset_map[m.pid] = m.vad_address

        for s in memory_artifacts.netscan:
            net_counts[s.pid] += 1
            if s.pid not in offset_map:
                offset_map[s.pid] = s.offset

    for ev in events:
        # 1. Entropy features
        cmd_entropy = compute_shannon_entropy(ev.command_line)
        img_entropy = compute_shannon_entropy(ev.image_name)

        # 2. Typosquatting & path features
        min_dist, closest, sim_score = detect_typosquatting(ev.image_name)
        # If distance is small (1 or 2) and name != closest, it is a typosquatting candidate
        is_typosquat = 1 if (0 < min_dist <= 2 and sim_score >= 0.70) else 0
        is_path_anomalous = check_path_anomaly(ev.image, ev.image_name)

        # 3. CLI length & argument anomaly
        cmd_len = float(len(ev.command_line))
        arg_ratio = float(cmd_len / (len(ev.image) + 1))

        # Check suspicious LOLBin patterns
        suspicious_matches = 0
        cmd_lower = ev.command_line.lower()
        for pattern in SUSPICIOUS_CLI_KEYWORDS:
            if re.search(pattern, cmd_lower):
                suspicious_matches += 1

        # 4. Temporal delta to parent
        parent_time = pid_time_map.get(ev.ppid)
        current_time = pid_time_map.get(ev.pid)
        temporal_delta = 0.0
        if parent_time and current_time:
            delta_sec = abs((current_time - parent_time).total_seconds())
            temporal_delta = float(min(delta_sec, 3600.0))  # Cap at 1 hour

        # 5. Volatile memory features
        rwx_count = float(rwx_counts[ev.pid])
        has_injection = 1.0 if (ev.pid in injected_pids or rwx_count > 0) else 0.0
        net_conn_count = float(net_counts[ev.pid])

        # 6. Privilege & parent lineage anomalies
        is_system_user = 1.0 if "SYSTEM" in ev.user.upper() else 0.0
        parent_name = ev.parent_image_name.lower() if ev.parent_image_name else ""
        # Unusual parent spawning powershell/cmd
        is_unusual_parent = 0.0
        if ev.image_name.lower() in ("cmd.exe", "powershell.exe", "rundll32.exe"):
            if parent_name in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe"):
                is_unusual_parent = 1.0

        # 7. Eric Zimmerman & Autopsy Correlation
        prefetch_rare = 0.0
        prefetch_run_count = "N/A"
        if zimmerman_artifacts and hasattr(zimmerman_artifacts, "get_prefetch_for_image"):
            pf = zimmerman_artifacts.get_prefetch_for_image(ev.image_name)
            if pf:
                prefetch_run_count = pf.run_count
                if pf.is_rare_execution:
                    prefetch_rare = 1.0

        amcache_untrusted = 0.0
        amcache_hash = "N/A"
        if zimmerman_artifacts and hasattr(zimmerman_artifacts, "get_amcache_for_path"):
            am = zimmerman_artifacts.get_amcache_for_path(ev.image)
            if am:
                amcache_hash = am.sha1
                if am.is_untrusted_directory:
                    amcache_untrusted = 1.0

        autopsy_hit = 0.0
        autopsy_desc = "None"
        if autopsy_artifacts and hasattr(autopsy_artifacts, "artifacts"):
            for a in autopsy_artifacts.artifacts:
                if ev.image_name.lower() in a.source_path.lower():
                    autopsy_hit = 1.0
                    autopsy_desc = a.description
                    break

        # Calculate model manifest features (special char ratio, lolbin, encoded flag)
        spec_chars = re.findall(r"[^a-zA-Z0-9\s]", ev.command_line)
        special_char_ratio = float(len(spec_chars) / max(len(ev.command_line), 1))
        is_encoded_flag = 1.0 if any(re.search(p, cmd_lower) for p in [r"-enc", r"-encodedcommand", r"downloadstring", r"invoke-expression", r"iex", r"frombase64string"]) else 0.0
        is_lolbin = 1.0 if ev.image_name.lower() in KNOWN_LOLBINS else 0.0

        feature_vector = {
            # Standard model manifest feature columns (9 features)
            "shannon_entropy": cmd_entropy,
            "levenshtein_dist": float(min_dist),
            "delta_t_sec": temporal_delta,
            "cmd_length": cmd_len,
            "special_char_ratio": special_char_ratio,
            "is_encoded_flag": is_encoded_flag,
            "is_lolbin": is_lolbin,
            "abnormal_parent": is_unusual_parent,
            "is_rwx_memory": has_injection,

            # Legacy / High-density extended features (18 features)
            "cmdline_entropy": cmd_entropy,
            "image_entropy": img_entropy,
            "cmdline_length": cmd_len,
            "arg_to_path_ratio": arg_ratio,
            "suspicious_keyword_count": float(suspicious_matches),
            "typosquat_min_dist": float(min_dist),
            "typosquat_similarity": sim_score,
            "is_typosquat": float(is_typosquat),
            "is_path_anomalous": float(is_path_anomalous),
            "temporal_delta_sec": temporal_delta,
            "is_unusual_parent": is_unusual_parent,
            "is_system_user": is_system_user,
            "rwx_pages_count": rwx_count,
            "has_memory_injection": has_injection,
            "network_socket_count": net_conn_count,
            "prefetch_is_rare": prefetch_rare,
            "amcache_untrusted": amcache_untrusted,
            "autopsy_flagged": autopsy_hit,
        }
        rows.append(feature_vector)

        # Evidentiary ground-truth back-pointer
        backpointer = {
            "event_record_id": ev.event_record_id,
            "event_id": ev.event_id,
            "timestamp": ev.timestamp,
            "pid": ev.pid,
            "ppid": ev.ppid,
            "image": ev.image,
            "image_name": ev.image_name,
            "command_line": ev.command_line,
            "parent_image": ev.parent_image,
            "user": ev.user,
            "physical_offset": offset_map.get(ev.pid, "N/A"),
            "closest_legitimate_binary": closest,
            "rwx_detected": rwx_count > 0,
            "network_active": net_conn_count > 0,
            "prefetch_run_count": prefetch_run_count,
            "amcache_sha1": amcache_hash,
            "autopsy_finding": autopsy_desc,
        }
        backpointers.append(backpointer)

    df_features = pd.DataFrame(rows)
    return df_features, backpointers
