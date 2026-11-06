"""
EVTX & Windows Host Telemetry Parser.
Extracts Sysmon Event ID 1 (Process Creation) and Security Event ID 4688
with strict forensic metadata retention (EventRecordID, Hashes, Parent Lineage).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class ProcessCreationEvent(BaseModel):
    """Normalized schema for process creation telemetry (Sysmon 1 / EVTX 4688)."""
    event_record_id: int = Field(..., description="Unique Windows EVTX EventRecordID (forensic back-pointer)")
    event_id: int = Field(..., description="Windows Event ID: 1 (Sysmon) or 4688 (Security)")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp of creation")
    pid: int = Field(..., description="Process Identifier (PID)")
    ppid: int = Field(..., description="Parent Process Identifier (PPID)")
    image: str = Field(..., description="Full path to executable image")
    image_name: str = Field(..., description="Basename of executable image")
    command_line: str = Field(..., description="Full command line arguments")
    parent_image: Optional[str] = Field(None, description="Full path to parent executable")
    parent_image_name: Optional[str] = Field(None, description="Basename of parent executable")
    parent_command_line: Optional[str] = Field(None, description="Parent command line")
    user: str = Field(..., description="Executing user account")
    current_directory: Optional[str] = Field(None, description="Working directory")
    hashes: Dict[str, str] = Field(default_factory=dict, description="Image hashes (SHA256, MD5, IMPHASH)")
    source_channel: str = Field("Microsoft-Windows-Sysmon/Operational", description="EVTX Channel")


def _extract_int(val: Any, default: int = 0) -> int:
    """Safe integer converter handling hex (0x123) and string formats."""
    if val is None:
        return default
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if s.lower().startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return default
    try:
        return int(s)
    except ValueError:
        return default


def _parse_sysmon_hashes(hash_str: str) -> Dict[str, str]:
    """Parses Sysmon format: 'MD5=...,SHA256=...,IMPHASH=...' into a dictionary."""
    out = {}
    if not hash_str:
        return out
    parts = hash_str.split(",")
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            out[k.strip().lower()] = v.strip().lower()
    return out


def normalize_event_dict(raw: Dict[str, Any], default_record_id: int = 1) -> Optional[ProcessCreationEvent]:
    """
    Translates raw Sysmon 1 or Security 4688 JSON dictionaries into a validated ProcessCreationEvent.
    Handles nested EventData structures or flat JSON representations.
    """
    event_data = raw.get("EventData", raw.get("event_data", raw))
    system_data = raw.get("System", raw.get("system", {}))

    event_id = _extract_int(system_data.get("EventID", raw.get("EventID", raw.get("event_id", 1))))
    record_id = _extract_int(system_data.get("EventRecordID", raw.get("EventRecordID", raw.get("event_record_id", default_record_id))))
    timestamp = (
        system_data.get("TimeCreated", {}).get("@SystemTime")
        or raw.get("TimeCreated")
        or raw.get("timestamp")
        or "2026-11-06T12:00:00Z"
    )

    # Filter for process creation events (Sysmon 1 or Security 4688)
    if event_id not in (1, 4688):
        # If event_id is generic but process fields exist, permit ingestion
        if "Image" not in event_data and "NewProcessName" not in event_data:
            return None

    # Handle Sysmon vs Security 4688 field variations
    image = (
        event_data.get("Image")
        or event_data.get("NewProcessName")
        or raw.get("image")
        or "unknown.exe"
    )
    image_name = Path(image).name

    command_line = (
        event_data.get("CommandLine")
        or raw.get("command_line")
        or image
    )

    pid = _extract_int(event_data.get("ProcessId", event_data.get("NewProcessId", raw.get("pid", 0))))
    ppid = _extract_int(event_data.get("ParentProcessId", event_data.get("ProcessIdParent", raw.get("ppid", 0))))

    parent_image = event_data.get("ParentImage") or raw.get("parent_image")
    parent_image_name = Path(parent_image).name if parent_image else None
    parent_command_line = event_data.get("ParentCommandLine") or raw.get("parent_command_line")

    user = (
        event_data.get("User")
        or event_data.get("SubjectUserName")
        or raw.get("user")
        or "NT AUTHORITY\\SYSTEM"
    )

    current_directory = event_data.get("CurrentDirectory") or raw.get("current_directory")

    # Hashes extraction
    raw_hashes = event_data.get("Hashes", raw.get("hashes", ""))
    hashes = _parse_sysmon_hashes(raw_hashes) if isinstance(raw_hashes, str) else (raw_hashes or {})

    channel = system_data.get("Channel", raw.get("source_channel", "Microsoft-Windows-Sysmon/Operational"))

    return ProcessCreationEvent(
        event_record_id=record_id,
        event_id=event_id,
        timestamp=str(timestamp),
        pid=pid,
        ppid=ppid,
        image=image,
        image_name=image_name,
        command_line=command_line,
        parent_image=parent_image,
        parent_image_name=parent_image_name,
        parent_command_line=parent_command_line,
        user=user,
        current_directory=current_directory,
        hashes=hashes,
        source_channel=channel,
    )


class EVTXParser:
    """Parser engine that ingests EVTX JSON streams or structured lists, or raw Windows .evtx binary files."""
    def __init__(self, file_path: Optional[Union[str, Path]] = None):
        self.file_path = Path(file_path) if file_path else None
        self.events: List[ProcessCreationEvent] = []

    def _load_binary_evtx(self, target: Path) -> List[ProcessCreationEvent]:
        """Parses native Windows binary .evtx files via python-evtx XML extraction."""
        try:
            import Evtx.Evtx as evtx
            import xml.etree.ElementTree as ET
        except ImportError:
            raise ImportError("python-evtx is required to parse raw .evtx binary files. Run: pip install python-evtx")

        parsed: List[ProcessCreationEvent] = []
        with evtx.Evtx(str(target)) as log:
            for idx, record in enumerate(log.records(), start=1):
                try:
                    xml_content = record.xml()
                    root = ET.fromstring(xml_content)
                    ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

                    eid_elem = root.find(".//ns:EventID", ns)
                    eid = int(eid_elem.text) if eid_elem is not None and eid_elem.text else 1

                    rec_elem = root.find(".//ns:EventRecordID", ns)
                    record_id = int(rec_elem.text) if rec_elem is not None and rec_elem.text else idx

                    time_elem = root.find(".//ns:TimeCreated", ns)
                    timestamp = time_elem.attrib.get("SystemTime", "2026-11-06T12:00:00Z") if time_elem is not None else "2026-11-06T12:00:00Z"

                    channel_elem = root.find(".//ns:Channel", ns)
                    channel = channel_elem.text if channel_elem is not None and channel_elem.text else "Microsoft-Windows-Sysmon/Operational"

                    data_dict: Dict[str, Any] = {}
                    for d in root.findall(".//ns:Data", ns):
                        name = d.attrib.get("Name")
                        if name:
                            data_dict[name] = d.text or ""

                    raw_dict = {
                        "System": {
                            "EventID": eid,
                            "EventRecordID": record_id,
                            "TimeCreated": {"@SystemTime": timestamp},
                            "Channel": channel,
                        },
                        "EventData": data_dict,
                    }
                    norm = normalize_event_dict(raw_dict, default_record_id=record_id)
                    if norm:
                        parsed.append(norm)
                except Exception:
                    continue

        self.events = parsed
        return parsed

    def load(self, file_path: Optional[Union[str, Path]] = None) -> List[ProcessCreationEvent]:
        target = Path(file_path) if file_path else self.file_path
        if not target or not target.exists():
            raise FileNotFoundError(f"EVTX evidence file not found: {target}")

        if target.suffix.lower() == ".evtx":
            return self._load_binary_evtx(target)

        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)

        raw_list = data if isinstance(data, list) else data.get("events", [data])
        parsed: List[ProcessCreationEvent] = []
        for idx, item in enumerate(raw_list, start=1):
            normalized = normalize_event_dict(item, default_record_id=idx)
            if normalized:
                parsed.append(normalized)

        self.events = parsed
        return parsed


def parse_evtx_telemetry(file_path: Union[str, Path]) -> List[ProcessCreationEvent]:
    """Convenience function to parse an EVTX event JSON file."""
    parser = EVTXParser(file_path)
    return parser.load()

