"""
Volatile Memory Telemetry Parser (Volatility 3 Emulation & Parsing).
Extracts:
1. windows.pslist: Process tree with memory offsets, thread counts, session IDs.
2. windows.malfind: Injected unbacked code regions with PAGE_EXECUTE_READWRITE (RWX) permissions and disassembly.
3. windows.netscan: Active TCP/UDP network connections, foreign sockets, and process ownership.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class MemoryProcess(BaseModel):
    """Schema for processes extracted from volatile RAM via pslist."""
    pid: int = Field(..., description="Process Identifier")
    ppid: int = Field(..., description="Parent Process Identifier")
    image_name: str = Field(..., description="Executable binary name (e.g., svchost.exe)")
    offset: str = Field(..., description="Virtual memory physical/virtual offset (hex)")
    threads: int = Field(default=1, description="Active thread count")
    handles: int = Field(default=0, description="Allocated handle count")
    session_id: int = Field(default=0, description="Windows Terminal Services Session ID")
    create_time: str = Field(..., description="Process creation timestamp")
    exit_time: Optional[str] = Field(None, description="Process termination timestamp (or None)")


class MalfindArtifact(BaseModel):
    """Schema for memory injection detections via malfind (VAD RWX analysis)."""
    pid: int = Field(..., description="Injected target process ID")
    process_name: str = Field(..., description="Target process image name")
    vad_address: str = Field(..., description="VAD Base Address (hex pointer)")
    vad_tag: str = Field("VadS", description="VAD Tag descriptor")
    protection: str = Field("PAGE_EXECUTE_READWRITE", description="Memory protection flags")
    commit_charge: int = Field(1, description="Committed memory pages")
    hexdump_preview: str = Field(..., description="First 64-bytes hex preview of injected payload")
    disasm_preview: str = Field(..., description="Disassembly instruction snippet")
    is_suspicious_rwx: bool = Field(True, description="Flag indicating executable and writable unbacked memory")


class NetscanArtifact(BaseModel):
    """Schema for active sockets extracted from memory via netscan."""
    offset: str = Field(..., description="Memory offset of socket object")
    proto: str = Field(..., description="Transport protocol (TCP / UDP)")
    local_addr: str = Field(..., description="Local IP address")
    local_port: int = Field(..., description="Local port")
    foreign_addr: str = Field(..., description="Remote C2 IP address")
    foreign_port: int = Field(..., description="Remote port")
    state: str = Field("ESTABLISHED", description="Socket state")
    pid: int = Field(..., description="Owner process ID")
    owner: str = Field(..., description="Owner process name")
    created: Optional[str] = Field(None, description="Socket creation timestamp")


class MemoryArtifactCollection(BaseModel):
    """Unified collection of volatile memory descriptors."""
    processes: List[MemoryProcess] = Field(default_factory=list)
    malfind: List[MalfindArtifact] = Field(default_factory=list)
    netscan: List[NetscanArtifact] = Field(default_factory=list)

    def get_injections_for_pid(self, pid: int) -> List[MalfindArtifact]:
        return [m for m in self.malfind if m.pid == pid]

    def get_sockets_for_pid(self, pid: int) -> List[NetscanArtifact]:
        return [s for s in self.netscan if s.pid == pid]

    def has_rwx_injection(self, pid: int) -> bool:
        return any(m.pid == pid and "EXECUTE_READWRITE" in m.protection for m in self.malfind)


class MemoryParser:
    """Parses Volatility 3 JSON export streams."""
    def __init__(self):
        self.artifacts = MemoryArtifactCollection()

    def load_pslist(self, data: Union[List[Dict[str, Any]], str, Path]) -> List[MemoryProcess]:
        raw_list = self._read_data(data)
        out = []
        for item in raw_list:
            pid = int(item.get("PID", item.get("pid", 0)))
            ppid = int(item.get("PPID", item.get("ppid", 0)))
            image = str(item.get("ImageFileName", item.get("image_name", "unknown.exe")))
            offset = str(item.get("Offset(V)", item.get("offset", "0x0")))
            threads = int(item.get("Threads", item.get("threads", 1)))
            handles = int(item.get("Handles", item.get("handles", 0)))
            session_id = int(item.get("SessionId", item.get("session_id", 0)))
            create_time = str(item.get("CreateTime", item.get("create_time", "2026-11-06T12:00:00Z")))
            exit_time = item.get("ExitTime", item.get("exit_time"))

            proc = MemoryProcess(
                pid=pid,
                ppid=ppid,
                image_name=image,
                offset=offset,
                threads=threads,
                handles=handles,
                session_id=session_id,
                create_time=create_time,
                exit_time=str(exit_time) if exit_time else None,
            )
            out.append(proc)
        self.artifacts.processes = out
        return out

    def load_malfind(self, data: Union[List[Dict[str, Any]], str, Path]) -> List[MalfindArtifact]:
        raw_list = self._read_data(data)
        out = []
        for item in raw_list:
            pid = int(item.get("PID", item.get("pid", 0)))
            process_name = str(item.get("Process", item.get("process_name", "unknown")))
            vad_address = str(item.get("Address", item.get("vad_address", "0x0")))
            vad_tag = str(item.get("VadTag", item.get("vad_tag", "VadS")))
            protection = str(item.get("Protection", item.get("protection", "PAGE_EXECUTE_READWRITE")))
            commit_charge = int(item.get("CommitCharge", item.get("commit_charge", 1)))
            hexdump = str(item.get("HexDump", item.get("hexdump_preview", "4d 5a 90 00 ...")))
            disasm = str(item.get("Disasm", item.get("disasm_preview", "push ebp; mov ebp, esp; ...")))
            is_rwx = "EXECUTE_READWRITE" in protection

            artifact = MalfindArtifact(
                pid=pid,
                process_name=process_name,
                vad_address=vad_address,
                vad_tag=vad_tag,
                protection=protection,
                commit_charge=commit_charge,
                hexdump_preview=hexdump,
                disasm_preview=disasm,
                is_suspicious_rwx=is_rwx,
            )
            out.append(artifact)
        self.artifacts.malfind = out
        return out

    def load_netscan(self, data: Union[List[Dict[str, Any]], str, Path]) -> List[NetscanArtifact]:
        raw_list = self._read_data(data)
        out = []
        for item in raw_list:
            offset = str(item.get("Offset", item.get("offset", "0x0")))
            proto = str(item.get("Proto", item.get("proto", "TCP")))
            local_addr = str(item.get("LocalAddr", item.get("local_addr", "127.0.0.1")))
            local_port = int(item.get("LocalPort", item.get("local_port", 0)))
            foreign_addr = str(item.get("ForeignAddr", item.get("foreign_addr", "0.0.0.0")))
            foreign_port = int(item.get("ForeignPort", item.get("foreign_port", 0)))
            state = str(item.get("State", item.get("state", "ESTABLISHED")))
            pid = int(item.get("PID", item.get("pid", 0)))
            owner = str(item.get("Owner", item.get("owner", "unknown")))
            created = item.get("Created", item.get("created"))

            socket_art = NetscanArtifact(
                offset=offset,
                proto=proto,
                local_addr=local_addr,
                local_port=local_port,
                foreign_addr=foreign_addr,
                foreign_port=foreign_port,
                state=state,
                pid=pid,
                owner=owner,
                created=str(created) if created else None,
            )
            out.append(socket_art)
        self.artifacts.netscan = out
        return out

    def _read_data(self, data: Union[List[Dict[str, Any]], str, Path]) -> List[Dict[str, Any]]:
        if isinstance(data, list):
            return data
        p = Path(data)
        if not p.exists():
            raise FileNotFoundError(f"Volatility artifact file not found: {p}")
        with open(p, "r", encoding="utf-8") as f:
            content = json.load(f)
        return content if isinstance(content, list) else content.get("rows", [content])


def parse_volatility_data(
    pslist_path: Optional[Union[str, Path]] = None,
    malfind_path: Optional[Union[str, Path]] = None,
    netscan_path: Optional[Union[str, Path]] = None,
) -> MemoryArtifactCollection:
    """Convenience loader for all Volatility 3 telemetry sources."""
    parser = MemoryParser()
    if pslist_path and Path(pslist_path).exists():
        parser.load_pslist(pslist_path)
    if malfind_path and Path(malfind_path).exists():
        parser.load_malfind(malfind_path)
    if netscan_path and Path(netscan_path).exists():
        parser.load_netscan(netscan_path)
    return parser.artifacts

