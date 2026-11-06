"""
CASE/UCO 2.0 (Cyber-investigation Analysis Standard Expression) Normalizer.
Converts heterogeneous EVTX events and Volatility memory descriptors into standard
JSON-LD Cyber-investigation Analysis Standard Expression (CASE) bundles.
"""

from __future__ import annotations

import datetime
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from parsers.evtx_parser import ProcessCreationEvent
from parsers.memory_parser import MemoryArtifactCollection, MalfindArtifact, NetscanArtifact


class CASEConverter:
    """
    Translates forensic host events and volatile memory descriptors into
    standardized CASE/UCO JSON-LD knowledge graph bundles.
    """
    def __init__(self, case_id: str = "CASE-2026-PFA-001", investigator: str = "Principal DFIR Researcher"):
        self.case_id = case_id
        self.investigator = investigator

    def build_bundle(
        self,
        events: List[ProcessCreationEvent],
        memory_artifacts: Optional[MemoryArtifactCollection] = None,
    ) -> Dict[str, Any]:
        """
        Builds a comprehensive CASE/UCO 2.0 JSON-LD bundle connecting processes, files,
        memory facets, network connections, and execution actions.
        """
        graph: List[Dict[str, Any]] = []
        investigation_id = f"urn:uuid:{uuid.uuid4()}"
        investigator_id = f"urn:uuid:{uuid.uuid4()}"

        # Investigator identity
        graph.append({
            "@id": investigator_id,
            "@type": "uco-identity:Identity",
            "name": self.investigator,
            "role": "Principal DFIR Forensic Analyst",
        })

        # Investigative Case container
        graph.append({
            "@id": investigation_id,
            "@type": "case-investigation:InvestigativeCase",
            "name": f"DFIR AI Forensic Analysis: {self.case_id}",
            "caseId": self.case_id,
            "initiatedTime": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "investigator": investigator_id,
        })

        process_id_map: Dict[int, str] = {}

        # 1. Map Process Creation Events
        for ev in events:
            proc_urn = f"urn:uuid:{uuid.uuid4()}"
            process_id_map[ev.pid] = proc_urn

            file_urn = f"urn:uuid:{uuid.uuid4()}"

            # File object for binary image
            file_obj: Dict[str, Any] = {
                "@id": file_urn,
                "@type": "uco-observable:File",
                "filePath": ev.image,
                "fileName": ev.image_name,
            }
            if ev.hashes:
                file_obj["hashes"] = ev.hashes
            graph.append(file_obj)

            # Process object
            proc_obj: Dict[str, Any] = {
                "@id": proc_urn,
                "@type": "uco-observable:Process",
                "pid": ev.pid,
                "ppid": ev.ppid,
                "name": ev.image_name,
                "commandLine": ev.command_line,
                "startTime": ev.timestamp,
                "creatorUser": ev.user,
                "image": file_urn,
                "forensicProvenance": {
                    "sourceChannel": ev.source_channel,
                    "eventRecordId": ev.event_record_id,
                    "eventId": ev.event_id,
                },
            }
            if ev.current_directory:
                proc_obj["currentDirectory"] = ev.current_directory
            graph.append(proc_obj)

            # Process Creation Action linking parent and child
            action_urn = f"urn:uuid:{uuid.uuid4()}"
            action_obj = {
                "@id": action_urn,
                "@type": "uco-action:Action",
                "actionName": "ProcessSpawn",
                "startTime": ev.timestamp,
                "targetProcess": proc_urn,
                "parentPid": ev.ppid,
                "eventRecordId": ev.event_record_id,
            }
            graph.append(action_obj)

        # 2. Map Volatile Memory Descriptors (if present)
        if memory_artifacts:
            # Memory Injections (malfind)
            for m in memory_artifacts.malfind:
                mem_urn = f"urn:uuid:{uuid.uuid4()}"
                target_proc_urn = process_id_map.get(m.pid, f"urn:process:pid-{m.pid}")

                mem_obj = {
                    "@id": mem_urn,
                    "@type": "uco-observable:MemoryFacet",
                    "targetProcess": target_proc_urn,
                    "targetPid": m.pid,
                    "targetProcessName": m.process_name,
                    "baseAddress": m.vad_address,
                    "vadTag": m.vad_tag,
                    "memoryProtection": m.protection,
                    "commitCharge": m.commit_charge,
                    "hexdumpSnippet": m.hexdump_preview,
                    "disasmSnippet": m.disasm_preview,
                    "isUnbackedRWX": m.is_suspicious_rwx,
                }
                graph.append(mem_obj)

                # Memory Injection Action
                inj_action_urn = f"urn:uuid:{uuid.uuid4()}"
                graph.append({
                    "@id": inj_action_urn,
                    "@type": "uco-action:Action",
                    "actionName": "MemoryInjection",
                    "targetProcess": target_proc_urn,
                    "memoryFacet": mem_urn,
                    "description": f"Process hollowing/injection into {m.process_name} at VAD {m.vad_address} (RWX)",
                })

            # Active Sockets (netscan)
            for s in memory_artifacts.netscan:
                sock_urn = f"urn:uuid:{uuid.uuid4()}"
                owner_proc_urn = process_id_map.get(s.pid, f"urn:process:pid-{s.pid}")

                sock_obj = {
                    "@id": sock_urn,
                    "@type": "uco-observable:NetworkConnection",
                    "ownerProcess": owner_proc_urn,
                    "ownerPid": s.pid,
                    "protocol": s.proto,
                    "srcIp": s.local_addr,
                    "srcPort": s.local_port,
                    "dstIp": s.foreign_addr,
                    "dstPort": s.foreign_port,
                    "state": s.state,
                    "memoryOffset": s.offset,
                    "createdTime": s.created,
                }
                graph.append(sock_obj)

        bundle = {
            "@context": {
                "uco-core": "https://unifiedcyberontology.org/ontology/uco/core#",
                "uco-identity": "https://unifiedcyberontology.org/ontology/uco/identity#",
                "uco-observable": "https://unifiedcyberontology.org/ontology/uco/observable#",
                "uco-action": "https://unifiedcyberontology.org/ontology/uco/action#",
                "case-investigation": "https://ontology.caseontology.org/case/investigation#",
                "xsd": "http://www.w3.org/2001/XMLSchema#",
            },
            "@graph": graph,
            "bundleMetadata": {
                "specificationVersion": "CASE 2.0 / UCO 2.0",
                "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "totalEntities": len(graph),
            }
        }
        return bundle


def convert_to_case_bundle(
    events: List[ProcessCreationEvent],
    memory_artifacts: Optional[MemoryArtifactCollection] = None,
    case_id: str = "CASE-2026-PFA-001",
    investigator: str = "Principal DFIR Researcher",
) -> Dict[str, Any]:
    """Convenience function to generate a CASE/UCO 2.0 bundle."""
    converter = CASEConverter(case_id=case_id, investigator=investigator)
    return converter.build_bundle(events, memory_artifacts)


def export_case_bundle(bundle: Dict[str, Any], output_path: Union[str, Path]) -> str:
    """Exports CASE bundle to an external JSON-LD file."""
    p = Path(output_path).resolve()
    with open(p, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    return str(p)


def validate_case_structure(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates that a dictionary adheres to CASE/UCO 2.0 JSON-LD structural rules.
    """
    if not isinstance(bundle, dict):
        return {"valid": False, "error": "Root object must be a dictionary."}
    if "@context" not in bundle:
        return {"valid": False, "error": "Missing '@context' field in JSON-LD root."}
    if "@graph" not in bundle or not isinstance(bundle["@graph"], list):
        return {"valid": False, "error": "Missing or non-list '@graph' field."}

    graph = bundle["@graph"]
    counts: Dict[str, int] = {}
    for item in graph:
        item_type = item.get("@type", "unknown")
        counts[item_type] = counts.get(item_type, 0) + 1

    return {
        "valid": True,
        "totalEntities": len(graph),
        "typeDistribution": counts,
        "contextKeys": list(bundle["@context"].keys()),
    }

