"""
Sample Artifact Generator for Advanced Forensic Inputs:
1. Valid Expert Witness Format (.E01) disk image.
2. Raw physical memory (.mem) sample dump.
3. Eric Zimmerman PECmd Prefetch CSV export.
4. Eric Zimmerman AmcacheParser CSV export.
5. Autopsy Case JSON triage export.
"""

from __future__ import annotations

import os
from pathlib import Path
from core.e01_parser import create_sample_e01


def generate_all_samples():
    sample_dir = Path("sample_data")
    sample_dir.mkdir(exist_ok=True)

    # 1. Create Valid .E01 Disk Image
    e01_path = sample_dir / "forensic_sample.E01"
    create_sample_e01(
        e01_path,
        case_number="CASE-2026-PFA-001",
        evidence_number="EVD-NVME-01",
        examiner="Principal DFIR Researcher",
        description="Forensic workstation raw NVMe disk snapshot with unallocated clusters",
    )
    print(f"[+] Created E01 disk image: {e01_path.resolve()}")

    # 2. Create Sample .mem Memory Dump (Raw volatile memory buffer)
    mem_path = sample_dir / "physical_memory.mem"
    with open(mem_path, "wb") as f:
        # Write 2MB mock physical memory buffer with kernel and user space structures
        f.write(b"\x00" * 4096)  # Zero page
        # Injected VAD shellcode region signature
        f.write(b"PAGE_EXECUTE_READWRITE_VAD_BUFFER_MZ\x90\x00\x03\x00\x00\x00\x04\x00")
        f.write(b"\x90" * 1024)   # NOP sled
        f.write(b"\xcc" * 512)    # INT3 breakpoints / payload
        f.write(b"\x00" * (2 * 1024 * 1024 - 4096 - 1536))
    print(f"[+] Created raw physical memory dump: {mem_path.resolve()}")

    # 3. Create Eric Zimmerman PECmd Prefetch CSV
    pecmd_path = sample_dir / "zimmerman_pecmd.csv"
    with open(pecmd_path, "w", encoding="utf-8-sig") as f:
        f.write("SourceFilename,ExecutableName,RunCount,LastRun,PreviousRun0,FilesLoadedCount\n")
        f.write("WINWORD.EXE-87FE65DC.pf,WINWORD.EXE,14,2026-11-06 10:30:12,2026-11-05 09:12:00,45\n")
        f.write("CMD.EXE-A1B2C3D4.pf,CMD.EXE,8,2026-11-06 10:30:14,2026-11-04 14:20:00,12\n")
        f.write("POWERSHELL.EXE-3F4E5A6B.pf,POWERSHELL.EXE,3,2026-11-06 10:30:15,2026-11-02 11:00:00,88\n")
        f.write("SVCH0ST.EXE-B0F3412A.pf,SVCH0ST.EXE,1,2026-11-06 10:30:18,N/A,14\n")
        f.write("WHOAMI.EXE-5C6D7E8F.pf,WHOAMI.EXE,1,2026-11-06 10:30:20,N/A,8\n")
        f.write("NET.EXE-1A2B3C4D.pf,NET.EXE,1,2026-11-06 10:30:22,N/A,9\n")
    print(f"[+] Created Zimmerman PECmd Prefetch CSV: {pecmd_path.resolve()}")

    # 4. Create Eric Zimmerman AmcacheParser CSV
    amcache_path = sample_dir / "zimmerman_amcache.csv"
    with open(amcache_path, "w", encoding="utf-8-sig") as f:
        f.write("Path,SHA1,FileSize,LinkDate,FileKeyLastWriteTimestamp\n")
        f.write("C:\\Windows\\System32\\services.exe,4a6829707297e68cf0cfd1ebcc927705193ec176,328400,2024-05-10 14:00:00,2024-05-15 08:30:00\n")
        f.write("C:\\Windows\\System32\\svchost.exe,e3b0c44298fc1c149afbf4c8996fb92427ae41e4,542100,2024-06-01 12:00:00,2024-06-02 10:15:00\n")
        f.write("C:\\Windows\\Temp\\svch0st.exe,deadbeefcafebabe1122334455667788beefcafe,148200,2026-11-06 10:28:00,2026-11-06 10:30:18\n")
    print(f"[+] Created Zimmerman AmcacheParser CSV: {amcache_path.resolve()}")

    # 5. Create Autopsy Case Export JSON
    autopsy_path = sample_dir / "autopsy_case_export.json"
    autopsy_data = {
        "case_name": "Workstation Intrusion Investigation",
        "case_number": "CASE-2026-PFA-001",
        "examiner": "Principal DFIR Researcher",
        "image_source": "forensic_sample.E01",
        "carved_files_count": 4,
        "artifacts": [
            {
                "artifact_id": 1,
                "artifact_type": "TSK_KEYWORD_HIT",
                "source_path": "C:\\Windows\\Temp\\svch0st.exe",
                "description": "Keyword match: 'VirtualAllocEx' and 'WriteProcessMemory' unbacked binary",
                "timestamp": "2026-11-06T10:30:18Z",
                "is_notable": True,
                "md5_hash": "beefcafe1234567890abcdef12345678",
            },
            {
                "artifact_id": 2,
                "artifact_type": "TSK_RECENT_OBJECT",
                "source_path": "C:\\Users\\jdoe\\Downloads\\Invoice_Q3.docm",
                "description": "Macro-enabled document opened via MS Word with embedded VBA payload",
                "timestamp": "2026-11-06T10:30:12Z",
                "is_notable": True,
                "md5_hash": "f1f2f3f4f5f6f7f8f9f0f1f2f3f4f5f6",
            },
            {
                "artifact_id": 3,
                "artifact_type": "TSK_DELETED_FILE_CARVED",
                "source_path": "Volume/Unallocated/Carved_Sector_0x45A00.bin",
                "description": "Carved unallocated block containing Base64 encoded WebClient download Cradle",
                "timestamp": "2026-11-06T10:30:16Z",
                "is_notable": True,
                "md5_hash": "ad7e9f8d3d74d57a0473b89e13e61829",
            }
        ]
    }
    import json
    with open(autopsy_path, "w", encoding="utf-8") as f:
        json.dump(autopsy_data, f, indent=2)
    print(f"[+] Created Autopsy Case JSON Export: {autopsy_path.resolve()}")


if __name__ == "__main__":
    generate_all_samples()

