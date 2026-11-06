"""Unit tests for EVTX and Volatility memory parsers."""
from pathlib import Path
import pytest

from parsers.evtx_parser import parse_evtx_telemetry, EVTXParser, ProcessCreationEvent
from parsers.memory_parser import parse_volatility_data, MemoryParser


def test_evtx_sample_parsing():
    sample_path = Path("sample_data/evtx_sample.json")
    assert sample_path.exists()

    events = parse_evtx_telemetry(sample_path)
    assert len(events) >= 8

    # Verify key attack events are present
    pids = [e.pid for e in events]
    assert 4112 in pids  # cmd.exe
    assert 5280 in pids  # powershell.exe
    assert 6200 in pids  # svch0st.exe

    typo_ev = next(e for e in events if e.pid == 6200)
    assert typo_ev.image_name == "svch0st.exe"
    assert "svch0st.exe" in typo_ev.command_line
    assert typo_ev.event_record_id > 0


def test_memory_sample_parsing():
    pslist_path = Path("sample_data/volatility_pslist.json")
    malfind_path = Path("sample_data/volatility_malfind.json")
    netscan_path = Path("sample_data/volatility_netscan.json")

    collection = parse_volatility_data(pslist_path, malfind_path, netscan_path)
    assert len(collection.processes) >= 8
    assert len(collection.malfind) >= 1
    assert len(collection.netscan) >= 1

    # Verify malfind detection on explorer.exe (PID 1840)
    assert collection.has_rwx_injection(1840) is True
    injections = collection.get_injections_for_pid(1840)
    assert len(injections) == 1
    assert injections[0].vad_address == "0x7ff7a1200000"
    assert injections[0].is_suspicious_rwx is True

    # Verify netscan detection
    sockets = collection.get_sockets_for_pid(1840)
    assert len(sockets) == 1
    assert sockets[0].foreign_addr == "185.220.101.5"
    assert sockets[0].foreign_port == 443

