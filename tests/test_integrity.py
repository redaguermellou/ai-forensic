"""Unit tests for core integrity and forensic chain of custody."""
import json
import tempfile
from pathlib import Path
import pytest

from core.integrity import (
    compute_hashes,
    compute_buffer_hashes,
    check_read_only_boundary,
    generate_custody_manifest,
    verify_manifest_integrity,
    ForensicCustodyLedger,
)


def test_hash_calculation():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"Forensic Test Data: Chain of Custody ISO/IEC 27037")
        tf_path = tf.name

    try:
        hashes = compute_hashes(tf_path)
        assert "sha256" in hashes
        assert "blake3" in hashes
        assert hashes["byte_size"] > 0
        assert len(hashes["sha256"]) == 64
    finally:
        Path(tf_path).unlink()


def test_buffer_hashes():
    data = b"Sample malicious payload buffer"
    hashes = compute_buffer_hashes(data)
    assert len(hashes["sha256"]) == 64
    assert len(hashes["blake3"]) == 64
    assert hashes["byte_size"] == len(data)


def test_custody_manifest_and_audit():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"Sample Log Telemetry")
        tf_path = tf.name

    try:
        manifest = generate_custody_manifest([tf_path], case_id="CASE-TEST-001")
        assert "@context" in manifest
        assert "@graph" in manifest
        graph = manifest["@graph"]
        assert len(graph) == 1
        action = graph[0]
        assert action["caseId"] == "CASE-TEST-001"
        assert len(action["evidenceItems"]) == 1

        # Audit should pass on untouched file
        audit = verify_manifest_integrity(manifest)
        assert audit["allVerified"] is True
        assert audit["items"][0]["status"] == "INTEGRITY_VERIFIED"

        # Tampering test
        with open(tf_path, "wb") as f:
            f.write(b"TAMPERED EVIDENCE BY THREAT ACTOR")

        tamper_audit = verify_manifest_integrity(manifest)
        assert tamper_audit["allVerified"] is False
        assert tamper_audit["items"][0]["status"] == "TAMPER_DETECTED"
    finally:
        Path(tf_path).unlink()


def test_read_only_boundary_check():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"Boundary Test")
        tf_path = tf.name

    try:
        res = check_read_only_boundary(tf_path)
        assert res["exists"] is True
        assert "status" in res
    finally:
        Path(tf_path).unlink()

