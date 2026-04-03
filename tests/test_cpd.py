"""Tests for CPD parser."""

import struct
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.cpd import parse_cpd


def _build_cpd_data(num_entries=1, entries=None):
    """Build synthetic CPD data in-memory.

    Header: $CPD (4) + num_entries (4, <I) + header_len (1) + padding (7) = 16 bytes.
    Each entry is 24 bytes: flags(4) + name(8) + offset(3 LE) + flags(1) + size(3 LE) + type(1) + flags2+reserved(4).
    """
    header = b"$CPD" + struct.pack("<I", num_entries) + struct.pack("B", 2) + b"\x00" * 7

    if entries is None:
        entries = [{"name": "TESTMOD", "raw_offset": 0, "size": 256, "entry_type": 0}]

    entry_data = b""
    for e in entries:
        name_bytes = e["name"].encode("ascii")[:8].ljust(8, b"\x00")
        raw_offset = e["raw_offset"]
        size = e["size"]
        entry_type = e["entry_type"]

        entry_data += (
            b"\x00\x00\x00\x00" +  # flags (4)
            name_bytes +  # name (8)
            bytes([raw_offset & 0xFF, (raw_offset >> 8) & 0xFF, (raw_offset >> 16) & 0xFF]) +  # offset (3 LE)
            b"\x00" +  # flags (1)
            bytes([size & 0xFF, (size >> 8) & 0xFF, (size >> 16) & 0xFF]) +  # size (3 LE)
            bytes([entry_type]) +  # type (1)
            b"\x00\x00\x00\x00"  # flags2 + reserved (4)
        )

    return header + entry_data


def test_cpd_synthetic_single_entry():
    """Construct a minimal valid CPD and verify parsing returns correct entries."""
    data = _build_cpd_data(num_entries=1, entries=[
        {"name": "TESTMOD", "raw_offset": 0, "size": 256, "entry_type": 0}
    ])
    result = parse_cpd(data)
    assert len(result) == 1, f"Expected 1 entry, got {len(result)}"
    entry = result[0]
    assert entry["name"] == "TESTMOD"
    assert entry["offset"] == 0  # cpd_base=0 + raw_offset=0
    assert entry["size"] == 256
    assert entry["type"] == "raw_data"


def test_cpd_synthetic_multiple_entries():
    """Verify parsing multiple entries from a single CPD header."""
    entries = [
        {"name": "MOD_A", "raw_offset": 0, "size": 100, "entry_type": 0},
        {"name": "MOD_B", "raw_offset": 1, "size": 200, "entry_type": 1},
        {"name": "MOD_C", "raw_offset": 2, "size": 50, "entry_type": 2},
    ]
    data = _build_cpd_data(num_entries=3, entries=entries)
    result = parse_cpd(data)
    assert len(result) == 3
    assert result[0]["name"] == "MOD_A"
    assert result[0]["type"] == "raw_data"
    assert result[1]["name"] == "MOD_B"
    assert result[1]["type"] == "compressed_data"
    assert result[2]["name"] == "MOD_C"
    assert result[2]["type"] == "manifest"


def test_cpd_deduplication():
    """Entries with duplicate (name, offset) should be deduplicated."""
    entries = [
        {"name": "DUPE", "raw_offset": 0, "size": 100, "entry_type": 0},
        {"name": "DUPE", "raw_offset": 0, "size": 200, "entry_type": 1},
        {"name": "UNIQUE", "raw_offset": 50, "size": 300, "entry_type": 0},
    ]
    data = _build_cpd_data(num_entries=3, entries=entries)
    result = parse_cpd(data)
    assert len(result) == 2, f"Expected 2 entries after dedup, got {len(result)}"
    names = {e["name"] for e in result}
    assert names == {"DUPE", "UNIQUE"}


def test_cpd_num_entries_too_large_rejected():
    """num_entries > 10000 should be rejected (returns empty)."""
    header = b"$CPD" + struct.pack("<I", 10001) + struct.pack("B", 2) + b"\x00" * 7
    data = header + b"\x00" * 24
    result = parse_cpd(data)
    assert result == [], f"Expected empty list for num_entries > 10000, got {len(result)} entries"


def test_cpd_empty_name_handling():
    """Entry with all-zero name bytes should produce empty string name."""
    entries = [{"name": "", "raw_offset": 0, "size": 64, "entry_type": 0}]
    data = _build_cpd_data(num_entries=1, entries=entries)
    result = parse_cpd(data)
    assert len(result) == 1
    assert result[0]["name"] == ""


def test_cpd_bounds_validation():
    """abs_offset >= len(data) should produce invalid_offset type with warning."""
    # raw_offset=999 will make abs_offset = 0 + 999 = 999, but data is only ~40 bytes
    entries = [{"name": "BOUNDS", "raw_offset": 999, "size": 64, "entry_type": 0}]
    data = _build_cpd_data(num_entries=1, entries=entries)
    result = parse_cpd(data)
    assert len(result) == 1
    entry = result[0]
    assert entry["type"] == "invalid_offset"
    assert entry["metadata"].get("warning") == "offset beyond file bounds"


def test_cpd_returns_empty_for_no_signature():
    data = b"\xff" * 1024
    result = parse_cpd(data)
    assert result == []


def test_cpd_handles_truncated_header():
    data = b"$CPD\x00\x00"
    result = parse_cpd(data)
    assert isinstance(result, list)


def test_cpd_returns_list():
    result = parse_cpd(b"")
    assert isinstance(result, list)


if __name__ == "__main__":
    test_cpd_synthetic_single_entry()
    test_cpd_synthetic_multiple_entries()
    test_cpd_deduplication()
    test_cpd_num_entries_too_large_rejected()
    test_cpd_empty_name_handling()
    test_cpd_bounds_validation()
    test_cpd_returns_empty_for_no_signature()
    test_cpd_handles_truncated_header()
    test_cpd_returns_list()
    print("All CPD tests passed")
