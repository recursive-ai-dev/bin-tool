"""Tests for CPD parser."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.cpd import parse_cpd


def test_cpd_finds_partitions_in_bios_dump():
    with open(os.path.expanduser("~/bios_dump.bin"), "rb") as f:
        data = f.read()

    partitions = parse_cpd(data)
    assert len(partitions) > 0, "Should find at least one CPD partition"
    first = partitions[0]
    assert first["name"] != "", "Partition should have a name"
    assert first["offset"] >= 0
    assert first["size"] > 0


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


def test_cpd_at_known_offset():
    """CPD should be found at 0x3000 in the BIOS dump."""
    with open(os.path.expanduser("~/bios_dump.bin"), "rb") as f:
        data = f.read()
    partitions = parse_cpd(data)
    offsets = [p["offset"] for p in partitions]
    # At least one partition should be at or near 0x3000
    assert any(p["offset"] == 0x3000 for p in partitions), f"No partition at 0x3000, found offsets: {offsets[:5]}"


if __name__ == "__main__":
    test_cpd_finds_partitions_in_bios_dump()
    test_cpd_returns_empty_for_no_signature()
    test_cpd_handles_truncated_header()
    test_cpd_returns_list()
    test_cpd_at_known_offset()
    print("All CPD tests passed")
