"""Tests for manifest parser."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.manifest import parse_manifest


def test_parse_manifest_too_small():
    """Should return error for region too small."""
    data = b"\x00" * 16
    result = parse_manifest(data, 0, 16)
    assert "error" in result


def test_parse_manifest_empty():
    """Should handle empty/unknown region gracefully."""
    data = b"\xff" * 100
    result = parse_manifest(data, 0, 100)
    assert result["format"] == "unknown"
    assert isinstance(result, dict)


def test_parse_manifest_returns_dict():
    """Should always return a dict."""
    result = parse_manifest(b"", 0, 0)
    assert isinstance(result, dict)
    assert "format" in result


def test_parse_manifest_detects_manr():
    """Should detect MANR signature."""
    data = b"MANR" + b"\x00" * 12 + b"\x01\x00\x02\x00" + b"\x00" * 100
    result = parse_manifest(data, 0, 128)
    assert result["format"] == "cse_manifest"
    assert result["version"] == "1.2"


def test_parse_manifest_detects_man2():
    """Should detect MAN2 signature."""
    data = b"MAN2" + b"\x00" * 12 + b"\x03\x00\x04\x00" + b"\x00" * 100
    result = parse_manifest(data, 0, 128)
    assert result["format"] == "cse_manifest"
    assert result["version"] == "3.4"


def test_parse_manifest_filters_false_positives():
    """Should not set module_name to CPD, MANR, etc."""
    data = b"MANR" + b"\x00" * 12 + b"\x00\x00\x00\x00" + b"CPD" + b"\x00" * 100
    result = parse_manifest(data, 0, 128)
    assert result["module_name"] is None


def test_parse_manifest_finds_module_name():
    """Should find a readable module name in the data."""
    data = b"MANR" + b"\x00" * 12 + b"\x00\x00\x00\x00" + b"MY_MODULE" + b"\x00" * 100
    result = parse_manifest(data, 0, 128)
    assert result["module_name"] == "MY_MODULE"


def test_parse_manifest_with_offset():
    """Should correctly parse manifest at a non-zero offset."""
    prefix = b"\xff" * 50
    manifest = b"MAN2" + b"\x00" * 12 + b"\x05\x00\x06\x00" + b"TEST_MOD" + b"\x00" * 50
    data = prefix + manifest
    result = parse_manifest(data, 50, len(manifest))
    assert result["format"] == "cse_manifest"
    assert result["version"] == "5.6"


if __name__ == "__main__":
    test_parse_manifest_too_small()
    test_parse_manifest_empty()
    test_parse_manifest_returns_dict()
    test_parse_manifest_detects_manr()
    test_parse_manifest_detects_man2()
    test_parse_manifest_filters_false_positives()
    test_parse_manifest_finds_module_name()
    test_parse_manifest_with_offset()
    print("All manifest tests passed")
