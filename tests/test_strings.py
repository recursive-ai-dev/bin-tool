"""Tests for string extractor."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.strings_ext import extract_strings


def test_extract_strings_basic():
    """Should find ASCII strings in mixed data."""
    data = b"\x00\x00Hello\x00\x00World\x00\x00"
    result = extract_strings(data, min_length=4)
    assert result["total_count"] == 2
    assert "Hello" in result["by_region"][0]["strings"]
    assert "World" in result["by_region"][0]["strings"]


def test_extract_strings_empty():
    """Should return empty result for no strings."""
    data = b"\x00\xff" * 100
    result = extract_strings(data)
    assert result["total_count"] == 0
    assert result["by_region"] == []


def test_extract_filters_padding():
    """Should filter out strings that are all the same character."""
    data = b"AAAA" + b"\x00" * 10 + b"BBBB"
    result = extract_strings(data, min_length=4)
    # AAAA and BBBB are single-char repeats, should be filtered
    assert result["total_count"] == 0


def test_extract_groups_by_proximity():
    """Strings within 256 bytes should be in same region."""
    data = b"Hello" + b"\x00" * 100 + b"World" + b"\x00" * 500 + b"FarAway"
    result = extract_strings(data, min_length=4)
    # Hello and World are 100 bytes apart (< 256) → region 1
    # FarAway is 500 bytes after World → region 2
    assert len(result["by_region"]) == 2


def test_extract_respects_min_length():
    """Should not return strings shorter than min_length."""
    data = b"Hi\x00Hello\x00Bye\x00Test"
    result = extract_strings(data, min_length=4)
    for region in result["by_region"]:
        for s in region["strings"]:
            assert len(s) >= 4


def test_extract_empty_data():
    """Should handle empty input."""
    result = extract_strings(b"")
    assert result["total_count"] == 0
    assert result["by_region"] == []


def test_extract_single_char_strings():
    """Single character strings shorter than min_length should be filtered."""
    data = b"A\x00B\x00ABCD"
    result = extract_strings(data, min_length=4)
    assert result["total_count"] == 1
    assert "ABCD" in result["by_region"][0]["strings"]


def test_extract_min_length_boundary():
    """String exactly at min_length should be included, one shorter excluded."""
    data = b"ABCD\x00ABC\x00ABCD"
    result = extract_strings(data, min_length=4)
    assert result["total_count"] == 2  # Two "ABCD", one "ABC" excluded


if __name__ == "__main__":
    test_extract_strings_basic()
    test_extract_strings_empty()
    test_extract_filters_padding()
    test_extract_groups_by_proximity()
    test_extract_respects_min_length()
    test_extract_empty_data()
    test_extract_single_char_strings()
    test_extract_min_length_boundary()
    print("All string extraction tests passed")
