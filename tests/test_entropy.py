"""Tests for entropy analyzer."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.entropy import shannon_entropy, classify_entropy, analyze_entropy


def test_shannon_entropy_uniform():
    data = bytes(range(256))
    ent = shannon_entropy(data)
    assert 7.5 < ent <= 8.0, f"Expected ~8.0, got {ent}"


def test_shannon_entropy_zeros():
    data = b"\x00" * 256
    ent = shannon_entropy(data)
    assert ent == 0.0


def test_shannon_entropy_empty():
    ent = shannon_entropy(b"")
    assert ent == 0.0


def test_classify_entropy_values():
    assert classify_entropy(0.0) == "empty"
    assert classify_entropy(1.5) == "low"
    assert classify_entropy(3.0) == "medium"
    assert classify_entropy(6.0) == "high"
    assert classify_entropy(7.5) == "very_high"


def test_analyze_entropy_ff_padding():
    data = b"\xff" * 8192
    result = analyze_entropy(data, block_size=4096)
    assert result["summary"]["empty_pct"] == 100.0
    assert result["summary"]["avg_entropy"] == 0.0


def test_analyze_entropy_mixed():
    data = b"\xff" * 4096 + bytes(range(256)) * 16
    result = analyze_entropy(data, block_size=4096)
    assert len(result["blocks"]) == 2
    assert result["blocks"][0]["classification"] == "empty"
    assert result["blocks"][1]["classification"] != "empty"


def test_analyze_entropy_empty_data():
    result = analyze_entropy(b"")
    assert result["summary"]["empty_pct"] == 100.0
    assert result["blocks"] == []


def test_very_high_entropy_regions():
    """Data with high entropy regions should be reported."""
    import random
    random.seed(42)
    high_entropy_data = bytes(random.randint(0, 255) for _ in range(4096))
    data = high_entropy_data + b"\x00" * 4096
    result = analyze_entropy(data, block_size=4096)
    assert len(result["summary"]["very_high_entropy_regions"]) == 1
    assert result["blocks"][0]["classification"] == "very_high"
    assert result["blocks"][1]["classification"] == "empty"


def test_analyze_entropy_partial_block():
    """Data not aligned to block_size should handle partial last block."""
    data = b"\xff" * 4096 + bytes(range(256)) * 4  # 4096 + 1024 = 5120 bytes
    result = analyze_entropy(data, block_size=4096)
    assert len(result["blocks"]) == 2  # 4096 + 904 byte partial
    assert result["blocks"][0]["classification"] == "empty"


if __name__ == "__main__":
    test_shannon_entropy_uniform()
    test_shannon_entropy_zeros()
    test_shannon_entropy_empty()
    test_classify_entropy_values()
    test_analyze_entropy_ff_padding()
    test_analyze_entropy_mixed()
    test_analyze_entropy_empty_data()
    test_very_high_entropy_regions()
    test_analyze_entropy_partial_block()
    print("All entropy tests passed")
