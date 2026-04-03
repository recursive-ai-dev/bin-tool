"""Integration test: full analysis on actual BIOS dump."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bin_tool import analyze_bin


def test_full_analysis_on_bios_dump():
    """Run full analysis on ~/bios_dump.bin and validate output structure."""
    path = os.path.expanduser("~/bios_dump.bin")
    result = analyze_bin(path)

    # Validate top-level keys
    assert "file_info" in result
    assert "partitions" in result
    assert "entropy" in result
    assert "strings" in result
    assert "structure_tree" in result
    assert len(result) == 5, f"Expected exactly 5 top-level keys, got {len(result)}: {list(result.keys())}"

    # Validate file_info
    fi = result["file_info"]
    assert fi["size"] == 4194304, f"Expected 4MB, got {fi['size']}"
    assert fi["sha256"] is not None
    assert fi["md5"] is not None
    assert fi["detected_type"] != "unknown"
    assert len(fi["signatures"]) > 0

    # Validate partitions
    assert len(result["partitions"]) > 0
    for p in result["partitions"]:
        assert "name" in p
        assert "offset" in p
        assert "size" in p
        assert "offset_hex" in p
        assert "size_hex" in p
        # Partitions with offsets beyond file bounds are flagged as invalid_offset
        if p["offset"] < fi["size"]:
            pass  # valid offset
        else:
            assert p.get("type") == "invalid_offset", \
                f"Partition {p['name']} offset beyond file but not marked invalid"

    # Validate entropy
    ent = result["entropy"]
    assert ent["block_size"] == 4096
    assert len(ent["blocks"]) > 0
    assert "avg_entropy" in ent["summary"]
    assert "empty_pct" in ent["summary"]
    assert "very_high_entropy_regions" in ent["summary"]

    # Validate strings
    strings = result["strings"]
    assert strings["total_count"] > 0
    assert len(strings["by_region"]) > 0

    # Validate structure_tree
    assert len(result["structure_tree"]) > 0

    # Print summary for human review
    print(f"\n=== Analysis Summary ===")
    print(f"File: {fi['detected_type']}")
    print(f"Size: {fi['size']} bytes")
    print(f"Partitions found: {len(result['partitions'])}")
    print(f"Avg entropy: {ent['summary']['avg_entropy']:.4f}")
    print(f"Empty regions: {ent['summary']['empty_pct']:.1f}%")
    print(f"Strings found: {strings['total_count']}")

    # Save output for review
    out_path = os.path.join(os.path.dirname(__file__), "..", "output", "bios_analysis.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"Full analysis saved to: {out_path}")


def test_json_serializable():
    """Output should be valid JSON serializable."""
    path = os.path.expanduser("~/bios_dump.bin")
    result = analyze_bin(path)
    # Should not raise
    json.dumps(result)


if __name__ == "__main__":
    test_full_analysis_on_bios_dump()
    test_json_serializable()
    print("\nAll integration tests passed")
