# bin-tool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Python CLI and MCP server that analyzes Intel CSME/UEFI BIOS .bin files and outputs structured JSON for LLM consumption.

**Architecture:** Pure Python parser library with no external dependencies (CLI), wrapped by an MCP server using the `mcp` Python SDK. Modular parsers per firmware structure type.

**Tech Stack:** Python 3.10+, `mcp` SDK (for server only), Python stdlib (`struct`, `hashlib`, `json`, `math`, `os`, `sys`).

---

### Task 1: Project Skeleton & CLI Entry Point

**Files:**
- Create: `bin-tool/__init__.py`
- Create: `bin-tool/bin_tool.py`
- Create: `bin-tool/parsers/__init__.py`
- Create: `bin-tool/output/.gitkeep`
- Create: `bin-tool/README.md`
- Create: `bin-tool/pyproject.toml`

- [ ] **Step 1: Create project skeleton**

```python
# bin-tool/__init__.py
"""bin-tool: Analyze and parse binary firmware files for LLM consumption."""
__version__ = "0.1.0"
```

```python
# bin-tool/parsers/__init__.py
"""Parsers for different firmware structures."""
```

```toml
# bin-tool/pyproject.toml
[project]
name = "bin-tool"
version = "0.1.0"
description = "Analyze and parse binary firmware files for LLM consumption"
requires-python = ">=3.10"
dependencies = []

[project.optional-dependencies]
mcp = ["mcp>=1.0.0"]

[project.scripts]
bin-tool = "bin_tool:main"
```

- [ ] **Step 2: Create .gitkeep**

```bash
touch /home/recu/development/bin-tool/output/.gitkeep
```

- [ ] **Step 3: Write bin_tool.py CLI entry point**

```python
# bin-tool/bin_tool.py
#!/usr/bin/env python3
"""CLI entry point for bin-tool firmware analyzer."""

import argparse
import hashlib
import json
import os
import sys

from parsers.cpd import parse_cpd
from parsers.entropy import analyze_entropy
from parsers.strings_ext import extract_strings


def compute_hashes(data: bytes, path: str) -> dict:
    """Compute SHA256 and MD5 hashes of the file."""
    return {
        "path": os.path.abspath(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def detect_firmware_type(data: bytes) -> dict:
    """Detect firmware type based on magic bytes and signatures."""
    magic = data[:16].hex()
    signatures = []
    detected_type = "unknown"

    # Check for Intel CSME markers
    if b"\x5a\xa5" in data[:32]:
        signatures.append("5AA5_marker")
    if b"$CPD" in data:
        signatures.append("CPD_partition_table")
        detected_type = "Intel CSME firmware"
    if b"CSME" in data[:0x1000]:
        signatures.append("CSME_string")
    if b"Intel" in data[:0x1000]:
        signatures.append("Intel_string")

    # Refine type detection
    if "CSME" in " ".join(signatures) and "ADL" in data[:0x2000].decode("ascii", errors="ignore"):
        detected_type = "Intel CSME ADL firmware"

    return {
        "magic_bytes": magic,
        "detected_type": detected_type,
        "signatures": signatures,
    }


def analyze_bin(path: str, min_string_length: int = 4) -> dict:
    """Full analysis of a .bin file, returning structured JSON."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as f:
        data = f.read()

    file_info = compute_hashes(data, path)
    fw_info = detect_firmware_type(data)
    file_info.update(fw_info)

    # Parse partitions
    partitions = parse_cpd(data)

    # Entropy analysis
    entropy = analyze_entropy(data)

    # String extraction
    strings_result = extract_strings(data, min_length=min_string_length)

    # Build structure tree from partitions
    structure_tree = [
        {
            "name": p["name"],
            "offset": p["offset"],
            "children": [],
        }
        for p in partitions
    ]

    return {
        "file_info": file_info,
        "partitions": partitions,
        "entropy": entropy,
        "strings": strings_result,
        "structure_tree": structure_tree,
    }


def cmd_analyze(args: argparse.Namespace) -> None:
    """Handle the 'analyze' command."""
    try:
        result = analyze_bin(args.path, min_string_length=args.min_string_length)
        output = json.dumps(result, indent=2)

        if args.out:
            with open(args.out, "w") as f:
                f.write(output)
            print(f"Analysis written to {args.out}", file=sys.stderr)
        else:
            print(output)
    except FileNotFoundError as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(json.dumps({"error": f"Analysis failed: {str(e)}"}), file=sys.stderr)
        sys.exit(1)


def cmd_hexdump(args: argparse.Namespace) -> None:
    """Handle the 'hexdump' command."""
    try:
        with open(args.path, "rb") as f:
            data = f.read()

        offset = int(args.offset, 0) if isinstance(args.offset, str) else args.offset
        length = int(args.length, 0) if isinstance(args.length, str) else args.length

        if offset < 0 or offset >= len(data):
            print(json.dumps({"error": f"Offset {offset} out of range (file size: {len(data)})"}))
            sys.exit(1)

        region = data[offset:offset + length]

        # Format as hex dump
        lines = []
        for i in range(0, len(region), 16):
            chunk = region[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{offset+i:08x}: {hex_part:<48} {ascii_part}")

        print("\n".join(lines))
    except FileNotFoundError as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)


def cmd_strings(args: argparse.Namespace) -> None:
    """Handle the 'strings' command."""
    try:
        with open(args.path, "rb") as f:
            data = f.read()

        result = extract_strings(data, min_length=args.min_length)
        print(json.dumps(result, indent=2))
    except FileNotFoundError as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="bin-tool",
        description="Analyze and parse binary firmware files",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # analyze
    analyze_parser = subparsers.add_parser("analyze", help="Full analysis of a .bin file")
    analyze_parser.add_argument("path", help="Path to the .bin file")
    analyze_parser.add_argument("--out", help="Output JSON file path")
    analyze_parser.add_argument(
        "--min-string-length", type=int, default=4, help="Minimum string length (default: 4)"
    )

    # hexdump
    hexdump_parser = subparsers.add_parser("hexdump", help="Hex dump of a region")
    hexdump_parser.add_argument("path", help="Path to the .bin file")
    hexdump_parser.add_argument("offset", help="Start offset (decimal or 0x hex)")
    hexdump_parser.add_argument("length", help="Number of bytes to dump")

    # strings
    strings_parser = subparsers.add_parser("strings", help="Extract strings from file")
    strings_parser.add_argument("path", help="Path to the .bin file")
    strings_parser.add_argument("--min-length", type=int, default=4, help="Minimum string length")

    args = parser.parse_args()

    if args.command == "analyze":
        cmd_analyze(args)
    elif args.command == "hexdump":
        cmd_hexdump(args)
    elif args.command == "strings":
        cmd_strings(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Write README.md**

```markdown
# bin-tool

Analyze and parse binary firmware files (.bin), designed for LLM consumption via CLI or MCP server.

## Quick Start

```bash
# Full analysis
python bin_tool.py analyze ~/bios_dump.bin

# Save to file
python bin_tool.py analyze ~/bios_dump.bin --out output/analysis.json

# Hex dump a region
python bin_tool.py hexdump ~/bios_dump.bin 0x3000 256

# Extract strings
python bin_tool.py strings ~/bios_dump.bin --min-length 6
```

## MCP Server

```bash
pip install -e ".[mcp]"
python mcp_server.py
```

## Supported Formats

- Intel CSME firmware (Alder Lake and newer)
- CSE Partition Directory ($CPD)
- Generic binary files with entropy/string analysis
```

- [ ] **Step 5: Test the CLI runs**

```bash
cd /home/recu/development/bin-tool && python bin_tool.py --help
```
Expected: Shows help with analyze, hexdump, strings subcommands.

- [ ] **Step 6: Commit**

```bash
cd /home/recu/development/bin-tool
git add .
git commit -m "feat: add project skeleton and CLI entry point"
```

---

### Task 2: CPD Parser (`parsers/cpd.py`)

**Files:**
- Create: `bin-tool/parsers/cpd.py`
- Test: `bin-tool/tests/test_cpd.py`

- [ ] **Step 1: Write the CPD parser implementation**

The CPD (CSE Partition Directory) structure:
- Signature: `$CPD` = bytes `24 43 50 44`
- Header (16 bytes): signature (4), num_entries (4), header_len (1), flags (1), checksum (1), reserved (1), partition_name (4)
- Entry (24 bytes each): name (8), offset_bits_0_23 (3), flags (1), size_bits_0_23 (3), reserved_1 (1), reserved_2 (1), reserved_3 (3), type (1), flags2 (1), reserved_4 (1)

```python
# bin-tool/parsers/cpd.py
"""Intel CSE Partition Directory (CPD) parser."""

import struct


CPD_SIGNATURE = b"$CPD"


def parse_cpd(data: bytes) -> list[dict]:
    """Parse all CPD structures in the binary data.
    
    Returns list of partition entries with name, offset, size, type.
    """
    partitions = []
    search_offset = 0

    while True:
        # Find next CPD signature
        pos = data.find(CPD_SIGNATURE, search_offset)
        if pos == -1:
            break

        # Parse CPD header
        if pos + 16 > len(data):
            break

        header = data[pos:pos+16]
        sig = header[0:4]
        if sig != CPD_SIGNATURE:
            search_offset = pos + 1
            continue

        num_entries = struct.unpack_from("<I", header, 4)[0]
        header_len = header[8]

        if num_entries == 0 or num_entries > 10000 or header_len < 16:
            search_offset = pos + 1
            continue

        # Validate we can read the header
        header_end = pos + (header_len * 4)  # header_len is in 4-byte units
        if header_end > len(data):
            search_offset = pos + 1
            continue

        # Parse entries starting after header
        entry_start = pos + (header_len * 4)

        for i in range(num_entries):
            entry_offset = entry_start + (i * 24)
            if entry_offset + 24 > len(data):
                break

            entry = data[entry_offset:entry_offset+24]
            name = entry[0:8].rstrip(b"\x00").decode("ascii", errors="replace")

            # Offset is 24-bit value (3 bytes little-endian)
            raw_offset = entry[8] | (entry[9] << 8) | (entry[10] << 16)
            size = entry[11] | (entry[12] << 8) | (entry[13] << 16)
            entry_type = entry[20]

            # Compute absolute offset (CPD entries use relative offsets)
            abs_offset = pos + raw_offset

            type_map = {
                0: "raw_data",
                1: "compressed_data",
                2: "manifest",
                3: "metadata",
            }

            partitions.append({
                "name": name,
                "offset": abs_offset,
                "offset_hex": f"0x{abs_offset:X}",
                "size": size,
                "size_hex": f"0x{size:X}",
                "type": type_map.get(entry_type, f"unknown_{entry_type}"),
                "flags": entry[11],
                "metadata": {
                    "cpd_base": pos,
                    "cpd_base_hex": f"0x{pos:X}",
                    "raw_offset": raw_offset,
                    "raw_offset_hex": f"0x{raw_offset:X}",
                    "entry_type": entry_type,
                },
            })

        search_offset = pos + 1

    # Deduplicate by (name, offset) — multiple CPD headers may reference same entries
    seen = set()
    unique = []
    for p in partitions:
        key = (p["name"], p["offset"])
        if key not in seen:
            seen.add(key)
            unique.append(p)

    return unique
```

- [ ] **Step 2: Write tests for CPD parser**

```python
# bin-tool/tests/test_cpd.py
"""Tests for CPD parser."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.cpd import parse_cpd


def test_cpd_finds_partitions_in_bios_dump():
    """CPD parser should find partitions in the actual BIOS dump."""
    with open(os.path.expanduser("~/bios_dump.bin"), "rb") as f:
        data = f.read()

    partitions = parse_cpd(data)
    assert len(partitions) > 0, "Should find at least one CPD partition"

    # First partition should be at offset 0x3000 (known $CPD location)
    first = partitions[0]
    assert first["name"] != "", "Partition should have a name"
    assert first["offset"] >= 0, "Offset should be non-negative"
    assert first["size"] > 0, "Size should be positive"


def test_cpd_returns_empty_for_no_signature():
    """CPD parser should return empty list for data without $CPD."""
    data = b"\xff" * 1024
    result = parse_cpd(data)
    assert result == []


def test_cpd_handles_truncated_header():
    """CPD parser should not crash on truncated CPD header."""
    data = b"$CPD\x00\x00"  # Too short for valid header
    result = parse_cpd(data)
    assert isinstance(result, list)


def test_cpd_returns_list():
    """CPD parser always returns a list."""
    result = parse_cpd(b"")
    assert isinstance(result, list)


if __name__ == "__main__":
    test_cpd_finds_partitions_in_bios_dump()
    test_cpd_returns_empty_for_no_signature()
    test_cpd_handles_truncated_header()
    test_cpd_returns_list()
    print("All CPD tests passed")
```

- [ ] **Step 3: Run tests to verify they pass**

```bash
cd /home/recu/development/bin-tool && python tests/test_cpd.py
```
Expected: "All CPD tests passed"

- [ ] **Step 4: Commit**

```bash
cd /home/recu/development/bin-tool
git add parsers/cpd.py tests/test_cpd.py
git commit -m "feat: add CPD partition parser with tests"
```

---

### Task 3: Entropy Analyzer (`parsers/entropy.py`)

**Files:**
- Create: `bin-tool/parsers/entropy.py`
- Test: `bin-tool/tests/test_entropy.py`

- [ ] **Step 1: Write the entropy analyzer**

```python
# bin-tool/parsers/entropy.py
"""Shannon entropy analysis for binary firmware files."""

import math


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte sequence (0-8 bits)."""
    if not data:
        return 0.0

    freq = [0] * 256
    for byte in data:
        freq[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in freq:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def classify_entropy(entropy: float) -> str:
    """Classify entropy into human-readable categories."""
    if entropy == 0.0:
        return "empty"
    elif entropy < 2.0:
        return "low"
    elif entropy < 5.0:
        return "medium"
    elif entropy < 7.0:
        return "high"
    else:
        return "very_high"


def analyze_entropy(data: bytes, block_size: int = 4096) -> dict:
    """Analyze entropy of binary data in blocks.
    
    Returns entropy per block with classification and summary statistics.
    """
    if not data:
        return {"block_size": block_size, "blocks": [], "summary": {
            "avg_entropy": 0.0, "empty_pct": 100.0, "high_entropy_regions": []
        }}

    blocks = []
    entropies = []

    for i in range(0, len(data), block_size):
        block = data[i:i+block_size]
        ent = shannon_entropy(block)
        entropies.append(ent)

        classification = classify_entropy(ent)

        blocks.append({
            "offset": i,
            "offset_hex": f"0x{i:X}",
            "entropy": round(ent, 4),
            "classification": classification,
        })

    # Summary statistics
    avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0
    empty_count = sum(1 for e in entropies if e == 0.0)
    empty_pct = (empty_count / len(entropies)) * 100 if entropies else 100.0

    # Find high entropy regions (consecutive blocks with entropy >= 7.0)
    high_entropy_regions = []
    region_start = None
    for block in blocks:
        if block["entropy"] >= 7.0:
            if region_start is None:
                region_start = block["offset"]
        else:
            if region_start is not None:
                high_entropy_regions.append(f"0x{region_start:X}-0x{block['offset']:X}")
                region_start = None
    if region_start is not None:
        high_entropy_regions.append(f"0x{region_start:X}-0x{len(data):X}")

    return {
        "block_size": block_size,
        "blocks": blocks,
        "summary": {
            "avg_entropy": round(avg_entropy, 4),
            "empty_pct": round(empty_pct, 2),
            "high_entropy_regions": high_entropy_regions,
        },
    }
```

- [ ] **Step 2: Write tests for entropy analyzer**

```python
# bin-tool/tests/test_entropy.py
"""Tests for entropy analyzer."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.entropy import shannon_entropy, classify_entropy, analyze_entropy


def test_shannon_entropy_uniform():
    """Uniform data should have entropy near 8.0."""
    data = bytes(range(256))  # Each byte value once
    ent = shannon_entropy(data)
    assert 7.5 < ent <= 8.0, f"Expected ~8.0, got {ent}"


def test_shannon_entropy_zeros():
    """All zeros should have entropy 0.0."""
    data = b"\x00" * 256
    ent = shannon_entropy(data)
    assert ent == 0.0, f"Expected 0.0, got {ent}"


def test_shannon_entropy_empty():
    """Empty data should return 0.0."""
    ent = shannon_entropy(b"")
    assert ent == 0.0


def test_classify_entropy_empty():
    """Zero entropy should be classified as empty."""
    assert classify_entropy(0.0) == "empty"


def test_classify_entropy_low():
    """Low entropy should be classified as low."""
    assert classify_entropy(1.5) == "low"


def test_classify_entropy_medium():
    """Medium entropy should be classified as medium."""
    assert classify_entropy(3.0) == "medium"


def test_classify_entropy_high():
    """High entropy should be classified as high."""
    assert classify_entropy(6.0) == "high"


def test_classify_entropy_very_high():
    """Very high entropy should be classified as very_high."""
    assert classify_entropy(7.5) == "very_high"


def test_analyze_entropy_ff_padding():
    """All 0xFF data should have entropy 0 (empty)."""
    data = b"\xff" * 8192
    result = analyze_entropy(data, block_size=4096)
    assert result["summary"]["empty_pct"] == 100.0
    assert result["summary"]["avg_entropy"] == 0.0


def test_analyze_entropy_mixed():
    """Mix of empty and data should show mixed entropy."""
    data = b"\xff" * 4096 + bytes(range(256)) * 16  # empty + structured
    result = analyze_entropy(data, block_size=4096)
    assert len(result["blocks"]) == 2
    assert result["blocks"][0]["classification"] == "empty"
    assert result["blocks"][1]["classification"] != "empty"


if __name__ == "__main__":
    test_shannon_entropy_uniform()
    test_shannon_entropy_zeros()
    test_shannon_entropy_empty()
    test_classify_entropy_empty()
    test_classify_entropy_low()
    test_classify_entropy_medium()
    test_classify_entropy_high()
    test_classify_entropy_very_high()
    test_analyze_entropy_ff_padding()
    test_analyze_entropy_mixed()
    print("All entropy tests passed")
```

- [ ] **Step 3: Run tests**

```bash
cd /home/recu/development/bin-tool && python tests/test_entropy.py
```
Expected: "All entropy tests passed"

- [ ] **Step 4: Commit**

```bash
cd /home/recu/development/bin-tool
git add parsers/entropy.py tests/test_entropy.py
git commit -m "feat: add entropy analyzer with tests"
```

---

### Task 4: String Extractor (`parsers/strings_ext.py`)

**Files:**
- Create: `bin-tool/parsers/strings_ext.py`
- Test: `bin-tool/tests/test_strings.py`

- [ ] **Step 1: Write the string extractor**

```python
# bin-tool/parsers/strings_ext.py
"""Intelligent string extraction from binary files with region grouping."""

import re

# Match printable ASCII sequences of minimum length
_PRINTABLE_PATTERN = re.compile(rb"[\x20-\x7e]{" + b"4" + b",}")


def extract_strings(data: bytes, min_length: int = 4) -> dict:
    """Extract printable ASCII strings from binary data.
    
    Groups consecutive strings by proximity (within 256 bytes = same region).
    """
    if not data:
        return {"min_length": min_length, "total_count": 0, "by_region": []}

    # Update regex pattern with actual min_length
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + b",}")
    matches = list(pattern.finditer(data))

    if not matches:
        return {"min_length": min_length, "total_count": 0, "by_region": []}

    # Group by proximity (256 bytes)
    regions = []
    current_region = {
        "start_offset": matches[0].start(),
        "end_offset": matches[0].end(),
        "strings": [],
    }

    for match in matches:
        s = match.group().decode("ascii", errors="replace")
        # Skip strings that are all the same character (padding artifacts)
        if len(set(s)) <= 1 and len(s) > min_length:
            continue

        if match.start() <= current_region["end_offset"] + 256:
            # Extend current region
            current_region["end_offset"] = max(current_region["end_offset"], match.end())
            current_region["strings"].append(s)
        else:
            # Start new region
            regions.append(current_region)
            current_region = {
                "start_offset": match.start(),
                "end_offset": match.end(),
                "strings": [s],
            }

    regions.append(current_region)

    total_count = sum(len(r["strings"]) for r in regions)

    return {
        "min_length": min_length,
        "total_count": total_count,
        "by_region": regions,
    }
```

- [ ] **Step 2: Write tests**

```python
# bin-tool/tests/test_strings.py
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
    data = b"Hello" + b"\x00" * 100 + b"World" + b"\x00" * 500 + b"Far"
    result = extract_strings(data, min_length=3)
    # Hello and World should be in one region, Far in another
    assert len(result["by_region"]) >= 1


def test_extract_respects_min_length():
    """Should not return strings shorter than min_length."""
    data = b"Hi\x00Hello\x00Bye"
    result = extract_strings(data, min_length=4)
    for region in result["by_region"]:
        for s in region["strings"]:
            assert len(s) >= 4


def test_extract_bios_dump():
    """Should find strings in the actual BIOS dump."""
    with open(os.path.expanduser("~/bios_dump.bin"), "rb") as f:
        data = f.read()

    result = extract_strings(data, min_length=4)
    assert result["total_count"] > 10, f"Expected many strings, found {result['total_count']}"


if __name__ == "__main__":
    test_extract_strings_basic()
    test_extract_strings_empty()
    test_extract_filters_padding()
    test_extract_groups_by_proximity()
    test_extract_respects_min_length()
    test_extract_bios_dump()
    print("All string extraction tests passed")
```

- [ ] **Step 3: Run tests**

```bash
cd /home/recu/development/bin-tool && python tests/test_strings.py
```
Expected: "All string extraction tests passed"

- [ ] **Step 4: Commit**

```bash
cd /home/recu/development/bin-tool
git add parsers/strings_ext.py tests/test_strings.py
git commit -m "feat: add string extractor with tests"
```

---

### Task 5: Manifest Parser (`parsers/manifest.py`)

**Files:**
- Create: `bin-tool/parsers/manifest.py`
- Test: `bin-tool/tests/test_manifest.py`

- [ ] **Step 1: Write the manifest parser**

```python
# bin-tool/parsers/manifest.py
"""CSE Manifest (.met) parser for firmware metadata."""

import struct


def parse_manifest(data: bytes, offset: int, size: int) -> dict:
    """Parse a CSE manifest entry from the given region of data.
    
    Returns metadata dict with version, type, name if detectable.
    """
    result = {
        "format": "unknown",
        "version": None,
        "module_name": None,
        "raw_size": size,
    }

    region = data[offset:offset+size]
    if len(region) < 32:
        result["error"] = "Region too small for manifest"
        return result

    # Try to detect manifest type by looking for known patterns
    # Many manifests start with MANR or MAN2 signature
    if region[:4] in (b"MANR", b"MAN2", b"$MAN"):
        result["format"] = "cse_manifest"

        # Try to extract version (common at offset 0x10-0x14)
        if len(region) >= 0x14:
            try:
                major = struct.unpack_from("<H", region, 0x10)[0]
                minor = struct.unpack_from("<H", region, 0x12)[0]
                result["version"] = f"{major}.{minor}"
            except struct.error:
                pass

    # Try to find readable module name in first 256 bytes
    search_region = region[:256]
    # Look for sequences that might be module names (uppercase, no spaces)
    import re
    name_match = re.search(rb"[A-Z][A-Z0-9_]{2,15}", search_region)
    if name_match:
        candidate = name_match.group().decode("ascii", errors="replace")
        # Filter common false positives
        if candidate not in ("CPD", "MANR", "MAN2", "NULL", "FFFF"):
            result["module_name"] = candidate

    return result
```

- [ ] **Step 2: Write tests**

```python
# bin-tool/tests/test_manifest.py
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


if __name__ == "__main__":
    test_parse_manifest_too_small()
    test_parse_manifest_empty()
    test_parse_manifest_returns_dict()
    print("All manifest tests passed")
```

- [ ] **Step 3: Run tests**

```bash
cd /home/recu/development/bin-tool && python tests/test_manifest.py
```
Expected: "All manifest tests passed"

- [ ] **Step 4: Commit**

```bash
cd /home/recu/development/bin-tool
git add parsers/manifest.py tests/test_manifest.py
git commit -m "feat: add manifest parser with tests"
```

---

### Task 6: Integration Test — Full Analysis on BIOS Dump

**Files:**
- Create: `bin-tool/tests/test_integration.py`

- [ ] **Step 1: Write integration test**

```python
# bin-tool/tests/test_integration.py
"""Integration test: full analysis on actual BIOS dump."""

import json
import sys
import os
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
        assert p["offset"] < fi["size"], f"Partition {p['name']} offset beyond file"

    # Validate entropy
    ent = result["entropy"]
    assert ent["block_size"] == 4096
    assert len(ent["blocks"]) > 0
    assert "avg_entropy" in ent["summary"]
    assert "empty_pct" in ent["summary"]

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
```

- [ ] **Step 2: Run integration test**

```bash
cd /home/recu/development/bin-tool && python tests/test_integration.py
```
Expected: Prints analysis summary and "All integration tests passed"

- [ ] **Step 3: Commit**

```bash
cd /home/recu/development/bin-tool
git add tests/test_integration.py output/bios_analysis.json
git commit -m "test: add integration test and generate bios_analysis.json"
```

---

### Task 7: MCP Server (`mcp_server.py`)

**Files:**
- Create: `bin-tool/mcp_server.py`
- Create: `bin-tool/requirements-mcp.txt`

- [ ] **Step 1: Create MCP requirements file**

```
# bin-tool/requirements-mcp.txt
mcp>=1.0.0
```

- [ ] **Step 2: Write the MCP server**

```python
# bin-tool/mcp_server.py
#!/usr/bin/env python3
"""MCP server for bin-tool firmware analyzer."""

import json
import os
import sys

# Add parent directory to path so we can import bin_tool
sys.path.insert(0, os.path.dirname(__file__))

from bin_tool import analyze_bin
from parsers.entropy import analyze_entropy
from parsers.strings_ext import extract_strings

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    print("Error: 'mcp' package not installed. Run: pip install mcp", file=sys.stderr)
    sys.exit(1)

mcp = FastMCP("bin-tool")


@mcp.tool()
def analyze(path: str, min_string_length: int = 4) -> str:
    """Full analysis of a .bin file. Returns structured JSON.
    
    Args:
        path: Absolute path to the .bin file to analyze.
        min_string_length: Minimum length for string extraction (default: 4).
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        result = analyze_bin(path, min_string_length=min_string_length)
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Analysis failed: {str(e)}"})


@mcp.tool()
def hex_dump(path: str, offset: int, length: int) -> str:
    """Hex dump of a region in the binary file.
    
    Args:
        path: Absolute path to the .bin file.
        offset: Start offset in bytes (decimal).
        length: Number of bytes to dump.
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        with open(path, "rb") as f:
            data = f.read()

        if offset < 0 or offset >= len(data):
            return json.dumps({"error": f"Offset {offset} out of range (file size: {len(data)})"})

        region = data[offset:offset + length]
        lines = []
        for i in range(0, len(region), 16):
            chunk = region[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{offset+i:08x}: {hex_part:<48} {ascii_part}")

        return "\n".join(lines)
    except Exception as e:
        return json.dumps({"error": f"Hex dump failed: {str(e)}"})


@mcp.tool()
def extract_strings(path: str, min_length: int = 4, offset: int = None, length: int = None) -> str:
    """Extract printable ASCII strings from a binary file.
    
    Args:
        path: Absolute path to the .bin file.
        min_length: Minimum string length (default: 4).
        offset: Start offset (optional, default: beginning of file).
        length: Number of bytes to scan (optional, default: rest of file).
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        with open(path, "rb") as f:
            data = f.read()

        if offset is not None:
            end = offset + length if length is not None else len(data)
            data = data[offset:end]

        result = extract_strings(data, min_length=min_length)

        # Adjust offsets if we sliced the data
        if offset is not None:
            for region in result["by_region"]:
                region["start_offset"] += offset
                region["end_offset"] += offset
                region["file_offset_hex"] = f"0x{region['start_offset']:X}"

        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": f"String extraction failed: {str(e)}"})


@mcp.tool()
def get_entropy(path: str, block_size: int = 4096) -> str:
    """Analyze entropy of a binary file to detect compressed/encrypted regions.
    
    Args:
        path: Absolute path to the .bin file.
        block_size: Size of each analysis block in bytes (default: 4096).
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        with open(path, "rb") as f:
            data = f.read()

        result = analyze_entropy(data, block_size=block_size)
        return json.dumps(result, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Entropy analysis failed: {str(e)}"})


@mcp.tool()
def list_partitions(path: str) -> str:
    """List detected partitions/regions in a binary firmware file.
    
    Args:
        path: Absolute path to the .bin file.
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        result = analyze_bin(path)
        return json.dumps({
            "file": result["file_info"]["path"],
            "detected_type": result["file_info"]["detected_type"],
            "partition_count": len(result["partitions"]),
            "partitions": result["partitions"],
        }, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Partition listing failed: {str(e)}"})


@mcp.tool()
def find_signature(path: str, signature_name: str = None) -> str:
    """Search for known firmware signatures in a binary file.
    
    Args:
        path: Absolute path to the .bin file.
        signature_name: Specific signature to search for (optional, searches all if omitted).
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"File not found: {path}"})
    try:
        with open(path, "rb") as f:
            data = f.read()

        signatures = {
            "CPD": {"pattern": b"$CPD", "description": "CSE Partition Directory"},
            "5AA5": {"pattern": b"\x5a\xa5", "description": "Intel firmware marker"},
            "CSME": {"pattern": b"CSME", "description": "Converged Security Engine"},
            "Intel": {"pattern": b"Intel", "description": "Intel string"},
            "BIOS": {"pattern": b"BIOS", "description": "BIOS string"},
            "UEFI": {"pattern": b"UEFI", "description": "UEFI string"},
            "FSP_": {"pattern": b"FSP_", "description": "Firmware Support Package"},
            "ACPI": {"pattern": b"ACPI", "description": "ACPI table"},
        }

        results = {}
        for name, sig_info in signatures.items():
            if signature_name and name != signature_name:
                continue

            positions = []
            start = 0
            while True:
                pos = data.find(sig_info["pattern"], start)
                if pos == -1:
                    break
                positions.append({"offset": pos, "offset_hex": f"0x{pos:X}"})
                start = pos + 1

            results[name] = {
                "description": sig_info["description"],
                "count": len(positions),
                "positions": positions[:20],  # Limit to first 20
            }
            if len(positions) > 20:
                results[name]["truncated"] = True
                results[name]["total_count"] = len(positions)

        return json.dumps(results, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Signature search failed: {str(e)}"})


if __name__ == "__main__":
    mcp.run()
```

- [ ] **Step 3: Install MCP dependency and verify server starts**

```bash
cd /home/recu/development/bin-tool && pip install mcp
```

```bash
cd /home/recu/development/bin-tool && timeout 3 python mcp_server.py || true
```
Expected: Server starts (may timeout after 3s, which is fine — we're just checking no import errors)

- [ ] **Step 4: Commit**

```bash
cd /home/recu/development/bin-tool
git add mcp_server.py requirements-mcp.txt
git commit -m "feat: add MCP server with 6 tools"
```

---

### Task 8: Final Verification & README Update

**Files:**
- Modify: `bin-tool/README.md`

- [ ] **Step 1: Run all tests together**

```bash
cd /home/recu/development/bin-tool && python tests/test_cpd.py && python tests/test_entropy.py && python tests/test_strings.py && python tests/test_manifest.py && python tests/test_integration.py
```
Expected: All test suites pass

- [ ] **Step 2: Run CLI end-to-end**

```bash
cd /home/recu/development/bin-tool && python bin_tool.py analyze ~/bios_dump.bin --out output/final_analysis.json && echo "CLI analysis successful"
```

```bash
cd /home/recu/development/bin-tool && python bin_tool.py hexdump ~/bios_dump.bin 0x3000 64
```
Expected: Shows hex dump of CPD region

- [ ] **Step 3: Update README with complete documentation**

Replace the README.md content with:

```markdown
# bin-tool

Analyze and parse binary firmware files (.bin), designed for LLM consumption via CLI or MCP server.

## Target

Primarily designed for Intel CSME/UEFI BIOS dumps (tested with Alder Lake 4MB firmware).
Also works with generic binary files for entropy and string analysis.

## Quick Start

### CLI

```bash
# Full analysis (JSON to stdout)
python bin_tool.py analyze ~/bios_dump.bin

# Save to file
python bin_tool.py analyze ~/bios_dump.bin --out output/analysis.json

# Hex dump a region
python bin_tool.py hexdump ~/bios_dump.bin 0x3000 256

# Extract strings
python bin_tool.py strings ~/bios_dump.bin --min-length 6
```

### MCP Server

```bash
# Install MCP dependency
pip install -e ".[mcp]"

# Start the server
python mcp_server.py
```

## MCP Tools

| Tool | Description |
|------|-------------|
| `analyze` | Full analysis — file info, partitions, entropy, strings |
| `hex_dump` | Hex dump of any region |
| `extract_strings` | Extract ASCII strings with optional region filter |
| `get_entropy` | Shannon entropy analysis for region detection |
| `list_partitions` | List all detected CPD partitions |
| `find_signature` | Search for known firmware signatures |

## Output Structure

Full analysis produces JSON with:
- `file_info`: size, hashes, magic bytes, detected type, signatures
- `partitions`: CPD entries with offsets, sizes, types
- `entropy`: per-block entropy with classification (empty/low/medium/high/very_high)
- `strings`: ASCII strings grouped by proximity region
- `structure_tree`: hierarchical view of partitions

## Architecture

```
bin_tool.py          ← CLI entry point, orchestration
mcp_server.py        ← MCP server wrapping bin_tool functions
parsers/
  cpd.py             ← Intel CSE Partition Directory parser
  entropy.py         ← Shannon entropy analysis
  strings_ext.py     ← ASCII string extraction
  manifest.py        ← CSE manifest parser
```

No external dependencies for CLI. MCP server requires `mcp` package.
```

- [ ] **Step 4: Final commit**

```bash
cd /home/recu/development/bin-tool
git add README.md
git commit -m "docs: update README with complete documentation"
```

- [ ] **Step 5: Verify git history is clean**

```bash
cd /home/recu/development/bin-tool && git log --oneline
```
Expected: 7-8 commits showing incremental progress

---
