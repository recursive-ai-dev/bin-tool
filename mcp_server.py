#!/usr/bin/env python3
"""MCP server for bin-tool firmware analyzer."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from bin_tool import analyze_bin
from parsers.entropy import analyze_entropy
from parsers.strings_ext import extract_strings as _extract_strings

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
            chunk = region[i:i + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{offset + i:08x}: {hex_part:<48} {ascii_part}")

        return "\n".join(lines)
    except Exception as e:
        return json.dumps({"error": f"Hex dump failed: {str(e)}"})


@mcp.tool()
def extract_strings(path: str, min_length: int = 4, offset: int | None = None, length: int | None = None) -> str:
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

        result = _extract_strings(data, min_length=min_length)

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
                "positions": positions[:20],
            }
            if len(positions) > 20:
                results[name]["truncated"] = True
                results[name]["total_count"] = len(positions)

        return json.dumps(results, indent=2)
    except Exception as e:
        return json.dumps({"error": f"Signature search failed: {str(e)}"})


if __name__ == "__main__":
    mcp.run()
