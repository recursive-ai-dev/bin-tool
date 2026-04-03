"""bin-tool: CLI entry point for analyzing binary firmware files."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import sys
from pathlib import Path

__version__ = "0.1.0"

# Import parsers (stub implementations for now)
from parsers.cpd import parse_cpd
from parsers.entropy import analyze_entropy
from parsers.strings_ext import extract_strings


# ---------------------------------------------------------------------------
# Known firmware signatures
# ---------------------------------------------------------------------------

FIRMWARE_SIGNATURES: list[tuple[bytes, str]] = [
    (b"_FVH", "UEFI Firmware Volume"),
    (b"$FVH", "UEFI Firmware Volume"),
    (b"_CSME", "Intel CSME"),
    (b"AMTF", "Intel AMT Firmware"),
    (b"\x55\xAA", "Legacy BIOS / MBR"),
    (b"CPD", "Intel CPD Partition"),
    (b"FBOP", "Intel Flash BIOS OEM Partition"),
    (b"IFT", "Intel Firmware Table"),
    (b"\x7fELF", "ELF Binary"),
    (b"MZ", "PE/COFF Executable"),
]


# ---------------------------------------------------------------------------
# Core analysis functions
# ---------------------------------------------------------------------------

def analyze_bin(path: str, min_string_length: int = 4) -> dict:
    """Analyze a binary firmware file and return structured results.

    Parameters
    ----------
    path : str
        Path to the .bin file.
    min_string_length : int
        Minimum length for string extraction.

    Returns
    -------
    dict
        Contains file_info, partitions, entropy, strings, structure_tree.
    """
    data = Path(path).read_bytes()

    file_info = {
        "path": path,
        "size": len(data),
        "size_human": _human_size(len(data)),
    }

    hashes = compute_hashes(data, path)
    firmware_type = detect_firmware_type(data)
    partitions = parse_cpd(data)
    entropy = analyze_entropy(data)
    strings = extract_strings(data, min_string_length)

    structure_tree = _build_structure_tree(firmware_type, partitions)

    return {
        "file_info": file_info,
        "hashes": hashes,
        "firmware_type": firmware_type,
        "partitions": partitions,
        "entropy": entropy,
        "strings": strings,
        "structure_tree": structure_tree,
    }


def compute_hashes(data: bytes, path: str) -> dict:
    """Compute SHA-256 and MD5 hashes of the given data.

    Parameters
    ----------
    data : bytes
        Raw binary data.
    path : str
        Original file path (stored for reference).

    Returns
    -------
    dict
        Keys: path, size, sha256, md5.
    """
    return {
        "path": path,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def detect_firmware_type(data: bytes) -> dict:
    """Detect the type of firmware by scanning for known signatures.

    Parameters
    ----------
    data : bytes
        Raw binary data.

    Returns
    -------
    dict
        Keys: magic_bytes, detected_type, signatures (list of matches).
    """
    magic_bytes = data[:8].hex()
    matched: list[dict] = []

    for signature, label in FIRMWARE_SIGNATURES:
        pos = data.find(signature)
        if pos >= 0:
            matched.append({
                "signature": label,
                "offset": pos,
                "magic": signature.hex(),
            })

    # Primary detection: highest-priority match (first in list that matches)
    detected_type = "Unknown"
    for signature, label in FIRMWARE_SIGNATURES:
        if data.find(signature) >= 0:
            detected_type = label
            break

    # Special case: if no signatures found, check first bytes for magic
    if not matched:
        matched.append({
            "signature": "None detected",
            "offset": 0,
            "magic": magic_bytes[:8],
        })

    return {
        "magic_bytes": magic_bytes,
        "detected_type": detected_type,
        "signatures": matched,
    }


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def cmd_analyze(args: argparse.Namespace) -> dict | None:
    """Handle the 'analyze' subcommand.

    Prints JSON to stdout or writes to a file if --output is given.

    Returns
    -------
    dict | None
        The analysis dict if written to stdout, None if written to file.
    """
    path = args.file
    if not os.path.isfile(path):
        result = {"error": f"File not found: {path}"}
        print(json.dumps(result, indent=2))
        return result

    result = analyze_bin(path, min_string_length=args.min_string)

    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2))
        print(f"Analysis written to {args.output}", file=sys.stderr)
        return None
    else:
        print(json.dumps(result, indent=2))
        return result


def cmd_hexdump(args: argparse.Namespace) -> None:
    """Handle the 'hexdump' subcommand.

    Prints a formatted hex dump of the file to stdout.
    """
    path = args.file
    if not os.path.isfile(path):
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)

    data = Path(path).read_bytes()
    offset = args.offset or 0
    length = args.length or len(data)

    # Clamp length to available data
    length = min(length, len(data) - offset)
    data = data[offset:offset + length]

    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        # Pad to 48 chars for alignment
        hex_part = hex_part.ljust(47)
        ascii_part = "".join(
            chr(b) if 32 <= b < 127 else "." for b in chunk
        )
        print(f"{offset + i:08x}  {hex_part}  |{ascii_part}|")


def cmd_strings(args: argparse.Namespace) -> None:
    """Handle the 'strings' subcommand.

    Extracts and prints printable strings from the file.
    """
    path = args.file
    if not os.path.isfile(path):
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)

    data = Path(path).read_bytes()
    min_length = args.min_length

    strings = extract_strings(data, min_length)

    # If parser is still a stub (returns empty), fall back to a simple
    # built-in extraction so the command is useful from day one.
    if not strings:
        strings = _fallback_extract_strings(data, min_length)

    for s in strings:
        if isinstance(s, dict):
            print(f"{s.get('offset', '?'):08x}  {s.get('string', '')}")
        else:
            print(s)


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

def _human_size(nbytes: int) -> str:
    """Return a human-readable size string (e.g. '4.2 MB')."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(nbytes) < 1024.0:
            return f"{nbytes:.1f} {unit}"
        nbytes /= 1024.0
    return f"{nbytes:.1f} PB"


def _build_structure_tree(firmware_type: dict, partitions: list) -> dict:
    """Build a simple structure tree from detection results."""
    tree: dict = {
        "type": firmware_type["detected_type"],
        "children": [],
    }
    for part in partitions:
        tree["children"].append({
            "type": part.get("name", "partition"),
            "offset": part.get("offset", 0),
            "size": part.get("size", 0),
        })
    return tree


def _fallback_extract_strings(data: bytes, min_length: int) -> list[dict]:
    """Minimal string extraction using only stdlib.

    Used as a fallback when the parser stubs are still returning empty.
    """
    strings: list[dict] = []
    current = bytearray()
    start = 0

    for i, b in enumerate(data):
        if 32 <= b < 127:
            if not current:
                start = i
            current.append(b)
        else:
            if len(current) >= min_length:
                strings.append({
                    "offset": start,
                    "length": len(current),
                    "string": current.decode("ascii", errors="replace"),
                })
            current = bytearray()

    # Handle trailing string
    if len(current) >= min_length:
        strings.append({
            "offset": start,
            "length": len(current),
            "string": current.decode("ascii", errors="replace"),
        })

    return strings


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bin-tool",
        description="Analyze and parse binary firmware files for LLM consumption.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"bin-tool {__version__}",
    )

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Analyze a firmware binary")
    p_analyze.add_argument("file", help="Path to the .bin file")
    p_analyze.add_argument(
        "--output", "-o",
        help="Write JSON output to this file instead of stdout",
    )
    p_analyze.add_argument(
        "--min-string",
        type=int,
        default=4,
        help="Minimum string length for extraction (default: 4)",
    )

    # hexdump
    p_hex = sub.add_parser("hexdump", help="Display a formatted hex dump")
    p_hex.add_argument("file", help="Path to the binary file")
    p_hex.add_argument(
        "--offset",
        type=lambda x: int(x, 0),
        default=0,
        help="Start offset (hex or decimal, default: 0)",
    )
    p_hex.add_argument(
        "--length",
        type=lambda x: int(x, 0),
        default=None,
        help="Number of bytes to dump (default: all)",
    )

    # strings
    p_str = sub.add_parser("strings", help="Extract printable strings")
    p_str.add_argument("file", help="Path to the binary file")
    p_str.add_argument(
        "--min-length",
        type=int,
        default=4,
        help="Minimum string length (default: 4)",
    )

    return parser


def main() -> None:
    """Main entry point for the bin-tool CLI."""
    parser = _build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    handlers = {
        "analyze": cmd_analyze,
        "hexdump": cmd_hexdump,
        "strings": cmd_strings,
    }

    handler = handlers.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
