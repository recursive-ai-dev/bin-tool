# bin-tool Design Spec

## Purpose

Enable LLMs (via CLI or MCP server) to examine, parse, and extract structured information from binary firmware files, with primary focus on Intel CSME/UEFI BIOS dumps.

## Target File

- Primary: `~/bios_dump.bin` — 4MB Intel CSME ADL (Alder Lake) firmware dump
- Secondary: generic .bin files with basic signature detection

## Architecture

```
bin-tool/
├── bin_tool.py          # CLI — analyze command, outputs JSON to stdout
├── mcp_server.py        # MCP server wrapping bin_tool functions
├── parsers/
│   ├── __init__.py
│   ├── cpd.py           # Intel CSE Partition Directory parser
│   ├── manifest.py      # CSE manifest (.met) parser
│   ├── strings_ext.py   # Intelligent string extraction with region grouping
│   └── entropy.py       # Shannon entropy analysis per block
├── output/              # Generated JSON reports
└── README.md
```

## Core Parser (`bin_tool.py`)

### CLI Interface

```
python bin_tool.py analyze <path>              # Full analysis → stdout JSON
python bin_tool.py analyze <path> --out <file> # Write JSON to file
python bin_tool.py hexdump <path> <offset> <length>  # Hex dump region
python bin_tool.py strings <path> [--min-len 4]       # Extract strings
```

### JSON Output Schema

```json
{
  "file_info": {
    "path": "<string>",
    "size": "<int bytes>",
    "sha256": "<hex>",
    "md5": "<hex>",
    "magic_bytes": "<hex first 16 bytes>",
    "detected_type": "<string: e.g. 'Intel CSME ADL firmware'>",
    "signatures": ["<list of detected signatures>"]
  },
  "partitions": [
    {
      "name": "<string>",
      "offset": "<int>",
      "offset_hex": "<string>",
      "size": "<int>",
      "size_hex": "<string>",
      "type": "<string: cpd_entry/manifest/unknown>",
      "flags": "<int>",
      "metadata": {}
    }
  ],
  "entropy": {
    "block_size": "<int: default 4096>",
    "blocks": [
      {
        "offset": "<int>",
        "offset_hex": "<string>",
        "entropy": "<float 0-8>",
        "classification": "<string: empty/low/medium/high/encrypted>"
      }
    ],
    "summary": {
      "avg_entropy": "<float>",
      "empty_pct": "<float>",
      "high_entropy_regions": ["<offset ranges>"]
    }
  },
  "strings": {
    "min_length": "<int>",
    "total_count": "<int>",
    "by_region": [
      {
        "start_offset": "<int>",
        "end_offset": "<int>",
        "strings": ["<list>"]
      }
    ]
  },
  "structure_tree": [
    {
      "name": "<string>",
      "offset": "<int>",
      "children": ["<recursive>"]
    }
  ]
}
```

## Parsers

### `parsers/cpd.py` — CSE Partition Directory

- Detects `$CPD` signature (bytes `24 43 50 44`)
- Parses CPD header: signature, entry count, header length, flags
- Parses CPD entries: name (8 bytes), offset (3 bytes, bit-packed), size (3 bytes, bit-packed), flags, reserved
- Handles offset encoding: bits [0:22] = offset, relative to CPD base
- Returns list of partition entries with name, offset, size, type

### `parsers/manifest.py` — CSE Manifest Parser

- Parses `.met` manifest entries
- Extracts: module name, version, type, size, hash if present
- Handles manifest header structure (BUP manifests, kernel manifests)

### `parsers/entropy.py` — Entropy Analysis

- Shannon entropy over configurable block size (default 4096 bytes)
- Classification thresholds:
  - `0.0`: empty (0xFF or 0x00)
  - `0.0–2.0`: low (repetitive patterns, padding)
  - `2.0–5.0`: medium (structured data, code)
  - `5.0–7.0`: high (compressed data)
  - `7.0–8.0`: very high (encrypted/packed)

### `parsers/strings_ext.py` — String Extraction

- Extracts printable ASCII sequences (min 4 chars, configurable)
- Groups consecutive strings by proximity (within 256 bytes = same region)
- Filters common false positives (repeated padding patterns)

## MCP Server (`mcp_server.py`)

### Tools Exposed

| Tool | Description | Parameters |
|------|-------------|------------|
| `analyze` | Full analysis of a .bin file | `path` (required) |
| `hex_dump` | Hex dump of a region | `path`, `offset`, `length` |
| `extract_strings` | Extract strings from file or region | `path`, `min_length`, `offset?`, `length?` |
| `get_entropy` | Entropy analysis | `path`, `block_size?` |
| `list_partitions` | List detected partitions | `path` |
| `find_signature` | Search for known signatures | `path`, `signature_name?` |

### Server Details

- Transport: stdio (standard MCP mode)
- Framework: `mcp` Python SDK
- All tools return structured JSON matching the CLI schema
- Errors return `{ "error": "<message>" }` format

## Error Handling

- Unknown structures → included as `"unknown"` with raw hex context
- Truncated/corrupt regions → flagged with `"error"` field, parsing continues
- File too large (>64MB) → warning in output, still processes
- File not found / permission errors → clear error message
- All offsets validated against file size before access

## Dependencies

- **CLI**: Python 3.8+, stdlib only (struct, hashlib, os, sys, json, math)
- **MCP Server**: Python 3.10+, `mcp` package (via `pip install mcp`)

## Success Criteria

1. `python bin_tool.py analyze ~/bios_dump.bin` produces valid JSON
2. JSON contains all CPD partitions with correct offsets and sizes
3. MCP server starts and responds to `analyze` tool call
4. Entropy analysis correctly identifies empty (0xFF) regions vs data regions
5. String extraction pulls out readable identifiers (CSME ADL ROM CA0, etc.)
