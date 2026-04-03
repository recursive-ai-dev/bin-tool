# bin-tool

Analyze and parse binary firmware files (.bin) for LLM consumption.

Primarily targets Intel CSME/UEFI BIOS dumps but is designed to be extensible
for other firmware formats.

## Quick Start

```bash
# Show help
python bin_tool.py --help

# Analyze a firmware binary (prints JSON to stdout)
python bin_tool.py analyze firmware.bin

# Write analysis to a file
python bin_tool.py analyze firmware.bin -o output/analysis.json

# Hex dump the first 256 bytes
python bin_tool.py hexdump firmware.bin --length 256

# Extract printable strings (minimum 6 chars)
python bin_tool.py strings firmware.bin --min-length 6
```

## Subcommands

| Command    | Description                              |
|------------|------------------------------------------|
| `analyze`  | Full analysis: hashes, entropy, strings, structure |
| `hexdump`  | Formatted hex dump with offset/length    |
| `strings`  | Extract printable ASCII strings          |

## Project Structure

```
bin_tool.py          # CLI entry point
parsers/             # Format-specific parsers (CPD, entropy, strings)
output/              # Analysis output directory
tests/               # Unit tests
pyproject.toml       # Project metadata
```

## Installation

```bash
pip install -e .
# or with MCP server support:
pip install -e ".[mcp]"
```

## Python Version

Requires Python 3.10+. Uses only the standard library for the CLI.
