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
