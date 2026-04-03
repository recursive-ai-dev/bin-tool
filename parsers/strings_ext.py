"""Intelligent string extraction from binary files with region grouping."""

import re


def extract_strings(data: bytes, min_length: int = 4) -> dict:
    """Extract printable ASCII strings from binary data.
    
    Groups consecutive strings by proximity (within 256 bytes = same region).
    """
    if not data:
        return {"min_length": min_length, "total_count": 0, "by_region": []}

    # Build pattern with actual min_length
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
        if len(set(s)) <= 1 and len(s) >= min_length:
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
