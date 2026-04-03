"""CSE Manifest (.met) parser for firmware metadata."""

import re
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
    filtered = ("CPD", "MANR", "MAN2", "NULL", "FFFF")
    for name_match in re.finditer(rb"[A-Z][A-Z0-9_]{2,15}", search_region):
        candidate = name_match.group().decode("ascii", errors="replace")
        if candidate not in filtered:
            result["module_name"] = candidate
            break

    return result
