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
    """Analyze entropy of binary data in blocks."""
    if not data:
        return {"block_size": block_size, "blocks": [], "summary": {
            "avg_entropy": 0.0, "empty_pct": 100.0, "very_high_entropy_regions": []
        }}

    blocks = []
    entropies = []

    for i in range(0, len(data), block_size):
        block = data[i:i+block_size]
        ent = shannon_entropy(block)
        entropies.append(ent)
        blocks.append({
            "offset": i,
            "offset_hex": f"0x{i:X}",
            "entropy": round(ent, 4),
            "classification": classify_entropy(ent),
        })

    avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0
    empty_count = sum(1 for e in entropies if e == 0.0)
    empty_pct = (empty_count / len(entropies)) * 100 if entropies else 100.0

    very_high_entropy_regions = []
    region_start = None
    for block in blocks:
        if block["entropy"] >= 7.0:
            if region_start is None:
                region_start = block["offset"]
        else:
            if region_start is not None:
                very_high_entropy_regions.append(f"0x{region_start:X}-0x{block['offset']:X}")
                region_start = None
    if region_start is not None:
        very_high_entropy_regions.append(f"0x{region_start:X}-0x{len(data):X}")

    return {
        "block_size": block_size,
        "blocks": blocks,
        "summary": {
            "avg_entropy": round(avg_entropy, 4),
            "empty_pct": round(empty_pct, 2),
            "very_high_entropy_regions": very_high_entropy_regions,
        },
    }
