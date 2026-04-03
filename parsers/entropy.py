"""Stub parser for entropy analysis of firmware data."""

from __future__ import annotations


def analyze_entropy(data: bytes, chunk_size: int = 256) -> dict:
    """Analyze Shannon entropy of firmware data in fixed-size chunks.

    Stub implementation -- returns empty results.
    To be implemented in a later task.
    """
    # TODO: Implement actual entropy analysis
    return {
        "chunk_size": chunk_size,
        "chunks": [],
        "overall_entropy": 0.0,
    }
