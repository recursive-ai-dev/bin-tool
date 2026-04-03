"""Intel CSE Partition Directory (CPD) parser."""

import struct

CPD_SIGNATURE = b"$CPD"

CPD_ENTRY_TYPES = {
    0: "raw_data",
    1: "compressed_data",
    2: "manifest",
    3: "metadata",
}


def parse_cpd(data: bytes) -> list[dict]:
    """Parse all CPD structures in the binary data.

    Returns list of partition entries with name, offset, size, type.
    """
    partitions = []
    search_offset = 0

    while True:
        pos = data.find(CPD_SIGNATURE, search_offset)
        if pos == -1:
            break

        if pos + 16 > len(data):
            break

        header = data[pos:pos + 16]
        sig = header[0:4]
        if sig != CPD_SIGNATURE:
            search_offset = pos + 1
            continue

        num_entries = struct.unpack_from("<I", header, 4)[0]
        header_len = header[8]

        if num_entries == 0 or num_entries > 10000 or header_len < 2:
            search_offset = pos + 1
            continue

        # header_len is additional DWORDs after the 8-byte preamble (sig + count)
        entry_start = pos + 8 + (header_len * 4)

        for i in range(num_entries):
            entry_offset = entry_start + (i * 24)
            if entry_offset + 24 > len(data):
                break

            entry = data[entry_offset:entry_offset + 24]

            # Entry layout (24 bytes):
            #   prefix/flags (4), name (8), offset (3 LE), flags (1),
            #   size (3 LE), type (1), flags2 (1), reserved (3)
            name = entry[4:12].rstrip(b"\x00").decode("ascii", errors="replace")

            raw_offset = entry[12] | (entry[13] << 8) | (entry[14] << 16)
            size = entry[16] | (entry[17] << 8) | (entry[18] << 16)
            entry_type = entry[19]

            abs_offset = pos + raw_offset

            if abs_offset >= len(data):
                partitions.append({
                    "name": name,
                    "offset": abs_offset,
                    "offset_hex": f"0x{abs_offset:X}",
                    "size": size,
                    "size_hex": f"0x{size:X}",
                    "type": "invalid_offset",
                    "flags": entry[15],
                    "metadata": {
                        "cpd_base": pos,
                        "cpd_base_hex": f"0x{pos:X}",
                        "raw_offset": raw_offset,
                        "raw_offset_hex": f"0x{raw_offset:X}",
                        "entry_type": entry_type,
                        "warning": "offset beyond file bounds",
                    },
                })
            else:
                partitions.append({
                    "name": name,
                    "offset": abs_offset,
                    "offset_hex": f"0x{abs_offset:X}",
                    "size": size,
                    "size_hex": f"0x{size:X}",
                    "type": CPD_ENTRY_TYPES.get(entry_type, f"unknown_{entry_type}"),
                    "flags": entry[15],
                    "metadata": {
                        "cpd_base": pos,
                        "cpd_base_hex": f"0x{pos:X}",
                        "raw_offset": raw_offset,
                        "raw_offset_hex": f"0x{raw_offset:X}",
                        "entry_type": entry_type,
                    },
                })

        search_offset = pos + 1

    # Deduplicate
    seen = set()
    unique = []
    for p in partitions:
        key = (p["name"], p["offset"])
        if key not in seen:
            seen.add(key)
            unique.append(p)

    return unique
