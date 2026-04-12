#!/usr/bin/env python3
"""Verify the kallsyms token table finding from the smart search."""

import struct
import sys

sys.path.insert(0, "src")

from pathlib import Path
from pakunoda.core.memory_dump import MemoryDump

DUMP_PATH = Path("/Users/danielbaier/Downloads/x86_64_ipsec_dump.lime")
TOKEN_TABLE_PHYS = 0x16EE6DD58
TOKEN_INDEX_PHYS = 0x16EE6E0D0


def main():
    with MemoryDump(DUMP_PATH) as dump:
        # Read the token table region
        table_size = TOKEN_INDEX_PHYS - TOKEN_TABLE_PHYS
        table_data = dump.read(TOKEN_TABLE_PHYS, table_size)

        print(f"Token table phys: {TOKEN_TABLE_PHYS:#x}")
        print(f"Token index phys: {TOKEN_INDEX_PHYS:#x}")
        print(f"Table size: {table_size} bytes")
        print()

        # Parse all 256 tokens
        tokens = []
        p = 0
        for i in range(256):
            null_pos = table_data[p:].find(b"\x00")
            if null_pos < 0:
                print(f"ERROR: no null terminator for token {i} at offset {p}")
                break
            tok = table_data[p:p + null_pos].decode("ascii", errors="replace")
            tokens.append(tok)
            p = p + null_pos + 1

        print(f"Parsed {len(tokens)} tokens")
        print()

        # Print all tokens
        print("All 256 tokens:")
        for i in range(0, 256, 8):
            row = tokens[i:i+8]
            parts = [f"{i+j:3d}:{t!r:10s}" for j, t in enumerate(row)]
            print("  " + " ".join(parts))
        print()

        # Read and validate token_index
        idx_data = dump.read(TOKEN_INDEX_PHYS, 512)
        values = list(struct.unpack_from("<256H", idx_data, 0))

        print(f"Token index values (first 20): {values[:20]}")
        print(f"Token index values (last 10): {values[-10:]}")
        print()

        # Cross-validate: token_index[i] should be the byte offset of token i
        print("Cross-validation (token_index[i] vs actual offset):")
        offset = 0
        mismatches = 0
        for i in range(256):
            expected = values[i]
            if offset != expected:
                print(f"  MISMATCH token {i}: index says {expected}, actual offset {offset}")
                mismatches += 1
            offset += len(tokens[i]) + 1  # +1 for null terminator

        if mismatches == 0:
            print("  ALL 256 tokens cross-validate perfectly!")
        else:
            print(f"  {mismatches} mismatches")

        print()

        # Show context: what's nearby?
        print("=== Context around the token table ===")
        # Check what's right after token_index (512 bytes)
        after_idx = dump.read(TOKEN_INDEX_PHYS + 512, 64)
        print(f"After token_index (+512): {after_idx[:32].hex()}")
        print(f"  As u32s: {[struct.unpack_from('<I', after_idx, i)[0] for i in range(0, 32, 4)]}")

        # Check what's before token table
        before_table = dump.read(TOKEN_TABLE_PHYS - 64, 64)
        print(f"Before token_table (-64): {before_table.hex()}")
        print(f"  As u32s: {[struct.unpack_from('<I', before_table, i)[0] for i in range(0, 64, 4)]}")

        # The token_table is preceded by kallsyms_markers (array of unsigned ints)
        # and before that kallsyms_names
        # After token_index comes nothing important (end of kallsyms data)

        # Print distances from known banner locations
        BANNER1 = 0x16EA000E0
        BANNER2 = 0x16EBB3580
        print(f"\nDistance from Banner 1 ({BANNER1:#x}): {TOKEN_TABLE_PHYS - BANNER1:+d} bytes ({(TOKEN_TABLE_PHYS - BANNER1) / 1024 / 1024:.2f} MB)")
        print(f"Distance from Banner 2 ({BANNER2:#x}): {TOKEN_TABLE_PHYS - BANNER2:+d} bytes ({(TOKEN_TABLE_PHYS - BANNER2) / 1024 / 1024:.2f} MB)")


if __name__ == "__main__":
    main()
