#!/usr/bin/env python3
"""Smart kallsyms token table finder: search for token_index FIRST, then read backward.

Strategy:
1. Search region [0x16a000000, 0x175000000] for token_index pattern:
   - 512 bytes of u16[256]
   - First u16 = 0
   - Values monotonically non-decreasing
   - Last value ~400-1200 (total token table size)

2. When found, read BACKWARD to reconstruct the token table.

3. Also try: search for consecutive short null-terminated ASCII strings pattern.
"""

import struct
import sys
import time

sys.path.insert(0, "src")

from pathlib import Path
from pakunoda.core.memory_dump import MemoryDump

DUMP_PATH = Path("/Users/danielbaier/Downloads/x86_64_ipsec_dump.lime")
REGION_START = 0x16A000000
REGION_END   = 0x175000000
CHUNK_SIZE   = 16 * 1024 * 1024  # 16 MB chunks for scanning
OVERLAP      = 1024              # overlap between chunks to avoid boundary misses

TOKEN_INDEX_SIZE = 512  # 256 * u16


def is_valid_token_index(data: bytes, offset: int, endian: str = "<") -> tuple[bool, list[int], str]:
    """Check if 512 bytes at offset look like a valid kallsyms token_index.

    Returns (is_valid, values, reason).
    """
    if offset + TOKEN_INDEX_SIZE > len(data):
        return False, [], "not enough data"

    values = list(struct.unpack_from(f"{endian}256H", data, offset))

    # First value must be 0
    if values[0] != 0:
        return False, values, f"values[0]={values[0]}, expected 0"

    # Monotonically non-decreasing
    for i in range(1, 256):
        if values[i] < values[i - 1]:
            return False, values, f"not monotonic at [{i}]: {values[i]} < {values[i-1]}"

    # Last value should be in range ~400-1500 (total token table size)
    last_val = values[255]
    if last_val < 300 or last_val > 2000:
        return False, values, f"last value {last_val} outside expected range [300, 2000]"

    # Values should increase roughly linearly (avg step ~2-5 bytes per token)
    # Check that there aren't huge jumps
    max_step = 0
    for i in range(1, 256):
        step = values[i] - values[i - 1]
        if step > 20:  # no single token should be > 20 bytes
            return False, values, f"step [{i-1}]->[{i}] = {step}, too large"
        max_step = max(max_step, step)

    # Second value should be small (length of first token + 1)
    if values[1] < 1 or values[1] > 15:
        return False, values, f"values[1]={values[1]}, unlikely first token length"

    return True, values, f"VALID (last={last_val}, max_step={max_step})"


def try_read_token_table_backward(data: bytes, index_offset: int, token_index_values: list[int]) -> tuple[list[str] | None, int, str]:
    """Given the token_index position, read backward to find and validate the token table.

    The token table ends right before token_index. Its total size is token_index[255] + len(last_token) + 1.
    But we can approximate: the table size is roughly token_index[255] + small_amount.

    Actually, token_index[i] gives the byte offset of token i within the token table.
    So the table starts at (index_offset - total_table_size).
    Total table size = offset_of_last_token + len(last_token) + 1 (null terminator).

    We need to search backward for the table start.
    """
    last_offset = token_index_values[255]

    # The table could be right before the index, possibly with alignment padding
    # Try several candidate start positions
    for gap in range(0, 64):  # try 0-63 bytes of padding between table and index
        table_end_candidate = index_offset - gap

        # Estimate table size from last token index + max possible last token
        # Try different total sizes
        for extra in range(1, 20):  # last token length + null
            total_size = last_offset + extra
            table_start = table_end_candidate - total_size

            if table_start < 0:
                continue

            # Try to parse 256 tokens starting here
            tokens = []
            p = table_start
            valid = True
            for i in range(256):
                null_pos = data[p:table_end_candidate].find(b"\x00")
                if null_pos < 0:
                    valid = False
                    break
                token_bytes = data[p:p + null_pos]
                # Allow empty tokens but not too many
                if null_pos > 0 and not all(32 <= b <= 126 for b in token_bytes):
                    valid = False
                    break
                if null_pos > 15:
                    valid = False
                    break

                # Verify against token_index: token_index[i] should == p - table_start
                expected_offset = token_index_values[i] if i < 256 else None
                actual_offset = p - table_start
                if expected_offset is not None and actual_offset != expected_offset:
                    valid = False
                    break

                tokens.append(token_bytes.decode("ascii", errors="replace"))
                p = p + null_pos + 1

            if valid and len(tokens) == 256:
                # Additional validation
                all_chars = "".join(tokens)
                if "_" in all_chars and any(c.islower() for c in all_chars):
                    return tokens, table_start, f"gap={gap}, extra={extra}, total_size={total_size}"

    return None, 0, "could not reconstruct token table"


def search_token_index_in_region(dump: MemoryDump):
    """Search the specified region for token_index patterns."""
    print(f"=== Strategy 1: Search for token_index pattern ===")
    print(f"Region: {REGION_START:#x} - {REGION_END:#x}")
    print(f"Region size: {(REGION_END - REGION_START) / (1024*1024):.0f} MB")
    print()

    findings = []
    chunk_start = REGION_START
    chunks_processed = 0
    t0 = time.time()

    while chunk_start < REGION_END:
        chunk_end = min(chunk_start + CHUNK_SIZE, REGION_END)
        actual_size = chunk_end - chunk_start

        try:
            data = dump.read_chunk(chunk_start, actual_size)
        except Exception as e:
            print(f"  Error reading chunk at {chunk_start:#x}: {e}")
            chunk_start += CHUNK_SIZE - OVERLAP
            continue

        if len(data) < TOKEN_INDEX_SIZE:
            break

        # Scan for u16 value 0 at aligned positions (token_index is typically aligned)
        # But also try every 2-byte boundary since we don't know alignment
        for alignment in [4, 2, 1]:
            pos = 0
            while pos + TOKEN_INDEX_SIZE <= len(data):
                # Quick check: first u16 must be 0
                if data[pos] != 0 or data[pos + 1] != 0:
                    pos += alignment
                    continue

                valid, values, reason = is_valid_token_index(data, pos)
                if valid:
                    phys_addr = chunk_start + pos
                    print(f"  FOUND token_index candidate at phys {phys_addr:#x}")
                    print(f"    Validation: {reason}")
                    print(f"    First 10 values: {values[:10]}")
                    print(f"    Last 5 values: {values[-5:]}")

                    # Try to read token table backward
                    # Need enough data before the index
                    lookback = min(pos, 2048)
                    if lookback > 200:
                        tokens, table_start_in_chunk, detail = try_read_token_table_backward(
                            data, pos, values
                        )
                        if tokens is not None:
                            table_phys = chunk_start + table_start_in_chunk
                            print(f"    TOKEN TABLE found at phys {table_phys:#x}")
                            print(f"    Reconstruction: {detail}")
                            print(f"    First 10 tokens: {tokens[:10]}")
                            print(f"    Last 5 tokens: {tokens[-5:]}")
                            print(f"    Table size: {pos - table_start_in_chunk} bytes")
                            findings.append({
                                "token_index_phys": phys_addr,
                                "token_table_phys": table_phys,
                                "tokens": tokens,
                                "values": values,
                            })
                        else:
                            print(f"    Could not reconstruct token table: {detail}")
                            # Still record finding
                            findings.append({
                                "token_index_phys": phys_addr,
                                "token_table_phys": None,
                                "tokens": None,
                                "values": values,
                            })
                    else:
                        print(f"    Not enough lookback data ({lookback} bytes) to read table")

                    print()

                pos += alignment

            if findings:
                break  # Found with this alignment, no need to try coarser

        chunks_processed += 1
        if chunks_processed % 5 == 0:
            elapsed = time.time() - t0
            progress = (chunk_start - REGION_START) / (REGION_END - REGION_START) * 100
            print(f"  ... {progress:.1f}% scanned ({elapsed:.1f}s elapsed)")

        chunk_start += CHUNK_SIZE - OVERLAP

    elapsed = time.time() - t0
    print(f"\nStrategy 1 complete: {len(findings)} candidates found in {elapsed:.1f}s")
    return findings


def search_ascii_pairs_pattern(dump: MemoryDump):
    """Strategy 2: Search for consecutive short null-terminated ASCII strings.

    Pattern: printable_char + 0x00 repeated at least 10 times within ~100 bytes.
    """
    print(f"\n=== Strategy 2: Search for consecutive null-terminated ASCII string pattern ===")
    print(f"Looking for 10+ consecutive short null-terminated ASCII strings")
    print()

    findings = []
    chunk_start = REGION_START
    t0 = time.time()

    while chunk_start < REGION_END:
        chunk_end = min(chunk_start + CHUNK_SIZE, REGION_END)
        actual_size = chunk_end - chunk_start

        try:
            data = dump.read_chunk(chunk_start, actual_size)
        except Exception as e:
            chunk_start += CHUNK_SIZE - OVERLAP
            continue

        if len(data) < 100:
            break

        # Search for runs of: 1-4 printable ASCII bytes followed by 0x00
        pos = 0
        while pos < len(data) - 100:
            # Quick pre-check: byte should be printable ASCII
            b = data[pos]
            if not (32 <= b <= 126):
                pos += 1
                continue

            # Count consecutive null-terminated ASCII tokens
            p = pos
            token_count = 0
            while p < min(pos + 200, len(data)):
                # Find next null
                null_pos = data[p:p+20].find(b"\x00")
                if null_pos < 0 or null_pos > 15:
                    break
                # Token is data[p:p+null_pos]
                if null_pos == 0:
                    # Empty token (double null) - might be ok for some tokens
                    token_count += 1
                    p += 1
                    continue
                token_bytes = data[p:p + null_pos]
                if not all(32 <= c <= 126 for c in token_bytes):
                    break
                token_count += 1
                p = p + null_pos + 1

            if token_count >= 20:
                phys_addr = chunk_start + pos
                # Check if this might be close to 256 tokens
                # Do a full parse
                tokens = []
                pp = pos
                for _ in range(256):
                    null_p = data[pp:pp+20].find(b"\x00")
                    if null_p < 0:
                        break
                    tok = data[pp:pp + null_p]
                    if null_p > 0 and not all(32 <= c <= 126 for c in tok):
                        break
                    if null_p > 15:
                        break
                    tokens.append(tok.decode("ascii", errors="replace"))
                    pp = pp + null_p + 1

                if len(tokens) >= 100:
                    print(f"  CANDIDATE at phys {phys_addr:#x}: {len(tokens)} consecutive tokens")
                    print(f"    First 10: {tokens[:10]}")
                    if len(tokens) >= 256:
                        print(f"    Last 5: {tokens[-5:]}")
                        table_size = pp - pos
                        print(f"    Table size: {table_size} bytes")

                        # Check for token_index after the table
                        for gap in range(0, 16):
                            idx_pos = pp + gap
                            if idx_pos + 512 <= len(data):
                                valid, values, reason = is_valid_token_index(data, idx_pos)
                                if valid:
                                    idx_phys = chunk_start + idx_pos
                                    print(f"    TOKEN INDEX found at phys {idx_phys:#x} (gap={gap})")
                                    print(f"    Index validation: {reason}")
                                    findings.append({
                                        "token_table_phys": phys_addr,
                                        "token_index_phys": idx_phys,
                                        "tokens": tokens[:256],
                                        "token_count": len(tokens),
                                    })
                                    break
                        else:
                            print(f"    No valid token_index found after table")
                            findings.append({
                                "token_table_phys": phys_addr,
                                "token_index_phys": None,
                                "tokens": tokens[:256],
                                "token_count": len(tokens),
                            })
                    print()
                    pos = pp  # skip past
                    continue

            pos += 1

        chunk_start += CHUNK_SIZE - OVERLAP

    elapsed = time.time() - t0
    print(f"Strategy 2 complete: {len(findings)} candidates found in {elapsed:.1f}s")
    return findings


def main():
    print(f"Dump: {DUMP_PATH}")
    print(f"Search region: {REGION_START:#x} - {REGION_END:#x}")
    print(f"Region size: {(REGION_END - REGION_START) / (1024*1024):.0f} MB")
    print()

    with MemoryDump(DUMP_PATH) as dump:
        print(f"Dump size: {len(dump)} bytes ({len(dump) / (1024**3):.2f} GB)")
        print()

        # Strategy 1: Find token_index first
        idx_findings = search_token_index_in_region(dump)

        # Strategy 2: Find consecutive ASCII string pattern
        ascii_findings = search_ascii_pairs_pattern(dump)

        # Summary
        print("\n" + "=" * 80)
        print("SUMMARY")
        print("=" * 80)

        all_findings = []
        for f in idx_findings:
            all_findings.append(("token_index_first", f))
        for f in ascii_findings:
            all_findings.append(("ascii_pattern", f))

        if not all_findings:
            print("No kallsyms token table found in the search region.")
            print("Consider expanding the search region or checking dump integrity.")
        else:
            print(f"Total findings: {len(all_findings)}")
            for strategy, f in all_findings:
                print(f"\n  Strategy: {strategy}")
                if f.get("token_table_phys") is not None:
                    print(f"  Token table phys: {f['token_table_phys']:#x}")
                if f.get("token_index_phys") is not None:
                    print(f"  Token index phys: {f['token_index_phys']:#x}")
                if f.get("tokens"):
                    print(f"  First 5 tokens: {f['tokens'][:5]}")
                    print(f"  Token count: {len(f['tokens'])}")


if __name__ == "__main__":
    main()
