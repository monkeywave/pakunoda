"""Hypothesis strategies for pakunoda property-based testing."""

from __future__ import annotations

import struct
import string

from hypothesis import strategies as st


# ---------------------------------------------------------------------------
# Kallsyms token table strategies
# ---------------------------------------------------------------------------

# Printable ASCII bytes suitable for kallsyms tokens (0x20-0x7E)
_PRINTABLE_CHARS = string.printable.strip()  # no whitespace control chars
_TOKEN_ALPHABET = st.sampled_from(
    [c for c in string.ascii_letters + string.digits + "_.-/"]
)


@st.composite
def valid_token_tables(draw: st.DrawFn) -> tuple[list[str], bytes]:
    """Generate a valid 256-entry null-terminated token table.

    Returns (token_list, packed_bytes) where packed_bytes is the
    contiguous null-terminated representation and token_list is the
    list of 256 token strings.

    Tokens are 1-6 bytes of printable ASCII. The table is guaranteed
    to contain at least one underscore and one lowercase letter (matching
    the kernel heuristic in _try_parse_token_table).
    """
    tokens: list[str] = []
    for i in range(256):
        length = draw(st.integers(min_value=1, max_value=6))
        token = draw(
            st.text(
                alphabet=st.sampled_from(
                    list(string.ascii_letters + string.digits + "_.-/")
                ),
                min_size=length,
                max_size=length,
            )
        )
        tokens.append(token)

    # Ensure heuristic passes: must contain '_' and a lowercase letter
    if "_" not in "".join(tokens):
        tokens[0] = "_" + tokens[0][1:]
    if not any(c.islower() for c in "".join(tokens)):
        tokens[1] = tokens[1][0].lower() + tokens[1][1:]

    packed = b""
    for t in tokens:
        packed += t.encode("ascii") + b"\x00"

    return tokens, packed


@st.composite
def corrupt_token_tables(
    draw: st.DrawFn,
) -> tuple[bytes, str]:
    """Take a valid token table and corrupt it in one of several ways.

    Returns (corrupted_bytes, corruption_kind).
    """
    tokens, packed = draw(valid_token_tables())
    kind = draw(st.sampled_from(["truncate", "non_printable", "remove_null"]))

    if kind == "truncate":
        # Truncate to less than full table
        cut = draw(st.integers(min_value=1, max_value=max(1, len(packed) // 2)))
        return packed[:cut], kind
    elif kind == "non_printable":
        # Inject a non-printable byte (0x01-0x1F) at a random position
        pos = draw(st.integers(min_value=0, max_value=len(packed) - 1))
        bad_byte = draw(st.integers(min_value=1, max_value=31)).to_bytes(1, "little")
        corrupted = bytearray(packed)
        corrupted[pos : pos + 1] = bad_byte
        return bytes(corrupted), kind
    else:  # remove_null
        # Remove a null separator (merge two tokens)
        null_positions = [i for i, b in enumerate(packed) if b == 0]
        if len(null_positions) < 2:
            return packed[:10], "truncate"  # fallback
        idx = draw(st.sampled_from(null_positions[:-1]))  # not last
        corrupted = packed[:idx] + packed[idx + 1 :]
        return corrupted, kind


def valid_token_index(tokens: list[str]) -> bytes:
    """Compute correct u16[256] offsets from a token list.

    Each offset points to the start of token[i] within the packed table.
    """
    offsets: list[int] = []
    pos = 0
    for t in tokens:
        offsets.append(pos)
        pos += len(t) + 1  # +1 for null terminator
    return struct.pack("<256H", *offsets)


@st.composite
def valid_btf_headers(draw: st.DrawFn) -> bytes:
    """Generate valid BTF headers with random but plausible field values."""
    type_len = draw(st.integers(min_value=12, max_value=4096))
    str_len = draw(st.integers(min_value=4, max_value=2048))
    hdr_len = 24

    header = struct.pack(
        "<HBBI IIII",
        0xEB9F,     # magic
        1,          # version
        0,          # flags
        hdr_len,
        0,          # type_off
        type_len,
        type_len,   # str_off = type_off + type_len
        str_len,
    )
    return header


@st.composite
def btf_blobs_with_known_types(draw: st.DrawFn) -> bytes:
    """Generate BTF blobs with a random number of INT types."""
    num_types = draw(st.integers(min_value=1, max_value=10))
    strings = b"\x00"
    types = b""

    for i in range(num_types):
        name = f"type_{i}".encode()
        name_off = len(strings)
        strings += name + b"\x00"

        # INT type
        info = (0 & 0xFFFF) | ((1 & 0x1F) << 24)
        size = draw(st.sampled_from([1, 2, 4, 8]))
        bits = size * 8
        signed = draw(st.booleans())
        encoding = (0x01 if signed else 0x00) << 24 | bits

        types += struct.pack("<III", name_off, info, size)
        types += struct.pack("<I", encoding)

    hdr_len = 24
    header = struct.pack(
        "<HBBI IIII",
        0xEB9F, 1, 0, hdr_len,
        0, len(types), len(types), len(strings),
    )
    return header + types + strings
