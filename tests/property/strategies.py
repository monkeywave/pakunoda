"""Hypothesis strategies for pakunoda property-based testing."""

from __future__ import annotations

import struct

from hypothesis import strategies as st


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
