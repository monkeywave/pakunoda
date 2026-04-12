"""Programmatic fixture generation for pakunoda tests.

Generates synthetic BTF blobs, kallsyms data, and micro-dumps
for unit and integration testing. Run directly to regenerate:
    python tests/fixtures/generate_fixtures.py
"""

from __future__ import annotations

import struct
from pathlib import Path

FIXTURE_DIR = Path(__file__).parent


def make_btf_type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    info = (vlen & 0xFFFF) | ((kind & 0x1F) << 24) | ((kflag & 1) << 31)
    return struct.pack("<III", name_off, info, size_or_type)


def make_btf_blob(types_data: bytes, strings_data: bytes) -> bytes:
    hdr_len = 24
    header = struct.pack(
        "<HBBI IIII", 0xEB9F, 1, 0, hdr_len,
        0, len(types_data), len(types_data), len(strings_data),
    )
    return header + types_data + strings_data


def generate_minimal_btf() -> bytes:
    """BTF with just an INT type."""
    strings = b"\x00int\x00"
    types = make_btf_type(1, 1, 0, 4)  # INT
    types += struct.pack("<I", (0x01 << 24) | 32)  # signed, 32 bits
    return make_btf_blob(types, strings)


def generate_struct_btf() -> bytes:
    """BTF with task_struct-like struct, INT, PTR types."""
    strings = b"\x00task_struct\x00pid\x00tgid\x00comm\x00int\x00char\x00mm_struct\x00mm\x00"
    types = b""
    # type 1: INT "int" (name_off=38)
    types += make_btf_type(38, 1, 0, 4)
    types += struct.pack("<I", (0x01 << 24) | 32)
    # type 2: INT "char" (name_off=42)
    types += make_btf_type(42, 1, 0, 1)
    types += struct.pack("<I", (0x03 << 24) | 8)  # SIGNED|CHAR
    # type 3: ARRAY of char[16] for comm
    types += make_btf_type(0, 3, 0, 0)
    types += struct.pack("<III", 2, 1, 16)  # elem=char, idx=int, count=16
    # type 4: STRUCT "mm_struct" (name_off=47, empty placeholder)
    types += make_btf_type(47, 4, 0, 0)
    # type 5: PTR to mm_struct
    types += make_btf_type(0, 2, 0, 4)
    # type 6: STRUCT "task_struct" (name_off=1) with 4 members
    types += make_btf_type(1, 4, 4, 32)
    types += struct.pack("<III", 13, 1, 0)     # pid: int @ offset 0
    types += struct.pack("<III", 17, 1, 32)    # tgid: int @ offset 32
    types += struct.pack("<III", 22, 3, 64)    # comm: char[16] @ offset 64
    types += struct.pack("<III", 56, 5, 192)   # mm: ptr to mm_struct @ offset 192
    return make_btf_blob(types, strings)


def generate_bitfield_btf() -> bytes:
    """BTF with struct containing bitfields (kflag=1)."""
    strings = b"\x00bitfield_struct\x00flags\x00mode\x00int\x00"
    types = b""
    # type 1: INT "int"
    types += make_btf_type(30, 1, 0, 4)
    types += struct.pack("<I", (0x01 << 24) | 32)
    # type 2: STRUCT with kflag=1, 2 bitfield members
    types += make_btf_type(1, 4, 2, 4, kflag=1)
    types += struct.pack("<III", 17, 1, (3 << 24) | 0)   # flags: 3 bits at offset 0
    types += struct.pack("<III", 23, 1, (5 << 24) | 3)   # mode: 5 bits at offset 3
    return make_btf_blob(types, strings)


def generate_enum_btf() -> bytes:
    """BTF with ENUM and ENUM64 types."""
    strings = b"\x00my_enum\x00A\x00B\x00C\x00my_enum64\x00X\x00Y\x00"
    types = b""
    # type 1: ENUM "my_enum" (3 values)
    types += make_btf_type(1, 6, 3, 4)
    types += struct.pack("<Ii", 9, 0)    # A=0
    types += struct.pack("<Ii", 11, 1)   # B=1
    types += struct.pack("<Ii", 13, 2)   # C=2
    # type 2: ENUM64 "my_enum64" (2 values)
    types += make_btf_type(15, 19, 2, 8)
    types += struct.pack("<III", 25, 0xFFFF_FFFF, 1)  # X = 0x1_FFFFFFFF
    types += struct.pack("<III", 27, 0, 0)             # Y = 0
    return make_btf_blob(types, strings)


def generate_micro_dump(btf_blob: bytes | None = None) -> bytes:
    """Generate a ~4MB synthetic memory dump with embedded artifacts."""
    dump = bytearray(4 * 1024 * 1024)

    # Place banner at offset 0x100
    banner = b"Linux version 6.1.0-test (gcc (Debian 12.2.0) 12.2.0, GNU ld) x86_64-linux-gnu #1 SMP\x00"
    dump[0x100:0x100 + len(banner)] = banner

    # Place BTF at offset 0x100000 (1MB, within test range)
    if btf_blob is None:
        btf_blob = generate_struct_btf()
    dump[0x10_0000:0x10_0000 + len(btf_blob)] = btf_blob

    return bytes(dump)


def main() -> None:
    """Generate all fixture files."""
    btf_dir = FIXTURE_DIR / "btf"
    dumps_dir = FIXTURE_DIR / "dumps"

    btf_dir.mkdir(exist_ok=True)
    dumps_dir.mkdir(exist_ok=True)

    (btf_dir / "minimal.btf").write_bytes(generate_minimal_btf())
    (btf_dir / "struct.btf").write_bytes(generate_struct_btf())
    (btf_dir / "bitfield.btf").write_bytes(generate_bitfield_btf())
    (btf_dir / "enum.btf").write_bytes(generate_enum_btf())
    (dumps_dir / "micro.raw").write_bytes(generate_micro_dump())

    print(f"Generated fixtures in {FIXTURE_DIR}")
    for f in sorted(FIXTURE_DIR.rglob("*.btf")):
        print(f"  {f.relative_to(FIXTURE_DIR)} ({f.stat().st_size} bytes)")
    for f in sorted(FIXTURE_DIR.rglob("*.raw")):
        print(f"  {f.relative_to(FIXTURE_DIR)} ({f.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
