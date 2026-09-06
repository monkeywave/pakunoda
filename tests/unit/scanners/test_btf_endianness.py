"""Big-endian plumbing for the BTF scanner, with a real negative control.

Every image in the 25-dump corpus is little-endian, so nothing there can tell
a working big-endian path from one that finds nothing for the wrong reason.
These tests need no new production code: `MIPS32BE` and `ARM32BE` are already
registered, and `--arch mips32be` already reaches them.

The load-bearing test is `test_a_big_endian_blob_is_found_under_a_big_endian_arch`.
Without it the negatives pass on a scanner that is simply broken -- "found
nothing" is the expected answer in both, and it is also what a byte-order bug
produces. Asserting the positive case is what makes the negatives mean
something.

Upstream states the mechanism: `Documentation/bpf/btf.rst` notes that the magic
`0xeB9F` "has different encoding for big and little endian systems, and can be
used to test whether BTF is generated for big- or little-endian target."

The blob builder here is the fourth in the suite (see `generate_fixtures.py`,
`test_btf_parser.py`, `test_pipeline.py`) and the only byte-order-parameterised
one. Folding them into one endianness-aware builder in `tests/fixtures/` is
roadmap item 4.1, which has its own acceptance check -- the committed `.btf`
fixtures must regenerate byte-identically -- so it is deliberately not done
here as a drive-by.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import ArchDefinition, Endianness
from pakunoda.arch.registry import ARM32BE, MIPS32, MIPS32BE, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import BTF_HDR_MIN_SIZE, BTF_MAGIC, BTF_VERSION
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.btf_scanner import BTFScanner

if TYPE_CHECKING:
    from pathlib import Path

#: Inside `MIPS32BE.btf_scan_regions[0]` (0x0-0x2000000). `BTFScanner` bounds
#: its blind sweep on the dump's own readable ranges regardless of what the
#: architecture declares, so the little-endian arches reach it here too. That
#: used to be a conditional full-dump fallback, appended only when the highest
#: arch region ended below `len(dump)`; `scanners.base.ordered_scan_regions`
#: makes it unconditional.
_BLOB_OFFSET = 0x10_0100


def _btf_blob(endianness: Endianness) -> bytes:
    """A minimal valid BTF blob in *endianness* byte order.

    `task_struct` is present because `_validate_candidate` scores kernel
    fingerprints out of the string section.
    """
    endian = endianness.value
    strings = b"\x00task_struct\x00pid\x00int\x00mm_struct\x00file\x00"
    types = struct.pack(f"{endian}III", 16, (0 & 0xFFFF) | (1 << 24), 4)
    types += struct.pack(f"{endian}I", (0x01 << 24) | 32)
    types += struct.pack(f"{endian}III", 1, (1 & 0xFFFF) | (4 << 24), 4)
    types += struct.pack(f"{endian}III", 13, 1, 0)
    header = struct.pack(
        f"{endian}HBBIIIII",
        BTF_MAGIC, BTF_VERSION, 0, BTF_HDR_MIN_SIZE,
        0, len(types), len(types), len(strings),
    )
    return header + types + strings


def _dump_with(blob: bytes) -> bytes:
    """A synthetic dump carrying *blob* and an (endian-agnostic) banner."""
    dump = bytearray(_BLOB_OFFSET + len(blob) + 4096)
    banner = b"Linux version 6.1.0-test (gcc (test) 12.0) #1 SMP\n\x00"
    dump[0x100 : 0x100 + len(banner)] = banner
    dump[_BLOB_OFFSET : _BLOB_OFFSET + len(blob)] = blob
    return bytes(dump)


def _scan(
    tmp_path: Path, blob_order: Endianness, arch: ArchDefinition
) -> int:
    """Number of BTF candidates found in a *blob_order* dump read as *arch*.

    Taking the blob's byte order as an `Endianness` rather than a bare format
    character is what stops a test from pairing a big-endian blob with a
    little-endian arch by accident -- a mispairing that would silently assert
    "found 0" and pass.
    """
    path = tmp_path / f"{blob_order.name.lower()}.raw"
    path.write_bytes(_dump_with(_btf_blob(blob_order)))
    with MemoryDump(path) as dump:
        results = BTFScanner().scan(dump, arch, PakunodaConfig(min_btf_size_bytes=32))
    return len(results)


class TestMagicBytesAreByteOrdered:
    def test_little_endian_magic(self) -> None:
        assert X86_64.btf_magic_bytes() == b"\x9f\xeb"

    @pytest.mark.parametrize("arch", [MIPS32BE, ARM32BE])
    def test_big_endian_magic(self, arch: ArchDefinition) -> None:
        """Every registered big-endian arch must agree on the byte order."""
        assert arch.endianness is Endianness.BIG
        assert arch.btf_magic_bytes() == b"\xeb\x9f"


class TestBigEndianBtfScanning:
    def test_a_big_endian_blob_is_found_under_a_big_endian_arch(
        self, tmp_path: Path
    ) -> None:
        """The positive control. Without this the negatives below prove nothing."""
        assert _scan(tmp_path, Endianness.BIG, MIPS32BE) >= 1

    def test_a_little_endian_blob_is_found_under_a_little_endian_arch(
        self, tmp_path: Path
    ) -> None:
        """The mirror positive control, so the negatives are not vacuous."""
        assert _scan(tmp_path, Endianness.LITTLE, MIPS32) >= 1

    def test_a_big_endian_blob_is_invisible_to_a_little_endian_arch(
        self, tmp_path: Path
    ) -> None:
        assert _scan(tmp_path, Endianness.BIG, X86_64) == 0

    def test_a_little_endian_blob_is_invisible_to_a_big_endian_arch(
        self, tmp_path: Path
    ) -> None:
        assert _scan(tmp_path, Endianness.LITTLE, MIPS32BE) == 0
