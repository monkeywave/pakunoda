"""Tests for the ELF-header architecture rung.

This rung matters out of proportion to how often it fires: it is the **only**
one that can reach a big-endian `ArchDefinition`. `uname -m` cannot -- MIPS's
`UTS_MACHINE` carries no endianness component -- and a banner cannot either.
So the big-endian cases below are the point of the file, not padding.

On the 25-image corpus it fires exactly once, on `victoria-v8.kcore.img`
(ELF32 `EM_386` -> `x86_32`); the other 24 are LiME or raw and must abstain.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.claims import DUMP_HEADER_RUNG, claim_from_dump_header
from pakunoda.arch.evidence import ArchSupport, ClaimStrength
from pakunoda.arch.registry import AARCH64, ARM32BE, MIPS32, MIPS32BE, X86_32, X86_64
from pakunoda.core.constants import LIME_MAGIC
from pakunoda.core.memory_dump import ELFCoreFormat, MemoryDump

if TYPE_CHECKING:
    from pathlib import Path

EM_386, EM_ARM, EM_MIPS, EM_X86_64, EM_AARCH64 = 3, 40, 8, 62, 183

_PAYLOAD = 0x2000


def _elf_core(
    *, machine: int, is_64: bool = True, big_endian: bool = False
) -> bytes:
    """A minimal ELF core with one PT_LOAD, in the requested class and order."""
    endian = ">" if big_endian else "<"
    ident = bytes([0x7F, *b"ELF", 2 if is_64 else 1, 2 if big_endian else 1, 1])
    ident += bytes(16 - len(ident))
    ehsize, phentsize = (64, 56) if is_64 else (52, 32)

    if is_64:
        header = ident + struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            4, machine, 1, 0, ehsize, 0, 0, ehsize, phentsize, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            f"{endian}IIQQQQQQ", 1, 5, ehsize + phentsize, 0, 0, _PAYLOAD, _PAYLOAD, 0x1000
        )
    else:
        header = ident + struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            4, machine, 1, 0, ehsize, 0, 0, ehsize, phentsize, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            f"{endian}IIIIIIII", 1, ehsize + phentsize, 0, 0, _PAYLOAD, _PAYLOAD, 5, 0x1000
        )
    return header + phdr + bytes(_PAYLOAD)


def _claim_for(tmp_path: Path, data: bytes, name: str = "core"):
    path = tmp_path / name
    path.write_bytes(data)
    with MemoryDump(path) as dump:
        return claim_from_dump_header(dump), dump.format


class TestElfCoresAreRead:
    @pytest.mark.parametrize(
        ("machine", "is_64", "expected"),
        [
            (EM_X86_64, True, X86_64),
            (EM_AARCH64, True, AARCH64),
            (EM_386, False, X86_32),
        ],
    )
    def test_a_little_endian_core_names_its_architecture(
        self, tmp_path: Path, machine: int, is_64: bool, expected: object
    ) -> None:
        claim, fmt = _claim_for(tmp_path, _elf_core(machine=machine, is_64=is_64))
        assert isinstance(fmt, ELFCoreFormat)
        assert claim.arch is expected
        assert claim.speaks
        assert claim.strength is ClaimStrength.DECISIVE

    def test_the_victoria_kcore_shape_resolves_to_x86_32(self, tmp_path: Path) -> None:
        """The one corpus image this rung fires on is an ELF32 `EM_386` core."""
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_386, is_64=False))
        assert claim.arch is X86_32
        assert claim.support is ArchSupport.PARTIAL  # x86_32 declares gaps

    def test_the_claim_pins_the_abi_it_read(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_X86_64))
        assert claim.pointer_size == 8
        assert claim.endianness is X86_64.endianness
        assert "elf_e_machine" in claim.evidence


class TestItIsTheOnlyRungThatReachesBigEndian:
    """`uname -m` cannot distinguish these; `ei_data` can."""

    def test_big_endian_mips_resolves_to_the_be_definition(
        self, tmp_path: Path
    ) -> None:
        claim, _ = _claim_for(
            tmp_path, _elf_core(machine=EM_MIPS, is_64=False, big_endian=True)
        )
        assert claim.arch is MIPS32BE

    def test_little_endian_mips_resolves_to_the_le_definition(
        self, tmp_path: Path
    ) -> None:
        """The mirror, so the test above is not passing for the wrong reason."""
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_MIPS, is_64=False))
        assert claim.arch is MIPS32

    def test_big_endian_arm_resolves_to_the_be_definition(
        self, tmp_path: Path
    ) -> None:
        claim, _ = _claim_for(
            tmp_path, _elf_core(machine=EM_ARM, is_64=False, big_endian=True)
        )
        assert claim.arch is ARM32BE


class TestNonElfCapturesAbstain:
    def test_a_lime_capture_abstains_with_a_reason(self, tmp_path: Path) -> None:
        """Its first bytes are the LiME header, not an ELF one."""
        data = struct.pack("<IIQQQ", LIME_MAGIC, 1, 0, _PAYLOAD - 1, 0) + bytes(_PAYLOAD)
        claim, _ = _claim_for(tmp_path, data, name="capture.lime")
        assert not claim.speaks
        assert claim.abstention is not None
        assert "ELF" in claim.abstention
        assert claim.arch is None

    def test_a_raw_capture_abstains(self, tmp_path: Path) -> None:
        claim, fmt = _claim_for(tmp_path, bytes(_PAYLOAD), name="capture.raw")
        assert not isinstance(fmt, ELFCoreFormat)
        assert not claim.speaks
        assert claim.arch is None

    def test_an_elf_core_of_an_unmodelled_port_abstains_for_a_different_reason(
        self, tmp_path: Path
    ) -> None:
        """The two abstention paths must stay distinguishable.

        "no ELF header to read" and "the header names a port I do not know"
        send an operator to different next steps, so a decline that collapsed
        them would be less useful than either.
        """
        em_riscv = 243
        claim, fmt = _claim_for(tmp_path, _elf_core(machine=em_riscv))
        assert isinstance(fmt, ELFCoreFormat)
        assert not claim.speaks
        assert claim.abstention is not None
        assert "e_machine" in claim.abstention
        assert "ELF header" not in claim.abstention


class TestTheRungIsAlwaysIdentified:
    def test_a_speaking_claim_carries_the_rung_name(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_X86_64))
        assert claim.rung == DUMP_HEADER_RUNG

    def test_an_abstaining_claim_carries_it_too(self, tmp_path: Path) -> None:
        """Otherwise the decline message cannot say which rung stayed silent."""
        claim, _ = _claim_for(tmp_path, bytes(_PAYLOAD), name="capture.raw")
        assert claim.rung == DUMP_HEADER_RUNG
