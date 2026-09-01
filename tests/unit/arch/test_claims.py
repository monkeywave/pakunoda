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

from pakunoda.arch.base import Endianness
from pakunoda.arch.claims import (
    DUMP_HEADER_RUNG,
    KERNEL_CONFIG_RUNG,
    claim_from_dump_header,
    claim_from_kernel_config,
)
from pakunoda.arch.evidence import (
    ArchClaim,
    ArchSupport,
    ClaimStrength,
    resolve_architecture,
)
from pakunoda.arch.kernel_config import parse_config_options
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


# --- The kernel-config rung -------------------------------------------------
#
# A different rung in the same cascade, and the one that answers what the ELF
# rung above cannot reach: byte order on a capture with no ELF container. Its
# fragments are written in the shape `scripts/extract-ikconfig` emits, including
# the `# CONFIG_FOO is not set` comment form, because that form is the whole
# reason `parse_config_options` exists.

_X86_64_CONFIG = """\
CONFIG_X86_64=y
CONFIG_X86=y
CONFIG_64BIT=y
"""

_AARCH64_BE_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
CONFIG_CPU_BIG_ENDIAN=y
"""

#: The MIPS family and its width, byte order unstated -- the case the rung must
#: speak on rather than abstain.
_MIPS_NO_ORDER_CONFIG = """\
CONFIG_MIPS=y
CONFIG_32BIT=y
"""


def _config_claim(text: str):
    return claim_from_kernel_config(parse_config_options(text))


class TestTheConfigRungAbstainsWithAReason:
    """No blob, or a blob that decompressed to nothing, must still say why.

    That prose is what reaches the operator when every rung declines, so
    silence with no reason is the one thing a rung may not produce.
    """

    @pytest.mark.parametrize("options", [None, {}])
    def test_nothing_to_read_abstains(self, options: object) -> None:
        claim = claim_from_kernel_config(options)  # type: ignore[arg-type]
        assert not claim.speaks
        assert claim.abstention
        assert claim.arch is None
        assert claim.rung == KERNEL_CONFIG_RUNG

    def test_a_config_that_establishes_nothing_abstains_with_the_readers_note(
        self,
    ) -> None:
        """A readable config naming no architecture is not the same as no
        config, and the note is what distinguishes the two for the operator."""
        claim = claim_from_kernel_config({"CONFIG_PRINTK": "y"})
        assert not claim.speaks
        assert claim.abstention is not None
        assert "CONFIG_X86" in claim.abstention

    def test_the_abstention_names_the_reason_the_blob_is_missing(self) -> None:
        """CONFIG_IKCONFIG is a packaging decision -- present on 3 of the 25
        corpus images -- so "absent" is the expected case and the message has
        to distinguish it from a failure."""
        claim = claim_from_kernel_config(None)
        assert claim.abstention is not None
        assert "CONFIG_IKCONFIG" in claim.abstention


class TestAResolvingConfigSpeaksStrongly:
    """STRONG, not DECISIVE: a config states build options from which the
    architecture is *derived*, one inference step away from `e_machine` or
    `new_utsname.machine` naming it outright."""

    def test_the_claim_carries_the_architecture_and_its_abi(self) -> None:
        claim = _config_claim(_X86_64_CONFIG)
        assert claim.speaks
        assert claim.names_arch
        assert claim.arch is X86_64
        assert claim.strength is ClaimStrength.STRONG
        assert claim.endianness is Endianness.LITTLE
        assert claim.pointer_size == 8
        assert claim.evidence
        assert claim.rung == KERNEL_CONFIG_RUNG

    def test_the_evidence_quotes_the_options_it_rested_on(self) -> None:
        """Auditable fragments rather than a collapsed score, so a reviewer can
        check the reading against the config themselves."""
        claim = _config_claim(_X86_64_CONFIG)
        assert "CONFIG_X86_64=y" in claim.evidence


class TestAPartialConfigSpeaksRatherThanVanishing:
    """A config naming MIPS and its width without stating byte order has
    established something real, and `ArchClaim` is built for exactly that.

    Abstaining here would throw the width away and leave the operator with
    silence; speaking lets the half-claim *filter* the cascade's winner --
    a rung naming a 64-bit architecture now visibly contradicts it.
    """

    def test_it_speaks_without_naming_an_architecture(self) -> None:
        claim = _config_claim(_MIPS_NO_ORDER_CONFIG)
        assert claim.speaks
        assert claim.arch is None
        assert not claim.names_arch
        assert claim.pointer_size == 4
        assert claim.endianness is None

    def test_the_note_survives_into_the_evidence(self) -> None:
        """`abstention` is unavailable on a claim that speaks, so the note is
        the only place recording *which* half went unstated."""
        claim = _config_claim(_MIPS_NO_ORDER_CONFIG)
        assert any("byte order" in fragment for fragment in claim.evidence)

    def test_the_pinned_width_reaches_the_verdict(self) -> None:
        """A refusal that can say "4-byte pointers, which does not identify an
        architecture" is worth more than one that says nothing."""
        verdict = resolve_architecture([_config_claim(_MIPS_NO_ORDER_CONFIG)])
        assert not verdict.resolved
        assert verdict.pointer_size == 4
        assert verdict.decline_reason is not None
        assert "4-byte pointers" in verdict.decline_reason


class TestAnUnmodelledPortIsDeclinedByName:
    """64-bit big-endian ARM is a real Linux port `AArch64Arch` does not cover.

    Folding it into aarch64 would byte-swap every subsequent read; calling it
    "unknown" would tell the operator nothing. Naming it does both jobs.
    """

    def test_the_claim_names_the_port_it_cannot_serve(self) -> None:
        claim = _config_claim(_AARCH64_BE_CONFIG)
        assert claim.speaks
        assert claim.arch is None
        assert claim.support is ArchSupport.UNIMPLEMENTED
        assert claim.machine == "aarch64_be"

    def test_the_verdict_declines_by_name(self) -> None:
        verdict = resolve_architecture([_config_claim(_AARCH64_BE_CONFIG)])
        assert not verdict.resolved
        assert verdict.support is ArchSupport.UNIMPLEMENTED
        assert verdict.machine == "aarch64_be"
        assert verdict.decline_reason is not None
        assert "aarch64_be" in verdict.decline_reason


class TestADecisiveRungOutranksTheConfigButTheClashIsRecorded:
    """Strength orders the rungs; it does not license discarding the loser.

    A config that disagrees with an `e_machine` is the shape a wrong answer
    takes -- a page-cached config from another machine, a misdetected
    container -- so the disagreement must be visible in the verdict even
    though the DECISIVE rung wins.
    """

    def _decisive_aarch64(self) -> ArchClaim:
        """Built directly rather than through the ELF path: this test is about
        the resolution rule, not about parsing a header."""
        return ArchClaim(
            rung=DUMP_HEADER_RUNG,
            strength=ClaimStrength.DECISIVE,
            support=ArchSupport.for_arch(AARCH64),
            arch=AARCH64,
            endianness=AARCH64.endianness,
            pointer_size=AARCH64.pointer_size,
            evidence=("elf_e_machine",),
        )

    def test_the_decisive_claim_wins(self) -> None:
        verdict = resolve_architecture(
            [_config_claim(_X86_64_CONFIG), self._decisive_aarch64()]
        )
        assert verdict.arch is AARCH64
        assert verdict.agreeing == (DUMP_HEADER_RUNG,)

    def test_the_conflict_is_recorded_rather_than_dropped(self) -> None:
        verdict = resolve_architecture(
            [_config_claim(_X86_64_CONFIG), self._decisive_aarch64()]
        )
        assert verdict.conflicts
        detail = verdict.conflicts[0].detail
        assert KERNEL_CONFIG_RUNG in detail
        assert DUMP_HEADER_RUNG in detail
        assert verdict.conflicts[0].resolved_to == DUMP_HEADER_RUNG
        assert detail in verdict.warnings()
