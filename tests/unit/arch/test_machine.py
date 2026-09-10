"""Tests for reading a ``uname -m`` token.

The rule under test is the one the whole cascade rests on: **answer correctly
or abstain, never answer wrongly.** A token that does not state the byte order
must not be resolved to a byte order, however convenient the little-endian
answer would be on the corpus we happen to own.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.base import Capability, Endianness
from pakunoda.arch.detection import X86_32_PAE
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.machine import KNOWN_UNMODELLED_MACHINES, read_machine
from pakunoda.arch.registry import AARCH64, ARM32, ARM32BE, X86_32, X86_64, get_arch


class TestUnambiguousPorts:
    @pytest.mark.parametrize(
        ("machine", "expected"),
        [
            ("x86_64", X86_64),
            ("aarch64", AARCH64),
            ("i686", X86_32),
            ("i386", X86_32),
            # Absent from the registry, so these would resolve to nothing if
            # the IA-32 family were matched by table lookup alone.
            ("i486", X86_32),
            ("i586", X86_32),
        ],
    )
    def test_resolves(self, machine: str, expected: object) -> None:
        reading = read_machine(machine)
        assert reading.arch is expected
        assert reading.resolved

    def test_case_and_whitespace_are_tolerated(self) -> None:
        assert read_machine("  X86_64 \n").arch is X86_64


class TestArmStatesItsEndianness:
    """`arch/arm/kernel/setup.c` appends 'l' or 'b' from a runtime endian test."""

    @pytest.mark.parametrize("machine", ["armv7l", "armv6l", "armv5tejl", "arml"])
    def test_little_endian_suffix(self, machine: str) -> None:
        reading = read_machine(machine)
        assert reading.arch is ARM32
        assert reading.endianness is Endianness.LITTLE

    @pytest.mark.parametrize("machine", ["armv7b", "armv5tejb", "armb"])
    def test_big_endian_suffix(self, machine: str) -> None:
        """`armv7b` is what a big-endian ARM kernel actually reports."""
        reading = read_machine(machine)
        assert reading.arch is ARM32BE
        assert reading.endianness is Endianness.BIG


class TestMipsAbstainsOnByteOrder:
    """`UTS_MACHINE := mips` / `mips64` carries no endianness component.

    `mipsel` and `mips64el` are `32bit-tool-archpref`/`64bit-tool-archpref` in
    `arch/mips/Makefile` -- cross-compiler prefixes, never the machine name.
    Resolving `mips` to the little-endian definition would byte-swap every
    subsequent read on a big-endian image while reporting "no BTF found".
    """

    @pytest.mark.parametrize(("machine", "width"), [("mips", 4), ("mips64", 8)])
    def test_width_is_established_but_order_is_not(
        self, machine: str, width: int
    ) -> None:
        reading = read_machine(machine)
        assert reading.pointer_size == width
        assert reading.endianness is None
        assert not reading.resolved

    def test_the_abstention_says_why(self) -> None:
        note = read_machine("mips").note
        assert note is not None
        assert "byte order" in note

    def test_it_is_identified_even_though_it_is_unresolved(self) -> None:
        """A MIPS image IS identified; only its byte order is open.

        Both this and a nonsense token yield `ArchSupport.UNKNOWN`, so the
        width is what distinguishes "family known" from "not an architecture".
        """
        assert read_machine("mips").pointer_size == 4
        assert read_machine("wat").pointer_size is None


class TestNamedButUnimplemented:
    @pytest.mark.parametrize(
        "machine",
        ["riscv64", "s390x", "ppc64le", "sparc64", "loongarch64", "aarch64_be"],
    )
    def test_a_real_port_is_named_rather_than_called_unknown(
        self, machine: str
    ) -> None:
        reading = read_machine(machine)
        assert reading.support is ArchSupport.UNIMPLEMENTED
        assert not reading.resolved
        assert reading.note is not None
        assert machine in reading.note

    def test_big_endian_aarch64_is_named_but_32_bit_big_endian_arm_resolves(
        self,
    ) -> None:
        """Two different ports one character apart, and only one is modelled.

        `aarch64_be` is 64-bit big-endian ARM, which `AArch64Arch` does not
        cover; `armv7b` is the 32-bit one, which `ARM32BE` does.
        """
        assert read_machine("aarch64_be").support is ArchSupport.UNIMPLEMENTED
        assert read_machine("armv7b").arch is ARM32BE

    def test_a_non_architecture_token_is_unknown(self) -> None:
        reading = read_machine("Windows")
        assert reading.support is ArchSupport.UNKNOWN
        assert reading.arch is None

    def test_an_empty_field_is_unknown_and_says_so(self) -> None:
        reading = read_machine("")
        assert reading.support is ArchSupport.UNKNOWN
        assert reading.note == "empty machine field"

    def test_no_unmodelled_name_is_also_registered(self) -> None:
        """The two sets must not overlap, or a supported arch would decline."""
        assert not [m for m in KNOWN_UNMODELLED_MACHINES if get_arch(m) is not None]


class TestSupportLevel:
    def test_complete_architectures_report_complete(self) -> None:
        assert read_machine("x86_64").support is ArchSupport.COMPLETE
        assert read_machine("aarch64").support is ArchSupport.COMPLETE
        # i686 joined them once x86-32 declared a measured `linear_map_va_range`
        # and a `kernel_image_va_range`, closing its last capability gap.
        assert read_machine("i686").support is ArchSupport.COMPLETE

    def test_support_tracks_capability_gaps_in_both_directions(self) -> None:
        """The biconditional, over machines on both sides of it.

        This asserted that ``i686`` reports PARTIAL until x86-32 closed its
        last gap. Pinning one machine to one support level made the test a
        record of that architecture's progress rather than of the derivation,
        so it now checks the property itself across a table carrying complete
        and partial architectures both -- which is what stops it passing
        vacuously whichever way an architecture moves.
        """
        for machine in ("x86_64", "aarch64", "i686", "armv7l", "armv7b"):
            reading = read_machine(machine)
            assert reading.arch is not None, machine
            assert (reading.support is ArchSupport.PARTIAL) == bool(
                reading.arch.capability_gaps()
            ), machine

    def test_support_is_derived_from_the_arch_not_a_list(self) -> None:
        """ARM32 declares gaps today, so it must report PARTIAL."""
        assert ARM32.capability_gaps()
        assert read_machine("armv7l").support is ArchSupport.PARTIAL


class TestNeverGuesses:
    @pytest.mark.parametrize(
        "machine",
        ["mips", "mips64", "riscv64", "s390x", "ppc64le", "", "nonsense", "x86-64"],
    )
    def test_an_unresolved_token_never_yields_an_architecture(
        self, machine: str
    ) -> None:
        assert read_machine(machine).arch is None

    def test_reading_is_immutable(self) -> None:
        reading = read_machine("x86_64")
        with pytest.raises((AttributeError, TypeError)):
            reading.arch = None  # type: ignore[misc]

    def test_the_verbatim_token_is_always_preserved(self) -> None:
        """The refusal message needs the kernel's own spelling."""
        assert read_machine("riscv64").machine == "riscv64"


class TestThePaeFactThisTokenCannotState:
    """``uname -m`` names the CPU family and never ``CONFIG_X86_PAE``.

    This rung is DECISIVE, so on a PAE i386 image whatever it binds is what
    translates addresses. Before `MachineReading.pae` existed it could only bind
    the non-PAE `arch.x86_32.X86_32Arch`, whose `capability_gaps` is empty,
    so a caller that had read ``CONFIG_X86_PAE`` elsewhere had nowhere to put
    the fact and the operator read no caveat.
    """

    def test_an_ia32_token_alone_still_binds_the_registry_singleton(self) -> None:
        """The row this must not disturb: silence is answered as non-PAE."""
        reading = read_machine("i686")
        assert reading.pae is None
        assert reading.configured_arch is X86_32

    def test_a_supplied_pae_reading_selects_the_pae_instance(self) -> None:
        reading = read_machine("i686", pae=True)
        assert reading.pae is True
        assert reading.configured_arch is X86_32_PAE

    def test_the_token_still_names_the_singleton(self) -> None:
        """`arch` is compared by identity across the tree, so only
        `configured_arch` may differ -- see `detection.configured_arch_for`."""
        assert read_machine("i686", pae=True).arch is X86_32

    def test_the_configured_instance_declines_the_page_table_walk(self) -> None:
        """The whole point of carrying the fact this far."""
        arch = read_machine("i386", pae=True).configured_arch
        assert arch is not None
        assert Capability.PAGE_TABLE_WALK in arch.capability_gaps()

    def test_a_positive_non_pae_reading_is_answered_as_non_pae(self) -> None:
        """False is a statement and None is silence; both bind the singleton,
        and the difference survives in `pae` for a reader of the record."""
        reading = read_machine("i686", pae=False)
        assert reading.pae is False
        assert reading.configured_arch is X86_32

    @pytest.mark.parametrize("machine", ["x86_64", "aarch64", "armv7l"])
    def test_every_other_architecture_passes_through_untouched(
        self, machine: str
    ) -> None:
        """Identity, not equality: a stray PAE reading on a non-IA-32 token
        must not construct anything, because the word means nothing there."""
        reading = read_machine(machine, pae=True)
        assert reading.configured_arch is reading.arch

    def test_an_unresolved_token_configures_nothing(self) -> None:
        """A rung that named no architecture has none to configure, and
        answering with an instance would invent one."""
        assert read_machine("wat", pae=True).configured_arch is None

    def test_a_mips_token_is_still_left_open(self) -> None:
        """The abstention this rung is built around is unaffected by the new
        keyword: MIPS states no byte order, so it resolves nothing."""
        reading = read_machine("mips64", pae=True)
        assert reading.arch is None
        assert reading.configured_arch is None
        assert reading.support is ArchSupport.UNKNOWN
