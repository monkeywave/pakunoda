"""Deriving the stacker's data symbols from a donor, and refusing to.

Every address, offset and displacement below is measured, from the two i386
donors' own DWARF and from raw memory:

* Debian 4.19.0-12-686 on ``debian32-memdump3.raw`` -- ``linux_banner``
  ``0xc167f160``, ``init_task`` ``0xc1889380``, ``init_mm`` ``0xc18bc1a0``,
  ``init_files`` ``0xc18c5380``, ``swapper_pg_dir`` ``0xc1a0f000``, running at a
  slide of ``0x4000000``. In the dump ``init_mm.mmlist`` (offset 84) reads
  ``0xc58bc1f4`` -- its own runtime address -- ``init_files.fdt`` (offset 20)
  reads ``0xc58c5398``, which is ``init_files + 24`` at runtime and ``fdtab``'s
  offset is 24, and ``init_mm.pgd`` (offset 36) reads ``0xc5a0f000``.
* Debian 2.6.26-2-686 on ``victoria-v8.memdump.img`` -- the same five at
  ``0xc02bf000`` / ``0xc034e300`` / ``0xc034e160`` / ``0xc0356600`` /
  ``0xc03bc000``, running at a slide of ``0x0``, with ``mmlist`` at 76,
  ``fdt`` at 4, ``fdtab`` at 8 and ``pgd`` at 36.

The fixtures here are synthetic dumps built to those numbers rather than the
images themselves, so the tests run without the corpus; the real-image
end-to-end result is the ``pakunoda extract`` run, not a unit test.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.donor_data_symbols import (
    DERIVABLE_DATA_SYMBOLS,
    SelfReference,
    carry_donor_pkmap_count,
    derive_donor_data_symbols,
)
from pakunoda.generators.isf_generator import is_plausible_pkmap_count
from pakunoda.profile_selector import (
    FLAVOUR_CERTAIN_TIERS,
    SELECTION_TIER_CLOSEST_VERSION,
    SELECTION_TIER_EXACT_BANNER,
    SELECTION_TIER_EXACT_RELEASE,
    SELECTION_TIER_NEAREST_BUILD,
    SELECTION_TIER_UNKNOWN,
    _donor_stated_type,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import Endianness

#: Debian 4.19.0-12-686 i686 link addresses, from the donor ISF.
BANNER_419 = 0xC167_F160
INIT_TASK_419 = 0xC188_9380
INIT_MM_419 = 0xC18B_C1A0
INIT_FILES_419 = 0xC18C_5380
SWAPPER_PG_DIR_419 = 0xC1A0_F000

#: The slide ``debian32-memdump3.raw`` runs at, measured three ways: by
#: `X86_32Arch.resolve_kimage`, by ``init_task``'s physical address against the
#: donor's link address, and by the two self-references this module reads.
SLIDE_419 = 0x0400_0000

#: Member offsets from the same donor's DWARF.
COMM_OFF_419 = 1164
MMLIST_OFF_419 = 84
PGD_OFF_419 = 36
FDT_OFF_419 = 20
FDTAB_OFF_419 = 24

BANNER = b"Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org)\x00"

#: Where the synthetic dump places the banner. Arbitrary but page aligned, so
#: the displacement device has to do real work rather than resolve to identity.
BANNER_PHYS = 0x0056_7000

#: The descriptor the two witness members carry. Named because both spell it.
_VOID = {"kind": "base", "name": "void"}
_VOID_POINTER = {"kind": "pointer", "subtype": dict(_VOID)}


@dataclass
class _StubDump:
    """In-memory `MemoryDump` stand-in: the three reads this module makes."""

    pages: dict[int, bytes] = field(default_factory=dict)

    #: `profile_probe.max_physical_address` falls back to ``len(dump)`` when a
    #: dump exposes no format, so the stub answers a whole 4 GiB address space
    #: -- the bound is not what any test here is about.
    size: int = 1 << 32

    def __len__(self) -> int:
        return self.size

    def write(self, phys: int, data: bytes) -> None:
        self.pages[phys] = data

    def read(self, phys_offset: int, size: int) -> bytes:
        for base, data in self.pages.items():
            if base <= phys_offset < base + len(data):
                start = phys_offset - base
                chunk = data[start : start + size]
                if len(chunk) == size:
                    return chunk
        raise OSError(f"unmapped physical read at {phys_offset:#x}")

    def read_u32(self, offset: int, endian: Endianness) -> int:
        return int(struct.unpack(f"{endian.value}I", self.read(offset, 4))[0])

    def read_u64(self, offset: int, endian: Endianness) -> int:
        return int(struct.unpack(f"{endian.value}Q", self.read(offset, 8))[0])


def _donor_symbols(**overrides: Any) -> dict[str, Any]:
    """The five entries a 4.19 i386 donor ISF carries for the derivable set."""
    symbols: dict[str, Any] = {
        "linux_banner": {
            "address": BANNER_419,
            "type": {
                "kind": "array",
                "count": 0,
                "subtype": {"kind": "base", "name": "char"},
            },
            # A donor carries its *own* banner here; the derivation must not
            # propagate it, because Volatility matches profiles on this field.
            "constant_data": "ZGlmZmVyZW50IGtlcm5lbA==",
        },
        "swapper_pg_dir": {
            "address": SWAPPER_PG_DIR_419,
            "type": {"kind": "base", "name": "long unsigned int"},
        },
        "init_task": {
            "address": INIT_TASK_419,
            "type": {"kind": "struct", "name": "task_struct"},
        },
        "init_mm": {
            "address": INIT_MM_419,
            "type": {"kind": "struct", "name": "mm_struct"},
        },
        "init_files": {
            "address": INIT_FILES_419,
            "type": {"kind": "struct", "name": "files_struct"},
        },
    }
    symbols.update(overrides)
    return symbols


def _donor_types() -> dict[str, Any]:
    """The three struct layouts the witnesses read, at the donor's offsets.

    ``mm_struct`` nests ``pgd`` and ``mmlist`` inside an anonymous member,
    which is exactly how the 4.19 donor states them -- the derivation has to
    flatten to reach either, and a test that spelled them at the top level
    would not exercise that.
    """
    return {
        "task_struct": {
            "kind": "struct",
            "size": 6016,
            "fields": {
                "comm": {
                    "offset": COMM_OFF_419,
                    "type": {
                        "kind": "array",
                        "count": 16,
                        "subtype": {"kind": "base", "name": "char"},
                    },
                }
            },
        },
        "mm_struct": {
            "kind": "struct",
            "size": 536,
            "fields": {
                "unnamed_field_0": {
                    "offset": 0,
                    "anonymous": True,
                    "type": {"kind": "struct", "name": "mm_struct_anon"},
                }
            },
        },
        "mm_struct_anon": {
            "kind": "struct",
            "size": 536,
            "fields": {
                "pgd": {"offset": PGD_OFF_419, "type": _VOID_POINTER},
                "mmlist": {
                    "offset": MMLIST_OFF_419,
                    "type": {"kind": "struct", "name": "list_head"},
                },
            },
        },
        "files_struct": {
            "kind": "struct",
            "size": 256,
            "fields": {
                "fdt": {"offset": FDT_OFF_419, "type": _VOID_POINTER},
                "fdtab": {
                    "offset": FDTAB_OFF_419,
                    "type": {"kind": "struct", "name": "fdtable"},
                },
            },
        },
    }


def _phys(link_va: int) -> int:
    """The displacement device, spelled out so the fixture and the code agree."""
    return BANNER_PHYS + (link_va - BANNER_419)


def _dump(
    *,
    slide: int = SLIDE_419,
    mmlist_slide: int | None = None,
    comm: bytes = b"swapper/0\x00\x00\x00\x00\x00\x00\x00",
) -> _StubDump:
    """A dump holding exactly what the five witnesses read.

    *mmlist_slide* defaults to *slide*; setting it apart is how a test makes
    the two self-references disagree.
    """
    if mmlist_slide is None:
        mmlist_slide = slide
    dump = _StubDump()
    dump.write(BANNER_PHYS, BANNER)
    dump.write(_phys(INIT_TASK_419) + COMM_OFF_419, comm)
    dump.write(
        _phys(INIT_MM_419) + MMLIST_OFF_419,
        struct.pack("<I", INIT_MM_419 + mmlist_slide + MMLIST_OFF_419),
    )
    dump.write(
        _phys(INIT_MM_419) + PGD_OFF_419,
        struct.pack("<I", SWAPPER_PG_DIR_419 + slide),
    )
    dump.write(
        _phys(INIT_FILES_419) + FDT_OFF_419,
        struct.pack("<I", INIT_FILES_419 + slide + FDTAB_OFF_419),
    )
    return dump


def _derive(
    dump: _StubDump,
    *,
    symbols: dict[str, Any] | None = None,
    donor_symbols: dict[str, Any] | None = None,
    measured_slide: int | None = None,
    banner_phys: int | None = BANNER_PHYS,
    banner_bytes: bytes | None = BANNER,
) -> tuple[Any, dict[str, Any]]:
    """Run the derivation over a donor ISF and return `(derivation, symbols)`."""
    isf: dict[str, Any] = {
        "user_types": _donor_types(),
        "symbols": {} if symbols is None else symbols,
    }
    derivation = derive_donor_data_symbols(
        dump,  # type: ignore[arg-type]
        X86_32Arch(),
        isf,
        _donor_symbols() if donor_symbols is None else donor_symbols,
        banner_phys=banner_phys,
        banner_bytes=banner_bytes,
        max_phys=1 << 32,
        measured_slide=measured_slide,
    )
    return derivation, isf["symbols"]


class TestDerivationOnAVerifiedSlide:
    """The happy path: two self-references agree and all five are proved."""

    def test_all_five_adopted(self) -> None:
        derivation, symbols = _derive(_dump())
        assert set(derivation.adopted) == set(DERIVABLE_DATA_SYMBOLS)
        assert sorted(symbols) == sorted(DERIVABLE_DATA_SYMBOLS)

    def test_slide_is_measured_from_the_self_references(self) -> None:
        derivation, _ = _derive(_dump())
        assert derivation.slide == SLIDE_419

    def test_emitted_addresses_are_the_donors_link_addresses(self) -> None:
        """Not the runtime ones: Volatility adds its own measured slide."""
        _, symbols = _derive(_dump())
        assert symbols["init_task"]["address"] == INIT_TASK_419
        assert symbols["init_files"]["address"] == INIT_FILES_419

    def test_donor_types_travel_with_the_addresses(self) -> None:
        _, symbols = _derive(_dump())
        assert symbols["init_mm"]["type"] == {"kind": "struct", "name": "mm_struct"}

    def test_the_donors_own_banner_bytes_are_not_propagated(self) -> None:
        """`constant_data` is what Volatility matches on; the donor's is wrong."""
        _, symbols = _derive(_dump())
        assert "constant_data" not in symbols["linux_banner"]

    def test_each_adoption_names_its_evidence(self) -> None:
        derivation, _ = _derive(_dump())
        assert "banner" in derivation.adopted["linux_banner"].evidence
        assert "swapper/0" in derivation.adopted["init_task"].evidence
        assert "mmlist" in derivation.adopted["init_mm"].evidence
        assert "fdtab" in derivation.adopted["init_files"].evidence
        assert "init_mm.pgd" in derivation.adopted["swapper_pg_dir"].evidence

    def test_nothing_is_refused(self) -> None:
        derivation, _ = _derive(_dump())
        assert derivation.refusals == ()

    def test_summary_names_the_slide_and_the_symbols(self) -> None:
        derivation, _ = _derive(_dump())
        assert "0x4000000" in derivation.summary()
        assert "init_files" in derivation.summary()

    def test_a_zero_slide_is_a_measurement_not_an_absence(self) -> None:
        """Debian lenny's 2.6.26 runs unrelocated; that is still a reading."""
        derivation, symbols = _derive(_dump(slide=0))
        assert derivation.slide == 0
        assert set(derivation.adopted) == set(DERIVABLE_DATA_SYMBOLS)


class TestGapFillOnly:
    """A name the live kallsyms table answered keeps that answer."""

    def test_a_live_symbol_is_not_overwritten(self) -> None:
        live = {"init_task": {"address": 0xDEAD_0000, "type": dict(_VOID)}}
        derivation, symbols = _derive(_dump(), symbols=live)
        assert symbols["init_task"]["address"] == 0xDEAD_0000
        assert "init_task" not in derivation.adopted

    def test_the_remaining_gaps_are_still_filled(self) -> None:
        live = {"init_task": {"address": 0xDEAD_0000, "type": dict(_VOID)}}
        derivation, _ = _derive(_dump(), symbols=live)
        assert "init_files" in derivation.adopted


class TestRefusals:
    """Every way the derivation declines, and that it declines rather than guesses."""

    def test_no_banner_in_the_dump_derives_nothing(self) -> None:
        derivation, symbols = _derive(_dump(), banner_phys=None)
        assert derivation.adopted == {}
        assert symbols == {}
        assert any("banner anchor" in r for r in derivation.refusals)

    def test_no_banner_in_the_donor_derives_nothing(self) -> None:
        donor = _donor_symbols()
        del donor["linux_banner"]
        derivation, _ = _derive(_dump(), donor_symbols=donor)
        assert derivation.adopted == {}
        assert any("banner anchor" in r for r in derivation.refusals)

    def test_disagreeing_self_references_refuse_the_whole_derivation(self) -> None:
        """One object not where it was derived convicts the displacement."""
        derivation, symbols = _derive(_dump(mmlist_slide=SLIDE_419 + 0x1000))
        assert derivation.slide is None
        assert derivation.adopted == {}
        assert symbols == {}
        assert any("disagree" in r for r in derivation.refusals)

    def test_an_unaligned_displacement_is_refused(self) -> None:
        derivation, _ = _derive(_dump(slide=0x1234))
        assert derivation.slide is None
        assert any("page aligned" in r for r in derivation.refusals)

    def test_a_negative_displacement_is_refused(self) -> None:
        derivation, _ = _derive(_dump(slide=-0x1000))
        assert derivation.slide is None
        assert any("negative" in r for r in derivation.refusals)

    def test_a_displacement_contradicting_the_deshift_is_refused(self) -> None:
        """The de-shift reads the architecture's link bases; it wins ties."""
        derivation, _ = _derive(_dump(), measured_slide=SLIDE_419 + 0x200000)
        assert derivation.slide is None
        assert any("contradicts" in r for r in derivation.refusals)

    def test_an_agreeing_deshift_is_no_obstacle(self) -> None:
        derivation, _ = _derive(_dump(), measured_slide=SLIDE_419)
        assert derivation.slide == SLIDE_419

    def test_no_self_reference_at_all_derives_nothing(self) -> None:
        """The `CONFIG_KALLSYMS_ALL=n` case with a donor that states neither."""
        donor = _donor_symbols()
        del donor["init_mm"]
        del donor["init_files"]
        derivation, symbols = _derive(_dump(), donor_symbols=donor)
        assert derivation.slide is None
        assert symbols == {}
        assert any("no runtime displacement" in r for r in derivation.refusals)

    def test_a_wrong_comm_refuses_only_init_task(self) -> None:
        derivation, symbols = _derive(_dump(comm=b"kworker/0:1\x00\x00\x00\x00\x00"))
        assert "init_task" not in derivation.adopted
        assert "init_task" not in symbols
        assert "init_mm" in derivation.adopted
        assert any(
            "init_task" in r and "could not be verified" in r
            for r in derivation.refusals
        )

    def test_a_wrong_banner_refuses_only_the_banner(self) -> None:
        derivation, symbols = _derive(_dump(), banner_bytes=b"Linux version 9.9.9\x00")
        assert "linux_banner" not in symbols
        assert "init_files" in derivation.adopted

    def test_an_unreadable_dump_refuses_rather_than_raising(self) -> None:
        derivation, symbols = _derive(_StubDump())
        assert derivation.adopted == {}
        assert symbols == {}
        assert derivation.refusals

    def test_a_donor_missing_a_witness_struct_refuses_that_symbol(self) -> None:
        isf: dict[str, Any] = {"user_types": {}, "symbols": {}}
        derivation = derive_donor_data_symbols(
            _dump(),  # type: ignore[arg-type]
            X86_32Arch(),
            isf,
            _donor_symbols(),
            banner_phys=BANNER_PHYS,
            banner_bytes=BANNER,
            max_phys=1 << 32,
        )
        assert derivation.slide is None
        assert any("mm_struct" in r for r in derivation.refusals)


class TestSelfReference:
    """The witness value object, whose arithmetic is the whole derivation."""

    def test_a_pointer_at_its_own_target_measures_the_slide(self) -> None:
        reference = SelfReference("mm_struct", "mmlist", "mmlist")
        fields = {"mmlist": {"offset": MMLIST_OFF_419}}
        stored = INIT_MM_419 + SLIDE_419 + MMLIST_OFF_419
        assert reference.displacement(stored, INIT_MM_419, fields) == SLIDE_419

    def test_a_pointer_at_a_sibling_member_measures_the_slide(self) -> None:
        reference = SelfReference("files_struct", "fdt", "fdtab")
        fields = {"fdt": {"offset": FDT_OFF_419}, "fdtab": {"offset": FDTAB_OFF_419}}
        stored = INIT_FILES_419 + SLIDE_419 + FDTAB_OFF_419
        assert reference.displacement(stored, INIT_FILES_419, fields) == SLIDE_419

    @pytest.mark.parametrize("fields", [{}, {"fdtab": {"offset": None}}, {"fdtab": 24}])
    def test_an_unusable_target_offset_measures_nothing(self, fields: Any) -> None:
        reference = SelfReference("files_struct", "fdt", "fdtab")
        assert reference.displacement(0, INIT_FILES_419, fields) is None


class TestDisplacementDeviceBounds:
    """An address outside the dump is refused rather than read."""

    def test_a_symbol_past_end_of_ram_is_refused(self) -> None:
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        derivation = derive_donor_data_symbols(
            _dump(),  # type: ignore[arg-type]
            X86_32Arch(),
            isf,
            _donor_symbols(),
            banner_phys=BANNER_PHYS,
            banner_bytes=BANNER,
            # Just above the banner, so every symbol above it falls outside.
            max_phys=BANNER_PHYS + len(BANNER),
        )
        assert derivation.slide is None
        assert derivation.refusals


class TestProfileSelectorWiring:
    """`_derive_donor_data_symbols`, the seam that hands the run's facts in.

    The wrapper's whole job is to read three facts off the `PipelineResult` --
    where the banner is, what it says, what the de-shift measured -- and to
    file the outcome. That filing is what makes a refusal auditable after the
    run, so it is tested rather than assumed.
    """

    @staticmethod
    def _result(**metadata: Any) -> Any:
        class _R:
            """The `PipelineResult` surface the wrapper reads and writes."""

            def __init__(self) -> None:
                self.warnings: list[str] = []
                self.metadata: dict[str, Any] = dict(metadata)
                self.banner_bytes: bytes | None = BANNER
                self.scan_results: list[Any] = []

        return _R()

    def _run(self, dump: _StubDump, result: Any) -> dict[str, Any]:
        import pakunoda.profile_selector as ps

        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        # `_banner_phys` requires a matching banner scan result; the anchor
        # itself is what these tests are about, so it is supplied directly.
        monkey = ps._banner_phys
        ps._banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            ps._derive_donor_data_symbols(
                dump, X86_32Arch(), result, isf, _donor_symbols()
            )
        finally:
            ps._banner_phys = monkey  # type: ignore[assignment]
        return isf["symbols"]

    def test_the_adopted_symbols_reach_the_isf(self) -> None:
        symbols = self._run(_dump(), self._result())
        assert sorted(symbols) == sorted(DERIVABLE_DATA_SYMBOLS)

    def test_the_outcome_is_recorded_in_metadata(self) -> None:
        from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY

        result = self._result()
        self._run(_dump(), result)
        record = result.metadata[DONOR_DATA_SYMBOLS_KEY]
        assert record["slide"] == SLIDE_419
        assert record["adopted"]["init_files"]["address"] == INIT_FILES_419
        assert record["refusals"] == []

    def test_the_measured_slide_becomes_the_runs_slide(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = self._result()
        self._run(_dump(), result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_already_published_slide_is_not_overwritten(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = self._result(**{KASLR_SHIFT_KEY: SLIDE_419})
        self._run(_dump(), result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_the_deshifts_reading_is_passed_as_the_cross_check(self) -> None:
        """A contradicting reading must reach the derivation, not be dropped."""
        from pakunoda.core.deshift import KALLSYMS_KASLR_SHIFT_KEY

        result = self._result(**{KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419 + 0x200000})
        symbols = self._run(_dump(), result)
        assert symbols == {}
        assert any("contradicts" in w for w in result.warnings)

    def test_every_refusal_becomes_a_run_warning(self) -> None:
        result = self._result()
        self._run(_dump(mmlist_slide=SLIDE_419 + 0x1000), result)
        assert any("Donor data symbol refused" in w for w in result.warnings)

    def test_an_adoption_becomes_a_run_warning(self) -> None:
        result = self._result()
        self._run(_dump(), result)
        assert any("Donor data symbols adopted" in w for w in result.warnings)

    def test_no_architecture_derives_nothing(self) -> None:
        import pakunoda.profile_selector as ps

        result = self._result()
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        ps._derive_donor_data_symbols(_dump(), None, result, isf, _donor_symbols())
        assert isf["symbols"] == {}
        assert result.metadata == {}


#: A 64-bit donor's link addresses, in the shape every x86_64 and AArch64
#: kernel carries them: the banner and one witness object above it, far enough
#: apart that the displacement device has to do arithmetic on a full 64-bit
#: value rather than on something a 32-bit read would also get right.
BANNER_64 = 0xFFFF_FFFF_8240_0000
INIT_MM_64 = 0xFFFF_FFFF_8300_0000

#: Where the synthetic 64-bit dump places the banner. Page aligned, and
#: deliberately not the 32-bit fixture's value so a copied constant would fail.
BANNER_PHYS_64 = 0x0123_4000

#: The stored pointer the 8-byte branch must return, bit for bit. Above
#: ``0xFFFFFFFF`` on purpose: a 4-byte read of the same bytes yields
#: ``0x83000200``, so an arch that mis-sized its pointer cannot pass this.
STORED_POINTER_64 = 0xFFFF_FFFF_8300_0200


def _window_64(*, stored: bytes | None = None) -> Any:
    """A 64-bit `_ImageWindow` over a stub dump holding one pointer.

    *stored* defaults to `STORED_POINTER_64` packed little-endian; passing
    fewer than eight bytes is how a test reaches the short-read refusal, since
    `_StubDump.read` raises rather than truncating.
    """
    from pakunoda.arch.x86_64 import X86_64Arch
    from pakunoda.donor_data_symbols import _ImageWindow

    if stored is None:
        stored = struct.pack("<Q", STORED_POINTER_64)
    dump = _StubDump()
    dump.write(BANNER_PHYS_64 + (INIT_MM_64 - BANNER_64), stored)
    return _ImageWindow(
        dump=dump,  # type: ignore[arg-type]
        arch=X86_64Arch(),
        banner_phys=BANNER_PHYS_64,
        banner_link=BANNER_64,
        max_phys=1 << 32,
    )


class TestSixtyFourBitPointerReads:
    """`_ImageWindow.read_pointer` on an eight-byte arch.

    This is the branch every x86_64 and AArch64 dump takes, and the i386
    fixtures above never reach it: they run through the four-byte side. A
    pointer read that silently kept only the low 32 bits of a kernel VA would
    make every witness displacement wrong by the top half of the address and
    still look like an ordinary refusal, so the width is pinned directly.
    """

    def test_the_full_sixty_four_bit_value_is_returned(self) -> None:
        assert _window_64().read_pointer(INIT_MM_64, 0) == STORED_POINTER_64

    def test_the_value_is_read_little_endian(self) -> None:
        """The bytes, not their reversal: a big-endian read gives 0x0002 0083..."""
        stored = struct.pack("<Q", STORED_POINTER_64)
        assert _window_64(stored=stored).read_pointer(INIT_MM_64, 0) == int.from_bytes(
            stored, "little"
        )

    def test_the_bits_are_returned_unmasked(self) -> None:
        """A stored zero must stay zero, not become a sign-extended kernel VA."""
        assert _window_64(stored=struct.pack("<Q", 0)).read_pointer(INIT_MM_64, 0) == 0

    def test_an_offset_is_applied_before_the_read(self) -> None:
        stored = struct.pack("<Q", 0) + struct.pack("<Q", STORED_POINTER_64)
        window = _window_64(stored=stored)
        assert window.read_pointer(INIT_MM_64, 8) == STORED_POINTER_64

    def test_a_short_read_refuses_rather_than_raising(self) -> None:
        """Seven bytes where eight are needed is a refusal, not an exception."""
        window = _window_64(stored=struct.pack("<Q", STORED_POINTER_64)[:7])
        assert window.read_pointer(INIT_MM_64, 0) is None

    def test_an_unmapped_read_refuses_rather_than_raising(self) -> None:
        """Nothing at the address at all: the stub raises and the read declines."""
        assert _window_64().read_pointer(INIT_MM_64 + 0x1000, 0) is None

    def test_an_address_outside_the_dump_is_never_read(self) -> None:
        """Above ``max_phys`` the displacement device refuses before any read."""
        assert _window_64().read_pointer(BANNER_64 + (1 << 33), 0) is None


class TestDerivationIsAnImmutableReport:
    """`Derivation` is the module's only return type, so its shape is a contract.

    Two properties, and each one is a defect the auditor reproduced. It must be
    frozen, because every other value object in the module is and because
    ``refusals`` used to be handed to four helpers as a list they appended to --
    which made "may a refusal still arrive" a question about call order. And
    `Derivation.summary` must survive a ``slide`` of ``None``: the field is
    declared ``int | None``, ``summary`` formats it with ``:#x``, and mypy
    cannot see the fault because format specs inside an f-string are not
    type-checked.
    """

    def test_the_report_cannot_be_mutated_after_the_fact(self) -> None:
        from pakunoda.donor_data_symbols import Derivation

        derivation = Derivation()
        with pytest.raises(Exception):  # noqa: B017,PT011 - FrozenInstanceError
            derivation.slide = 0x1000  # type: ignore[misc]

    def test_refusals_are_a_tuple_not_an_appendable_list(self) -> None:
        from pakunoda.donor_data_symbols import Derivation

        assert Derivation().refusals == ()
        assert not hasattr(Derivation().refusals, "append")

    def test_summary_on_an_unmeasured_slide_returns_a_string(self) -> None:
        """The regression guard mypy cannot give: ``f"{None:#x}"`` raises."""
        from pakunoda.donor_data_symbols import Derivation, DerivedSymbol

        derivation = Derivation(
            adopted={"init_mm": DerivedSymbol("init_mm", INIT_MM_419, "witnessed")},
            slide=None,
        )
        summary = derivation.summary()
        assert isinstance(summary, str)
        assert "init_mm" in summary
        assert "unmeasured" in summary

    def test_summary_with_no_adoptions_ignores_the_slide_entirely(self) -> None:
        from pakunoda.donor_data_symbols import Derivation

        assert Derivation().summary() == "no donor data symbol could be verified"

    def test_a_measured_slide_is_still_spelled_in_hex(self) -> None:
        """The `None` guard must not have cost the ordinary case its format."""
        from pakunoda.donor_data_symbols import Derivation, DerivedSymbol

        derivation = Derivation(
            adopted={"init_mm": DerivedSymbol("init_mm", INIT_MM_419, "witnessed")},
            slide=0x400_0000,
        )
        assert "slide 0x4000000" in derivation.summary()


class TestTheDisplacementDeviceIsTheSharedOne:
    """`_ImageWindow` reaches its addresses through the helpers it claims to.

    The module docstring says every address is reached through the displacement
    device ``resolve_init_task_phys`` already uses. These pin that as code
    rather than prose: the same anchor pairing must produce the same physical
    address through both spellings, including the half-open ``max_phys`` bound.
    """

    def test_physical_agrees_with_the_shared_helper(self) -> None:
        from pakunoda.core.translate import image_displaced_phys
        from pakunoda.donor_data_symbols import _ImageWindow

        window = _ImageWindow(
            dump=_StubDump(),  # type: ignore[arg-type]
            arch=X86_32Arch(),
            banner_phys=BANNER_PHYS,
            banner_link=BANNER_419,
            max_phys=1 << 32,
        )
        for link_va in (BANNER_419, INIT_TASK_419, INIT_MM_419, INIT_FILES_419):
            assert window.physical(link_va) == image_displaced_phys(
                BANNER_PHYS, BANNER_419, link_va, max_phys=1 << 32
            )

    def test_resolve_init_task_phys_agrees_with_the_shared_helper(self) -> None:
        from pakunoda.core.translate import image_displaced_phys
        from pakunoda.profile_probe import resolve_init_task_phys

        symbols = {"linux_banner": BANNER_419, "init_task": INIT_TASK_419}
        assert resolve_init_task_phys(
            BANNER_PHYS, symbols, max_phys=1 << 32
        ) == image_displaced_phys(
            BANNER_PHYS, BANNER_419, INIT_TASK_419, max_phys=1 << 32
        )

    def test_the_max_phys_bound_is_half_open_in_both(self) -> None:
        """A derived address exactly at ``max_phys`` is out, in both spellings."""
        from pakunoda.core.translate import image_displaced_phys
        from pakunoda.donor_data_symbols import _ImageWindow

        at_bound = BANNER_PHYS + (INIT_TASK_419 - BANNER_419)
        window = _ImageWindow(
            dump=_StubDump(),  # type: ignore[arg-type]
            arch=X86_32Arch(),
            banner_phys=BANNER_PHYS,
            banner_link=BANNER_419,
            max_phys=at_bound,
        )
        assert window.physical(INIT_TASK_419) is None
        assert (
            image_displaced_phys(
                BANNER_PHYS, BANNER_419, INIT_TASK_419, max_phys=at_bound
            )
            is None
        )
        assert (
            image_displaced_phys(
                BANNER_PHYS, BANNER_419, INIT_TASK_419, max_phys=at_bound + 1
            )
            == at_bound
        )


# --- pkmap_count: carried on a flavour match, refused otherwise --------------


#: ``pkmap_count``'s link address in the 4.19 i386 donor's own ISF, and the
#: count its ``System.map`` span measures: 4096 bytes to the next symbol at
#: four bytes an element is ``LAST_PKMAP == 1024``, i.e. a non-PAE build.
PKMAP_419 = 0xC1B7_2000
PKMAP_COUNT_419 = 1024

#: The count Debian 12's ``6.1.0-50-686-pae`` ground-truth ISF states, which
#: is ``PTRS_PER_PTE`` with ``CONFIG_X86_PAE=y``. Carried here so the PAE and
#: non-PAE numbers sit side by side: they are a factor of two apart, and
#: picking the wrong one hands Volatility the wrong paging layer.
PKMAP_COUNT_PAE = 512


def _pkmap_donor(count: object = PKMAP_COUNT_419, address: object = PKMAP_419) -> dict:
    """A donor ``symbols`` block stating just ``pkmap_count``."""
    return {
        "pkmap_count": {
            "address": address,
            "type": {
                "kind": "array",
                "count": count,
                "subtype": {"kind": "base", "name": "int"},
            },
        }
    }


class TestCarryingTheDonorsPkmapCount:
    """The gate on adopting a *layout* fact rather than an address one."""

    @pytest.mark.parametrize("count", [PKMAP_COUNT_419, PKMAP_COUNT_PAE, 2048])
    def test_a_real_last_pkmap_is_carried_on_a_flavour_match(self, count: int) -> None:
        """All three plausible ``PTRS_PER_PTE`` values survive."""
        isf: dict[str, Any] = {"symbols": {}}
        refusals: list[str] = []

        evidence = carry_donor_pkmap_count(
            isf, _pkmap_donor(count), flavour_certain=True, refusals=refusals
        )

        assert refusals == []
        assert evidence is not None and str(count) in evidence
        assert isf["symbols"]["pkmap_count"] == {
            "address": PKMAP_419,
            "type": {
                "kind": "array",
                "count": count,
                "subtype": {"kind": "base", "name": "int"},
            },
        }

    def test_the_carried_descriptor_is_a_copy(self) -> None:
        """The donor dict is reused by other callers; sharing it would leak."""
        donor = _pkmap_donor()
        isf: dict[str, Any] = {"symbols": {}}

        carry_donor_pkmap_count(isf, donor, flavour_certain=True, refusals=[])
        isf["symbols"]["pkmap_count"]["type"]["count"] = 1

        assert donor["pkmap_count"]["type"]["count"] == PKMAP_COUNT_419

    def test_a_loose_match_refuses_and_names_pae_as_the_reason(self) -> None:
        """The whole point: a nearest-build donor can cross the PAE boundary.

        ``LAST_PKMAP`` is ``PTRS_PER_PTE``, a build option and not a version
        fact, so a donor selected by scored proximity may state 1024 for a
        kernel whose real answer is 512 -- which would make Volatility choose
        the two-level layer and translate every address wrongly.
        """
        isf: dict[str, Any] = {"symbols": {}}
        refusals: list[str] = []

        evidence = carry_donor_pkmap_count(
            isf, _pkmap_donor(), flavour_certain=False, refusals=refusals
        )

        assert evidence is None
        assert "pkmap_count" not in isf["symbols"]
        assert len(refusals) == 1
        assert "CONFIG_X86_PAE" in refusals[0]

    def test_the_count_zero_tombstone_is_refused(self) -> None:
        """"We could not derive it" must not be laundered into an answer.

        ``pkmap_count_descriptor`` emits ``count: 0`` when it can derive
        nothing. Carrying that reaches the same two-level fall-through as
        omitting the symbol, while *looking* like a measurement.
        """
        refusals: list[str] = []
        isf: dict[str, Any] = {"symbols": {}}

        assert (
            carry_donor_pkmap_count(
                isf, _pkmap_donor(0), flavour_certain=True, refusals=refusals
            )
            is None
        )
        assert "pkmap_count" not in isf["symbols"]
        assert "no LAST_PKMAP" in refusals[0]

    @pytest.mark.parametrize("count", [0, 1, 511, 4096, None, "512", True])
    def test_only_a_real_last_pkmap_passes_the_plausibility_gate(
        self, count: object
    ) -> None:
        """Including ``True``, which ``in (512, 1024, 2048)`` alone would not
        catch as a type error but which is not a count."""
        assert not is_plausible_pkmap_count(count)

    def test_a_void_typed_donor_symbol_is_refused_and_named(self) -> None:
        """dwarf2json types the symbol ``void`` on both i386 donors measured.

        Only an ``array`` answers Volatility's ``.type.count`` read at all, so
        a void descriptor is refused here rather than emitted as the crash.
        """
        refusals: list[str] = []
        donor = {"pkmap_count": {"address": PKMAP_419, "type": dict(_VOID)}}

        assert (
            carry_donor_pkmap_count(
                {"symbols": {}}, donor, flavour_certain=True, refusals=refusals
            )
            is None
        )
        assert "only an array" in refusals[0]

    def test_a_live_answer_is_never_displaced(self) -> None:
        """Gap-fill: a symbol read from the running kernel beats a donor's."""
        live = {"address": 0xDEAD_B000, "type": {"kind": "array", "count": 512}}
        isf: dict[str, Any] = {"symbols": {"pkmap_count": live}}
        refusals: list[str] = []

        assert (
            carry_donor_pkmap_count(
                isf, _pkmap_donor(), flavour_certain=True, refusals=refusals
            )
            is None
        )
        assert isf["symbols"]["pkmap_count"] is live
        assert refusals == []

    def test_a_donor_that_never_stated_it_is_silent(self) -> None:
        """The ordinary case on every 64-bit donor: highmem does not exist.

        Silent rather than refusing, because a refusal is a finding and "this
        kernel has no highmem" is not one.
        """
        refusals: list[str] = []
        assert (
            carry_donor_pkmap_count(
                {"symbols": {}}, {}, flavour_certain=True, refusals=refusals
            )
            is None
        )
        assert refusals == []

    @pytest.mark.parametrize("entry", ["not a dict", 42, None, []])
    def test_a_malformed_donor_entry_is_survived(self, entry: object) -> None:
        """This leg's purpose is surviving imperfect donors, so no raise."""
        refusals: list[str] = []
        assert (
            carry_donor_pkmap_count(
                {"symbols": {}},
                {"pkmap_count": entry},
                flavour_certain=True,
                refusals=refusals,
            )
            is None
        )

    @pytest.mark.parametrize("address", [None, "0xc1b72000", True])
    def test_an_unusable_address_is_refused_rather_than_invented(
        self, address: object
    ) -> None:
        """Volatility never reads this address, but a fabricated one is still
        a claim the profile has no basis for."""
        refusals: list[str] = []
        assert (
            carry_donor_pkmap_count(
                {"symbols": {}},
                _pkmap_donor(address=address),
                flavour_certain=True,
                refusals=refusals,
            )
            is None
        )
        assert "address" in refusals[0]

    def test_it_creates_the_symbols_block_when_there_is_none(self) -> None:
        isf: dict[str, Any] = {}
        carry_donor_pkmap_count(
            isf, _pkmap_donor(), flavour_certain=True, refusals=[]
        )
        assert isf["symbols"]["pkmap_count"]["type"]["count"] == PKMAP_COUNT_419


class TestWhichTiersEstablishABuildFlavour:
    """The policy half, kept where the tiers themselves are defined."""

    def test_the_two_exact_tiers_qualify(self) -> None:
        """Debian spells the flavour into the release token itself, so an
        exact release match settles ``CONFIG_X86_PAE`` without the banner:
        ``4.19.0-12-686`` and ``4.19.0-12-686-pae`` are separate tokens."""
        assert SELECTION_TIER_EXACT_BANNER in FLAVOUR_CERTAIN_TIERS
        assert SELECTION_TIER_EXACT_RELEASE in FLAVOUR_CERTAIN_TIERS

    def test_the_scored_tiers_and_the_unknown_tier_do_not(self) -> None:
        """Both score proximity over the kernel line and can cross flavours."""
        assert SELECTION_TIER_NEAREST_BUILD not in FLAVOUR_CERTAIN_TIERS
        assert SELECTION_TIER_CLOSEST_VERSION not in FLAVOUR_CERTAIN_TIERS
        assert SELECTION_TIER_UNKNOWN not in FLAVOUR_CERTAIN_TIERS


class TestTheDonorsStatedType:
    """`profile_selector._donor_stated_type`'s two shape checks."""

    def test_a_well_formed_entry_yields_its_descriptor(self) -> None:
        donor = {"init_task": {"address": 1, "type": {"kind": "struct"}}}
        assert _donor_stated_type(donor, "init_task") == {"kind": "struct"}

    @pytest.mark.parametrize(
        "donor",
        [
            {},
            {"init_task": None},
            {"init_task": "void"},
            {"init_task": {"address": 1}},
            {"init_task": {"address": 1, "type": "void"}},
            {"init_task": {"address": 1, "type": ["void"]}},
        ],
    )
    def test_every_malformed_shape_degrades_instead_of_raising(
        self, donor: dict
    ) -> None:
        """``donor_symbols.get(name, {}).get("type")`` raised
        ``AttributeError`` on a non-mapping entry, and passed a string or list
        onward as a descriptor -- on the leg built to survive bad donors."""
        assert _donor_stated_type(donor, "init_task") is None
