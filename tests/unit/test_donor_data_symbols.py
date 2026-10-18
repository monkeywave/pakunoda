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
from pakunoda.core.deshift import (
    FRAME_LINK,
    FRAME_RUNTIME,
    KALLSYMS_KASLR_SHIFT_KEY,
)
from pakunoda.donor_data_symbols import (
    _CARRY_NAME_LIMIT,
    DERIVABLE_DATA_SYMBOLS,
    FRAME_EXEMPT_SYMBOLS,
    CarriedSymbols,
    Derivation,
    SelfReference,
    _derivable_gaps,
    _elide,
    _frame_refusal,
    capped,
    carry_donor_pkmap_count,
    carry_donor_symbols,
    derive_donor_data_symbols,
)
from pakunoda.generators.isf_generator import (
    PKMAP_COUNT_SYMBOL,
    is_plausible_pkmap_count,
)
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
    live_frame: str | None = FRAME_LINK,
) -> tuple[Any, dict[str, Any]]:
    """Run the derivation over a donor ISF and return `(derivation, symbols)`.

    *live_frame* defaults to `FRAME_LINK` because that is what
    ``debian32-memdump3.raw`` -- the image every constant here is measured
    from -- actually produces: `X86_32Arch.resolve_kimage` reads its
    ``0x4000000`` and `core.deshift` subtracts it, so the live half of the
    table is already in the link frame the donor's addresses are in.
    `derive_donor_data_symbols` itself defaults to ``None`` and refuses,
    deliberately, so that a forgetful *caller* declines rather than adopts; a
    fixture inheriting that default would instead point every adoption test
    below at the refusal path.
    """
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
        live_frame=live_frame,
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

    @classmethod
    def _deshifted_result(cls, **metadata: Any) -> Any:
        """A run whose kallsyms de-shift measured this image's slide.

        The wrapper reads the live symbols' frame off exactly this key, and
        `derive_donor_data_symbols` refuses to write a donor's link addresses
        beside live runtime-frame ones. ``debian32-memdump3.raw`` publishes
        ``0x4000000`` here, so a test about the wrapper's *filing* job has to
        say so; a bare ``_result()`` describes a run where no de-shift happened
        at all, which is the refusal case and is covered on its own below.
        """
        return cls._result(**{KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419, **metadata})

    def _run(
        self,
        dump: _StubDump,
        result: Any,
        symbols: dict[str, Any] | None = None,
        donor: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        import pakunoda.profile_selector as ps

        isf: dict[str, Any] = {
            "user_types": _donor_types(),
            "symbols": {} if symbols is None else symbols,
        }
        # `settled_banner_phys` requires a matching banner scan result; the anchor
        # itself is what these tests are about, so it is supplied directly.
        monkey = ps.settled_banner_phys
        ps.settled_banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            ps._derive_donor_data_symbols(
                dump,
                X86_32Arch(),
                result,
                isf,
                _donor_symbols() if donor is None else donor,
            )
        finally:
            ps.settled_banner_phys = monkey  # type: ignore[assignment]
        return isf["symbols"]

    def test_the_adopted_symbols_reach_the_isf(self) -> None:
        symbols = self._run(_dump(), self._deshifted_result())
        assert sorted(symbols) == sorted(DERIVABLE_DATA_SYMBOLS)

    def test_the_outcome_is_recorded_in_metadata(self) -> None:
        from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY

        result = self._deshifted_result()
        self._run(_dump(), result)
        record = result.metadata[DONOR_DATA_SYMBOLS_KEY]
        assert record["slide"] == SLIDE_419
        assert record["adopted"]["init_files"]["address"] == INIT_FILES_419
        assert record["refusals"] == []

    def test_the_measured_slide_becomes_the_runs_slide(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = self._deshifted_result()
        self._run(_dump(), result)
        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_an_already_published_slide_is_not_overwritten(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = self._deshifted_result(**{KASLR_SHIFT_KEY: SLIDE_419})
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
        result = self._deshifted_result()
        self._run(_dump(), result)
        assert any("Donor data symbols adopted" in w for w in result.warnings)

    def test_no_architecture_derives_nothing(self) -> None:
        import pakunoda.profile_selector as ps

        result = self._result()
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        ps._derive_donor_data_symbols(_dump(), None, result, isf, _donor_symbols())
        assert isf["symbols"] == {}
        assert result.metadata == {}

    def test_the_derivation_is_returned_so_the_slide_is_not_remeasured(self) -> None:
        """`_carry_donor_symbols` gates on this displacement. Re-deriving it
        would run every self-referential witness read against the dump a
        second time for a number already in hand."""
        import pakunoda.profile_selector as ps

        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        monkey = ps.settled_banner_phys
        ps.settled_banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            derivation = ps._derive_donor_data_symbols(
                _dump(), X86_32Arch(), self._result(), isf, _donor_symbols()
            )
        finally:
            ps.settled_banner_phys = monkey  # type: ignore[assignment]

        assert isinstance(derivation, Derivation)
        assert derivation.slide == SLIDE_419

    def test_a_derivation_is_returned_even_when_nothing_is_published(self) -> None:
        """The metadata stays silent on a run with nothing to say; the value
        object is still handed back, because the caller gates on it."""
        import pakunoda.profile_selector as ps

        result = self._result()
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        derivation = ps._derive_donor_data_symbols(
            _dump(), None, result, isf, _donor_symbols()
        )

        assert isinstance(derivation, Derivation)
        assert derivation.slide is None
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


# --- the donor's remaining symbols: carried once the build is proven --------


#: A stand-in for the 39,331 donor-only names the 4.19 i386 pairing drops
#: today: enough of them that a report naming each one is the wrong report.
_MANY = 5000


def _remaining_donor(**overrides: Any) -> dict[str, Any]:
    """A donor ``symbols`` block of ordinary, un-witnessed names."""
    donor: dict[str, Any] = {
        "jiffies_64": {"address": 0xC1B0_0000, "type": dict(_VOID)},
        "__kstrtab_kmalloc": {"address": 0xC1C0_1234, "type": dict(_VOID)},
        "modules": {
            "address": 0xC18B_0000,
            "type": {"kind": "struct", "name": "list_head"},
        },
    }
    donor.update(overrides)
    return donor


class TestCarryingTheDonorsRemainingSymbols:
    """R128: the donor's whole table, under a build-identity proof.

    Everything in `DERIVABLE_DATA_SYMBOLS` is proven one symbol at a time,
    against a value the dump itself holds. There is no such witness for the
    other tens of thousands of names, so the proof here is per-*build*: the
    donor's banner compares equal to the dump's -- decoded and trimmed, which
    is what `profile_selector.normalise_banner` compares -- and the
    displacement between the two frames has been measured. Given both, a
    donor's link address is derived rather than stale -- the module
    docstring's own argument, applied to the rest of the table.
    """

    def test_a_donor_only_name_is_carried_at_the_donors_link_address(self) -> None:
        """Volatility adds the slide itself; a shifted address is added twice."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert report.carried == 3
        assert report.refusal is None
        assert isf["symbols"]["jiffies_64"]["address"] == 0xC1B0_0000
        assert isf["symbols"]["modules"]["address"] == 0xC18B_0000

    def test_a_live_answer_is_never_overwritten(self) -> None:
        """Gap-fill: a symbol read from the running kernel beats a donor's."""
        live = {"address": 0xC5B0_0000, "type": dict(_VOID)}
        isf: dict[str, Any] = {"symbols": {"jiffies_64": live}}

        report = carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"] is live
        assert report.carried == 2
        assert report.already_live == 1

    def test_an_unproven_build_identity_carries_nothing_and_names_that_half(
        self,
    ) -> None:
        """A respin keeps the release token and relinks every address, so only
        a banner comparison settles this."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=False, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"] == {}
        assert report.carried == 0
        assert report.refusal is not None
        assert "compare equal" in report.refusal
        assert "displacement" not in report.refusal

    def test_an_unmeasured_displacement_carries_nothing_and_names_that_half(
        self,
    ) -> None:
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=True, frame_corrected=True, slide=None
        )

        assert isf["symbols"] == {}
        assert report.refusal is not None
        assert "displacement" in report.refusal
        assert "compare equal" not in report.refusal

    def test_both_halves_are_named_when_both_failed(self) -> None:
        """Two findings with two different fixes; reporting one wastes a run."""
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=False,
            frame_corrected=True,
            slide=None,
        )

        assert report.refusal is not None
        assert "compare equal" in report.refusal
        assert "displacement" in report.refusal
        assert report.summary() == report.refusal

    def test_a_zero_slide_opens_the_gate(self) -> None:
        """``0`` is a measurement -- a kernel at its link address -- and not
        the absence of one; ``victoria-v8`` runs at exactly that."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=True, frame_corrected=True, slide=0
        )

        assert report.refusal is None
        assert report.carried == 3

    def test_a_boolean_address_is_refused_and_counted(self) -> None:
        """``bool`` subclasses ``int``, so ``"address": true`` would link at 1."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": True, "type": dict(_VOID)}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert isf["symbols"] == {}
        assert report.carried == 0
        assert report.rejected == {"no usable address": 1}

    @pytest.mark.parametrize("entry", ["not a dict", 42, None, []])
    def test_an_entry_that_is_not_a_mapping_is_skipped_and_counted(
        self, entry: object
    ) -> None:
        """This leg exists to survive imperfect donors, so no raise."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, {"jiffies_64": entry}, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"] == {}
        assert report.rejected == {"not a mapping": 1}

    def test_the_donors_own_constant_data_is_not_propagated(self) -> None:
        """Those bytes are the *donor kernel's*, and Volatility matches on them."""
        isf: dict[str, Any] = {"symbols": {}}
        donor = {
            "some_string": {
                "address": 0xC167_F160,
                "type": dict(_VOID),
                "constant_data": "TGludXggdmVyc2lvbg==",
            }
        }

        carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert "constant_data" not in isf["symbols"]["some_string"]

    def test_only_schema_admitted_keys_are_emitted(self) -> None:
        """``element_symbol`` sets ``additionalProperties: false``, so one
        unmodelled key fails the *whole* document at `isf_validator`."""
        isf: dict[str, Any] = {"symbols": {}}
        donor = {
            "jiffies_64": {
                "address": 0xC1B0_0000,
                "type": dict(_VOID),
                "linkage_name": "jiffies_64",
                "dwarf_offset": 4321,
                "section": ".data",
            }
        }

        carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert set(isf["symbols"]["jiffies_64"]) == {
            "address",
            "type",
            "linkage_name",
        }

    def test_a_void_typed_donor_entry_is_carried(self) -> None:
        """A known address with an unknown type is what dwarf2json emits for
        most names, and is strictly more than nothing."""
        isf: dict[str, Any] = {"symbols": {}}

        carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000, "type": dict(_VOID)}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert isf["symbols"]["jiffies_64"]["type"] == _VOID

    def test_an_entry_with_no_type_at_all_is_carried(self) -> None:
        """The schema requires only ``address``."""
        isf: dict[str, Any] = {"symbols": {}}

        carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert isf["symbols"]["jiffies_64"] == {"address": 0xC1B0_0000}

    def test_the_descriptor_is_aliased_rather_than_deep_copied(self) -> None:
        """`load_profile_isf` is uncached and parses a fresh dict per run, so
        there is no shared donor object to corrupt -- and deep-copying tens of
        thousands of descriptors would cost more than the rest of the step."""
        donor = _remaining_donor()
        isf: dict[str, Any] = {"symbols": {}}

        carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["modules"]["type"] is donor["modules"]["type"]

    def test_pkmap_count_is_left_to_its_own_carrier(self) -> None:
        """dwarf2json types it ``void`` on both i386 donors, and Volatility's
        32-bit stacker reads ``.type.count`` off it before any plugin runs.
        `carry_donor_pkmap_count` refuses exactly that entry; carrying it back
        here would put the crash the refusal avoided straight back in."""
        isf: dict[str, Any] = {"symbols": {}}
        donor = {PKMAP_COUNT_SYMBOL: {"address": PKMAP_419, "type": dict(_VOID)}}
        refusals: list[str] = []

        assert (
            carry_donor_pkmap_count(
                isf, donor, flavour_certain=True, refusals=refusals
            )
            is None
        )
        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert PKMAP_COUNT_SYMBOL not in isf["symbols"]
        assert report.carried == 0
        assert report.rejected == {}

    def test_a_disagreeing_address_is_counted_and_never_applied(self) -> None:
        """The donor's ``System.map`` has 964 duplicated names and the emitted
        profile already resolves one -- ``event_function`` -- the wrong way.
        Gap-fill cannot change that either way, so it is counted and left:
        tracked as roadmap R135, not decided here."""
        live = {"address": 0xC117_C750, "type": dict(_VOID)}
        isf: dict[str, Any] = {"symbols": {"event_function": live}}
        donor = {"event_function": {"address": 0xC18A_F1A0, "type": dict(_VOID)}}

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["event_function"] is live
        assert report.conflicts == 1
        assert report.carried == 0
        assert report.conflict_examples == ("event_function",)
        assert report.conflict_summary() is not None

    def test_an_agreeing_address_is_no_conflict(self) -> None:
        live = {"address": 0xC1B0_0000, "type": dict(_VOID)}
        isf: dict[str, Any] = {"symbols": {"jiffies_64": live}}

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert report.conflicts == 0
        assert report.conflict_summary() is None

    @pytest.mark.parametrize(
        "live",
        ["not a dict", {"type": dict(_VOID)}, {"address": True}],
    )
    def test_an_unusable_pair_is_not_called_a_conflict(self, live: object) -> None:
        """Two addresses have to be readable before they can disagree."""
        isf: dict[str, Any] = {"symbols": {"jiffies_64": live}}

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert report.conflicts == 0

    def test_a_donor_with_no_symbols_carries_nothing_and_does_not_raise(self) -> None:
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, {}, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"] == {}
        assert report.carried == 0
        assert report.refusal is None
        assert report.summary() == "no donor-only symbol remained to carry"

    def test_it_creates_the_symbols_block_when_there_is_none(self) -> None:
        isf: dict[str, Any] = {}

        carry_donor_symbols(
            isf, _remaining_donor(), identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"]["address"] == 0xC1B0_0000

    def test_the_summary_reports_counts_rather_than_every_name(self) -> None:
        """39,331 names is not a report. The count is, and the sample is
        capped at the same limit `isf_validator` caps its dangle list at."""
        donor = {f"sym_{index}": {"address": index + 1} for index in range(_MANY)}
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert report.carried == _MANY
        assert len(report.examples) == 10
        assert str(_MANY) in report.summary()
        assert "sym_4999" not in report.summary()
        assert len(report.summary()) < 400

    def test_a_summary_with_no_measured_displacement_returns_a_string(self) -> None:
        """`Derivation.summary`'s trap: ``f"{None:#x}"`` raises at the point of
        *reporting* a result, and mypy cannot see it inside a format spec."""
        assert "unmeasured" in CarriedSymbols(carried=3, slide=None).summary()

    def test_the_report_cannot_be_mutated_after_the_fact(self) -> None:
        report = CarriedSymbols(carried=1)
        with pytest.raises(AttributeError):
            report.carried = 2  # type: ignore[misc]


class TestElidingALongNameList:
    """One cap, spelled once, for the warning, the log and the record."""

    def test_a_short_list_is_spelled_in_full(self) -> None:
        assert _elide(("a", "b")) == "a, b"

    def test_a_long_list_is_cut_and_marked(self) -> None:
        elided = _elide(tuple(f"s{index}" for index in range(50)))
        assert elided.endswith(", ...")
        assert elided.count(",") == 10

    def test_an_empty_list_says_so_rather_than_printing_nothing(self) -> None:
        assert _elide(()) == "none"


class TestCarryingTheDonorsSymbolsIsWiredIn:
    """`profile_selector._carry_donor_symbols`, the seam that files the outcome."""

    @staticmethod
    def _result(kallsyms_slide: int | None = SLIDE_419) -> Any:
        class _R:
            def __init__(self) -> None:
                self.warnings: list[str] = []
                # The de-shift's own measurement, which is the third part of
                # the carry's gate: it is the evidence that the live kallsyms
                # symbols were moved into the link frame rather than left in
                # the runtime one. Present by default because every test in
                # this class is about one of the other two parts;
                # `TestTheLiveFrameMustBeCorrectedFirst` is where it is absent.
                self.metadata: dict[str, Any] = (
                    {} if kallsyms_slide is None
                    else {KALLSYMS_KASLR_SHIFT_KEY: kallsyms_slide}
                )

        return _R()

    def _carry(self, result: Any, tier: str, slide: int | None) -> dict[str, Any]:
        import pakunoda.profile_selector as ps

        isf: dict[str, Any] = {"symbols": {}}
        ps._carry_donor_symbols(
            result, isf, _remaining_donor(), tier, Derivation(slide=slide)
        )
        return isf["symbols"]

    def test_only_the_exact_banner_tier_opens_the_gate(self) -> None:
        """`FLAVOUR_CERTAIN_TIERS` also admits ``exact_release``, which never
        looks at the banner. That settles PAE, a layout fact spelled into the
        release token; it does not settle addresses, which a security respin
        relinks under an unchanged token."""
        assert self._carry(self._result(), SELECTION_TIER_EXACT_BANNER, SLIDE_419)
        assert not self._carry(
            self._result(), SELECTION_TIER_EXACT_RELEASE, SLIDE_419
        )
        assert not self._carry(
            self._result(), SELECTION_TIER_NEAREST_BUILD, SLIDE_419
        )
        assert not self._carry(self._result(), SELECTION_TIER_UNKNOWN, SLIDE_419)

    def test_the_outcome_is_recorded_when_symbols_are_carried(self) -> None:
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = self._result()
        self._carry(result, SELECTION_TIER_EXACT_BANNER, SLIDE_419)
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["carried"] == 3
        assert record["refusal"] is None
        assert record["slide"] == SLIDE_419
        assert record["selection_tier"] == SELECTION_TIER_EXACT_BANNER

    def test_the_outcome_is_recorded_when_the_gate_declines(self) -> None:
        """After the run, "matched too loosely to trust" is indistinguishable
        from "the donor stated none" unless it was written down."""
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = self._result()
        self._carry(result, SELECTION_TIER_NEAREST_BUILD, SLIDE_419)
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["carried"] == 0
        assert record["refusal"] is not None
        assert record["selection_tier"] == SELECTION_TIER_NEAREST_BUILD

    def test_a_refusal_reaches_the_runs_warnings(self) -> None:
        result = self._result()
        self._carry(result, SELECTION_TIER_NEAREST_BUILD, SLIDE_419)

        assert any("Donor symbols refused" in w for w in result.warnings)

    def test_an_adoption_reaches_the_runs_warnings(self) -> None:
        result = self._result()
        self._carry(result, SELECTION_TIER_EXACT_BANNER, SLIDE_419)

        assert any("Donor symbols carried" in w for w in result.warnings)

    def test_a_bulk_carry_adds_at_most_three_warnings(self) -> None:
        """Not one per name: the population is the donor's whole table."""
        import pakunoda.profile_selector as ps

        result = self._result()
        donor = {f"sym_{index}": {"address": index + 1} for index in range(_MANY)}
        donor["clash"] = {"address": 0xDEAD}
        isf: dict[str, Any] = {"symbols": {"clash": {"address": 0xBEEF}}}

        ps._carry_donor_symbols(
            result, isf, donor, SELECTION_TIER_EXACT_BANNER, Derivation(slide=SLIDE_419)
        )

        assert len(result.warnings) <= 3
        assert any("disagree" in w for w in result.warnings)

    def test_the_address_conflicts_are_filed_separately_from_the_carried(
        self,
    ) -> None:
        """Folding them into the carried count would read as a fix; nothing
        was changed on their account. R135, not R128."""
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = self._result()
        isf: dict[str, Any] = {"symbols": {"event_function": {"address": 0xC117_C750}}}
        donor = {"event_function": {"address": 0xC18A_F1A0}}

        ps._carry_donor_symbols(
            result, isf, donor, SELECTION_TIER_EXACT_BANNER, Derivation(slide=SLIDE_419)
        )
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["address_conflicts"] == 1
        assert record["carried"] == 0
        assert record["address_conflict_examples"] == ["event_function"]
        assert isf["symbols"]["event_function"]["address"] == 0xC117_C750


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


class TestCappingASampleList:
    """`capped`, the one spelling of the cap both ends of the report share."""

    def test_a_short_list_survives_whole(self) -> None:
        assert capped(("a", "b")) == ["a", "b"]

    def test_a_long_list_is_cut_to_the_limit(self) -> None:
        assert len(capped(f"s{index}" for index in range(50))) == 10

    def test_it_returns_a_list_a_json_record_can_hold(self) -> None:
        """The metadata record is serialised; a tuple is not JSON."""
        assert isinstance(capped(("a",)), list)


class TestWithholdingATypeTheProfileCannotResolve:
    """A1: a carried address is worth more than a dangling struct reference.

    A donor may type a symbol against a struct the emitted profile does not
    define. `generators.isf_validator._is_authored` calls such a symbol *ours*
    whenever its descriptor is byte-identical to the curated spelling,
    regardless of profile mode, so the carried entry is reported as an ERROR
    with ``is_valid=False`` rather than as an inherited warning -- the
    misattribution that once produced 14 errors on the CentOS leg. Volatility
    itself loads the reference fine and raises inside the plugin that reads it.
    `profile_selector._curated_type_for_donor` already decided this question
    the same way: void is the honest answer, a dangling reference is not.
    """

    @staticmethod
    def _profile() -> dict[str, Any]:
        """A profile that defines ``list_head`` and no ``pid_namespace``."""
        return {
            "base_types": {"void": {"kind": "base", "size": 0}},
            "user_types": {"list_head": {"kind": "struct", "size": 8, "fields": {}}},
            "enums": {},
            "symbols": {},
        }

    def test_an_unresolvable_type_is_dropped_and_the_address_kept(self) -> None:
        isf = self._profile()
        donor = {
            "init_pid_ns": {
                "address": 0xC18C_0000,
                "type": {"kind": "struct", "name": "pid_namespace"},
            }
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["init_pid_ns"] == {"address": 0xC18C_0000}
        assert report.carried == 1
        assert report.types_withheld == 1
        assert report.withheld_examples == ("init_pid_ns",)

    def test_a_resolvable_type_travels_with_its_address(self) -> None:
        isf = self._profile()
        donor = {
            "modules": {
                "address": 0xC18B_0000,
                "type": {"kind": "struct", "name": "list_head"},
            }
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["modules"]["type"] == {
            "kind": "struct",
            "name": "list_head",
        }
        assert report.types_withheld == 0

    def test_a_nested_unresolvable_target_is_found_through_the_wrapper(self) -> None:
        """The grammar walks ``pointer``/``array``/``bitfield`` to one target,
        so a pointer to an undefined struct dangles exactly as the bare struct
        does."""
        isf = self._profile()
        donor = {
            "wrapped": {
                "address": 0xC18C_1000,
                "type": {
                    "kind": "pointer",
                    "subtype": {"kind": "struct", "name": "pid_namespace"},
                },
            }
        }

        carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["wrapped"] == {"address": 0xC18C_1000}

    def test_void_always_resolves_so_a_void_entry_keeps_its_type(self) -> None:
        """`known_symbols` hands out void as its universal fallback, so a
        profile that stopped declaring it would strip every untyped symbol."""
        isf = self._profile()

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000, "type": dict(_VOID)}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert isf["symbols"]["jiffies_64"]["type"] == _VOID
        assert report.types_withheld == 0

    def test_the_withheld_count_reaches_the_summary(self) -> None:
        isf = self._profile()
        donor = {
            f"sym_{index}": {
                "address": 0xC180_0000 + index,
                "type": {"kind": "struct", "name": "pid_namespace"},
            }
            for index in range(3)
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert "3 carried untyped" in report.summary()

    def test_the_withheld_sample_is_capped(self) -> None:
        isf = self._profile()
        donor = {
            f"sym_{index}": {
                "address": 0xC180_0000 + index,
                "type": {"kind": "struct", "name": "pid_namespace"},
            }
            for index in range(50)
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert report.types_withheld == 50
        assert len(report.withheld_examples) == 10

    def test_a_caller_that_supplied_no_profile_withholds_nothing(self) -> None:
        """``None`` sections mean *unjudgeable*, not *empty*. A symbol block
        with no ``base_types``, no ``user_types`` and no ``enums`` around it
        would otherwise strip the type off every non-void name in the donor's
        table at once, which is a mass type-strip and not this fix."""
        isf: dict[str, Any] = {"symbols": {}}
        donor = {
            "modules": {
                "address": 0xC18B_0000,
                "type": {"kind": "struct", "name": "list_head"},
            }
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["modules"]["type"] == {
            "kind": "struct",
            "name": "list_head",
        }
        assert report.types_withheld == 0


class TestTheRefusalPathKeepsWhatItMeasured:
    """A2: a closed identity half must not erase a measured displacement."""

    def test_a_refusal_records_the_slide_that_was_measured(self) -> None:
        """``slide`` defaulting to ``None`` here erases the exact distinction
        `_carry_refusal` exists to preserve: a run that measured the
        displacement and failed only on identity reads afterwards as one that
        measured nothing."""
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=False,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert report.refusal is not None
        assert report.slide == SLIDE_419

    def test_a_zero_slide_survives_a_refusal_as_a_measurement(self) -> None:
        """``victoria-v8`` runs at exactly ``0``; that is a reading, not a gap."""
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=False,
            frame_corrected=True,
            slide=0,
        )

        assert report.slide == 0

    def test_an_unmeasured_displacement_still_records_none(self) -> None:
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=True,
            frame_corrected=True,
            slide=None,
        )

        assert report.slide is None

    def test_the_measured_slide_reaches_the_record_through_a_refusal(self) -> None:
        """A8's other half: the wrapper must write it, not drop it."""
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        ps._carry_donor_symbols(
            result,
            {"symbols": {}},
            _remaining_donor(),
            SELECTION_TIER_NEAREST_BUILD,
            Derivation(slide=SLIDE_419),
        )

        assert result.metadata[DONOR_CARRIED_SYMBOLS_KEY]["slide"] == SLIDE_419


class TestADonorThatStatedNothingIsNotARefusal:
    """A3: the best-effort leg calls this on every run, donor table or not."""

    def test_an_empty_donor_table_refuses_nothing(self) -> None:
        """``0 donor-stated symbol(s) not carried`` is noise, not a finding.
        `_derive_donor_data_symbols`' convention: silent when it adopts
        nothing *and* has nothing to refuse."""
        report = carry_donor_symbols(
            {"symbols": {}}, {}, identity_certain=False, frame_corrected=True, slide=None
        )

        assert report.refusal is None
        assert report.carried == 0

    def test_a_stated_table_behind_a_closed_gate_still_refuses(self) -> None:
        """The suppression is about an empty table, not about the gate."""
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=False,
            frame_corrected=True,
            slide=None,
        )

        assert report.refusal is not None

    def test_the_best_effort_leg_emits_no_warning_on_an_empty_donor(self) -> None:
        """`_install_dump_symbols`' second call site hardcodes
        ``closest_version``, so ``identity_certain`` is always false there."""
        import pakunoda.profile_selector as ps

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        ps._carry_donor_symbols(
            result, {"symbols": {}}, {}, SELECTION_TIER_CLOSEST_VERSION, Derivation()
        )

        assert result.warnings == []

    def test_the_outcome_is_still_recorded_so_the_two_gates_stay_legible(
        self,
    ) -> None:
        """``refusal: None`` alone would read as "the gate opened"; the tier
        and the slide in the same record say which half was closed."""
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        ps._carry_donor_symbols(
            result, {"symbols": {}}, {}, SELECTION_TIER_CLOSEST_VERSION, Derivation()
        )
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["carried"] == 0
        assert record["refusal"] is None
        assert record["selection_tier"] == SELECTION_TIER_CLOSEST_VERSION
        assert record["slide"] is None


class TestTheSampleCapsHoldAtTheRecord:
    """A4/C4: the cap has to survive the trip into ``PipelineResult.metadata``."""

    def test_the_conflict_sample_is_capped_at_construction(self) -> None:
        live = {
            f"dup_{index}": {"address": 0xC100_0000 + index} for index in range(25)
        }
        donor = {
            f"dup_{index}": {"address": 0xC200_0000 + index} for index in range(25)
        }

        report = carry_donor_symbols(
            {"symbols": live}, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert report.conflicts == 25
        assert len(report.conflict_examples) == 10

    def test_the_record_re_caps_rather_than_trusting_the_value_object(
        self,
    ) -> None:
        """A `CarriedSymbols` is a public value object any caller can build,
        and the cap at construction is one lost slice away from putting all
        39,331 names in the JSON."""
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        many = tuple(f"name_{index}" for index in range(25))
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        monkey = ps.carry_donor_symbols
        ps.carry_donor_symbols = lambda *_a, **_k: CarriedSymbols(  # type: ignore[assignment]
            carried=25,
            examples=many,
            conflicts=25,
            conflict_examples=many,
            types_withheld=25,
            withheld_examples=many,
            slide=SLIDE_419,
        )
        try:
            ps._carry_donor_symbols(
                result,
                {"symbols": {}},
                _remaining_donor(),
                SELECTION_TIER_EXACT_BANNER,
                Derivation(slide=SLIDE_419),
            )
        finally:
            ps.carry_donor_symbols = monkey  # type: ignore[assignment]
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert len(record["address_conflict_examples"]) == 10
        assert len(record["examples"]) == 10
        assert len(record["types_withheld_examples"]) == 10

    def test_the_withheld_sample_reaches_the_record(self) -> None:
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        isf: dict[str, Any] = {
            "base_types": {"void": {"kind": "base", "size": 0}},
            "user_types": {"list_head": {"kind": "struct", "size": 8, "fields": {}}},
            "enums": {},
            "symbols": {},
        }
        donor = {
            "init_pid_ns": {
                "address": 0xC18C_0000,
                "type": {"kind": "struct", "name": "pid_namespace"},
            }
        }

        ps._carry_donor_symbols(
            result, isf, donor, SELECTION_TIER_EXACT_BANNER, Derivation(slide=SLIDE_419)
        )
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["types_withheld"] == 1
        assert record["types_withheld_examples"] == ["init_pid_ns"]


class TestASummaryThatCarriedAndRejectedNamesBoth:
    """C3: the rejected clause was unreachable -- every case had ``carried==0``."""

    def test_both_clauses_appear_on_one_line(self) -> None:
        isf: dict[str, Any] = {"symbols": {}}
        donor: dict[str, Any] = {
            "jiffies_64": {"address": 0xC1B0_0000},
            "not_a_mapping": "not a dict",
            "boolean_address": {"address": True},
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )
        line = report.summary()

        assert report.carried == 1
        assert "1 donor symbol(s) carried" in line
        assert "rejected " in line
        assert "1 not a mapping" in line
        assert "1 no usable address" in line


class TestADonorSideEntryThatCannotDisagree:
    """C5: `_states_another_address`' donor half, which nothing exercised.

    `test_an_unusable_pair_is_not_called_a_conflict` parametrizes the *live*
    side only, so dropping the donor-side ``isinstance`` check survived: a
    non-mapping donor entry for a name the live table answers reaches
    ``donor.get`` and raises ``AttributeError`` on the leg built to survive
    imperfect donors.
    """

    @pytest.mark.parametrize(
        "donor_entry",
        ["not a dict", 42, None, [], {"type": {"kind": "base", "name": "void"}}],
    )
    def test_a_malformed_donor_entry_is_not_a_conflict(
        self, donor_entry: object
    ) -> None:
        live = {"address": 0xC1B0_0000, "type": dict(_VOID)}
        isf: dict[str, Any] = {"symbols": {"jiffies_64": live}}

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": donor_entry},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert report.conflicts == 0
        assert report.already_live == 1
        assert isf["symbols"]["jiffies_64"] is live

    def test_a_boolean_donor_address_is_not_a_conflict(self) -> None:
        """``bool`` subclasses ``int``, so ``True`` would compare as ``1``."""
        isf: dict[str, Any] = {"symbols": {"jiffies_64": {"address": 1}}}

        report = carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": True}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert report.conflicts == 0


class TestTheCarryIsWiredIntoTheInstallStep:
    """C1: R128 could be inert in the real pipeline and the suite stay green.

    Every other wiring test calls `profile_selector._carry_donor_symbols`
    directly with a displacement the test hands in. That leaves the one edge
    the pipeline actually depends on untested -- the slide
    `_derive_donor_data_symbols` measured reaching the carry -- and a mutant
    replacing ``derivation.slide`` with ``None`` at the call site inside
    `_install_dump_symbols` passed the whole suite. These tests drive
    `_install_dump_symbols` itself, over all five of its ordered steps.
    """

    @staticmethod
    def _result(
        banner: bytes = BANNER, kallsyms_slide: int | None = SLIDE_419
    ) -> Any:
        class _R:
            """The `PipelineResult` surface `_install_dump_symbols` touches."""

            def __init__(self) -> None:
                self.warnings: list[str] = []
                # See `TestCarryingTheDonorsSymbolsIsWiredIn._result`: the
                # de-shift's measurement is the carry's third gate part, and
                # on this leg the pipeline publishes it before the fallback
                # runs.
                self.metadata: dict[str, Any] = (
                    {} if kallsyms_slide is None
                    else {KALLSYMS_KASLR_SHIFT_KEY: kallsyms_slide}
                )
                self.banner_bytes: bytes | None = banner
                self.scan_results: list[Any] = []

        return _R()

    @staticmethod
    def _donor_isf() -> dict[str, Any]:
        """A whole donor profile: five witnessed names plus three ordinary ones."""
        symbols: dict[str, Any] = dict(_donor_symbols())
        symbols.update(_remaining_donor())
        return {
            "base_types": {
                "void": {"kind": "base", "size": 0},
                "char": {"kind": "base", "size": 1},
            },
            "user_types": _donor_types(),
            "enums": {},
            "symbols": symbols,
        }

    def _install(
        self,
        result: Any,
        *,
        tier: str = SELECTION_TIER_EXACT_BANNER,
        syms: dict[str, int] | None = None,
        isf: dict[str, Any] | None = None,
        dump: _StubDump | None = None,
    ) -> dict[str, Any]:
        import pakunoda.profile_selector as ps

        profile_isf = self._donor_isf() if isf is None else isf
        # `settled_banner_phys` wants a matching banner scan result; the anchor is not
        # what these tests are about, so it is supplied directly, as
        # `TestProfileSelectorWiring` does.
        monkey = ps.settled_banner_phys
        ps.settled_banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            ps._install_dump_symbols(
                _dump() if dump is None else dump,  # type: ignore[arg-type]
                X86_32Arch(),
                result,
                profile_isf,
                {"printk": 0xC104_0000} if syms is None else syms,
                {},
                tier,
            )
        finally:
            ps.settled_banner_phys = monkey  # type: ignore[assignment]
        return profile_isf["symbols"]

    def test_the_measured_displacement_reaches_the_carry(self) -> None:
        """The mutation that survived: ``derivation.slide`` -> ``None``. With
        it the gate's second half closes, nothing donor-only is carried and
        the record states no slide."""
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = self._result()
        symbols = self._install(result)
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert record["slide"] == SLIDE_419
        assert record["refusal"] is None
        assert record["carried"] == 3
        assert symbols["jiffies_64"]["address"] == 0xC1B0_0000

    def test_the_live_table_still_wins_every_name_it_answers(self) -> None:
        """Step 2 before steps 3 and 4: a running kernel's address beats a
        donor's, and the carry is gap-fill on top of it."""
        result = self._result()
        symbols = self._install(result, syms={"jiffies_64": 0xC5B0_0000})

        assert symbols["jiffies_64"]["address"] == 0xC5B0_0000

    def test_the_five_witnessed_names_are_adopted_before_the_bulk_carry(
        self,
    ) -> None:
        """Step 3 before step 4, so an individually witnessed symbol is
        adopted by the step that proved it rather than by the bulk gap-fill."""
        from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY

        result = self._result()
        symbols = self._install(result)
        adopted = result.metadata[DONOR_DATA_SYMBOLS_KEY]["adopted"]

        assert set(adopted) == set(DERIVABLE_DATA_SYMBOLS)
        assert symbols["init_task"]["address"] == INIT_TASK_419

    def test_a_closed_identity_gate_leaves_the_donor_only_names_out(self) -> None:
        """The same run at a tier that never compared the banner."""
        result = self._result()
        symbols = self._install(result, tier=SELECTION_TIER_NEAREST_BUILD)

        assert "jiffies_64" not in symbols
        assert sorted(symbols) == sorted([*DERIVABLE_DATA_SYMBOLS, "printk"])

    def test_a_refused_linux_banner_is_not_re_added_by_the_bulk_carry(self) -> None:
        """C6, inverted by the R128 review: the bulk carry used to be what
        created a ``linux_banner`` entry the *witness had just refused*, and
        step 5 then stamped this dump's banner bytes onto the donor's address.
        Volatility matches profiles on exactly that field, so the profile would
        have claimed the dump's banner lives where it demonstrably does not.

        The banner below is not the one the dump holds, so `_confirm_banner`
        refuses. Step 4 must now withhold the name rather than gap-fill it."""
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        other = b"Linux version 4.19.0-13-686 (a relinked respin)\x00"
        result = self._result(banner=other)
        symbols = self._install(result)
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert "linux_banner" not in symbols
        assert record["witness_refused"] == ["linux_banner"]
        assert any("could not be verified" in w for w in result.warnings)

    def test_a_derived_linux_banner_is_stamped_too(self) -> None:
        """The ordinary path, where step 3 creates the entry and step 5 fills
        it. Both routes into the profile must end at the dump's own bytes."""
        import base64

        result = self._result()
        symbols = self._install(result)

        assert base64.b64decode(symbols["linux_banner"]["constant_data"]) == BANNER


class TestTheSilentDerivationStillReportsItsSlide:
    """C2: the `CONFIG_KALLSYMS_ALL=y` path, and the only uncovered new line.

    `_derive_donor_data_symbols` publishes no metadata when it adopts nothing
    and refuses nothing -- the ordinary outcome when the live table already
    answered all five. It still has to hand back the `Derivation` it built,
    because `_carry_donor_symbols` gates on the displacement measured there.
    Returning a fresh `Derivation()` on that path survived the whole suite and
    would silently close the carry's gate on every such kernel.
    """

    def test_a_derivation_that_publishes_nothing_still_carries_its_slide(
        self,
    ) -> None:
        import pakunoda.profile_selector as ps

        result = TestProfileSelectorWiring._result()
        live = {
            name: {"address": 0xC500_0000 + index * 0x1000, "type": dict(_VOID)}
            for index, name in enumerate(DERIVABLE_DATA_SYMBOLS)
        }
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": live}
        monkey = ps.settled_banner_phys
        ps.settled_banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            derivation = ps._derive_donor_data_symbols(
                _dump(),  # type: ignore[arg-type]
                X86_32Arch(),
                result,
                isf,
                _donor_symbols(),
            )
        finally:
            ps.settled_banner_phys = monkey  # type: ignore[assignment]

        assert derivation.adopted == {}
        assert derivation.refusals == ()
        assert result.metadata == {}
        assert derivation.slide == SLIDE_419

    def test_the_silent_run_leaves_every_live_answer_alone(self) -> None:
        """Gap-fill: nothing was adopted because there was no gap."""
        import pakunoda.profile_selector as ps

        live = {
            name: {"address": 0xC500_0000 + index * 0x1000, "type": dict(_VOID)}
            for index, name in enumerate(DERIVABLE_DATA_SYMBOLS)
        }
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": dict(live)}
        monkey = ps.settled_banner_phys
        ps.settled_banner_phys = lambda _result: BANNER_PHYS  # type: ignore[assignment]
        try:
            ps._derive_donor_data_symbols(
                _dump(),  # type: ignore[arg-type]
                X86_32Arch(),
                TestProfileSelectorWiring._result(),
                isf,
                _donor_symbols(),
            )
        finally:
            ps.settled_banner_phys = monkey  # type: ignore[assignment]

        assert isf["symbols"] == live


class TestAnOpenGateWithNothingLeftToCarry:
    """C7: the donor is proven and every name it states is already live."""

    def test_the_record_is_filed_and_no_warning_is_raised(self) -> None:
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        donor = _remaining_donor()
        isf: dict[str, Any] = {
            "symbols": {name: dict(entry) for name, entry in donor.items()}
        }

        ps._carry_donor_symbols(
            result, isf, donor, SELECTION_TIER_EXACT_BANNER, Derivation(slide=SLIDE_419)
        )
        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

        assert result.warnings == []
        assert record["carried"] == 0
        assert record["already_live"] == 3
        assert record["refusal"] is None
        assert record["slide"] == SLIDE_419

    def test_the_summary_says_so_rather_than_reading_as_a_refusal(self) -> None:
        donor = _remaining_donor()
        isf: dict[str, Any] = {
            "symbols": {name: dict(entry) for name, entry in donor.items()}
        }

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert report.summary() == "no donor-only symbol remained to carry"


class TestABulkCarryReportsExactlyItsOwnLines:
    """The lower bound `test_a_bulk_carry_adds_at_most_three_warnings` cannot
    reach: a ``<= 3`` assertion passes just as happily on zero warnings."""

    def test_a_carry_with_one_conflict_adds_exactly_two_lines(self) -> None:
        import pakunoda.profile_selector as ps

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        donor: dict[str, Any] = {
            f"sym_{index}": {"address": index + 1} for index in range(_MANY)
        }
        donor["clash"] = {"address": 0xDEAD}
        isf: dict[str, Any] = {"symbols": {"clash": {"address": 0xBEEF}}}

        ps._carry_donor_symbols(
            result, isf, donor, SELECTION_TIER_EXACT_BANNER, Derivation(slide=SLIDE_419)
        )

        assert len(result.warnings) == 2
        assert sum("Donor symbols carried" in w for w in result.warnings) == 1
        assert sum("Donor symbol addresses disagree" in w for w in result.warnings) == 1

    def test_a_carry_with_no_conflict_adds_exactly_one_line(self) -> None:
        import pakunoda.profile_selector as ps

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()

        ps._carry_donor_symbols(
            result,
            {"symbols": {}},
            _remaining_donor(),
            SELECTION_TIER_EXACT_BANNER,
            Derivation(slide=SLIDE_419),
        )

        assert len(result.warnings) == 1
        assert result.warnings[0].startswith("Donor symbols carried: ")

    def test_a_refused_carry_adds_exactly_one_line(self) -> None:
        import pakunoda.profile_selector as ps

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()

        ps._carry_donor_symbols(
            result,
            {"symbols": {}},
            _remaining_donor(),
            SELECTION_TIER_NEAREST_BUILD,
            Derivation(slide=SLIDE_419),
        )

        assert len(result.warnings) == 1
        assert result.warnings[0].startswith("Donor symbols refused: ")


class TestAWitnessRefusalSurvivesTheBulkCarry:
    """The R128 review's first finding: a refusal that the next step undid.

    `derive_donor_data_symbols` proves five names one at a time and writes only
    the ones the dump confirms. `carry_donor_symbols` then gap-fills every
    donor-stated name the profile does not already hold -- which, until the
    ``exclude`` argument existed, included every name the witness had just
    *refused*, at the very donor address it was refused at. Both steps reported
    honestly and nothing tied the two lines together, so the run recorded a
    refusal and emitted an adoption.

    The scenarios below are the two that were reproduced over the project's own
    Debian 4.19.0-12-686 fixtures at slide ``0x4000000``. They compose the two
    steps through `profile_selector._install_dump_symbols`, which is the only
    place the sequencing is real; every earlier test drove one step or the
    other, which is how 136 tests, 37 killed mutants and five verification
    agents all passed over this.
    """

    @staticmethod
    def _install(result: Any, dump: _StubDump) -> tuple[dict[str, Any], dict[str, Any]]:
        wired = TestTheCarryIsWiredIntoTheInstallStep()
        symbols = wired._install(result, dump=dump)
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        return symbols, result.metadata[DONOR_CARRIED_SYMBOLS_KEY]

    def test_a_refused_init_task_is_not_carried_at_the_refused_address(self) -> None:
        """``comm`` reads ``kworker/0:1``, so the object at the derived address
        is some other task. Carrying it anyway hands Volatility a
        ``task_struct`` that is not the idle task."""
        result = TestTheCarryIsWiredIntoTheInstallStep._result()
        symbols, record = self._install(
            result, _dump(comm=b"kworker/0:1\x00\x00\x00\x00\x00")
        )

        assert "init_task" not in symbols
        assert record["witness_refused"] == ["init_task"]
        assert any("init_task" in w and "not be verified" in w for w in result.warnings)

    def test_a_refused_dtb_symbol_is_not_carried_at_the_refused_address(self) -> None:
        """``init_mm.pgd`` is the kernel's own statement of where its page
        directory is; when it does not de-shift to the donor's
        ``swapper_pg_dir`` the derivation refuses. Volatility's 32-bit stacker
        takes that symbol as the page directory base, so carrying it anyway
        produces an empty ``pslist`` or a walk of unrelated memory, silently."""
        dump = _dump()
        dump.write(_phys(INIT_MM_419) + PGD_OFF_419, struct.pack("<I", 0xDEAD_0000))
        result = TestTheCarryIsWiredIntoTheInstallStep._result()
        symbols, record = self._install(result, dump)

        assert "swapper_pg_dir" not in symbols
        assert record["witness_refused"] == ["swapper_pg_dir"]

    def test_the_other_four_are_still_adopted(self) -> None:
        """One refusal withholds one name. A refusal that took the whole
        derivation with it would be a different defect."""
        result = TestTheCarryIsWiredIntoTheInstallStep._result()
        symbols, _record = self._install(
            result, _dump(comm=b"kworker/0:1\x00\x00\x00\x00\x00")
        )

        assert symbols["init_mm"]["address"] == INIT_MM_419
        assert symbols["swapper_pg_dir"]["address"] == SWAPPER_PG_DIR_419

    def test_the_withholding_is_reported_rather_than_silent(self) -> None:
        """A decision nobody can read is the fail-open in miniature."""
        result = TestTheCarryIsWiredIntoTheInstallStep._result()
        self._install(result, _dump(comm=b"kworker/0:1\x00\x00\x00\x00\x00"))

        carried = [w for w in result.warnings if w.startswith("Donor symbols carried")]
        assert len(carried) == 1
        assert "witness refused them: init_task" in carried[0]

    def test_a_live_answer_is_not_withheld_by_the_exclusion(self) -> None:
        """A derivable name the live kallsyms table answered is *not* adopted
        either, so it lands in the same set difference the caller computes --
        but it was never refused, and the live table's own answer is what it
        keeps. The count has to say ``already_live``, not ``witness_refused``:
        on a ``CONFIG_KALLSYMS_ALL=y`` kernel all five arrive that way, and
        reporting five refusals per run would make the field worthless."""
        result = TestTheCarryIsWiredIntoTheInstallStep._result()
        wired = TestTheCarryIsWiredIntoTheInstallStep()
        symbols = wired._install(result, syms={"init_task": 0xC588_9380})
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        record = result.metadata[DONOR_CARRIED_SYMBOLS_KEY]
        assert symbols["init_task"]["address"] == 0xC588_9380
        assert record["witness_refused"] == []
        # The live answer for ``init_task`` plus the four the derivation
        # adopted a step earlier: five names already in the block.
        assert record["already_live"] == 5

    def test_the_exclusion_is_by_name_and_not_by_call_order(self) -> None:
        """`carry_donor_symbols` itself, with the set the caller computes: the
        name is withheld because it is in ``exclude``, not because some earlier
        step happened to run first."""
        isf: dict[str, Any] = {"symbols": {}}

        report = carry_donor_symbols(
            isf,
            {"init_task": {"address": INIT_TASK_419}, "jiffies_64": {"address": 1}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
            exclude=frozenset({"init_task"}),
        )

        assert "init_task" not in isf["symbols"]
        assert report.witness_refused == ("init_task",)
        assert report.carried == 1


class TestADonorValueTheSchemaWillNotAdmit:
    """The R128 review's second finding: `_CARRIED_KEYS` guards names, not values.

    ``element_symbol`` in the 6.2.0 schema sets ``additionalProperties: false``
    *and* types every property it admits, so a donor entry whose ``type`` is a
    string or whose ``linkage_name`` is a number fails the whole ISF document
    rather than its own entry. `descriptor_resolves` cannot catch it:
    `core.isf_descriptors.descriptor_targets` returns ``()`` for a non-dict by
    design, so an unparseable ``type`` reads back as "resolves".

    These shapes are reachable rather than hypothetical -- the same module's
    `profile_selector._donor_stated_type` already defends against ``"void"``
    and ``["void"]``, and `TestTheDonorsStatedType` parametrises over them.
    """

    @staticmethod
    def _profile(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "base_types": {"void": {"kind": "base", "size": 0}},
            "user_types": {},
            "enums": {},
            "symbols": {},
        }, {"jiffies_64": entry}

    @pytest.mark.parametrize("descriptor", ["void", ["void"], None, 7, "", 0])
    def test_a_type_that_is_not_an_object_is_dropped(
        self, descriptor: object
    ) -> None:
        isf, donor = self._profile({"address": 0xC1B0_0000, "type": descriptor})

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"] == {"address": 0xC1B0_0000}
        assert report.carried == 1
        assert report.types_withheld == 1
        assert report.withheld_examples == ("jiffies_64",)

    @pytest.mark.parametrize("descriptor", ["void", ["void"], None, 7])
    def test_the_shape_is_judged_even_with_no_profile_to_resolve_against(
        self, descriptor: object
    ) -> None:
        """`_resolvable_sections` returning ``None`` means *unjudgeable* and
        withholds nothing on resolution grounds. It cannot excuse a value the
        schema does not admit whatever the profile declares."""
        isf: dict[str, Any] = {"symbols": {}}

        carry_donor_symbols(
            isf,
            {"jiffies_64": {"address": 0xC1B0_0000, "type": descriptor}},
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

        assert isf["symbols"]["jiffies_64"] == {"address": 0xC1B0_0000}

    @pytest.mark.parametrize("linkage", [7, None, ["jiffies_64"], {"a": 1}, b"x"])
    def test_a_linkage_name_that_is_not_a_string_is_dropped(
        self, linkage: object
    ) -> None:
        isf, donor = self._profile(
            {"address": 0xC1B0_0000, "type": dict(_VOID), "linkage_name": linkage}
        )

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"] == {
            "address": 0xC1B0_0000,
            "type": _VOID,
        }
        assert report.carried == 1
        assert report.linkage_names_withheld == 1
        assert report.types_withheld == 0

    def test_a_well_formed_linkage_name_travels(self) -> None:
        isf, donor = self._profile(
            {"address": 0xC1B0_0000, "linkage_name": "jiffies_64"}
        )

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"]["linkage_name"] == "jiffies_64"
        assert report.linkage_names_withheld == 0

    def test_both_faults_in_one_entry_are_counted_apart(self) -> None:
        """One number covering both would hide which happened, and the two have
        different consequences: a lost ``linkage_name`` costs the name, a lost
        ``type`` costs a plugin its field offsets."""
        isf, donor = self._profile(
            {"address": 0xC1B0_0000, "type": "void", "linkage_name": 7}
        )

        report = carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )

        assert isf["symbols"]["jiffies_64"] == {"address": 0xC1B0_0000}
        assert report.types_withheld == 1
        assert report.linkage_names_withheld == 1

    def test_the_carried_entry_raises_no_schema_error_of_its_own(self) -> None:
        """The point of the whole guard: one bad value failed the *document*,
        not merely its own entry. The fixture below is deliberately a minimal
        ISF rather than a complete one, so the assertion is about errors naming
        *this symbol* and not about the profile being otherwise complete."""
        from pakunoda.generators.isf_validator import validate_isf

        isf: dict[str, Any] = {
            "metadata": {
                "producer": {"name": "pakunoda", "version": "0.0.0"},
                "format": "6.2.0",
            },
            "base_types": {
                "void": {
                    "kind": "void", "size": 0, "signed": True, "endian": "little",
                }
            },
            "user_types": {},
            "enums": {},
            "symbols": {},
        }
        donor = {
            "jiffies_64": {"address": 0xC1B0_0000, "type": "void", "linkage_name": 7}
        }

        carry_donor_symbols(
            isf, donor, identity_certain=True, frame_corrected=True, slide=SLIDE_419
        )
        report = validate_isf(isf)

        assert [error for error in report.errors if "jiffies_64" in error] == []
        assert [error for error in report.errors if "schema" in error.lower()] == []


class TestTheTruncationMarkerIsReachableFromProduction:
    """The R128 review's fourth finding: ``, ...`` that no real run could emit.

    `_elide` appended the marker only when ``len(names) > limit``, and both
    sample tuples reach it already cut to `_CARRY_NAME_LIMIT` at construction.
    A run with 964 address conflicts therefore printed ten names and no
    ellipsis -- a complete-looking list. Both tests that proved the marker
    worked constructed states production cannot produce: one called `_elide`
    with 50 names, the other hand-built a `CarriedSymbols` with over-long
    tuples. The cap still lives at construction; what travels with the sample
    now is the untruncated count, which is what decides the marker.
    """

    @staticmethod
    def _many_conflicts(count: int) -> Any:
        live = {
            f"dup_{index}": {"address": 0xC100_0000 + index} for index in range(count)
        }
        donor = {
            f"dup_{index}": {"address": 0xC200_0000 + index} for index in range(count)
        }
        return carry_donor_symbols(
            {"symbols": live},
            donor,
            identity_certain=True,
            frame_corrected=True,
            slide=SLIDE_419,
        )

    def test_a_real_run_with_more_conflicts_than_the_limit_says_so(self) -> None:
        summary = self._many_conflicts(25).conflict_summary()

        assert summary is not None
        assert summary.endswith(", ...)")

    def test_a_real_run_within_the_limit_claims_no_more(self) -> None:
        summary = self._many_conflicts(3).conflict_summary()

        assert summary is not None
        assert ", ..." not in summary

    def test_exactly_the_limit_is_a_complete_list(self) -> None:
        summary = self._many_conflicts(_CARRY_NAME_LIMIT).conflict_summary()

        assert summary is not None
        assert ", ..." not in summary

    def test_the_marker_reaches_the_runs_warning(self) -> None:
        import pakunoda.profile_selector as ps

        result = TestCarryingTheDonorsSymbolsIsWiredIn._result()
        live = {f"dup_{index}": {"address": 0xC100_0000 + index} for index in range(25)}
        donor = {f"dup_{index}": {"address": 0xC200_0000 + index} for index in range(25)}

        ps._carry_donor_symbols(
            result,
            {"symbols": live},
            donor,
            SELECTION_TIER_EXACT_BANNER,
            Derivation(slide=SLIDE_419),
        )

        disagree = [w for w in result.warnings if "disagree" in w]
        assert len(disagree) == 1
        assert disagree[0].endswith(", ...)")

    def test_a_sample_shorter_than_its_total_is_still_marked(self) -> None:
        """`_elide` reads the total rather than the sample's length, which is
        the whole repair."""
        assert _elide(("a", "b"), 964).endswith(", ...")
        assert _elide(("a", "b"), 2) == "a, b"


class TestTheLiveFrameMustBeCorrectedFirst:
    """The frame-mixing hazard: link addresses written beside runtime ones.

    ``core.deshift`` publishes no measurement when ``arch.resolve_kimage``
    declines, and in that same call it de-shifts the live kallsyms symbols by
    zero -- an identity -- leaving them in the *runtime* frame. The witnesses
    here measure a displacement without the de-shift's help, so the carry's
    other two gate parts can both open while the live half of the table is in
    the other frame. Volatility derives one shift from ``linux_banner`` and
    applies it to every symbol, so one half would be displaced by the slide,
    silently. Before R128 that cost five symbols; after it, the link-frame half
    is the majority and includes ``modules`` and ``sys_call_table``.
    """

    @staticmethod
    def _carry(result: Any, derivation: Derivation) -> dict[str, Any]:
        import pakunoda.profile_selector as ps
        from pakunoda.profile_selector import DONOR_CARRIED_SYMBOLS_KEY

        isf: dict[str, Any] = {"symbols": {}}
        ps._carry_donor_symbols(
            result, isf, _remaining_donor(), SELECTION_TIER_EXACT_BANNER, derivation
        )
        return {"symbols": isf["symbols"], **result.metadata[DONOR_CARRIED_SYMBOLS_KEY]}

    def test_an_unmeasured_live_frame_declines_a_non_zero_slide(self) -> None:
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result(kallsyms_slide=None)

        record = self._carry(result, Derivation(slide=SLIDE_419))

        assert record["symbols"] == {}
        assert record["carried"] == 0
        assert record["frame_corrected"] is False
        assert record["refusal"] is not None
        assert "runtime frame" in record["refusal"]

    def test_a_zero_slide_needs_no_correction_and_is_allowed(self) -> None:
        """``victoria-v8`` runs at its link address: the two frames coincide,
        so an identity de-shift left the live symbols exactly where the donor's
        addresses already are."""
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result(kallsyms_slide=None)

        record = self._carry(result, Derivation(slide=0))

        assert record["carried"] == 3
        assert record["frame_corrected"] is True
        assert record["refusal"] is None

    def test_a_measured_live_frame_opens_the_gate(self) -> None:
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result(kallsyms_slide=SLIDE_419)

        record = self._carry(result, Derivation(slide=SLIDE_419))

        assert record["carried"] == 3
        assert record["frame_corrected"] is True
        assert record["refusal"] is None

    def test_a_measured_zero_is_a_measurement_not_an_absence(self) -> None:
        """`measured_kaslr_shift` returning ``0`` is a de-shift that ran and
        found the kernel at its link address, which is evidence; ``None`` is
        the absence of evidence. The two must not be conflated."""
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result(kallsyms_slide=0)

        record = self._carry(result, Derivation(slide=SLIDE_419))

        assert record["frame_corrected"] is True
        assert record["carried"] == 3

    def test_the_third_cause_is_named_apart_from_the_other_two(self) -> None:
        """Three distinct causes, three distinct lines: an operator who repairs
        the tier only to meet the frame has been told a third of the truth."""
        report = carry_donor_symbols(
            {"symbols": {}},
            _remaining_donor(),
            identity_certain=False,
            frame_corrected=False,
            slide=None,
        )

        assert report.refusal is not None
        assert "compare equal" in report.refusal
        assert "no runtime displacement was measured" in report.refusal
        assert "runtime frame" in report.refusal
        assert report.refusal.count(";") == 2


class TestTheDerivationRefusesTheSameFrameMix:
    """The producer half of the hazard `TestTheLiveFrameMustBeCorrectedFirst`
    documents for the bulk carry.

    `carry_donor_symbols` has gated on the live frame since R128;
    `derive_donor_data_symbols` did not, and it writes the five names
    Volatility's `LinuxStacker` actually reads. ``automagic/linux.py:173-184``
    derives ``aslr_shift`` from ``init_task.files`` minus the ISF's
    ``init_files`` and ``kaslr_shift`` from the scanned physical ``init_task``
    minus the ISF's ``init_task``, installs the result once as
    ``kernel_virtual_offset``, and adds it to every symbol. So five link
    addresses landing beside runtime-frame live symbols do not make Volatility
    fail: it derives one coherent shift from those five and displaces every
    live symbol a second time, reporting the wrong addresses successfully.

    The fixtures are `TestTheLiveFrameMustBeCorrectedFirst`' neighbours --
    `_dump`, `_derive` and `_donor_symbols` -- because the two gates answer one
    question about one table and a second set of numbers is how they drift.
    """

    def test_an_unmeasured_live_frame_withholds_all_five(self) -> None:
        """No de-shift ran, so nothing establishes what the donor's link
        addresses would have to be corrected by."""
        derivation, symbols = _derive(_dump(), live_frame=None)

        assert derivation.adopted == {}
        assert symbols == {}

    def test_the_isf_is_untouched_rather_than_written_and_rolled_back(
        self,
    ) -> None:
        """Sited between `_measure_slide` and `_adopt_confirmed`, so the
        refusal happens before the first write rather than after it. Compared
        against a copy taken before the call, which is what proves it."""
        isf: dict[str, Any] = {"user_types": _donor_types(), "symbols": {}}
        before = dict(isf["symbols"])

        derive_donor_data_symbols(
            _dump(),  # type: ignore[arg-type]
            X86_32Arch(),
            isf,
            _donor_symbols(),
            banner_phys=BANNER_PHYS,
            banner_bytes=BANNER,
            max_phys=1 << 32,
            live_frame=None,
        )

        assert isf["symbols"] == before

    def test_the_measured_displacement_survives_the_refusal(self) -> None:
        """``slide=None`` here would make `carry_donor_symbols` short-circuit
        and `_carry_refusal` report "no runtime displacement was measured",
        which the witnesses just disproved. `CarriedSymbols` set the
        precedent."""
        derivation, _ = _derive(_dump(), live_frame=None)

        assert derivation.slide == SLIDE_419

    def test_the_refusal_names_the_displacement_and_the_withheld_names(
        self,
    ) -> None:
        derivation, _ = _derive(_dump(), live_frame=None)

        (refusal,) = [r for r in derivation.refusals if "not derived" in r]
        assert f"{SLIDE_419:#x}" in refusal
        for name in DERIVABLE_DATA_SYMBOLS:
            assert name in refusal
        assert "not spent" in refusal

    def test_a_zero_slide_in_the_runtime_frame_still_adopts(self) -> None:
        """The ``victoria-v8`` shape: `resolve_kimage` reads no base out of its
        2.6.26 ``_stext``, so the de-shift is an identity and the live symbols
        stay in the runtime frame -- but the kernel runs at its link address,
        so the two frames coincide and there is nothing to mix."""
        derivation, symbols = _derive(
            _dump(slide=0), live_frame=FRAME_RUNTIME
        )

        assert derivation.slide == 0
        assert set(derivation.adopted) == set(DERIVABLE_DATA_SYMBOLS)
        assert sorted(symbols) == sorted(DERIVABLE_DATA_SYMBOLS)

    def test_a_corrected_live_frame_adopts_at_a_non_zero_slide(self) -> None:
        """The ``debian32-memdump3.raw`` shape today: `X86_32Arch.resolve_kimage`
        reads ``0x4000000``, the de-shift subtracts it, and both halves of the
        emitted table are in the link frame."""
        derivation, symbols = _derive(_dump(), live_frame=FRAME_LINK)

        assert derivation.slide == SLIDE_419
        assert set(derivation.adopted) == set(DERIVABLE_DATA_SYMBOLS)
        assert sorted(symbols) == sorted(DERIVABLE_DATA_SYMBOLS)

    def test_a_table_that_already_answers_all_five_stays_silent(self) -> None:
        """The `gaps` condition, and it is load-bearing rather than decoration.

        `_apply_live_kallsyms` returns early over an empty live table and
        leaves the donor's whole symbol block standing, so all five are present,
        `_adopt_confirmed` adopts nothing and the table is homogeneously
        donor-link-frame. Firing the gate there would publish a warning and a
        metadata record claiming a withholding that never happened.
        """
        live = {
            name: {"address": 0xC500_0000 + index * 0x1000, "type": dict(_VOID)}
            for index, name in enumerate(DERIVABLE_DATA_SYMBOLS)
        }
        derivation, symbols = _derive(
            _dump(), symbols=dict(live), live_frame=None
        )

        assert derivation.adopted == {}
        assert derivation.refusals == ()
        assert derivation.slide == SLIDE_419
        assert symbols == live


class TestDerivableGaps:
    """The hoisted form of `_adopt_confirmed`'s own skip."""

    def test_an_empty_table_has_every_derivable_name_missing(self) -> None:
        assert _derivable_gaps({}) == DERIVABLE_DATA_SYMBOLS

    def test_a_table_answering_all_five_has_no_gap(self) -> None:
        assert _derivable_gaps({name: {} for name in DERIVABLE_DATA_SYMBOLS}) == ()

    def test_a_partial_table_reports_exactly_the_missing_names(self) -> None:
        symbols = {"linux_banner": {}, "init_task": {}}
        assert _derivable_gaps(symbols) == (
            "swapper_pg_dir",
            "init_mm",
            "init_files",
        )

    def test_names_outside_the_derivable_set_do_not_close_a_gap(self) -> None:
        """A live table full of function symbols answers none of the five."""
        assert _derivable_gaps({"jiffies_64": {}}) == DERIVABLE_DATA_SYMBOLS


class TestFrameRefusalText:
    """One line, and it has to distinguish itself from `_carry_refusal`'s."""

    def test_it_names_the_count_the_names_and_the_displacement(self) -> None:
        refusal = _frame_refusal(SLIDE_419, ("init_task", "init_mm"))

        assert "2 donor data symbol(s)" in refusal
        assert "init_task" in refusal and "init_mm" in refusal
        assert f"{SLIDE_419:#x}" in refusal

    def test_it_says_the_displacement_was_measured_not_missing(self) -> None:
        """`_carry_refusal`'s "no runtime displacement was measured" is a
        different cause with a different fix; saying it here would send an
        operator after a measurement that already succeeded."""
        refusal = _frame_refusal(0x1000, ("init_files",))

        assert "measured" in refusal
        assert "not spent" in refusal
        assert "no runtime displacement was measured" not in refusal

    def test_it_states_the_property_rather_than_a_cause(self) -> None:
        """The gate also fires with ``live_frame=None``, where no de-shift ran
        at all and the live symbols are in no frame rather than in the runtime
        one. Naming that cause would be false on half the paths, so the line
        states only the property: the addresses are not proven to be in the
        link frame."""
        refusal = _frame_refusal(SLIDE_419, ("init_files",))

        assert "not proven to be in the link frame" in refusal
        assert "still in the runtime frame" not in refusal


class TestTheProvenanceStampIsSeveredOnARefusal:
    """Step 6: a slide nothing in the emitted profile was proved at.

    ``result.metadata[KASLR_SHIFT_KEY]`` reaches the ISF producer block through
    `pipeline._stamp_kaslr_slide`, so stamping it on the refused branch labels
    a homogeneously runtime-frame table with a relocation a consumer subtracts
    a second time. The number is not lost: it stays in the
    ``donor_data_symbols`` record.
    """

    @staticmethod
    def _run(result: Any, dump: _StubDump | None = None) -> None:
        TestProfileSelectorWiring()._run(
            _dump() if dump is None else dump, result
        )

    def test_the_refused_branch_publishes_no_run_slide(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY
        from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY

        result = TestProfileSelectorWiring._result()
        self._run(result)

        assert KASLR_SHIFT_KEY not in result.metadata
        assert result.metadata[DONOR_DATA_SYMBOLS_KEY]["slide"] == SLIDE_419

    def test_a_corrected_live_frame_still_publishes_it(self) -> None:
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = TestProfileSelectorWiring._result(
            **{KALLSYMS_KASLR_SHIFT_KEY: SLIDE_419}
        )
        self._run(result)

        assert result.metadata[KASLR_SHIFT_KEY] == SLIDE_419

    def test_a_zero_slide_in_the_runtime_frame_still_publishes_it(self) -> None:
        """``victoria-v8``: the de-shift ran, `resolve_kimage` declined, and the
        witnesses measured ``0``. Nothing is displaced, so the stamp is true."""
        from pakunoda.core.deshift import KASLR_SHIFT_KEY

        result = TestProfileSelectorWiring._result(
            **{KALLSYMS_KASLR_SHIFT_KEY: None}
        )
        self._run(result, dump=_dump(slide=0))

        assert result.metadata[KASLR_SHIFT_KEY] == 0

    def test_no_gaps_and_an_uncorrected_frame_still_withholds_the_stamp(
        self,
    ) -> None:
        """The one cell where the frame predicate differs from the old
        ``derivation.slide is not None`` test it replaced.

        The live table answers all five, so `gaps` is empty and the frame
        branch is skipped; a donor that states no ``init_files`` address still
        leaves one refusal behind, so the wrapper does not take its silent
        early return and reaches the stamp. The old test stamped there. The new
        one does not, and that is right: nothing was adopted, every address in
        the emitted table is the live half's, and no de-shift corrected it --
        so the table is homogeneously runtime-frame and holds no relocation for
        a consumer to subtract. The number is not lost; it stays in the
        ``donor_data_symbols`` record written just above the gate.
        """
        from pakunoda.core.deshift import KASLR_SHIFT_KEY
        from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY

        live = {
            name: {"address": 0xC500_0000 + index * 0x1000, "type": dict(_VOID)}
            for index, name in enumerate(DERIVABLE_DATA_SYMBOLS)
        }
        result = TestProfileSelectorWiring._result()
        symbols = TestProfileSelectorWiring()._run(
            _dump(),
            result,
            symbols=dict(live),
            donor=_donor_symbols(
                init_files={"type": {"kind": "struct", "name": "files_struct"}}
            ),
        )

        record = result.metadata[DONOR_DATA_SYMBOLS_KEY]
        assert record["slide"] == SLIDE_419
        assert record["adopted"] == {}
        assert record["refusals"] != []
        assert symbols == live
        assert KASLR_SHIFT_KEY not in result.metadata


class TestFrameExemptSymbols:
    """`pkmap_count` is a link address Volatility never dereferences."""

    def test_pkmap_count_is_the_exemption(self) -> None:
        assert FRAME_EXEMPT_SYMBOLS == frozenset({PKMAP_COUNT_SYMBOL})  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs

    def test_no_derivable_symbol_is_exempt(self) -> None:
        """Every one of the five *is* dereferenced by the stacker, so an
        exemption reaching them would re-open the hazard the gate closes."""
        assert FRAME_EXEMPT_SYMBOLS.isdisjoint(DERIVABLE_DATA_SYMBOLS)


class TestARefusalNamesOnlyTheCauseThatActuallyClosed:
    """The corner the two predicates were split apart to keep honest.

    A ``CONFIG_KALLSYMS_ALL=n`` kernel whose de-shift *did* read a base --
    `X86_32Arch.resolve_kimage` answered, so `live_symbol_frame` is
    `FRAME_LINK` and the live half is in the link frame -- but whose donor
    witnesses agreed on no displacement at all. Exactly one part of the carry's
    three-part gate is closed, and it is the *slide*, not the frame.

    Had `live_frame_corrected` folded ``slide is not None`` into its answer,
    `_carry_donor_symbols` would report both, and the frame half of that report
    would be false: an operator reading "the live symbols are still in the
    runtime frame" about a table whose live half was de-shifted correctly is
    being sent to repair something that is not broken. This is the third-of-the
    -truth failure `_carry_refusal` exists to avoid, applied to itself.
    """

    @staticmethod
    def _record(kallsyms_slide: int | None, witness_slide: int | None) -> dict:
        result = TestCarryingTheDonorsSymbolsIsWiredIn._result(
            kallsyms_slide=kallsyms_slide
        )
        return TestTheLiveFrameMustBeCorrectedFirst._carry(
            result, Derivation(slide=witness_slide)
        )

    def test_a_measured_deshift_leaves_the_frame_half_open(self) -> None:
        """`FRAME_LINK` from the de-shift, ``None`` from the witnesses."""
        record = self._record(SLIDE_419, None)

        assert record["frame_corrected"] is True
        assert record["carried"] == 0
        assert record["refusal"] is not None

    def test_the_refusal_names_the_missing_displacement(self) -> None:
        record = self._record(SLIDE_419, None)

        assert "no runtime displacement was measured" in record["refusal"]

    def test_the_refusal_does_not_blame_the_frame(self) -> None:
        """The wording `_carry_refusal` uses for the frame cause, both halves
        of it, must be absent: nothing about this run's frames is wrong."""
        record = self._record(SLIDE_419, None)

        assert "still in the runtime frame" not in record["refusal"]
        assert "displace half the table" not in record["refusal"]

    def test_exactly_one_cause_is_reported(self) -> None:
        """`_carry_refusal` joins its causes on ``;``, so a single cause has
        none. A second separator here is the merged-predicate regression."""
        record = self._record(SLIDE_419, None)

        assert record["refusal"].count(";") == 0

    def test_the_same_run_without_the_deshift_does_blame_the_frame(self) -> None:
        """The control that keeps the assertions above from passing vacuously:
        drop the de-shift's reading and both causes appear."""
        record = self._record(None, None)

        assert record["frame_corrected"] is False
        assert "no runtime displacement was measured" in record["refusal"]
        assert "still in the runtime frame" in record["refusal"]
        assert record["refusal"].count(";") == 1


class TestTheInstalledTableIsHomogeneousInOneFrame:
    """The composition test: what `_install_dump_symbols` actually emits.

    Every other frame test in this file checks a *record* -- ``frame_corrected``
    in the metadata, or a refusal string -- and the derivation and the carry are
    exercised in separate classes that never run together. A record says what a
    step decided; it does not say what reached the JSON, and the two came apart
    once already. These three cases assert on ``isf_dict["symbols"]`` itself,
    after all five ordered steps have run.

    The property is one sentence: **the emitted symbol table holds addresses in
    exactly one frame.** Volatility derives a single displacement from
    ``linux_banner`` and adds it to every symbol it loads, so a table holding a
    donor's link addresses beside live runtime-frame ones has one half
    displaced twice -- silently, with `pslist` running and the rows wrong.

    `FRAME_EXEMPT_SYMBOLS` is imported rather than spelled: ``pkmap_count`` may
    legitimately hold a donor link address in an otherwise runtime-frame table,
    because Volatility reads its declared element count and never dereferences
    its address. See that constant's docstring for why withholding it instead
    is strictly worse.

    The two control cases are not padding. Hardcoding ``live_frame=None`` at
    the `profile_selector` call site dies only on the debian32 control, and
    hardcoding ``live_frame=FRAME_LINK`` dies only on the hazard case; neither
    mutant is caught by the hazard case and the controls together.
    """

    @staticmethod
    def _install(kallsyms_slide: int | None, dump: _StubDump) -> dict[str, Any]:
        """One `_install_dump_symbols` run, returning the emitted symbols.

        Reuses `TestTheCarryIsWiredIntoTheInstallStep`'s fixtures rather than
        building a parallel set: that class already drives all five steps over
        a real donor ISF, an `X86_32Arch` and a `_StubDump`, and a second
        harness is how the two come to disagree about what the pipeline does.
        """
        wired = TestTheCarryIsWiredIntoTheInstallStep
        result = wired._result(kallsyms_slide=kallsyms_slide)
        return wired()._install(result, dump=dump)

    @staticmethod
    def _emitted_addresses(symbols: dict[str, Any]) -> set[int]:
        """Every address in the table that is *not* frame-exempt.

        A thin alias for `tests.conftest.emitted_non_exempt_addresses`, which
        the real-dump integration suite shares: one exemption list, one
        spelling. A second copy here would read as a passing test on the day
        the two disagreed.
        """
        from tests.conftest import emitted_non_exempt_addresses

        return emitted_non_exempt_addresses(symbols)

    def test_the_hazard_run_emits_no_donor_link_address_at_all(self) -> None:
        """No de-shift measurement, a non-zero witnessed displacement.

        The live half is in the runtime frame and the donor's addresses are in
        the link frame, so nothing donor-stated may join the table. Asserted
        over the emitted addresses rather than over a refusal record: the
        refusal is what the step *said*, and this is what it *did*.
        """
        symbols = self._install(kallsyms_slide=None, dump=_dump())

        donor_addresses = {
            entry["address"]
            for name, entry in {
                **_donor_symbols(),
                **_remaining_donor(),
            }.items()
            if name not in FRAME_EXEMPT_SYMBOLS
        }
        assert self._emitted_addresses(symbols).isdisjoint(donor_addresses)

    def test_the_hazard_run_withholds_all_five_derivable_names(self) -> None:
        """Stated positively, so an empty table cannot pass it by accident:
        the five are the names the stacker dereferences."""
        symbols = self._install(kallsyms_slide=None, dump=_dump())

        for name in DERIVABLE_DATA_SYMBOLS:
            assert name not in symbols
        assert INIT_TASK_419 not in self._emitted_addresses(symbols)
        assert symbols["printk"]["address"] == 0xC104_0000

    def test_the_debian32_control_emits_all_five_at_the_donors_addresses(
        self,
    ) -> None:
        """``debian32-memdump3.raw`` as it runs today: `resolve_kimage` reads
        ``0x4000000``, the de-shift subtracts it, and both halves of the table
        are in the link frame. The address is the donor's link address
        unchanged -- Volatility measures the slide itself and adds it.

        This is the case a hardcoded ``live_frame=None`` at the call site
        fails: the five would be refused by the derivation and then withheld
        from the bulk carry by `exclude`, leaving them out of the table
        entirely.
        """
        symbols = self._install(kallsyms_slide=SLIDE_419, dump=_dump())

        donor = _donor_symbols()
        for name in DERIVABLE_DATA_SYMBOLS:
            assert symbols[name]["address"] == donor[name]["address"]

    def test_the_victoria_control_emits_all_five_at_a_zero_displacement(
        self,
    ) -> None:
        """``victoria-v8``: 2.6.26 publishes only ``_stext``, `resolve_kimage`
        declines and the de-shift is an identity -- but the kernel runs at its
        link address, so the runtime frame *is* the link frame and there is
        nothing to mix. Refusing here would cost the leg its five symbols for
        no hazard at all.
        """
        symbols = self._install(kallsyms_slide=None, dump=_dump(slide=0))

        donor = _donor_symbols()
        for name in DERIVABLE_DATA_SYMBOLS:
            assert symbols[name]["address"] == donor[name]["address"]
