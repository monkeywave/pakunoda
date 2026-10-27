"""Tests for publishing the kallsyms table anchors the scan already measured.

The regression these exist for is concrete: a CentOS 7 (3.10) profile carried
85,426 symbols and none of the ``kallsyms_*`` family, because that kernel's
``scripts/kallsyms.c`` refuses to name tables whose addresses still move
between its two passes. Volatility's ``linux.kallsyms.Kallsyms`` reads
``get_symbol("kallsyms_num_syms").type.size`` unguarded, so the plugin could
not run on any profile built from such a kernel.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import Any

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS64Arch, MIPS64BEArch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.kallsyms_anchors import (
    ANCHOR_PROVENANCE,
    DISAGREEMENT_WARNING,
    KALLSYMS_ANCHORS_KEY,
    AnchorResolution,
    merge_kallsyms_anchors,
    resolve_kallsyms_anchors,
)
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY, DECODED_ENTRIES_KEY

# One coherent synthetic image. `_stext` and `_end` bracket it, the banner sits
# inside, and the delta between virtual and physical is a single constant --
# which is the whole premise the anchors rest on.
DELTA = 0xFFFF_FFFF_8000_0000
BANNER_PHYS = 0x0100_0000
STEXT = 0xFFFF_FFFF_8100_0000
END = 0xFFFF_FFFF_8300_0000
NUM_SYMS_PHYS = 0x0180_0000
TOKEN_TABLE_PHYS = 0x0190_0000
DECODED = 86_000

SYMBOLS: dict[str, int] = {
    "linux_banner": BANNER_PHYS + DELTA,
    "_stext": STEXT,
    "_end": END,
    "init_task": 0xFFFF_FFFF_8200_0000,
}

OFFSETS: dict[str, int] = {
    "kallsyms_num_syms": NUM_SYMS_PHYS,
    "kallsyms_names": NUM_SYMS_PHYS + 8,
    "kallsyms_token_table": TOKEN_TABLE_PHYS,
}


class _Sink:
    """The structural surface `merge_kallsyms_anchors` writes into."""

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.metadata: dict[str, Any] = {}


def _dump(num_syms_value: int = DECODED, width: int = 4, endian: str = "<") -> MemoryDump:
    """A raw image whose only content is the stored count at NUM_SYMS_PHYS.

    *endian* is the byte order the kernel that produced the image wrote in,
    which is not always the one the reader assumes -- see
    `TestByteOrderIsParameterised`.
    """
    data = bytearray(TOKEN_TABLE_PHYS + 0x1000)
    fmt = f"{endian}I" if width == 4 else f"{endian}Q"
    struct.pack_into(fmt, data, NUM_SYMS_PHYS, num_syms_value)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as handle:
        handle.write(bytes(data))
    return MemoryDump(Path(handle.name))


def _metadata(offsets: dict[str, int] | None = None, decoded: int = DECODED) -> dict[str, Any]:
    return {
        ANCHOR_PHYS_KEY: dict(OFFSETS if offsets is None else offsets),
        DECODED_ENTRIES_KEY: decoded,
    }


def _resolve(
    dump: MemoryDump,
    symbols: dict[str, int] | None = None,
    metadata: dict[str, Any] | None = None,
    banner_phys: int | None = BANNER_PHYS,
) -> AnchorResolution:
    return resolve_kallsyms_anchors(
        dump,
        X86_64Arch(),
        _metadata() if metadata is None else metadata,
        dict(SYMBOLS) if symbols is None else symbols,
        banner_phys,
    )


class TestAnchorsArePublished:
    """The gap the whole change exists to close."""

    def test_every_measured_table_gets_a_virtual_address(self) -> None:
        with _dump() as dump:
            resolution = _resolve(dump)
        assert resolution.declined is None
        assert resolution.symbols == {name: phys + DELTA for name, phys in OFFSETS.items()}

    def test_the_delta_comes_from_the_banner_pair(self) -> None:
        with _dump() as dump:
            resolution = _resolve(dump)
        assert resolution.va_pa_delta == DELTA

    def test_a_table_that_was_not_located_is_never_guessed(self) -> None:
        """Requirement: publish what was measured, and nothing else."""
        offsets = {"kallsyms_num_syms": NUM_SYMS_PHYS}
        with _dump() as dump:
            resolution = _resolve(dump, metadata=_metadata(offsets))
        assert set(resolution.symbols) == {"kallsyms_num_syms"}

    def test_nothing_measured_declines_rather_than_inventing(self) -> None:
        with _dump() as dump:
            resolution = _resolve(dump, metadata=_metadata({}))
        assert resolution.symbols == {}
        assert resolution.declined is not None


class TestNumSymsSelfValidation:
    """The completeness gate: the decode expanded every entry the kernel counted.

    Be precise about what these pin. The decode was told how many entries to
    expand by reading the very word this gate reads back, so a match says the
    walk ran to completion -- not, on its own, that the word was
    ``kallsyms_num_syms``. The location evidence lives in
    `TestImageContainment`, in `TestAgreeOrShout`, and in the scanner's
    markers-against-names cross-check.
    """

    def test_a_matching_count_validates_the_published_address(self) -> None:
        with _dump(DECODED) as dump:
            resolution = _resolve(dump)
        assert resolution.decoded_entries == DECODED
        assert resolution.declined is None

    def test_a_u32_count_validates(self) -> None:
        """4.20 narrowed `kallsyms_num_syms` to an `unsigned int`."""
        with _dump(DECODED, width=4) as dump:
            assert _resolve(dump).declined is None

    def test_a_ptr_sized_count_validates_too(self) -> None:
        """It was an `unsigned long` up to 4.19, which CentOS 7's 3.10 is."""
        with _dump(DECODED, width=8) as dump:
            assert _resolve(dump).declined is None

    def test_a_disagreeing_count_withholds_the_whole_set(self) -> None:
        """One delta and one table position produced every address, so if the
        one that can be checked is wrong, the rest are too.
        """
        with _dump(DECODED + 1) as dump:
            resolution = _resolve(dump)
        assert resolution.symbols == {}
        assert resolution.declined is not None
        assert "kallsyms_num_syms" in resolution.declined

    def test_no_num_syms_anchor_leaves_the_set_unvalidated_and_unpublished(
        self,
    ) -> None:
        offsets = {"kallsyms_token_table": TOKEN_TABLE_PHYS}
        with _dump() as dump:
            resolution = _resolve(dump, metadata=_metadata(offsets))
        assert resolution.symbols == {}
        assert "nothing validates" in (resolution.declined or "")


class TestDeltaPreconditions:
    """No banner pair, no delta, and no guess."""

    def test_a_missing_banner_symbol_declines(self) -> None:
        symbols = {k: v for k, v in SYMBOLS.items() if k != "linux_banner"}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.symbols == {}
        assert "linux_banner" in (resolution.declined or "")

    def test_a_synthesized_banner_address_of_zero_declines(self) -> None:
        """`compute_banner_va` returns 0 when it cannot find the image copy."""
        symbols = dict(SYMBOLS) | {"linux_banner": 0}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.declined is not None

    def test_a_missing_banner_physical_address_declines(self) -> None:
        with _dump() as dump:
            resolution = _resolve(dump, banner_phys=None)
        assert resolution.declined is not None

    def test_no_architecture_declines(self) -> None:
        with _dump() as dump:
            resolution = resolve_kallsyms_anchors(
                dump, None, _metadata(), dict(SYMBOLS), BANNER_PHYS
            )
        assert resolution.declined is not None


class TestImageContainment:
    """A kallsyms table lives in `.rodata`, so it lies inside the image.

    The kernel's own bracket is half-open -- ``_end`` is one past the last byte
    of the image -- but `VirtualTranslator.image_va_range` publishes *inclusive*
    bounds, so `_image_window` hands it ``(_stext, _end - 1)``. The two forms
    differ by exactly one address, and `TestImageWindowIsInclusive` below pins
    that address rather than leaving it to the gross out-of-range cases here.
    """

    def test_an_address_below_stext_withholds_the_set(self) -> None:
        symbols = dict(SYMBOLS) | {"_stext": TOKEN_TABLE_PHYS + DELTA + 0x1000}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.symbols == {}
        assert "outside the kernel image" in (resolution.declined or "")

    def test_an_address_above_end_withholds_the_set(self) -> None:
        symbols = dict(SYMBOLS) | {"_end": STEXT + 0x1000}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert "outside the kernel image" in (resolution.declined or "")

    def test_without_stext_and_end_the_kernel_va_floor_still_applies(
        self,
    ) -> None:
        """A CONFIG_KALLSYMS_ALL=n table may name neither bracket."""
        symbols = {"linux_banner": BANNER_PHYS + DELTA}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.declined is None
        assert resolution.symbols

    def test_without_brackets_a_direct_map_address_is_still_refused(self) -> None:
        """The architecture's image window, not merely "is a kernel address".

        `VirtualTranslator.regime` classifies the x86_64 direct map as LINEAR,
        so a delta that lands the tables there is refused. A bare
        `is_kernel_va` test would have accepted it.
        """
        direct_map_delta = 0xFFFF_8880_0000_0000
        symbols = {"linux_banner": BANNER_PHYS + direct_map_delta}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.symbols == {}
        assert "outside the kernel image" in (resolution.declined or "")

    def test_a_delta_that_leaves_kernel_space_is_refused(self) -> None:
        """With no brackets the floor is all there is, and it must still bite."""
        symbols = {"linux_banner": BANNER_PHYS + 0x1000}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.symbols == {}
        assert "outside the kernel image" in (resolution.declined or "")


class TestImageWindowIsInclusive:
    """`_end` itself is one past the image, and must classify as outside.

    `VirtualTranslator.image_va_range` became inclusive, and `_image_window`
    fed it ``(_stext, _stext + span)`` -- the kernel's half-open pair -- for a
    while afterwards. That off-by-one made ``_end``, the first address *after*
    the image, read as IMAGE and collect the image delta. Every other case in
    `TestImageContainment` moves an anchor far outside the bracket and passes
    under both forms, so the difference is only visible at the boundary itself.

    The highest anchor the scan measured is ``kallsyms_token_table``, so these
    two cases place ``_end`` one address apart around it: at it, and one past
    it. Exactly one of the two forms of `_image_window` satisfies both.
    """

    _HIGHEST_ANCHOR = TOKEN_TABLE_PHYS + DELTA

    def test_an_anchor_exactly_at_end_is_outside(self) -> None:
        symbols = dict(SYMBOLS) | {"_end": self._HIGHEST_ANCHOR}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.symbols == {}
        assert "outside the kernel image" in (resolution.declined or "")
        assert "kallsyms_token_table" in (resolution.declined or "")

    def test_an_anchor_one_below_end_is_inside(self) -> None:
        symbols = dict(SYMBOLS) | {"_end": self._HIGHEST_ANCHOR + 1}
        with _dump() as dump:
            resolution = _resolve(dump, symbols=symbols)
        assert resolution.declined is None
        assert resolution.symbols == {name: phys + DELTA for name, phys in OFFSETS.items()}


class TestAgreeOrShout:
    """A kernel whose kallsyms *does* name these keeps its own answer, and the
    two independent measurements must agree. A difference means one of them is
    wrong, and silence would hide which profiles are affected.
    """

    def test_agreement_is_silent_and_changes_nothing(self) -> None:
        symbols = dict(SYMBOLS) | {name: phys + DELTA for name, phys in OFFSETS.items()}
        sink = _Sink()
        with _dump() as dump:
            resolution = merge_kallsyms_anchors(
                dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, sink
            )
        assert resolution.disagreements == ()
        assert sink.warnings == []
        assert symbols["kallsyms_num_syms"] == NUM_SYMS_PHYS + DELTA

    def test_a_disagreement_is_reported_loudly(self) -> None:
        wrong = NUM_SYMS_PHYS + DELTA + 0x40
        symbols = dict(SYMBOLS) | {"kallsyms_num_syms": wrong}
        sink = _Sink()
        with _dump() as dump:
            resolution = merge_kallsyms_anchors(
                dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, sink
            )
        assert len(resolution.disagreements) == 1
        assert "kallsyms_num_syms" in resolution.disagreements[0]
        assert any(DISAGREEMENT_WARNING in w for w in sink.warnings)

    def test_a_disagreeing_kallsyms_entry_is_never_overridden(self) -> None:
        """`adopt_gap_symbols` fills gaps only; kallsyms outranks the scan."""
        wrong = NUM_SYMS_PHYS + DELTA + 0x40
        symbols = dict(SYMBOLS) | {"kallsyms_num_syms": wrong}
        with _dump() as dump:
            merge_kallsyms_anchors(dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, _Sink())
        assert symbols["kallsyms_num_syms"] == wrong

    def test_the_gaps_beside_a_disagreement_are_still_filled(self) -> None:
        symbols = dict(SYMBOLS) | {"kallsyms_num_syms": NUM_SYMS_PHYS + DELTA + 0x40}
        with _dump() as dump:
            merge_kallsyms_anchors(dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, _Sink())
        assert symbols["kallsyms_token_table"] == TOKEN_TABLE_PHYS + DELTA


class TestMergeRecordsWhatItDid:
    """ "Measured and declined" is a different state from "never ran"."""

    def test_a_publication_is_recorded_on_the_sink(self) -> None:
        symbols = dict(SYMBOLS)
        sink = _Sink()
        with _dump() as dump:
            merge_kallsyms_anchors(dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, sink)
        record = sink.metadata[KALLSYMS_ANCHORS_KEY]
        assert record["published"] == sorted(OFFSETS)
        assert record["decoded_entries"] == DECODED
        assert record["declined"] is None

    def test_a_refusal_is_recorded_with_its_reason(self) -> None:
        sink = _Sink()
        with _dump(DECODED + 1) as dump:
            merge_kallsyms_anchors(
                dump,
                X86_64Arch(),
                _metadata(),
                dict(SYMBOLS),
                BANNER_PHYS,
                sink,
            )
        record = sink.metadata[KALLSYMS_ANCHORS_KEY]
        assert record["published"] == []
        assert record["declined"]

    def test_the_record_names_the_banner_copy_the_delta_came_from(self) -> None:
        sink = _Sink()
        with _dump() as dump:
            merge_kallsyms_anchors(
                dump, X86_64Arch(), _metadata(), dict(SYMBOLS), BANNER_PHYS, sink
            )
        assert sink.metadata[KALLSYMS_ANCHORS_KEY]["banner_phys"] == BANNER_PHYS

    def test_a_decline_still_names_the_banner_copy(self) -> None:
        with _dump() as dump:
            resolution = resolve_kallsyms_anchors(dump, X86_64Arch(), {}, dict(SYMBOLS), 0x2000)
        assert resolution.declined and resolution.to_metadata()["banner_phys"] == 0x2000

    def test_the_symbol_table_is_untouched_when_the_set_is_withheld(
        self,
    ) -> None:
        symbols = dict(SYMBOLS)
        with _dump(DECODED + 1) as dump:
            merge_kallsyms_anchors(dump, X86_64Arch(), _metadata(), symbols, BANNER_PHYS, _Sink())
        assert symbols == SYMBOLS

    def test_the_tier_label_is_the_one_the_merge_logs(self) -> None:
        assert ANCHOR_PROVENANCE == "kallsyms table anchors"


class TestArchitectureIsParameterised:
    """Nothing here may assume x86_64's kernel VA layout."""

    def test_an_aarch64_image_resolves_with_its_own_floor(self) -> None:
        """The delta is AArch64's own ``KIMAGE_VADDR``, not x86_64's.

        Without ``_stext``/``_end`` the containment test is the architecture's
        image window, so the anchors have to land where an AArch64 kernel image
        actually sits -- 128 MB above ``MODULES_VADDR`` -- rather than merely
        somewhere in kernel space.
        """
        arch = AArch64Arch()
        delta = 0xFFFF_8000_0800_0000
        symbols = {"linux_banner": BANNER_PHYS + delta}
        with _dump() as dump:
            resolution = resolve_kallsyms_anchors(dump, arch, _metadata(), symbols, BANNER_PHYS)
        assert resolution.declined is None
        assert resolution.symbols["kallsyms_num_syms"] == NUM_SYMS_PHYS + delta


class TestByteOrderIsParameterised:
    """A big-endian image is read, not silently declined.

    `_stored_counts` probes both plausible widths of ``kallsyms_num_syms`` at
    one offset. On a little-endian image both reads return the count, which is
    why the module refuses to infer the C type from whichever matched. On a
    big-endian one only the read whose width matches the declared type returns
    it: the narrow read of a wide field yields the high half, and the wide read
    of a narrow field yields the count shifted left by 32. "A match at either"
    is what makes that the right answer rather than a refusal, and MIPS64 is
    the architecture in-tree that has both variants.
    """

    def _resolve_as(self, arch: MIPS64Arch, *, width: int, endian: str) -> AnchorResolution:
        with _dump(DECODED, width=width, endian=endian) as dump:
            return resolve_kallsyms_anchors(dump, arch, _metadata(), dict(SYMBOLS), BANNER_PHYS)

    def test_a_big_endian_ptr_sized_count_validates(self) -> None:
        """The pre-4.20 `unsigned long`, written most-significant byte first."""
        assert self._resolve_as(MIPS64BEArch(), width=8, endian=">").declined is None

    def test_a_big_endian_u32_count_validates(self) -> None:
        """The 4.20+ `unsigned int`, where the wide read sees the count
        shifted left by 32 and only the narrow read is right."""
        assert self._resolve_as(MIPS64BEArch(), width=4, endian=">").declined is None

    def test_reading_a_big_endian_image_little_endian_declines(self) -> None:
        """Control for the two above: the same bytes read with the wrong byte
        order match at neither width, so their success is attributable to
        `arch.endianness` and not to the values happening to be small."""
        resolution = self._resolve_as(MIPS64Arch(), width=8, endian=">")
        assert resolution.symbols == {}
        assert "kallsyms_num_syms" in (resolution.declined or "")
