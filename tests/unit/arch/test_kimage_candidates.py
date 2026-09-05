"""ARM64 link-base selection: the width must be inferred, never fabricated.

The defect these tests pin: `_smallest_plausible_shift` accepted any
non-negative 64 KiB-aligned displacement from a declared link base, and the
only bases declared were the two `VA_BITS=48` ones. A `VA_BITS=39` Android GKI
kernel linked at `0xffffffc008000000` therefore read as a 48-bit kernel
displaced by roughly 127.75 TiB, and de-shifted `_stext` to exactly
`0xffff800080010000` -- a flawless-looking post-6.6 48-bit address. Every
downstream check passed. A symbol-rich profile in a frame that does not exist
is worse than a decline, and nothing could tell.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import (
    _KIMAGE_CANDIDATES,
    AArch64Arch,
    KimageCandidate,
    _page_end,
    sign_extension_width,
)
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.deshift import (
    KALLSYMS_VA_BITS_KEY,
    apply_report,
    deshift_and_report,
    inferred_va_bits,
)
from pakunoda.core.translate import VirtualTranslator

#: The four link bases, written as literals here on purpose. The source derives
#: them from `_PAGE_END(VA_BITS_MIN) + MODULES_VSIZE`; these are the independent
#: oracle that derivation is checked against.
PRE_GROWTH_48 = 0xFFFF_8000_0800_0000
POST_GROWTH_48 = 0xFFFF_8000_8000_0000
PRE_GROWTH_39 = 0xFFFF_FFC0_0800_0000
POST_GROWTH_39 = 0xFFFF_FFC0_8000_0000

CEILING_48 = 0x6000_0000_0000  # 96 TiB
CEILING_39 = 0x30_0000_0000  # 192 GiB

#: Measured on the corpus's Pixel 7 image, `pixel7_android16_6.1.134`: an
#: Android GKI kernel built VA_BITS=39. `PIXEL_7_TEXT` is its recovered
#: `kallsyms_relative_base`, and `PIXEL_7_SHIFT` its true KASLR offset. The
#: fabricated reading displaced the whole table by their difference from the
#: 48-bit base, a single constant 0x7fdfa7a00000.
PIXEL_7_SHIFT = 0x20_1FA0_0000
PIXEL_7_TEXT = 0xFFFF_FFE0_27A0_0000
PIXEL_7_RELEASE = "6.1.134-android16"

SEGMENT_ALIGN = 0x1_0000


class TestCandidateDerivation:
    """Each base is `_PAGE_END(VA_BITS_MIN) + MODULES_VSIZE`, not a literal."""

    def test_page_end_matches_the_kernel_macro(self) -> None:
        assert _page_end(48) == 0xFFFF_8000_0000_0000
        assert _page_end(39) == 0xFFFF_FFC0_0000_0000

    @pytest.mark.parametrize(
        ("va_bits_min", "modules_vsize", "expected"),
        [
            (48, 128 * 1024 * 1024, PRE_GROWTH_48),
            (48, 2 * 1024 * 1024 * 1024, POST_GROWTH_48),
            (39, 128 * 1024 * 1024, PRE_GROWTH_39),
            (39, 2 * 1024 * 1024 * 1024, POST_GROWTH_39),
        ],
    )
    def test_the_formula_reproduces_every_base(
        self, va_bits_min: int, modules_vsize: int, expected: int
    ) -> None:
        """The 48-bit pair reproducing the two long-standing constants exactly
        is the proof the formula is the right one to extend to 39."""
        assert KimageCandidate(va_bits_min, modules_vsize).kimage_vaddr == expected

    def test_the_table_holds_all_four_bases_in_a_stable_order(self) -> None:
        assert [c.kimage_vaddr for c in _KIMAGE_CANDIDATES] == [
            PRE_GROWTH_48, POST_GROWTH_48, PRE_GROWTH_39, POST_GROWTH_39
        ]

    def test_every_candidate_sign_extends_at_its_own_width(self) -> None:
        for candidate in _KIMAGE_CANDIDATES:
            assert (
                sign_extension_width(candidate.kimage_vaddr) == candidate.va_bits_min
            )

    def test_a_base_that_crosses_a_width_boundary_is_refused(self) -> None:
        """128 GiB of module space would carry the 39-bit base into width 38."""
        with pytest.raises(ValueError, match="sign-extends as width 38"):
            KimageCandidate(39, 1 << 37)

    def test_ceilings_are_the_middle_half_of_each_width(self) -> None:
        by_width = {c.va_bits_min: c.kaslr_ceiling for c in _KIMAGE_CANDIDATES}
        assert by_width == {48: CEILING_48, 39: CEILING_39}

    def test_the_scanner_still_sees_only_the_48_bit_pair(self) -> None:
        """The inference path is deliberately not offered the 39-bit bases."""
        assert AArch64Arch().kimage_vaddr_candidates == (
            PRE_GROWTH_48, POST_GROWTH_48
        )


class TestCorpusRowsAreUnchanged:
    """The three ARM64 corpus images, at their cached-ISF link-time addresses.

    The rows are link-frame addresses -- already de-shifted -- so a correct
    reading answers 0 here whatever the guest's runtime KASLR offset was. That
    is what these rows pin: a de-shifted table still resolves to its own link
    base. They are not evidence that the guests were unrandomised. The arm64
    guests boot through EDK2 UEFI pflash, which supplies an RNG, and the
    offsets measured on them are small but non-zero (0x40000 on Debian 12,
    0x180000 on Ubuntu 22.04 arm64). A zero in this frame cannot distinguish a
    correct de-shift of a real shift from a shift that was never there.
    """

    ROWS = [
        # debian-12 has no `_text`: CONFIG_KALLSYMS_ALL=n drops the data symbol,
        # so the reading has to come off `_stext - _TEXT_OFFSET`.
        ({"_stext": 0xFFFF_8000_0801_0000}, "6.1.0-28-arm64", PRE_GROWTH_48),
        ({"_text": POST_GROWTH_48}, "6.8.5-301.fc40.aarch64", POST_GROWTH_48),
        ({"_text": POST_GROWTH_48}, "6.8.0-106-generic", POST_GROWTH_48),
    ]

    @pytest.mark.parametrize(("symbols", "release", "base"), ROWS)
    def test_each_row_reads_zero_shift_at_its_true_base(
        self, symbols: dict[str, int], release: str, base: int
    ) -> None:
        reading = AArch64Arch().resolve_kimage(symbols, kernel_version=release)

        assert reading is not None
        assert (reading.kaslr_shift, reading.kimage_vaddr) == (0, base)
        assert reading.va_bits == 48

    @pytest.mark.parametrize(("symbols", "release", "base"), ROWS)
    def test_each_row_is_unchanged_when_no_release_is_supplied(
        self, symbols: dict[str, int], release: str, base: int
    ) -> None:
        """The release is optional, so omitting it must not move any row."""
        assert AArch64Arch().resolve_kaslr(symbols) == (0, base)


class TestFabricationIsRefused:
    """A 39-bit address must never be readable as a 48-bit one, or vice versa."""

    @pytest.mark.parametrize("text", [PRE_GROWTH_39, POST_GROWTH_39, PIXEL_7_TEXT])
    def test_no_48_bit_candidate_will_read_a_39_bit_text(self, text: int) -> None:
        for candidate in _KIMAGE_CANDIDATES:
            if candidate.va_bits_min == 48:
                assert candidate.read(text, SEGMENT_ALIGN) is None

    @pytest.mark.parametrize("fabricated", [0x7FBF_8800_0000, 0x7FC0_0000_0000])
    def test_the_fabricated_shifts_exceed_the_48_bit_ceiling(
        self, fabricated: int
    ) -> None:
        """The two displacements `0xffffffc008000000` used to produce."""
        assert fabricated >= CEILING_48

    def test_the_two_widths_admissible_windows_are_disjoint(self) -> None:
        """Not a 1.33x margin -- a structural gap of roughly 127 GiB.

        The furthest a 48-bit reading can place `_text` is the post-growth base
        plus one below the ceiling, and that is still well under the lowest
        39-bit base, so no address is readable at both widths.
        """
        highest_48_text = POST_GROWTH_48 + CEILING_48 - SEGMENT_ALIGN
        assert highest_48_text < PRE_GROWTH_39

    def test_the_deshift_the_defect_produced_is_no_longer_reachable(self) -> None:
        """`_stext` used to come out at exactly 0xffff800080010000."""
        symbols = {"_stext": PRE_GROWTH_39 + 0x1_0000}
        reading = AArch64Arch().resolve_kimage(symbols)

        assert reading is not None
        assert reading.kimage_vaddr == PRE_GROWTH_39
        assert reading.va_bits == 39


class TestPixel7:
    """The measured VA_BITS=39 case the 48-bit-only table could not express."""

    def test_the_release_pins_the_true_base_and_shift(self) -> None:
        reading = AArch64Arch().resolve_kimage(
            {"_text": PIXEL_7_TEXT}, kernel_version=PIXEL_7_RELEASE
        )

        assert reading is not None
        assert reading.kaslr_shift == PIXEL_7_SHIFT
        assert reading.kimage_vaddr == PRE_GROWTH_39
        assert reading.va_bits == 39

    def test_without_the_release_the_width_is_right_but_the_generation_is_not(
        self,
    ) -> None:
        """A pinned limitation, not an accident.

        The two bases within a width are 0x78000000 apart, which is inside both
        KASLR ranges, so both readings stay plausible and the smaller shift
        wins. Only the release separates them. The width is still recovered
        correctly, which is what stops the answer being a fabrication.
        """
        reading = AArch64Arch().resolve_kimage({"_text": PIXEL_7_TEXT})

        assert reading is not None
        assert reading.va_bits == 39
        assert reading.kimage_vaddr == POST_GROWTH_39
        assert reading.kaslr_shift == PIXEL_7_SHIFT - (POST_GROWTH_39 - PRE_GROWTH_39)


class TestKaslrCeiling:
    """An upper bound, and deliberately no lower one."""

    @pytest.mark.parametrize("base", [PRE_GROWTH_48, POST_GROWTH_48, PRE_GROWTH_39])
    def test_a_shift_of_exactly_zero_is_always_admissible(self, base: int) -> None:
        """All three ARM64 corpus images measure exactly 0. A lower bound at
        `BIT(VA_BITS_MIN - 3)`, which is what the kernel's randomiser emits,
        would reject every one of them."""
        reading = AArch64Arch().resolve_kimage({"_text": base})

        assert reading is not None
        assert reading.kaslr_shift == 0

    @pytest.mark.parametrize(
        ("base", "ceiling"), [(POST_GROWTH_48, CEILING_48), (POST_GROWTH_39, CEILING_39)]
    )
    def test_the_largest_aligned_shift_below_the_ceiling_is_accepted(
        self, base: int, ceiling: int
    ) -> None:
        candidate = next(c for c in _KIMAGE_CANDIDATES if c.kimage_vaddr == base)
        shift = ceiling - SEGMENT_ALIGN
        reading = candidate.read(base + shift, SEGMENT_ALIGN)

        assert reading is not None
        assert reading.kaslr_shift == shift

    @pytest.mark.parametrize(
        ("base", "ceiling"), [(POST_GROWTH_48, CEILING_48), (POST_GROWTH_39, CEILING_39)]
    )
    def test_a_shift_at_the_ceiling_is_refused(self, base: int, ceiling: int) -> None:
        candidate = next(c for c in _KIMAGE_CANDIDATES if c.kimage_vaddr == base)
        assert candidate.read(base + ceiling, SEGMENT_ALIGN) is None

    def test_a_misaligned_shift_is_still_refused(self) -> None:
        assert AArch64Arch().resolve_kimage({"_text": PRE_GROWTH_48 + 0x1234}) is None

    def test_an_address_below_every_base_is_still_no_answer(self) -> None:
        assert AArch64Arch().resolve_kimage({"_text": 0xFFFF_8000_0000_0000}) is None


class TestSignExtensionWidth:
    """The formula, and the two places it must not be used."""

    @pytest.mark.parametrize(
        ("address", "width"),
        [
            (PRE_GROWTH_48, 48),
            (POST_GROWTH_48, 48),
            (PRE_GROWTH_39, 39),
            (POST_GROWTH_39, 39),
        ],
    )
    def test_image_bases_report_their_own_width(
        self, address: int, width: int
    ) -> None:
        assert sign_extension_width(address) == width

    @pytest.mark.parametrize(
        ("linear_address", "wrong_width"),
        [(0xFFFF_FF80_0000_1000, 40), (0xFFFF_0000_0000_1000, 49)],
    )
    def test_linear_map_addresses_answer_a_width_that_does_not_exist(
        self, linear_address: int, wrong_width: int
    ) -> None:
        """39-bit and 48-bit `PAGE_OFFSET`: the formula is for image VAs only."""
        assert sign_extension_width(linear_address) == wrong_width

    def test_a_randomised_text_reads_one_bit_narrow(self) -> None:
        """Why the width is never tested against a *shifted* `_text`.

        The Pixel 7 offset carries `_text` past bit 37, so the formula answers
        38 for an address on a 39-bit kernel. Requiring equality with the
        candidate's `va_bits_min` would reject exactly the randomised kernels
        the candidate exists to serve.
        """
        assert sign_extension_width(PIXEL_7_TEXT) == 38


class TestReleaseGate:
    """`MODULES_VSIZE` is kernel-wide, so a release pins it at every width."""

    def test_a_decided_release_narrows_to_one_generation_at_both_widths(self) -> None:
        arch = AArch64Arch()
        assert [c.kimage_vaddr for c in arch._candidates_for_release("6.8.0")] == [
            POST_GROWTH_48, POST_GROWTH_39
        ]
        assert [c.kimage_vaddr for c in arch._candidates_for_release("5.15.0")] == [
            PRE_GROWTH_48, PRE_GROWTH_39
        ]

    @pytest.mark.parametrize("release", [None, "", "6.4.1", "not-a-version"])
    def test_an_undecidable_release_keeps_every_candidate(
        self, release: str | None
    ) -> None:
        """Falling back rather than failing closed: the ceiling and the
        smallest-shift rule still apply, so this costs only the intra-width
        ambiguity, and it is what every caller had before the parameter."""
        assert AArch64Arch()._candidates_for_release(release) == _KIMAGE_CANDIDATES

    def test_the_public_release_gate_still_answers_48_bit_bases_only(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.8.0") == (POST_GROWTH_48,)
        assert arch.select_kimage_vaddr_candidates("5.15.0") == (PRE_GROWTH_48,)


class TestDeshiftCarriesTheWidth:
    """The inferred width reaches a caller without widening the shift tuple."""

    def test_the_release_reaches_the_arch_from_the_scan_metadata(self) -> None:
        report = deshift_and_report(
            {"_text": PIXEL_7_TEXT},
            AArch64Arch(),
            {"base_kernel_version": PIXEL_7_RELEASE},
        )

        assert report.kimage_vaddr == PRE_GROWTH_39
        assert report.kaslr_shift == PIXEL_7_SHIFT
        assert report.va_bits == 39

    def test_an_architecture_that_pins_one_width_reports_none(self) -> None:
        arch = X86_64Arch()
        report = deshift_and_report({"_stext": arch.default_stext}, arch, {})

        assert report.kaslr_shift == 0
        assert report.va_bits is None


class _Sink:
    """The `SymbolReportSink` surface, no more of it than `apply_report` writes."""

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.metadata: dict[str, object] = {}


class TestTheInferredWidthReachesTheTranslator:
    """The whole path: link base -> report -> metadata -> `VirtualTranslator`.

    The width was inferred before this and then dropped on the floor. What makes
    the journey worth pinning end to end is that every hop is a place it could
    silently become None again -- and a None here is not an error, it is the
    48-bit default, which on a 39-bit kernel is a linear map 511.5 TiB out.
    """

    def test_a_39_bit_report_becomes_a_39_bit_linear_map(self) -> None:
        sink = _Sink()
        report = deshift_and_report(
            {"_text": PIXEL_7_TEXT},
            AArch64Arch(),
            {"base_kernel_version": PIXEL_7_RELEASE},
        )
        apply_report(sink, report)

        # No vmcoreinfo, because an Android GKI kernel writes none: it builds
        # with CONFIG_KEXEC and CONFIG_CRASH_DUMP unset.
        translator = VirtualTranslator.for_dump(
            AArch64Arch(),
            vmcoreinfo=None,
            inferred_va_bits=inferred_va_bits(sink.metadata),
        )

        assert inferred_va_bits(sink.metadata) == 39
        assert translator.va_bits == 39
        assert translator.linear_map_base == 0xFFFF_FF80_0000_0000

    def test_an_x86_64_report_publishes_no_width_and_changes_nothing(self) -> None:
        arch = X86_64Arch()
        sink = _Sink()
        apply_report(sink, deshift_and_report({"_stext": arch.default_stext}, arch, {}))

        assert sink.metadata[KALLSYMS_VA_BITS_KEY] is None
        assert inferred_va_bits(sink.metadata) is None

    def test_metadata_without_the_key_reads_as_no_inference(self) -> None:
        """A path that never de-shifted must not look like an architecture claim."""
        assert inferred_va_bits({}) is None

    def test_a_non_integer_value_is_refused_rather_than_passed_on(self) -> None:
        """Metadata is `dict[str, Any]`, so the read has to defend its own type."""
        assert inferred_va_bits({KALLSYMS_VA_BITS_KEY: "39"}) is None
