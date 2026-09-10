"""Tests for experiments/oracle_frame.py.

Pins the three measured facts the module exists for: a link-time oracle paired
with a slid kernel scores zero raw and one in frame; a sibling build relates to
the image by no single translation and is refused rather than scored; and the
content witness attributes such a refusal to whichever side the image agrees
with.  The numbers in the parametrised cases are the ones measured on the
corpus, so a regression here reads as the corpus figure it would move.
"""

from __future__ import annotations

from typing import Any

import pytest
from oracle_frame import (
    FUNCTION_ENTRY_PATTERNS,
    MIN_TRANSLATION_COVER,
    ContentWitness,
    FrameAlignment,
    above_floor_predicate,
    align_frames,
    content_witness,
    derive_text_floor,
    judge_oracle,
    starts_a_function,
)

#: A link-time oracle: three text symbols and one section-relative per-CPU one.
LINK_MAP: dict[str, tuple[int, ...]] = {
    "_stext": (0xC1000000,),
    "sched_init": (0xC1000100,),
    "init_task": (0xC1300000,),
    "per_cpu_gdt": (0x1000,),
}

#: The same kernel read out of a boot slid by 64 MB.  The per-CPU symbol does
#: not move: both producers place it at its offset within `.data..percpu`.
SLIDE = 0x4000000


def _slid(
    names: dict[str, tuple[int, ...]], slide: int, *, skip: tuple[str, ...] = ()
) -> dict[str, int]:
    """One address per name, shifted by *slide* except for *skip*."""
    return {
        name: addresses[0] + (0 if name in skip else slide) for name, addresses in names.items()
    }


# ---------------------------------------------------------------------------
# Frame alignment
# ---------------------------------------------------------------------------


def test_a_uniform_slide_is_one_delta_class() -> None:
    """The CentOS 7 and Debian 4.19 shape: raw equality zero, in frame total."""
    alignment = align_frames(_slid(LINK_MAP, SLIDE), LINK_MAP)
    assert alignment.shared == 4
    assert alignment.delta == SLIDE
    assert alignment.delta_names == 4
    assert alignment.classes == 1
    assert alignment.delta_share == 1.0
    assert alignment.is_slid is True


def test_the_section_relative_class_is_counted_apart_from_the_frame() -> None:
    """CentOS 7's 296 per-CPU symbols: at delta 0 while the image is slid."""
    alignment = align_frames(_slid(LINK_MAP, SLIDE, skip=("per_cpu_gdt",)), LINK_MAP)
    assert (alignment.delta, alignment.delta_names) == (SLIDE, 3)
    assert alignment.zero_names == 1
    assert alignment.delta_share == pytest.approx(0.75)
    assert alignment.translation_cover == 1.0


def test_an_unslid_pairing_does_not_double_count_its_zero_class() -> None:
    """When the frame *is* zero the two classes are one, not two."""
    alignment = align_frames(_slid(LINK_MAP, 0), LINK_MAP)
    assert (alignment.delta, alignment.delta_names, alignment.zero_names) == (0, 4, 4)
    assert alignment.translation_cover == 1.0
    assert alignment.is_slid is False


def test_a_repeated_name_votes_at_most_once_per_class() -> None:
    """A share can never exceed the population it is a share of."""
    accepted = {"local_helper": (0xC1000000, 0xC1000000 + SLIDE)}
    alignment = align_frames({"local_helper": 0xC1000000 + SLIDE}, accepted)
    assert alignment.shared == 1
    assert alignment.delta_names == 1
    assert alignment.classes == 2  # it admits both 0 and the slide
    assert alignment.translation_cover <= 1.0


def test_names_the_reconstruction_lacks_are_not_shared() -> None:
    alignment = align_frames({"_stext": 0xC1000000}, LINK_MAP)
    assert alignment.shared == 1


def test_an_empty_overlap_yields_a_zero_alignment_rather_than_raising() -> None:
    alignment = align_frames({}, LINK_MAP)
    assert (alignment.shared, alignment.delta, alignment.classes) == (0, 0, 0)
    assert alignment.delta_share == 0.0
    assert alignment.pakunoda_total == 0


def test_alignment_as_dict_spells_the_delta_in_hex() -> None:
    alignment = align_frames(_slid(LINK_MAP, SLIDE), LINK_MAP)
    assert alignment.as_dict()["delta_hex"] == "+0x4000000"
    assert alignment.as_dict()["translation_cover"] == 1.0


# ---------------------------------------------------------------------------
# The build-identity gate
# ---------------------------------------------------------------------------


def test_a_slid_pairing_is_usable_and_carries_no_reason() -> None:
    verdict = judge_oracle(align_frames(_slid(LINK_MAP, SLIDE), LINK_MAP))
    assert verdict.usable is True
    assert verdict.reason is None


def test_a_scattered_pairing_is_refused_and_says_why() -> None:
    """The victoria shape: names right, addresses reconcilable by no translation."""
    scattered = {
        name: addresses[0] + 0x6C * i for i, (name, addresses) in enumerate(LINK_MAP.items())
    }
    verdict = judge_oracle(align_frames(scattered, LINK_MAP))
    assert verdict.usable is False
    assert verdict.reason is not None
    assert "no single translation" in verdict.reason
    # The refusal must not attribute fault to either side; see the module
    # docstring for why that is the content witness's job and not the gate's.
    assert "different build" in verdict.reason
    assert "scrambled" in verdict.reason


def test_an_empty_reconstruction_keeps_the_oracle_usable() -> None:
    """A run that emitted nothing earned its zero; that is not the oracle's fault.

    Pre-existing harness behaviour, which the gate must not swallow: an ISF the
    run wrote but that parsed to nothing is scored as the zero it earned, not
    withheld as an unusable pairing.
    """
    verdict = judge_oracle(align_frames({}, LINK_MAP))
    assert verdict.usable is True
    assert verdict.reason is None


def test_two_populated_tables_sharing_no_name_are_refused() -> None:
    """Not "wrong build" either: there is no overlap from which to judge one."""
    verdict = judge_oracle(align_frames({"unrelated": 0x1234}, LINK_MAP))
    assert verdict.usable is False
    assert verdict.reason is not None
    assert "shares not one name" in verdict.reason


@pytest.mark.parametrize(
    ("cover", "expected"),
    [(1.0, True), (MIN_TRANSLATION_COVER, True), (MIN_TRANSLATION_COVER - 0.01, False)],
)
def test_the_threshold_is_inclusive_at_its_floor(cover: float, expected: bool) -> None:
    total = 1000
    alignment = FrameAlignment(
        shared=total,
        delta=SLIDE,
        delta_names=round(cover * total),
        zero_names=0,
        classes=2,
        pakunoda_total=total,
    )
    assert judge_oracle(alignment).usable is expected


def test_the_measured_corpus_separation_falls_either_side_of_the_threshold() -> None:
    """The three real pairings, at the covers measured on them."""
    centos = FrameAlignment(
        shared=84834,
        delta=0x26E00000,
        delta_names=84538,
        zero_names=296,
        classes=1049,
        pakunoda_total=84930,
    )
    debian = FrameAlignment(
        shared=35885,
        delta=0x4000000,
        delta_names=35885,
        zero_names=0,
        classes=338,
        pakunoda_total=36069,
    )
    victoria = FrameAlignment(
        shared=12816,
        delta=0,
        delta_names=1698,
        zero_names=1698,
        classes=186,
        pakunoda_total=12879,
    )
    assert centos.translation_cover == 1.0
    assert debian.translation_cover == 1.0
    assert victoria.translation_cover == pytest.approx(0.1325, abs=1e-4)
    assert judge_oracle(centos).usable is True
    assert judge_oracle(debian).usable is True
    assert judge_oracle(victoria).usable is False


def test_a_custom_threshold_is_honoured_and_reported() -> None:
    alignment = FrameAlignment(
        shared=100,
        delta=SLIDE,
        delta_names=50,
        zero_names=0,
        classes=2,
        pakunoda_total=100,
    )
    verdict = judge_oracle(alignment, threshold=0.4)
    assert verdict.usable is True
    assert verdict.threshold == 0.4


# ---------------------------------------------------------------------------
# The ISF text floor
# ---------------------------------------------------------------------------


def test_the_text_floor_comes_from_the_isf_own_text_symbol() -> None:
    """Closes the column that read 0 on all 17 paired-ISF rows."""
    gt = {"_text": {"address": 0xC1000000}, "init_task": {"address": 0xC1300000}}
    assert derive_text_floor(gt) == 0xC1000000


def test_the_lower_of_text_and_stext_wins() -> None:
    gt = {"_text": {"address": 0xC0100000}, "_stext": {"address": 0xC01010E8}}
    assert derive_text_floor(gt) == 0xC0100000


def test_an_isf_with_neither_symbol_still_has_no_floor() -> None:
    """The pre-existing behaviour, kept: no floor is better than an invented one."""
    assert derive_text_floor({"init_task": {"address": 1}}) is None


def test_an_addressless_text_symbol_yields_no_floor() -> None:
    assert derive_text_floor({"_text": {"type": {"kind": "void"}}}) is None


def test_the_floor_predicate_matches_the_system_map_rule() -> None:
    accepted = {"low": (0x0,), "high": (0xC1000000,), "repeated": (0xC0FFFFFF, 0xC2000000)}
    is_above = above_floor_predicate(accepted, 0xC1000000)
    assert is_above("high") is True
    assert is_above("low") is False
    # The *lowest* address decides, as SystemMap.is_above_text_floor does.
    assert is_above("repeated") is False
    assert is_above("absent") is False


def test_the_floor_predicate_is_always_false_without_a_floor() -> None:
    is_above = above_floor_predicate({"high": (0xC1000000,)}, None)
    assert is_above("high") is False


# ---------------------------------------------------------------------------
# Attributing a refusal
# ---------------------------------------------------------------------------

X86 = FUNCTION_ENTRY_PATTERNS["x86"]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\x55\x89\xe5", True),  # push %ebp; mov %esp,%ebp
        (b"\xf3\x0f\x1e\xfa", True),  # endbr64
        (b"\x48\x83\xec\x28", True),  # sub $0x28,%rsp
        (b"\x00\x00\x00", False),
        (b"\xde\xad\xbe", False),
    ],
)
def test_function_entry_patterns_recognise_prologues(data: bytes, expected: bool) -> None:
    assert starts_a_function(data, X86) is expected


def _reader(contents: dict[int, bytes]) -> Any:
    """A ``read(offset, width)`` over a sparse map, raising for a hole."""

    def read(offset: int, width: int) -> bytes:
        if offset not in contents:
            raise KeyError(offset)
        return contents[offset][:width]

    return read


def test_the_witness_favours_the_side_that_reads_function_entries() -> None:
    """The measured victoria result in miniature: 83 % against chance."""
    contents = dict.fromkeys(range(0, 100), b"\x55\x89\xe5")
    contents.update(dict.fromkeys(range(100, 200), b"\x00\x00\x00"))
    witness = content_witness(_reader(contents), [(i, i + 100) for i in range(100)], X86)
    assert witness.sampled == 100
    assert (witness.reconstruction_hits, witness.oracle_hits) == (100, 0)
    assert witness.favours == "reconstruction"


def test_the_witness_can_favour_the_oracle() -> None:
    """The gate must not be a machine for exonerating the reconstruction."""
    contents = dict.fromkeys(range(0, 100), b"\x00\x00\x00")
    contents.update(dict.fromkeys(range(100, 200), b"\x55\x89\xe5"))
    witness = content_witness(_reader(contents), [(i, i + 100) for i in range(100)], X86)
    assert witness.favours == "oracle"


def test_a_narrow_margin_is_left_unattributed() -> None:
    contents = {0: b"\x55\x00\x00", 1: b"\x55\x00\x00"}
    witness = content_witness(_reader(contents), [(0, 1)], X86)
    assert witness.favours == "unattributed"


def test_a_pair_with_either_side_unreadable_is_dropped_whole() -> None:
    """Scoring the readable half would manufacture a margin out of dump holes."""
    contents = {0: b"\x55\x89\xe5"}
    witness = content_witness(_reader(contents), [(0, 999)], X86)
    assert (witness.sampled, witness.read_failures) == (0, 1)
    assert witness.favours == "unattributed"


def test_an_empty_witness_reports_rates_of_zero_rather_than_dividing_by_zero() -> None:
    witness = ContentWitness(sampled=0, reconstruction_hits=0, oracle_hits=0, read_failures=0)
    assert (witness.reconstruction_rate, witness.oracle_rate) == (0.0, 0.0)
    assert witness.as_dict()["favours"] == "unattributed"
