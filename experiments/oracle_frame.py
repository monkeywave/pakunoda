#!/usr/bin/env python3
"""Establish the frame relationship between a reconstruction and its oracle.

"Frame" here is the *symbol-address* frame -- link-time versus loaded-with-a-slide
-- which is the sense ``system_map`` and the harness's ``ground_truth_frame``
already use.  It is not the file-offset-versus-physical-address distinction the
dump formats introduce; that one appears in this module only at
`content_witness`, whose two inputs are physical and are stated as such.  The
two are unrelated quantities and a reader who conflates them will misread every
number below.

Two symbol tables can describe the same kernel and share not one address.  A
``System.map`` is the linker's record and holds link-time addresses; a table
read out of a running kernel holds those addresses plus that boot's KASLR
slide.  Comparing the two for equality therefore measures the slide, not the
reconstruction, and reports a confident number about nothing.  Measured on the
corpus, the damage is total: the CentOS 7 pairing scores **0.35 %** and the
Debian 4.19 i686 pairing scores **0.00 %** when the frames are ignored, and
**100.00 %** each once they are established.

The fix is one quantity.  For every name both sides carry, take the difference.
A pairing that describes one kernel in two frames puts nearly every name in a
single difference class -- the slide -- and the residual falls into a second,
known class: symbols the two producers base differently on purpose, notably the
per-CPU variables an ISF or a section-relative table places at their offset
within ``.data..percpu`` rather than at a linked address.  `align_frames`
reports both classes and how much of the pairing they cover between them.

That same number answers a second question the harness could not ask before.
It is **translation-invariant**: the difference between two symbols' addresses
survives any uniform slide, on either side, so a reconstruction that is merely
mis-based cannot lower it.  A pairing it *does* fail is one where no single
translation exists, which is what two different builds of one kernel version
look like -- functions grow and shrink, and every later symbol drifts.  So a
low cover is not a bad score to report; it is the finding that the two files do
not describe one address layout, and any percentage taken from them is a
statement about neither.  `judge_oracle` turns that into a refusal.

The threshold is set from measurement, not taste.  On the three images the
separation is more than sevenfold and has no middle:

======================================  =========  =============  =========
Pairing                                 modal      cover          verdict
======================================  =========  =============  =========
CentOS 7 3.10.0-1062 vs its System.map  0x26e00000 1.0000         usable
Debian 4.19.0-12-686 vs its System.map  0x4000000  1.0000         usable
Debian 2.6.26-2-686 vs a sibling build  0x0        0.1325         refused
======================================  =========  =============  =========

`MIN_TRANSLATION_COVER` sits at 0.90 -- an order of magnitude above the sibling
pairing and a tenth below the floor of the two genuine ones.

A refusal deliberately does **not** attribute fault.  A cover this low has two
causes -- a mismatched oracle, or a reconstruction whose addresses really are
scrambled -- and this module cannot tell them apart from the two tables alone.
`content_witness` is the experiment that can: it reads the image at the address
each side claims and counts which side lands on a function entry.  Run on the
Debian 2.6.26 pairing over 400 disagreeing text symbols, the reconstruction's
addresses hit an entry pattern **83.75 %** of the time and the oracle's
**13.75 %** -- chance -- so on that image the oracle is the wrong build and the
reconstruction was right all along.  Keeping the witness separate from the gate
is the point: the gate declines to score, and the witness says who to blame.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from _shared import ratio

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

#: Fraction of shared symbols that one translation (plus the second-ranked
#: class beside it) must account for before an oracle is scored against at all.
#: See this module's docstring for the measured separation that fixes it here.
MIN_TRANSLATION_COVER = 0.90

#: Names whose address marks the bottom of the kernel image.  Used to give a
#: paired ISF the text floor a ``System.map``'s type letters supply for free;
#: an ISF carries no letters, but it does carry these two symbols, and their
#: address is the same boundary.
TEXT_FLOOR_SYMBOLS: tuple[str, ...] = ("_text", "_stext")


@dataclass(frozen=True)
class FrameAlignment:
    """How a reconstruction's addresses relate to an oracle's, as one delta.

    ``delta`` is the modal Pakunoda-minus-oracle difference and ``delta_names``
    how many shared names admit it.  ``second_names`` sizes the runner-up class,
    which is the second legitimate one: the section-relative population -- per-CPU
    variables one producer places at their offset within ``.data..percpu`` while
    the other places them at a linked address, so they are related to their oracle
    by a constant of their own and are not drift.

    That class is identified by *rank*, never by sitting at zero, because which of
    the two holds zero says only whether the pairing is slid.  Beside a slid frame
    the per-CPU symbols are the class at zero; on a pairing already in one frame --
    which is every paired-ISF row -- the *frame* is the class at zero and the
    per-CPU symbols are the class that is not.  Crediting a second class only when
    the modal delta is non-zero therefore withholds it on exactly the rows that
    needed no translation at all, and counts a correct run's per-CPU symbols as
    drift.

    ``zero_names`` counts the class at zero regardless, and stays because beside a
    slid frame it names the section-relative population outright, which is what a
    report quotes.  `section_relative_names` also reads it as a floor, so an
    alignment built by hand rather than by `align_frames` -- a pinned corpus
    figure, an artifact written before the ranking was recorded -- still credits
    the class it did record.  On an alignment `align_frames` produced the floor
    never binds: when the frame is slid the runner-up class is by definition at
    least as large as the class at zero.

    ``classes`` is the number of distinct differences in the pairing at all.  A
    pairing in two frames has very few; one spanning two builds has thousands,
    and the count says which without needing the histogram itself.

    A name the linker emitted more than once contributes every difference its
    addresses admit, but is counted at most once per class, so no share can
    exceed one.

    ``pakunoda_total`` is what the reconstruction brought to the pairing, and it
    is here rather than in the caller because an empty overlap means two
    different things depending on it: a reconstruction that emitted nothing
    earned its zero and puts no question to the oracle, while two populated
    tables that share not one name are a mismatch.  `judge_oracle` needs to tell
    those apart and the shared count alone cannot.
    """

    shared: int
    delta: int
    delta_names: int
    zero_names: int
    classes: int
    pakunoda_total: int
    second_names: int = 0

    @property
    def delta_share(self) -> float:
        """Fraction of shared names the modal difference alone accounts for."""
        return ratio(self.delta_names, self.shared)

    @property
    def section_relative_names(self) -> int:
        """Size of the second legitimate class: the runner-up difference.

        Taken by rank rather than from the class at zero, and floored by
        ``zero_names`` beside a slid frame for alignments not built by
        `align_frames`.  See this class's docstring for both halves.
        """
        return max(self.second_names, self.zero_names if self.delta else 0)

    @property
    def translation_cover(self) -> float:
        """Fraction accounted for by the frame and the section-relative class.

        The two are the two largest classes, so they are always genuinely two:
        the runner-up is by construction not the modal class, and an unslid
        pairing can no more be credited twice for one class than a slid one.
        The `min` holds the fraction at one where a repeated name votes in both.
        """
        covered = self.delta_names + self.section_relative_names
        return ratio(min(covered, self.shared), self.shared)

    @property
    def is_slid(self) -> bool:
        """True when the two sides are in different frames."""
        return self.delta != 0

    def as_dict(self) -> dict[str, Any]:
        """The alignment in the shape the harness artifact records."""
        return {
            "shared": self.shared,
            "pakunoda_total": self.pakunoda_total,
            "delta": self.delta,
            "delta_hex": f"{self.delta:+#x}",
            "delta_names": self.delta_names,
            "zero_names": self.zero_names,
            "second_names": self.second_names,
            "section_relative_names": self.section_relative_names,
            "classes": self.classes,
            "delta_share": round(self.delta_share, 4),
            "translation_cover": round(self.translation_cover, 4),
        }


@dataclass(frozen=True)
class BuildIdentity:
    """Whether an oracle may be scored against, and the evidence either way.

    ``usable`` False is a refusal to produce a number, never a number of zero.
    ``reason`` is always populated on a refusal and always None on an accept, so
    the pairing says which it is rather than leaving a reader to infer it from
    the absence of a figure.
    """

    usable: bool
    reason: str | None
    alignment: FrameAlignment
    threshold: float

    def as_dict(self) -> dict[str, Any]:
        """The verdict in the shape the harness artifact records."""
        return {
            "usable": self.usable,
            "reason": self.reason,
            "threshold": self.threshold,
            "alignment": self.alignment.as_dict(),
        }


def align_frames(
    pak_addresses: Mapping[str, int],
    accepted: Mapping[str, tuple[int, ...]],
) -> FrameAlignment:
    """Find the single translation that relates *pak_addresses* to *accepted*.

    *accepted* maps an oracle name to every address that counts as correct for
    it, which is the shape both ground-truth formats already reduce to: one
    address from an ISF, and every occurrence of a repeated name from a
    ``System.map``.

    Each shared name is counted at most once per difference class.  Counting
    every ``(name, address)`` pair instead would let one name the linker emitted
    three times contribute three votes to three classes, and a share could then
    exceed the population it is a share of.
    """
    per_class: Counter[int] = Counter()
    shared = 0
    for name, addresses in accepted.items():
        found = pak_addresses.get(name)
        if found is None:
            continue
        shared += 1
        for delta in {found - address for address in addresses}:
            per_class[delta] += 1

    ranked = per_class.most_common(2)
    delta = ranked[0][0] if ranked else 0
    return FrameAlignment(
        shared=shared,
        delta=delta,
        delta_names=per_class.get(delta, 0),
        zero_names=per_class.get(0, 0),
        classes=len(per_class),
        pakunoda_total=len(pak_addresses),
        second_names=ranked[1][1] if len(ranked) > 1 else 0,
    )


def judge_oracle(
    alignment: FrameAlignment, *, threshold: float = MIN_TRANSLATION_COVER
) -> BuildIdentity:
    """Decide whether *alignment* describes one kernel, and so may be scored.

    An empty overlap splits two ways on ``pakunoda_total``.  A reconstruction
    that emitted nothing puts no question to the oracle -- its zero is earned and
    is a true measurement of that run -- so the oracle stays usable and the
    caller reports the zero.  Two populated tables that share not one name are a
    mismatch, and no cover can be computed from an empty overlap to detect it, so
    that case is refused explicitly rather than falling through to a cover of
    zero over zero.
    """
    if alignment.shared == 0:
        if alignment.pakunoda_total == 0:
            return BuildIdentity(usable=True, reason=None, alignment=alignment, threshold=threshold)
        return BuildIdentity(
            usable=False,
            reason=(
                f"the reconstruction carries {alignment.pakunoda_total} symbols "
                "and the oracle shares not one name with it, so no frame "
                "relationship between them can be established and no agreement "
                "figure would be a statement about either"
            ),
            alignment=alignment,
            threshold=threshold,
        )
    cover = alignment.translation_cover
    if cover >= threshold:
        return BuildIdentity(usable=True, reason=None, alignment=alignment, threshold=threshold)
    return BuildIdentity(
        usable=False,
        reason=(
            f"no single translation relates these two symbol tables: the modal "
            f"difference {alignment.delta:+#x} covers only "
            f"{alignment.delta_share:.2%} of the {alignment.shared} shared "
            f"names and the section-relative class brings the total to "
            f"{cover:.2%}, against a {threshold:.0%} floor, spread over "
            f"{alignment.classes} distinct difference classes. Inter-symbol "
            "distances survive any uniform slide on either side, so a "
            "mis-based reconstruction cannot produce this; the two files do "
            "not describe one address layout. Two causes remain -- the oracle "
            "belongs to a different build of this kernel version, or the "
            "reconstruction's addresses really are scrambled -- and they are "
            "not separable from these two tables alone. Scoring is declined "
            "rather than reported as a low percentage, which would be a "
            "statement about neither. Run oracle_frame.content_witness to "
            "attribute the fault"
        ),
        alignment=alignment,
        threshold=threshold,
    )


def derive_text_floor(gt_symbols: Mapping[str, Any]) -> int | None:
    """The bottom of the kernel image per *gt_symbols*, or None if unstated.

    A ``System.map`` yields this floor from its type letters, which is why
    `system_map.SystemMap` carries one and a paired ISF did not: an ISF has no
    letters.  It does have ``_text`` and ``_stext``, whose address is the same
    boundary, so the coincidence separator an exact-match count needs at the low
    end is available on both ground-truth formats after all.

    Returns None when neither symbol is present or neither carries an integer
    address, because inventing a floor would draw a distinction the file does
    not support.
    """
    floors = [
        address
        for name in TEXT_FLOOR_SYMBOLS
        if isinstance(address := _address_of(gt_symbols.get(name)), int)
    ]
    return min(floors) if floors else None


def _address_of(entry: Any) -> Any:
    """The ``address`` an ISF symbol entry carries, or None if it carries none."""
    return entry.get("address") if isinstance(entry, dict) else None


def above_floor_predicate(
    accepted: Mapping[str, tuple[int, ...]], floor: int | None
) -> Callable[[str], bool]:
    """A ``name -> bool`` test for "this symbol sits at or above *floor*".

    Mirrors `system_map.SystemMap.is_above_text_floor` so the ISF path and the
    ``System.map`` path apply one rule rather than two that can drift.  Returns
    a predicate that is always False when there is no floor, which is what makes
    the caller's column zero rather than wrong.
    """

    def is_above(name: str) -> bool:
        addresses = accepted.get(name)
        if floor is None or not addresses:
            return False
        return min(addresses) >= floor

    return is_above


# ---------------------------------------------------------------------------
# Attributing a refusal
# ---------------------------------------------------------------------------

#: Byte patterns a compiled function is likely to start with, per architecture
#: family.  Data, not logic: a new architecture adds a row and nothing here
#: changes.  These are the common x86 entry sequences -- frame setup, callee-save
#: pushes, an immediate load, a tail call, the endbr32/64 landing pad -- and they
#: are a *statistical* witness, never a decoder: what matters is the difference
#: between the two hit rates, not either one's absolute value.
FUNCTION_ENTRY_PATTERNS: dict[str, tuple[bytes, ...]] = {
    "x86": (
        b"\x55",  # push %ebp / %rbp
        b"\x53",  # push %ebx
        b"\x56",  # push %esi
        b"\x57",  # push %edi
        b"\x83\xec",  # sub $imm8, %esp
        b"\x48\x83\xec",  # sub $imm8, %rsp
        b"\x8b",  # mov r/m -> r
        b"\x89",  # mov r -> r/m
        b"\x31",  # xor r, r
        b"\xb8",  # mov $imm32, %eax
        b"\xe8",  # call
        b"\xf3\x0f\x1e",  # endbr32 / endbr64
    ),
}


@dataclass(frozen=True)
class ContentWitness:
    """Which side of a refused pairing the image itself agrees with.

    ``sampled`` is how many disagreeing symbols were read on both sides; the two
    hit counts are over that same population, so they are directly comparable.
    A wide gap attributes the refusal; a narrow one leaves it unattributed, which
    is an honest outcome and not a failure of the experiment.
    """

    sampled: int
    reconstruction_hits: int
    oracle_hits: int
    read_failures: int

    @property
    def reconstruction_rate(self) -> float:
        """Fraction of sampled addresses where the reconstruction reads an entry."""
        return ratio(self.reconstruction_hits, self.sampled)

    @property
    def oracle_rate(self) -> float:
        """Fraction of sampled addresses where the oracle reads an entry."""
        return ratio(self.oracle_hits, self.sampled)

    @property
    def favours(self) -> str:
        """Which side the image supports: ``"reconstruction"``, ``"oracle"``, or neither.

        The margin is deliberately coarse.  These patterns cover most function
        entries and no decoder, so a two-to-one difference is signal and anything
        narrower is not worth attributing.
        """
        if self.sampled == 0:
            return "unattributed"
        if self.reconstruction_rate >= 2 * self.oracle_rate:
            return "reconstruction"
        if self.oracle_rate >= 2 * self.reconstruction_rate:
            return "oracle"
        return "unattributed"

    def as_dict(self) -> dict[str, Any]:
        """The witness in the shape a report records."""
        return {
            "sampled": self.sampled,
            "reconstruction_hits": self.reconstruction_hits,
            "oracle_hits": self.oracle_hits,
            "read_failures": self.read_failures,
            "reconstruction_rate": round(self.reconstruction_rate, 4),
            "oracle_rate": round(self.oracle_rate, 4),
            "favours": self.favours,
        }


def starts_a_function(data: bytes, patterns: Iterable[bytes]) -> bool:
    """True when *data* begins with any of *patterns*."""
    return any(data.startswith(pattern) for pattern in patterns)


def content_witness(
    read_bytes: Callable[[int, int], bytes],
    disagreements: Iterable[tuple[int, int]],
    patterns: Iterable[bytes],
    *,
    width: int = 3,
) -> ContentWitness:
    """Count which of two claimed addresses per symbol reads as a function entry.

    *disagreements* yields ``(reconstruction_physical, oracle_physical)`` pairs
    for symbols the two sides place differently; both are already translated to
    physical offsets, because the translation is the caller's frame knowledge and
    not this module's.  *read_bytes* takes a physical offset and a length and
    returns the bytes there, raising for an unmapped one.

    A pair where *either* side is unreadable is dropped whole and counted in
    ``read_failures``.  Scoring the readable half would compare one side's hit
    rate against a smaller population than the other's and manufacture a margin
    out of the dump's holes.
    """
    patterns = tuple(patterns)
    sampled = hits_reconstruction = hits_oracle = failures = 0
    for pak_phys, gt_phys in disagreements:
        try:
            pak_bytes = read_bytes(pak_phys, width)
            gt_bytes = read_bytes(gt_phys, width)
        except Exception:  # noqa: BLE001 -- an unmapped offset is data, not an error
            failures += 1
            continue
        sampled += 1
        hits_reconstruction += starts_a_function(pak_bytes, patterns)
        hits_oracle += starts_a_function(gt_bytes, patterns)
    return ContentWitness(
        sampled=sampled,
        reconstruction_hits=hits_reconstruction,
        oracle_hits=hits_oracle,
        read_failures=failures,
    )
