"""The run's KASLR slide: corroborating a note's ``KERNELOFFSET`` and publishing it.

Holds the note-corroboration gates, the slide the run already holds
(`_established_kaslr_slide`), the published slide (`_publish_kaslr_slide`), and the
image VA/PA deltas the table carves and the layout leg read
(`_image_delta_candidates`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import (
    KASLR_SHIFT_KEY,
    kaslr_shift_is_assumed,
    measured_kaslr_shift,
)
from pakunoda.core.translate import published_image_delta
from pakunoda.pipeline_stages.keys import (
    KSYMTAB_DELTA_SOURCE_FIXED,
    KSYMTAB_DELTA_SOURCE_NOTE,
    LINK_FRAME_NOTE_DECLINED_KEY,
)
from pakunoda.profile_selector import settled_banner_phys
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.pipeline_stages.result import PipelineResult


def _ksymtab_va_pa_delta(result: PipelineResult) -> int | None:
    """The image VA/PA delta the ``__ksymtab`` rung came away with, or None.

    The ``abs64`` (< 4.19) layout self-derives one; a PREL32 carve echoes the
    delta it was handed. It is the only delta available before the page-table
    tier, so later rungs read it here; each decides what None means.
    """
    return result.ksymtab.va_pa_delta if result.ksymtab is not None else None


#: How many symbols a vmcoreinfo note must share with kallsyms before its
#: stated ``KERNELOFFSET`` may be promoted onto a link-frame report.
#:
#: `_resolve_kernel_offset` derives the note's offset from the shared names, so
#: with one shared symbol the agreement check cannot fail. Two is the smallest
#: set in which the deltas can disagree, and so in which agreeing means anything.
_MIN_PROMOTION_OVERLAP = 2


def _kallsyms_implied_slide(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
) -> int | None:
    """The slide the kallsyms table's own frame implies, or None.

    A corroboration of the note's ``KERNELOFFSET`` independent of
    `VMCoreinfoFacts.cross_validated`, which compares symbol values; this
    compares where the kallsyms table physically sits with where the note says
    the image was loaded::

        slide == published_image_delta(arch, note) - (offsets_va - table_phys)

    ``offsets_va`` is the VA the self-relative container is expressed against
    and ``table_phys`` the physical address that array was found at, so their
    difference is the image delta of the frame the symbols are in. The note's
    delta is that of the frame the kernel ran in; the two differ by the slide.
    `ArchDefinition.image_delta_from_vmcoreinfo` makes this architecture-generic.

    None is abstention, not disagreement (an inferred ``kimage_vaddr``
    publishes no ``kallsyms_offsets_va``), so a caller must not veto on it.
    The number is returned, not a verdict, so a refusal can name it.
    """
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    offsets_va = kallsyms_metadata.get("kallsyms_offsets_va")
    if not isinstance(offsets_va, int):
        return None
    # `dict` rather than `Mapping`: `collections.abc` is a TYPE_CHECKING-only
    # import here, and `resolve_kallsyms_anchors` tests the value the same way.
    anchors = kallsyms_metadata.get(ANCHOR_PHYS_KEY)
    if not isinstance(anchors, dict):
        return None
    # A *physical* address: `ANCHOR_PHYS_KEY` records where each kallsyms
    # table was found in the dump, not where it is mapped.
    table_phys = anchors.get("kallsyms_offsets")
    if not isinstance(table_phys, int):
        return None
    return image_delta - (offsets_va - table_phys)


#: The ``kallsyms_metadata`` passed to `_note_slide_is_corroborated` once the
#: kallsyms scan's metadata is out of scope (by `_note_slide_stands`).
#: With it the image-delta gate abstains, so only two gates run; that gate's
#: verdict was recorded under `LINK_FRAME_NOTE_DECLINED_KEY` while the metadata
#: was live. A new gate that reads kallsyms metadata would abstain here too,
#: with no such key behind it: whoever adds one must decide how
#: `_note_slide_stands` learns its verdict.
_NO_KALLSYMS_METADATA: Mapping[str, Any] = {}


def _note_slide_is_corroborated(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
    result: PipelineResult,
    *,
    warn: bool,
) -> bool:
    """Whether the note's truthy ``KERNELOFFSET`` is confirmed by this dump.

    Shared by `_link_frame_slide` and `_note_slide_stands`. Gates: enough
    shared symbols, a KASLR-aligned offset, and no contradiction with the table's
    image delta (abstains on `_NO_KALLSYMS_METADATA`). *warn* only suppresses
    duplicate refusal warnings; the verdict is the same either way.
    """
    if not _note_overlap_confirms_frame(note, result, warn=warn):
        return False
    if not _note_offset_is_aligned(arch, note, result, warn=warn):
        return False
    return _note_agrees_with_table_delta(arch, note, kallsyms_metadata, result, warn=warn)


def _note_overlap_confirms_frame(
    note: VMCoreinfoFacts, result: PipelineResult, *, warn: bool
) -> bool:
    """Gate one: the note shares enough symbols with kallsyms to confirm its frame."""
    if not note.cross_validated or note.compared_symbols < _MIN_PROMOTION_OVERLAP:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: the note shares {note.compared_symbols} symbol(s) with "
                f"kallsyms, below the {_MIN_PROMOTION_OVERLAP} needed to confirm "
                "its KASLR frame."
            )
        return False
    return True


def _note_offset_is_aligned(
    arch: ArchDefinition, note: VMCoreinfoFacts, result: PipelineResult, *, warn: bool
) -> bool:
    """Gate two: the offset is a plausible KASLR displacement for *arch*."""
    if note.kernel_offset < 0 or note.kernel_offset % arch.kaslr_alignment:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: {note.kernel_offset:#x} is not a non-negative multiple of "
                f"this architecture's KASLR alignment {arch.kaslr_alignment:#x}."
            )
        return False
    return True


def _note_agrees_with_table_delta(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
    result: PipelineResult,
    *,
    warn: bool,
) -> bool:
    """Gate three: the offset does not contradict the kallsyms table's image delta."""
    implied = _kallsyms_implied_slide(arch, note, kallsyms_metadata)
    # Only a disagreeing number refuses. None is abstention -- the check had no
    # inputs -- and vetoing on it would block every link-frame strategy that
    # publishes no `kallsyms_offsets_va`.
    if implied is not None and implied != note.kernel_offset:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: the note states {note.kernel_offset:#x} but the kallsyms "
                f"table's own image delta implies {implied:#x}."
            )
        return False
    return True


def _usable_note_image_delta(
    result: PipelineResult, arch: ArchDefinition, kaslr_shift: int
) -> int | None:
    """The vmcoreinfo note's image VA/PA delta, or None when it is unsafe here.

    On a PREL32 kernel the note is the only image delta available to the
    ``__ksymtab`` carve, and without one the carve names nothing. The unsafe
    case is a frame mismatch: the delta names runtime VAs while the symbol table
    is kept in the link frame, and `ArchDefinition.deshift_symbols` is the
    identity when no slide is established, so every carved address would be off
    by the slide -- with no oracle to catch it on a ``CONFIG_KALLSYMS=n`` dump.

    A zero ``KERNELOFFSET`` states that the runtime frame is the link frame, so
    the delta is safe there; the slide test is ``<= 0`` to mirror
    `ArchDefinition.deshift_va`'s identity condition.
    """
    note = result.vmcoreinfo
    if note is None:
        return None
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    if note.kernel_offset and kaslr_shift <= 0:
        pipeline_logger.debug(
            "__ksymtab: withholding the note's image delta %#x -- it "
            "names runtime VAs and no KASLR slide is established to "
            "de-shift them",
            image_delta,
        )
        return None
    return image_delta


@dataclass(frozen=True)
class CarveDelta:
    """An image VA/PA delta for the ``__ksymtab`` carve, and where it came from.

    *source* is `KSYMTAB_DELTA_SOURCE_NOTE` or `KSYMTAB_DELTA_SOURCE_FIXED`.
    """

    value: int
    source: str


def _carve_image_delta(
    result: PipelineResult, arch: ArchDefinition, kaslr_shift: int
) -> CarveDelta | None:
    """The image VA/PA delta the ``__ksymtab`` carve is handed, or None.

    The note's delta first (`_usable_note_image_delta`), because it states
    where this boot put the image; otherwise the port's build-time
    `ArchDefinition.fixed_image_delta` (i386's ``PAGE_OFFSET``), which is None
    on ports whose delta is a boot fact (x86_64, AArch64). The caller vets
    either before use (`kernel_tables._vetted_carve_image_delta`).
    """
    note_delta = _usable_note_image_delta(result, arch, kaslr_shift)
    if note_delta is not None:
        return CarveDelta(note_delta, KSYMTAB_DELTA_SOURCE_NOTE)
    fixed = arch.fixed_image_delta
    return None if fixed is None else CarveDelta(fixed, KSYMTAB_DELTA_SOURCE_FIXED)


def _publish_kaslr_slide(result: PipelineResult) -> None:
    """Publish the slide this run holds under `KASLR_SHIFT_KEY`.

    The kallsyms de-shift first (`measured_kaslr_shift`, so a kernel at its link
    address reports zero), then the accepted note's ``KERNELOFFSET``. With no
    reading the note is taken as is; an assumed zero (`kaslr_shift_is_assumed`)
    yields to it only if `_note_slide_stands` holds,
    because the table was not shifted by that slide. ``setdefault`` keeps a
    slide a leg already established; nothing is published without one.
    """
    slide = measured_kaslr_shift(result.metadata)
    assumed = kaslr_shift_is_assumed(result.metadata)
    if slide is None or assumed:
        note = result.vmcoreinfo
        if (
            note is not None
            and note.kernel_offset
            and (not assumed or _note_slide_stands(result, note))
        ):
            slide = note.kernel_offset
    if slide is not None:
        result.metadata.setdefault(KASLR_SHIFT_KEY, slide)


def _note_slide_stands(result: PipelineResult, note: VMCoreinfoFacts) -> bool:
    """Whether this run's own gates leave the note's ``KERNELOFFSET`` standing.

    A refusal `_link_frame_slide` recorded under `LINK_FRAME_NOTE_DECLINED_KEY`
    is authoritative: it saw the kallsyms metadata, out of scope here. Absent
    that key, the overlap and alignment gates of `_note_slide_is_corroborated`
    are re-applied; `_NO_KALLSYMS_METADATA` makes its image-delta gate abstain.
    No architecture means nothing to align against, so no corroboration.
    """
    if result.metadata.get(LINK_FRAME_NOTE_DECLINED_KEY):
        return False
    arch = result.architecture
    if arch is None:
        return False
    return _note_slide_is_corroborated(arch, note, _NO_KALLSYMS_METADATA, result, warn=False)


def _established_kaslr_slide(
    kaslr_shift: int,
    note: VMCoreinfoFacts | None,
) -> int | None:
    """The KASLR slide this run already holds, or None if no source has one.

    The kallsyms de-shift, then *note*: the accepted `PipelineResult.vmcoreinfo`,
    never a raw scan result, which may hold rejected notes. A zero answers
    nothing, since a KASLR-disabled kernel and an unresolved base look alike.
    """
    if kaslr_shift:
        return kaslr_shift
    if note is not None and note.kernel_offset:
        return note.kernel_offset
    # The hardware anchor is deliberately not a rung: `AnchorResult.kaslr_slide`
    # is off by wherever the build placed ``.entry.text`` inside ``.text``, a
    # per-build error with no correction, and a slide relocates every symbol.
    # Its text base is still used as a plausibility bound.
    return None


def _image_delta_candidates(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
) -> list[int]:
    """Every image VA/PA delta the run already holds, most direct first.

    The ``__ksymtab`` rung's delta, the note's (`_usable_note_image_delta`),
    the port's `ArchDefinition.fixed_image_delta`, and the one the settled
    banner implies against ``linux_banner`` (absent under
    ``CONFIG_KALLSYMS_ALL=n``). Unverified: callers validate each against the
    bytes before trusting it.
    """
    deltas = [
        _ksymtab_va_pa_delta(result),
        _usable_note_image_delta(result, arch, kaslr_shift),
        arch.fixed_image_delta,
    ]
    banner_va, banner_phys = symbols.get("linux_banner"), settled_banner_phys(result)
    if banner_va and banner_phys is not None:
        deltas.append(arch.mask_pointer(arch.reshift_va(banner_va, kaslr_shift)) - banner_phys)
    return list(dict.fromkeys(d for d in deltas if d is not None))
