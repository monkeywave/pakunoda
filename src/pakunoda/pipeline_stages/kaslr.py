"""The run's KASLR slide: corroborating a note's ``KERNELOFFSET`` and publishing it.

The note-corroboration gates, the image deltas the ``__ksymtab`` rung reads,
and the bodies of `Pipeline._publish_kaslr_slide` and
`Pipeline._established_kaslr_slide`. Moved verbatim out of
`pakunoda.pipeline`, which re-exports every name. `_note_slide_is_corroborated`
and `_ksymtab_va_pa_delta` are patched there by the tests, so their callers
stay in that module and look them up through it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.core.deshift import (
    KASLR_SHIFT_KEY,
    kaslr_shift_is_assumed,
    measured_kaslr_shift,
)
from pakunoda.core.translate import published_image_delta
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import KSYMTAB_DELTA_SOURCE_FIXED, KSYMTAB_DELTA_SOURCE_NOTE
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.pipeline_stages.result import PipelineResult


def _ksymtab_va_pa_delta(result: PipelineResult) -> int | None:
    """The image VA/PA delta the ``__ksymtab`` rung came away with, or None.

    Two sources put a delta here. The ``abs64`` (< 4.19) layout self-derives
    one, and a PREL32 carve echoes back whatever delta it was handed -- which
    since the vmcoreinfo note reached this rung means a note-bearing dump has
    one too. Either way it is the only delta available before the page-table
    tier runs, so every later rung that needs one reads it from here. Named
    once because two rungs ask the same question and a duplicated conditional
    is a place for the two to drift apart.
    The two read it differently -- `Pipeline._merge_tracepoints` treats None as a
    precondition failure and skips, `Pipeline._carve_bug_table` passes None
    straight through as a legitimate input -- so this answers the question
    without deciding what the answer means.
    """
    return result.ksymtab.va_pa_delta if result.ksymtab is not None else None


#: How many symbols a vmcoreinfo note must share with kallsyms before its
#: stated ``KERNELOFFSET`` may be promoted onto a link-frame report.
#:
#: One is not enough, and not merely for comfort: `_resolve_kernel_offset`
#: derives the note's offset *from* the shared names, so with a single shared
#: symbol the displacement it reports is a restatement of that one symbol's
#: value and the agreement check cannot fail. Two is the smallest set in which
#: the two deltas can disagree, which is the smallest set in which agreeing
#: means anything.
_MIN_PROMOTION_OVERLAP = 2


def _kallsyms_implied_slide(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
) -> int | None:
    """The slide the kallsyms table's own frame implies, or None.

    The second corroboration of a note's ``KERNELOFFSET``, independent of the
    first. `VMCoreinfoFacts.cross_validated` compares *symbol values* the note
    and kallsyms both publish; this derives *where the kallsyms table
    physically sits* against where the note says the kernel image was loaded,
    and the two share no input beyond the note itself.

    The identity is::

        slide == published_image_delta(arch, note) - (offsets_va - table_phys)

    Read right to left. ``offsets_va - table_phys`` is the image ``VA - PA``
    delta the kallsyms decode itself implies: ``offsets_va`` is the virtual
    address the self-relative container is expressed against and
    ``table_phys`` is where that same array was found in the dump, so their
    difference is the delta of the frame the symbols are *in*. The note's
    `published_image_delta` is the delta of the frame the kernel actually ran
    in. The two frames differ by exactly the KASLR slide, so their difference
    is the slide -- which is the number the note states.

    Architecture-generic by construction: `published_image_delta` asks
    `ArchDefinition.image_delta_from_vmcoreinfo`, so x86_64's
    ``__START_KERNEL_map - phys_base`` and aarch64's ``kimage_voffset`` both
    arrive here as one number and no branch distinguishes them.

    ``None`` is *abstention*, not disagreement: the architecture published no
    delta, or the scan published no ``kallsyms_offsets_va`` / table offset, so
    the check had no inputs and says nothing. Every one of the older link-frame
    strategies is in exactly that position -- an inferred ``kimage_vaddr``
    publishes no ``kallsyms_offsets_va`` at all -- which is why a caller must
    not read abstention as a veto.

    The number rather than a bare "do they agree" verdict, so a refusal can
    name it. A caller wanting the comparison writes ``implied is not None and
    implied != note.kernel_offset``, which is the veto; ``implied is None`` is
    the abstention.
    """
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    offsets_va = kallsyms_metadata.get("kallsyms_offsets_va")
    if not isinstance(offsets_va, int):
        return None
    # `dict` rather than `Mapping`: `collections.abc` is a TYPE_CHECKING-only
    # import in this module, and `resolve_kallsyms_anchors` tests the same
    # value the same way.
    anchors = kallsyms_metadata.get(ANCHOR_PHYS_KEY)
    if not isinstance(anchors, dict):
        return None
    # A *physical* address: `ANCHOR_PHYS_KEY` records where each kallsyms
    # table was found in the dump, not where it is mapped.
    table_phys = anchors.get("kallsyms_offsets")
    if not isinstance(table_phys, int):
        return None
    return image_delta - (offsets_va - table_phys)


#: The ``kallsyms_metadata`` a caller of `_note_slide_is_corroborated` passes
#: when the kallsyms scan's metadata is no longer in scope -- today, only
#: `Pipeline._note_slide_stands`.
#:
#: A bare ``{}`` at that call site would say nothing about *why* it is empty,
#: and it would look identical to a caller that simply forgot to plumb the
#: metadata through. Naming it makes the omission a deliberate, documented
#: choice: `_kallsyms_implied_slide` reads `kallsyms_offsets_va` and
#: `ANCHOR_PHYS_KEY` from this mapping to compute the image-delta gate, finds
#: neither key here, and abstains (returns `None`) rather than refuses -- see
#: its docstring and the "Only a *disagreeing* number refuses" comment in
#: `_note_slide_is_corroborated` below. That is why passing this constant
#: silently runs `_note_slide_is_corroborated` with two live gates instead of
#: three: the image-delta gate never fires. `_note_slide_stands` does not lose
#: that third gate's verdict -- it was already reached and recorded, while the
#: metadata was still in scope, under `LINK_FRAME_NOTE_DECLINED_KEY` above.
#: This constant only stands in for gates *added later* that would read
#: kallsyms metadata: such a gate would abstain here exactly as the
#: image-delta gate does, and -- unlike the image-delta gate -- would have no
#: `LINK_FRAME_NOTE_DECLINED_KEY`-style key backstopping it, so it would be
#: silently weaker on the `_note_slide_stands` leg. Anyone adding such a gate
#: must also decide how `_note_slide_stands` learns its verdict.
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

    The corroboration `_link_frame_slide` demands, factored out so that
    `Pipeline._publish_kaslr_slide` can demand exactly the same thing rather
    than a second spelling of it. Three gates: the note must agree with
    kallsyms about enough shared symbols to have confirmed its own frame, the
    offset must be a plausible KASLR displacement for this architecture, and it
    must not contradict the slide the kallsyms table's own image delta implies.

    That third gate is the one this function shares unevenly between its two
    callers. `_link_frame_slide` holds the kallsyms scan's metadata and runs
    all three gates for real. `Pipeline._note_slide_stands` calls this same
    function after that metadata has gone out of scope and passes
    `_NO_KALLSYMS_METADATA` in its place, so `_kallsyms_implied_slide` finds
    neither key it needs and abstains -- the third gate never fires there, and
    only the first two do the work. That is not a lost gate: the verdict the
    third gate would have reached was already recorded, while the metadata was
    still live, under `LINK_FRAME_NOTE_DECLINED_KEY`, and `_note_slide_stands`
    checks that key itself before ever calling here. See
    `_NO_KALLSYMS_METADATA`'s own docstring for the risk this leaves open: a
    *future* gate added below that reads kallsyms metadata would abstain the
    same way on the `_note_slide_stands` leg, but nothing would record its
    verdict the way `LINK_FRAME_NOTE_DECLINED_KEY` records this one's.

    Every gate is its own early return rather than one conjunction, so dropping
    one shows up in the return value and not only in a log line -- the shape
    `_usable_note_image_delta` below establishes, for the same reason.

    *warn* is False for the second caller, which is judging a note the first
    caller has usually already judged and warned about; a second copy of every
    refusal line would say nothing new. It is not a "quiet mode" for the gates
    themselves -- the verdict is identical either way.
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
    # Only a *disagreeing* number refuses. `None` is abstention -- the check
    # had no inputs -- and vetoing on it would block every older link-frame
    # strategy, none of which publishes `kallsyms_offsets_va`.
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

    The note is the only source of an image delta at the ``__ksymtab`` rung on
    a PREL32 kernel -- the ``abs64`` (< 4.19) layout self-derives one, the
    PREL32 layouts cannot, and `init_task`'s self-referential `list_head` is
    not carved until a later rung. Without a delta the carve locates the export
    table and names nothing, so the default answer is "use it" and this
    function exists to name the one case where the answer is no.

    That case is a *frame* mismatch. The delta names runtime VAs, because
    ``phys_base`` and ``kimage_voffset`` state where the kernel was actually
    loaded, while the symbol table it feeds is kept in the link frame.
    `ArchDefinition.deshift_symbols` reconciles the two, but it is the identity
    when no slide was established -- so supplying the delta without one would
    adopt every carved address off by exactly the slide, and on a
    ``CONFIG_KALLSYMS=n`` dump nothing downstream holds the oracle to catch it.
    Measured on the CentOS capture this exists for: 2,136 addresses, each wrong
    by ``KERNELOFFSET`` = 0xc200000.

    All three conditions carry weight, and each is asked as its own early
    return so that dropping one is visible in the return value rather than
    only in a log line. A note that published no delta has nothing to
    withhold, and asking that first is what makes ``image_delta`` provably
    non-None at the ``%#x`` below -- inline in a conjunction the formatting
    hazard is real and silent, because `logging.Handler.handleError` swallows
    the ``TypeError`` onto stderr. A *falsy* ``KERNELOFFSET`` is not a missing
    slide but a stated zero -- a KASLR-disabled kernel whose runtime frame *is*
    its link frame -- so the delta is safe there and the test is on the note's
    own offset, not on the slide alone. And the slide test is ``<= 0`` because
    it mirrors `ArchDefinition.deshift_va`'s own identity condition, which is
    the predicate that actually decides whether any de-shifting happens;
    `Pipeline._established_kaslr_slide` asks a different question (truthiness)
    for a different purpose, and a negative slide counted as established there
    would still reach a de-shift that does nothing and publish runtime-frame
    addresses.
    """
    note = result.vmcoreinfo
    if note is None:
        return None
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    if note.kernel_offset and kaslr_shift <= 0:
        LOGGER.debug(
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

    The note's delta first, through `_usable_note_image_delta` and its frame
    guard, because it states where this boot actually put the image. When the
    note is absent or withheld -- no note in the dump, or one whose frame guard
    refuses -- the port's build-time delta stands in, where it has one. The
    caller vets either before the carve uses it
    (`kernel_tables._vetted_carve_image_delta`).

    Measured why the fallback exists: Debian 10 i686 4.19 (PREL32, 8,392
    entries) carved its table, named nothing, and so never adopted the
    ``init_task`` it exports, although i386's delta is ``PAGE_OFFSET`` at
    every load base. A port whose delta is a boot fact (x86_64, AArch64)
    answers None from `ArchDefinition.fixed_image_delta`, so only the note
    can supply its delta.
    """
    note_delta = _usable_note_image_delta(result, arch, kaslr_shift)
    if note_delta is not None:
        return CarveDelta(note_delta, KSYMTAB_DELTA_SOURCE_NOTE)
    fixed = arch.fixed_image_delta
    return None if fixed is None else CarveDelta(fixed, KSYMTAB_DELTA_SOURCE_FIXED)


def _publish_kaslr_slide(
    result: PipelineResult,
    *,
    note_stands: Callable[[PipelineResult, VMCoreinfoFacts], bool],
) -> None:
    """Publish the slide this run holds under `KASLR_SHIFT_KEY`.

    The body of `Pipeline._publish_kaslr_slide`. *note_stands* is
    `Pipeline._note_slide_stands`, passed in rather than called from here
    because it calls `_note_slide_is_corroborated` through `pakunoda.pipeline`.

    The same two rungs `_established_kaslr_slide` ladders -- the kallsyms
    de-shift, then an *accepted* vmcoreinfo note's ``KERNELOFFSET`` -- and
    deliberately not that function itself, because the two questions differ
    on one value. `_established_kaslr_slide` answers by truthiness, so it
    reads a measured zero as "this rung did not answer", which is right for
    a cost gate deciding whether to go looking. Here zero is a *result*: a
    kernel at its link address is a fact about the image, and reporting it
    as "no slide known" is the reporting defect this key exists to fix. So
    the first rung is `measured_kaslr_shift`, which distinguishes them.

    ``setdefault``, so a leg that already established a slide from stronger
    evidence keeps it. Nothing is published when neither rung measured one,
    which leaves the run honestly without a slide rather than claiming zero.

    **Three rungs, because a zero on the first rung has two meanings.** A
    link-frame decode is de-shifted against a link-time constant, so
    `resolve_kimage` reads exactly zero and `apply_report` stores that zero
    -- a number that measured nothing, and the number `LINK_FRAME_WARNING`
    exists to disown. Read as a measurement it answers the first rung and
    starves the note rung one line below, on precisely the dumps whose note
    is the only source that knows the slide. `kaslr_shift_is_assumed` is
    that distinction, so an assumed zero steps aside for an accepted note.

    It steps aside rather than disappearing: with no note behind it -- or
    with one this run has not corroborated -- the assumed zero is still
    what it publishes, which is what every leg did before this rung
    existed. **No emitted profile changes.** That is unconditional, and
    `_note_slide_is_corroborated` is what makes it so: on the donor leg the
    only way to reach this rung through an assumed zero is for
    `_link_frame_slide` to have refused the note, because a note it accepts
    is folded into the de-shift and the reading then stops being zero. So
    the branch below is reached on the donor leg only with a note that
    fails the same gates, and the stamped value stays ``"0x0"``. The run
    says zero and warns, in the same breath, that its zero is an
    assumption. Reporting *nothing* there would be the sharper claim and is
    deliberately not made here -- it would drop `KASLR_PROVENANCE_KEY` out
    of a donor-leg ISF, which is an emitted-bytes change and belongs to
    whoever owns that baseline.

    **The two ways of reaching the note rung are gated differently, and the
    asymmetry is deliberate.** `_link_frame_slide` refuses to put an
    uncorroborated ``KERNELOFFSET`` into a link-frame *symbol table* -- the
    table measures nothing of its own, so nothing downstream could catch a
    wrong note. A reading of ``None`` means kallsyms produced no base at
    all, the note is then the only source there is, and this rung takes any
    truthy offset it carries, exactly as it always has. An *assumed zero*
    is the other case, and there the symbol table is sitting in the link
    frame right now: publishing a slide the table was not shifted by would
    be a wrong number in a forensic artifact, one warning apart from the
    refusal that produced it. So that path demands the corroboration
    `_link_frame_slide` demands -- the same predicate, plus
    `LINK_FRAME_NOTE_DECLINED_KEY` for the one gate whose inputs are out of
    scope here -- and falls through to the assumed zero when it is absent.
    """
    slide = measured_kaslr_shift(result.metadata)
    assumed = kaslr_shift_is_assumed(result.metadata)
    if slide is None or assumed:
        note = result.vmcoreinfo
        if note is not None and note.kernel_offset and (not assumed or note_stands(result, note)):
            slide = note.kernel_offset
    if slide is not None:
        result.metadata.setdefault(KASLR_SHIFT_KEY, slide)


def _established_kaslr_slide(
    kaslr_shift: int,
    note: VMCoreinfoFacts | None,
) -> int | None:
    """The KASLR slide this run already holds, or None if no source has one.

    Two rungs, strongest first, and a rung answers only with a non-zero
    slide: zero is ambiguous between a KASLR-disabled kernel and a source
    that could not resolve a base, so it is read as "this rung did not
    answer" and the next one is asked.

    The kallsyms de-shift is the primary source. A vmcoreinfo note's
    ``KERNELOFFSET`` (``kernel_offset``) is the second rung, and *note* is
    the note `select_vmcoreinfo` accepted -- `PipelineResult.vmcoreinfo` --
    never a raw scan result. `Pipeline._merge_vmcoreinfo` publishes *every*
    candidate note to ``result.scan_results`` before selection runs, so a
    note rejected for describing a different kernel, for disagreeing with
    kallsyms about its own displacement, or for stating a ``KERNELOFFSET``
    its symbols contradict is sitting in that list with its offset intact.
    Reading the list took the first entry that carried one, which on a
    two-note dump is a coin toss and on a dump whose only note was rejected
    is a number the run had just decided not to believe. The slide is
    adopted as the run's own frame and then de-shifts every symbol, so on a
    ``CONFIG_KALLSYMS=n`` dump -- where nothing downstream holds an oracle
    -- that is a whole symbol table uniformly misplaced with exit 0.
    Sourcing the rung from the accepted note is what makes "this run
    believes the note" and "this run uses the note's slide" one decision.

    **The hardware anchor is deliberately not a third rung.** It was wired
    in as one on the reasoning that under ``CONFIG_KALLSYMS=n`` with no
    vmcoreinfo note it is the only slide source that exists, and a coarse
    answer beats none. Measurement refutes the premise that it is merely
    coarse. `AnchorResult.kaslr_slide` is
    ``round_down(lowest_IDT_handler, 2 MiB) - link_time_stext``, and the
    lowest IDT handler is ``irq_entries_start``, which the linker places
    wherever the build's ``.entry.text`` lands inside ``.text`` -- at the
    very front on Ubuntu 6.14, but 14 MiB in on 6.1.128 and 18 MiB in on
    6.5.0-41. Against ``KERNELOFFSET`` on five x86-64 dumps the anchor
    over-stated the true slide by 0x0, 0xE00000, 0xE00000, 0xE00000 and
    0x1200000 respectively: right once, and only because that build happens
    to open ``.text`` with the entry stubs. The residual is a per-build
    layout fact, so it is neither constant nor recoverable without the
    symbol table whose absence is the whole premise -- there is no
    correction to apply. A slide is used to relocate *every* symbol, so a
    14 MiB over-statement is not a degraded answer, it is a wrong one, and
    returning None here leaves the stripped-kernel regime honestly without
    a slide rather than silently mis-placed. The anchor's *text base* is
    still consumed, as the plausibility bound `_hardware_anchor_text_base`
    feeds; a bound tolerates the same error a slide cannot.
    """
    if kaslr_shift:
        return kaslr_shift
    if note is not None and note.kernel_offset:
        return note.kernel_offset
    return None
