"""Select and cross-validate a vmcoreinfo note, then read facts out of it.

:class:`~pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner` finds notes and
parses their text. It cannot decide whether a note belongs to the kernel that
produced the dump, because that judgement needs the banner and the kallsyms
table, neither of which a scanner has. This module makes that decision.

The decision is not academic. Page cache holds files, files hold vmcoreinfo,
and a dump can therefore carry a note describing a kernel that is not running:
the same corpus that supplies the good notes also supplies a page-cached
`/boot/System.map` and copies of kernel source containing the literal
``OSRELEASE=``. Accepting the wrong note would poison the symbol table with
addresses from another build, which is exactly the class of confidently-wrong
answer the project treats as worse than a missing symbol.

Two checks decide it, and both are cheap:

* the note's ``OSRELEASE`` must equal the release the banner reports, and
* every symbol the note shares with the kallsyms table must be displaced by one
  single constant -- the KASLR offset. On ``debian-12-arm64`` 14 of the note's
  15 symbols are comparable and all 14 agree at exactly ``+0x40000``, which the
  note itself states as ``KERNELOFFSET=40000``.

That second check also supplies the offset on kernels too old to print
``KERNELOFFSET``, so the two paths share one derivation rather than one being a
special case of the other.

The fifteenth symbol is the reason :func:`_static_kernel_symbols` exists.
``SYMBOL(mem_section)`` reports ``0xffff0001fee30380`` where ground truth has
``0xffff800009a48f00``: ``mem_section`` is a pointer variable under
``SPARSEMEM_EXTREME``, and the kernel prints what it points at rather than
where it lives. No name list can anticipate the next symbol with that shape, so
every symbol is range-checked instead and the ones that cannot be static
kernel symbols are dropped.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Collection, Iterator, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.scan_result import ScanResult

logger = logging.getLogger(__name__)

#: `artifact_type` the scanner stamps on a parsed note.
VMCOREINFO_ARTIFACT = "vmcoreinfo"

#: The ``task_struct`` members below which no synthesized profile can list
#: processes: the process name and the two identifiers the structural probe
#: checks, plus the list node the walk threads. A note that omits any of these
#: cannot seed `generators.vmcoreinfo_types`, so both that generator and the
#: `note_declares_task_layout` pre-check read this one set rather than restating
#: it. Named here, in the module that owns the note's parsed shape, so the
#: generator imports it downward (generators -> core) rather than core reaching
#: up into generators.
LOAD_BEARING_TASK_MEMBERS: tuple[str, ...] = ("comm", "pid", "tasks")

#: The immutable empty mapping the offset/size fields default to, so a note that
#: published neither still yields a fully-formed `VMCoreinfoFacts`. A single
#: shared instance because it carries no state and cannot be mutated -- a
#: `default_factory` here would only manufacture indistinguishable empties.
_EMPTY_MAPPING: Mapping[str, int] = MappingProxyType({})
_EMPTY_NESTED_MAPPING: Mapping[str, Mapping[str, int]] = MappingProxyType({})


@dataclass(frozen=True)
class VMCoreinfoFacts:
    """One accepted vmcoreinfo note, with its symbols in the link frame.

    ``symbols`` is de-shifted and range-checked, so it can be merged into the
    ISF symbol table directly. ``numbers`` is left raw, because its entries are
    layout constants rather than addresses and no single frame applies to them.
    """

    osrelease: str
    kernel_offset: int
    symbols: Mapping[str, int]
    numbers: Mapping[str, int]
    page_size: int | None
    #: True when the note was checked against kallsyms rather than accepted on
    #: its ``OSRELEASE`` alone. Consumers that would act destructively on a bad
    #: note should require this; consumers filling gaps need not.
    cross_validated: bool
    #: Number of symbols the agreement check actually compared.
    compared_symbols: int
    #: ``{struct_name: {field_name: byte_offset}}`` from the note's ``OFFSET()``
    #: lines, left in the frame the kernel printed them in. Offsets are
    #: intra-struct displacements, not addresses, so no KASLR shift applies and
    #: the values are used verbatim -- unlike ``symbols``, which is de-shifted.
    #: Empty when the note published no ``OFFSET()`` line.
    #: The `default_factory` returns the one shared immutable empty rather than
    #: a fresh dict, and the proxy is immutable so sharing one instance is safe.
    #: Not because a bare default would be refused -- it would not.  Checked on
    #: CPython 3.14.6: `dataclasses` rejects a default only when its *class*
    #: sets ``__hash__ = None``, and `mappingproxy` has a real ``__hash__``
    #: slot that raises only when the mapping it wraps is unhashable, so
    #: ``struct_offsets: Mapping[...] = _EMPTY_NESTED_MAPPING`` is accepted
    #: verbatim.  The factory is kept because it spells both defaulted fields
    #: the same way; either form yields the same shared proxy, since the lambda
    #: closes over the module constant and builds nothing.  See
    #: `_EMPTY_NESTED_MAPPING` above, which states the same fact from the other
    #: side.
    struct_offsets: Mapping[str, Mapping[str, int]] = field(
        default_factory=lambda: _EMPTY_NESTED_MAPPING
    )
    #: ``{struct_name: size_in_bytes}`` from the note's ``SIZE()`` lines. Empty
    #: when the note published no ``SIZE()`` line.
    struct_sizes: Mapping[str, int] = field(default_factory=lambda: _EMPTY_MAPPING)

    def member_offset(self, struct: str, field_name: str) -> int | None:
        """The byte offset of ``struct.field``, or ``None`` when unpublished.

        A single lookup point so a consumer never has to know the note's
        two-level ``{struct: {field: offset}}`` shape, and so "the note did not
        publish this struct" and "…did not publish this field" collapse to the
        one answer a caller can act on: the offset is unavailable.
        """
        return self.struct_offsets.get(struct, {}).get(field_name)

    def struct_size(self, struct: str) -> int | None:
        """The byte size of ``struct``, or ``None`` when unpublished."""
        return self.struct_sizes.get(struct)

    @property
    def kimage_voffset(self) -> int | None:
        """AArch64 kernel-image VA-to-PA delta, ``phys = va - kimage_voffset``.

        Not the path that computes the image delta. Both this and `phys_base`
        below are arch-blind convenience readers: each names one architecture's
        key, so a caller holding a note reads whichever one it happens to think
        of and can read AArch64's key off an x86_64 note. The live path is
        `core.translate.published_image_delta`, which hands the raw ``numbers``
        map to `ArchDefinition.image_delta_from_vmcoreinfo` and lets the
        architecture name its own key. Keep the two in step if either changes.
        """
        return self.numbers.get("kimage_voffset")

    @property
    def phys_base(self) -> int | None:
        """x86_64 physical base of the kernel text mapping.

        The x86_64 half of the pair described on `kimage_voffset` above, and
        the same caution applies: this states a load base, not a delta.
        `X86_64Arch.image_delta_from_vmcoreinfo` is what turns it into one, by
        subtracting it from ``__START_KERNEL_map``.
        """
        return self.numbers.get("phys_base")

    @property
    def phys_offset(self) -> int | None:
        """AArch64 ``PHYS_OFFSET`` -- the physical address the linear map starts at."""
        return self.numbers.get("PHYS_OFFSET")

    @property
    def va_bits(self) -> int | None:
        """Virtual address width, stated outright rather than derived from TCR."""
        return self.numbers.get("VA_BITS")

    @property
    def la57_enabled(self) -> bool | None:
        """x86_64 5-level paging, or None when the note does not say.

        None and False are different answers: a kernel that does not publish
        ``pgtable_l5_enabled`` has told us nothing, and guessing 4-level for it
        would be the same class of error this module exists to prevent.
        """
        value = self.numbers.get("pgtable_l5_enabled")
        return None if value is None else bool(value)

    @property
    def modules_range(self) -> tuple[int, int] | None:
        """``[MODULES_VADDR, MODULES_END)``, AArch64 only.

        Absent from every x86_64 note measured, so callers must treat None as
        "this architecture does not publish it" rather than as an error.
        """
        return self._range("MODULES_VADDR", "MODULES_END")

    @property
    def vmalloc_range(self) -> tuple[int, int] | None:
        """``[VMALLOC_START, VMALLOC_END)``, AArch64 only."""
        return self._range("VMALLOC_START", "VMALLOC_END")

    def _range(self, low_key: str, high_key: str) -> tuple[int, int] | None:
        low = self.numbers.get(low_key)
        high = self.numbers.get(high_key)
        if low is None or high is None or high <= low:
            return None
        return (low, high)


def _static_kernel_symbols(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    *,
    kernel_release: str | None = None,
) -> dict[str, int]:
    """Keep only entries that could be the address of a static kernel symbol.

    Drops anything outside the kernel image, which is what separates a genuine
    ``SYMBOL()`` address from a pointer value the kernel printed under a symbol
    name. See the module docstring on ``mem_section``.

    *kernel_release* is the release the note claims to describe. It settles the
    second half of the key `kernel_image_va_range` needs: the address width
    picks the layout, and the release picks the link-base generation within it,
    on an architecture whose image base moved between kernel versions. None
    means the generation is unstated rather than old, and the architecture then
    answers with the lowest of its candidate windows -- narrower than their
    union, though no narrower than any one of them, since candidates sharing a
    reach are equally wide. Such a floor keeps entries a decisive release would
    have dropped, which is the direction this filter should fail in: a survivor
    is still made to agree on a single displacement with kallsyms before it
    decides anything, while an entry wrongly dropped here is simply gone from
    that agreement.

    Only the window's low bound is applied, because its top is a stopgap on
    every architecture that has to state one and an address above it is
    therefore unusual rather than impossible. An architecture that cannot state
    the window at all at this width excludes nothing on those grounds: it has
    published no floor, and inventing one would reject a note on an assumption
    instead of on a measurement. The kernel-VA test still runs, and it is the
    half of this filter that never depended on the image window.
    """
    window = arch.kernel_image_va_range(kernel_version=kernel_release)
    floor = None if window is None else window[0]
    return {
        name: address
        for name, address in symbols.items()
        if arch.is_kernel_va(address) and (floor is None or arch.mask_pointer(address) >= floor)
    }


def _resolve_kernel_offset(
    note_symbols: Mapping[str, int],
    kallsyms: Mapping[str, int],
    stated_offset: int | None,
) -> tuple[int | None, int, str | None]:
    """Return ``(offset, compared, rejection)`` for one candidate note.

    The offset is the displacement from the note's runtime frame to the link
    frame kallsyms is already expressed in. When the note states it, the shared
    symbols must confirm it; when the note does not, the shared symbols supply
    it. Either way a single constant must explain every comparison, because two
    different displacements mean the two tables describe two different kernels.
    """
    shared = sorted(note_symbols.keys() & kallsyms.keys())
    deltas = {note_symbols[name] - kallsyms[name] for name in shared}
    if not shared:
        if stated_offset is None:
            return None, 0, "no KERNELOFFSET and no symbol overlap with kallsyms"
        return stated_offset, 0, None

    if len(deltas) > 1:
        return (
            None,
            len(shared),
            _distinct_displacements_rejection(note_symbols, kallsyms, shared, len(deltas)),
        )

    measured = deltas.pop()
    if stated_offset is not None and stated_offset != measured:
        return (
            None,
            len(shared),
            (
                f"KERNELOFFSET {stated_offset:#x} contradicts the {measured:#x} "
                f"measured over {len(shared)} shared symbols"
            ),
        )
    return measured, len(shared), None


def _distinct_displacements_rejection(
    note_symbols: Mapping[str, int],
    kallsyms: Mapping[str, int],
    shared: Sequence[str],
    distinct: int,
) -> str:
    """The rejection `_resolve_kernel_offset` gives when no one displacement fits.

    Samples the displacement of the first four *shared* names, so the reason
    shows the disagreement rather than merely asserting it.
    """
    sample = ", ".join(f"{name}={note_symbols[name] - kallsyms[name]:+#x}" for name in shared[:4])
    return (
        f"{distinct} distinct displacements against kallsyms over "
        f"{len(shared)} shared symbols ({sample})"
    )


def note_declares_task_layout(results: Sequence[ScanResult]) -> bool:
    """Whether any parsed note publishes enough to synthesize ``task_struct``.

    A cheap pre-check reading only what the scanner already parsed: a note must
    carry ``SIZE(task_struct)`` and an ``OFFSET()`` for every
    `LOAD_BEARING_TASK_MEMBERS` member. It gates the expensive kallsyms scan the
    cross-validation needs, so a dump whose notes cannot seed a profile -- the
    common case -- never pays for it. Kept here rather than in the pipeline so
    the two-level ``metadata["offsets"]`` shape stays this module's concern.
    """
    for result in results:
        if result.artifact_type != VMCOREINFO_ARTIFACT:
            continue
        offsets = result.metadata.get("offsets")
        sizes = result.metadata.get("sizes")
        if not (isinstance(offsets, dict) and isinstance(sizes, dict)):
            continue
        task_offsets = offsets.get("task_struct")
        if (
            "task_struct" in sizes
            and isinstance(task_offsets, dict)
            and all(member in task_offsets for member in LOAD_BEARING_TASK_MEMBERS)
        ):
            return True
    return False


def _vmcoreinfo_notes(
    results: Sequence[ScanResult],
) -> Iterator[tuple[ScanResult, str]]:
    """Each vmcoreinfo note among *results*, with its ``OSRELEASE`` ("" if unstated)."""
    for result in results:
        if result.artifact_type == VMCOREINFO_ARTIFACT:
            yield result, str(result.metadata.get("osrelease", ""))


def select_vmcoreinfo(
    results: Sequence[ScanResult],
    *,
    arch: ArchDefinition,
    kernel_release: str,
    kallsyms_symbols: Mapping[str, int],
) -> tuple[VMCoreinfoFacts | None, tuple[str, ...]]:
    """Pick the note that describes the running kernel, or none.

    *kallsyms_symbols* must already be de-shifted into the link frame, which is
    what the pipeline holds by the time this runs. *kernel_release* may be
    empty when no banner was recovered; the release check is then skipped and
    the symbol agreement carries the decision alone.

    Returns the accepted facts and the reasons every rejected candidate was
    rejected, so a caller can surface why a note that plainly exists in the
    dump was not used.
    """
    rejections: list[str] = []
    for result, osrelease in _vmcoreinfo_notes(results):
        verdict = _judge_note(result, osrelease, arch, kernel_release, kallsyms_symbols)
        if isinstance(verdict, VMCoreinfoFacts):
            return verdict, tuple(rejections)
        if verdict is not None:
            rejections.append(verdict)
    return None, tuple(rejections)


def _judge_note(
    result: ScanResult,
    osrelease: str,
    arch: ArchDefinition,
    kernel_release: str,
    kallsyms_symbols: Mapping[str, int],
) -> VMCoreinfoFacts | str | None:
    """`select_vmcoreinfo`'s verdict on one note: facts, a rejection, or None.

    None means the note states no ``OSRELEASE`` and is skipped without a
    recorded reason; a string is the reason it was rejected.
    """
    if not osrelease:
        return None
    if kernel_release and osrelease != kernel_release:
        return (
            f"note at {result.offset:#x} describes {osrelease!r}, "
            f"not the running {kernel_release!r}"
        )
    raw_symbols = result.metadata.get("symbols")
    note_symbols = _static_kernel_symbols(
        _dict_or_empty(raw_symbols), arch, kernel_release=kernel_release or None
    )
    offset, compared, rejection = _resolve_kernel_offset(
        note_symbols, kallsyms_symbols, _int_or_none(result.metadata.get("kernel_offset"))
    )
    if offset is None:
        return f"note at {result.offset:#x}: {rejection}"
    return _accept_note(result, osrelease, note_symbols, offset, compared, arch, kernel_release)


def _accept_note(
    result: ScanResult,
    osrelease: str,
    note_symbols: Mapping[str, int],
    offset: int,
    compared: int,
    arch: ArchDefinition,
    kernel_release: str,
) -> VMCoreinfoFacts:
    """The `VMCoreinfoFacts` of a note that passed both checks, logged as accepted.

    The note's symbols are moved into the link frame by *offset* and
    range-checked again there.
    """
    link_symbols = _link_frame_symbols(note_symbols, offset, arch, kernel_release)
    facts = VMCoreinfoFacts(
        osrelease=osrelease,
        kernel_offset=offset,
        symbols=MappingProxyType(link_symbols),
        numbers=MappingProxyType(dict(_dict_or_empty(result.metadata.get("numbers")))),
        page_size=_int_or_none(result.metadata.get("pagesize")),
        cross_validated=compared > 0,
        compared_symbols=compared,
        struct_offsets=_frozen_struct_offsets(result.metadata.get("offsets")),
        struct_sizes=_frozen_struct_sizes(result.metadata.get("sizes")),
    )
    logger.info(
        "Accepted vmcoreinfo at %#x: %s, KASLR %#x, %d symbols (%d cross-checked against kallsyms)",
        result.offset,
        osrelease,
        offset,
        len(link_symbols),
        compared,
    )
    return facts


def _link_frame_symbols(
    note_symbols: Mapping[str, int],
    offset: int,
    arch: ArchDefinition,
    kernel_release: str,
) -> dict[str, int]:
    """*note_symbols* moved into the link frame by *offset*, range-checked again."""
    return _static_kernel_symbols(
        {name: address - offset for name, address in note_symbols.items()},
        arch,
        kernel_release=kernel_release or None,
    )


def _dict_or_empty(value: object) -> Mapping[Any, Any]:
    """*value* itself when it is a dict, else an empty dict."""
    return value if isinstance(value, dict) else {}


def _int_or_none(value: object) -> int | None:
    """*value* when it is an int, else None."""
    return value if isinstance(value, int) else None


def _frozen_struct_offsets(raw_offsets: object) -> Mapping[str, Mapping[str, int]]:
    """A note's ``OFFSET()`` map, frozen two levels deep; non-dict structs dropped."""
    if not isinstance(raw_offsets, dict):
        return _EMPTY_NESTED_MAPPING
    return MappingProxyType(
        {
            struct: MappingProxyType(dict(fields))
            for struct, fields in raw_offsets.items()
            if isinstance(fields, dict)
        }
    )


def _frozen_struct_sizes(raw_sizes: object) -> Mapping[str, int]:
    """A note's ``SIZE()`` map, frozen."""
    if not isinstance(raw_sizes, dict):
        return _EMPTY_MAPPING
    return MappingProxyType(dict(raw_sizes))


@dataclass(frozen=True)
class RunningKernelNote:
    """The running kernel's vmcoreinfo note, read *before* kallsyms is chosen.

    Only the running kernel writes its vmcoreinfo note (``crash_save_vmcoreinfo``
    fills it at boot, in the kernel's own memory), so when RAM also holds a
    second, non-running kernel image -- a page-cached ``vmlinuz``, a kexec
    staging copy, an un-relocated boot image of another build -- the note is the
    one artefact that says which of the images is live. Address order says
    nothing of the kind, and that is what every "lowest copy first" tie-break
    upstream of kallsyms falls back on.

    ``symbols`` stays in the *runtime* frame the kernel printed it in, filtered
    to static kernel symbols, because it is compared against raw kallsyms
    decodes that have not been de-shifted yet. ``kernel_offset`` is the note's
    stated ``KERNELOFFSET``, None when the kernel did not print one.
    """

    osrelease: str
    kernel_offset: int | None
    symbols: Mapping[str, int]
    note_phys: int
    #: The note's raw ``NUMBER()`` map, unfiltered. Carried so a consumer can
    #: ask the architecture for the kernel-image delta it states
    #: (`core.translate.published_image_delta` reads exactly this attribute),
    #: which is what turns a runtime ``SYMBOL()`` address into a physical one
    #: before any kallsyms table exists. Empty when the note printed none.
    numbers: Mapping[str, int] = field(default_factory=lambda: _EMPTY_MAPPING)


def running_kernel_note(
    results: Sequence[ScanResult],
    *,
    arch: ArchDefinition,
    releases: Collection[str],
) -> RunningKernelNote | None:
    """The note naming the running kernel among *releases*, or None.

    The pre-kallsyms counterpart of `select_vmcoreinfo`: it picks between
    kernel images before any table exists to cross-check the note against.

    *releases* are the releases the banner scan found. A note whose
    ``OSRELEASE`` names none of them is not evidence about any image this run
    can choose between (a ``%s`` format string, a page-cached note of a kernel
    not otherwise present), and two notes naming two different candidate
    releases cancel out: either way the answer is None and the caller keeps its
    address-order behaviour.

    Several notes naming the one release must also agree with each other: a
    warm reboot into the same kernel can leave the previous boot's note in
    RAM, same ``OSRELEASE`` but a different ``KERNELOFFSET`` and symbol
    values (`_same_release_notes_disagree`). Which of the two is live cannot
    be told from the notes alone, so that is ambiguous too, and answers None
    with a logged reason. Byte-identical copies of one note agree, and pass.
    """
    notes = [note for note, osrelease in _vmcoreinfo_notes(results) if osrelease in releases]
    if len({str(note.metadata["osrelease"]) for note in notes}) != 1:
        return None
    disagreement = _same_release_notes_disagree(notes)
    if disagreement is not None:
        logger.warning(
            "%d vmcoreinfo notes name %s but disagree on %s; not choosing "
            "the running kernel image from them",
            len(notes),
            notes[0].metadata["osrelease"],
            disagreement,
        )
        return None
    return _running_kernel_note_from(notes[0], arch)


def _running_kernel_note_from(note: ScanResult, arch: ArchDefinition) -> RunningKernelNote:
    """The `RunningKernelNote` *note* yields, its symbols kept in the runtime frame."""
    osrelease = str(note.metadata["osrelease"])
    return RunningKernelNote(
        osrelease=osrelease,
        kernel_offset=_int_or_none(note.metadata.get("kernel_offset")),
        symbols=MappingProxyType(
            _static_kernel_symbols(
                _dict_or_empty(note.metadata.get("symbols")),
                arch,
                kernel_release=osrelease,
            )
        ),
        note_phys=note.offset,
        numbers=MappingProxyType(dict(_dict_or_empty(note.metadata.get("numbers")))),
    )


def _same_release_notes_disagree(notes: Sequence[ScanResult]) -> str | None:
    """What decisive fact *notes* state differently, or None when they agree.

    Decisive means the facts the note is consumed for: ``KERNELOFFSET`` and
    the symbol values. A fact one note omits is not a disagreement -- a
    partial copy is not evidence of another boot.
    """
    offsets = {
        stated for note in notes if isinstance(stated := note.metadata.get("kernel_offset"), int)
    }
    if len(offsets) > 1:
        return "KERNELOFFSET (" + ", ".join(f"{o:#x}" for o in sorted(offsets)) + ")"
    seen: dict[str, object] = {}
    for note in notes:
        symbols = note.metadata.get("symbols")
        for name, value in (symbols if isinstance(symbols, dict) else {}).items():
            if seen.setdefault(name, value) != value:
                return f"SYMBOL({name})"
    return None


def note_agrees_with_table(
    note: RunningKernelNote, table_symbols: Mapping[str, int]
) -> bool | None:
    """Whether a raw kallsyms decode is the table of the kernel *note* describes.

    None when the two share no symbol, so there is nothing to judge. Otherwise
    one displacement must explain every shared symbol (`_resolve_kernel_offset`,
    the check `select_vmcoreinfo` applies) and it must be one of the two frames
    the running kernel's table can be decoded in: zero for a table decoded in
    the runtime frame, or the note's ``KERNELOFFSET`` for one decoded in the
    link frame (the Linux 7.0 self-relative shape). A table of a different
    build fails the first test, because its symbols moved by different amounts;
    an un-relocated copy of the same build decoded against the link base with
    no stated offset to compare it to cannot be told apart and is accepted.
    """
    measured, compared, _rejection = _resolve_kernel_offset(note.symbols, table_symbols, None)
    if compared == 0:
        return None
    if measured is None:
        return False
    return note.kernel_offset is None or measured in (0, note.kernel_offset)
