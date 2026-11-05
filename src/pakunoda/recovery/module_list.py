"""Recover the ``modules`` list head by carving ``struct module`` from raw memory.

``modules`` is the kernel's global ``struct list_head`` linking every loaded
``struct module`` through its ``list`` member.  Volatility needs its address to
enumerate modules, and it is not exported via ksymtab -- so on a dump with
neither BTF nor kallsyms the only way to it is the ring itself.  This module is
the no-BTF sibling of the BTF-driven recovery in ``pakunoda.data_symbols``
(``_scan_for_modules_list`` / ``_walk_module_ring``): the job is the same, but
the ``struct module`` member offsets come from a small versioned layout table
because there is no BTF to supply them, and the search starts from the module
structs rather than from ``init_task``, because without kallsyms there is no
``init_task`` to anchor a ``.data`` scan on.

The shape of the argument is inverted from the BTF-driven twin.  There, the
sentinel is found first (a ``list_head`` near ``init_task``) and the ring is
walked to prove it links modules.  Here, ``struct module`` candidates are
carved first -- a physical sweep for the head region every version of the
struct begins with (``state``, ``list``, ``name``) -- and the sentinel falls
out as the one ``next``/``prev`` value on the ring that lands in the *kernel
image* VA window: modules live in vmalloc/module space, the global head lives
in ``.data``, and no ring member but the head can be in the image.

The confirmation gate is conclusive or absent, never partial.  A nominated
head is believed only when the ring it anchors closes as a doubly-linked list
whose every entry reads as a ``struct module``.  That walk needs VA->PA
translation for vmalloc addresses, which the no-BTF pipeline branch usually
cannot provide (there is no page-table walker, and a kernel-image delta cannot
reach vmalloc) -- so the common honest outcome on that branch is the
``MODULE_LIST_NO_TRANSLATION_WARNING`` refusal, not a guess.  A wrong
``modules`` address makes Volatility walk the wrong list and report confident
nonsense, which is worse than a missing symbol.
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass
from enum import Enum, auto
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment, read_ptr_at_va
from pakunoda.recovery._scan import iter_scan_chunks

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: Provenance tag for the recovered symbol, carried to the caller so a reader
#: can tell a carve-based recovery apart from kallsyms or a BTF-driven one.
PROVENANCE = "module-list carve"

#: ``enum module_state``: LIVE=0, COMING=1, GOING=2, UNFORMED=3.  LIVE is
#: overwhelmingly common in a live capture, which also means state alone is a
#: weak gate -- zeroed memory passes it -- so the name gate carries the weight.
_MAX_MODULE_STATE = 3

#: Public name for the same bound, for the BTF-driven twin in ``data_symbols``
#: (`_has_module_state`), so the two gates cannot drift apart.
MAX_MODULE_STATE = _MAX_MODULE_STATE

#: Termination bound for the ring walk.  Real module counts are in the low
#: hundreds; this only has to stop a walk over corrupt data, and mirrors the
#: bound the BTF-driven twin in ``data_symbols`` uses for the same reason.
_MAX_RING_ENTRIES = 1024

#: Ceiling on carved candidates.  A real dump holds a few hundred modules;
#: thousands of survivors mean the gates are matching noise, and an unbounded
#: list would let a pathological dump turn the scan into a memory sink.
_MAX_CANDIDATES = 8192

#: Ceiling on distinct head nominations actually walked.  Every genuine module
#: ring nominates exactly one head (twice: once from each neighbour), so a
#: dump producing more distinct nominations than this is noise, and walking
#: all of it would be unbounded work for no additional truth.
_MAX_HEAD_CANDIDATES = 8

#: Recorded when the physical sweep carved nothing that reads as a module.
#: Deliberately not templated: there are no counts to report, and a constant
#: returned verbatim lets callers assert it by identity.
MODULE_LIST_NO_CANDIDATES_WARNING = (
    "'modules' was not recovered: no physical offset in the dump reads as a "
    "'struct module' head region (state, name, list pointers), so there is "
    "no module ring to walk."
)

#: Recorded when the ring runs through memory no injected translation reaches.
#:
#: This is the expected refusal on the no-BTF pipeline branch: ``struct
#: module`` lives in vmalloc space, a kernel-image delta cannot translate it,
#: and without a page-table walker nothing else can either.  Declining is the
#: intended outcome -- the ring cannot be read, only guessed.
MODULE_LIST_NO_TRANSLATION_WARNING = (
    "'modules' was withheld, not merely absent: {} carved 'struct module' "
    "candidate(s) nominate a list head in the kernel image, but the ring runs "
    "through vmalloc/module space that no available VA->PA translation can "
    "reach, so the ring cannot be confirmed, only guessed."
)

#: Recorded when every nominated head was readable and still failed the gate.
#: Distinct from the translation refusal because the remedy differs: here the
#: memory was read and the ring did not close as a list of modules, so a
#: better translator would not change the answer.
MODULE_LIST_RING_UNCONFIRMED_WARNING = (
    "'modules' was withheld, not merely absent: {} carved 'struct module' "
    "candidate(s) produced no kernel-image list head whose ring closes as a "
    "doubly-linked list of valid modules. An unconfirmed head would make "
    "Volatility walk the wrong list."
)

#: Recorded when more than one distinct head survived the conclusive gate.
#: The kernel has exactly one ``modules`` ring, so two proven heads mean the
#: dump is being read in a frame that admits impostors, and neither can be
#: preferred over the other on evidence this module holds.
MODULE_LIST_AMBIGUOUS_WARNING = (
    "'modules' was withheld, not merely absent: {} distinct kernel-image list "
    "heads each close a consistent module ring, where exactly one must."
)

#: Recorded when no `_MODULE_LAYOUTS` row covers the dump's pointer width.
#:
#: This refusal precedes the sweep: with no layout there is nothing to carve
#: for.  It names the *architecture* as the cause, which is the point --
#: `resolve_module_layout` used to answer every dump from the 64-bit row and
#: an operator reading a bad result would have blamed the kernel version the
#: table is labelled with, not the pointer width it silently assumed.
MODULE_LIST_UNKNOWN_LAYOUT_WARNING = (
    "'modules' was withheld, not merely absent: no 'struct module' layout is "
    "known for a {}-byte-pointer architecture, so the offsets of 'state', "
    "'list' and 'name' are unknown. They depend on member order and padding, "
    "not on pointer width alone, so they cannot be derived -- and reading the "
    "struct at another width's offsets would walk the module ring into "
    "unrelated memory and report confident nonsense."
)


@dataclass(frozen=True)
class _ModuleLayout:
    """Byte offsets of the head-region members of ``struct module``.

    Only the members every version of the struct begins with: ``state`` (an
    int), ``list`` (two pointers), and ``name`` (``char[MODULE_NAME_LEN]``).
    The 5.19 split of ``kernel/module.c`` into ``kernel/module/`` (which also
    added ``data_layout`` under ``CONFIG_ARCH_WANTS_MODULES_DATA_IN_VMALLOC``)
    and the 6.4 ``module_memory`` refactor both changed only *later* members
    and left this head region alone -- but a future
    divergence is hedged as data in `_MODULE_LAYOUTS`, not as code here.

    Every field here is width-dependent except ``state_off``, which is why
    `_MODULE_LAYOUTS` is keyed on the pointer size as well as the release:
    the padding before ``list``, the two pointers before ``name``, and
    ``MODULE_NAME_LEN`` itself (``64 - sizeof(unsigned long)``) all read
    differently on ILP32 than on LP64.
    """

    state_off: int
    list_off: int
    name_off: int
    name_len: int


#: Known layouts, keyed by ``(inclusive kernel-version-range label, pointer
#: size in bytes)``.  The version half is the label ``"<lo>-<hi>"``; the width
#: half is what makes the row an *answer* rather than a guess, because every
#: offset past ``state`` moves with the pointer width:
#:
#: * ``list`` follows ``state`` (an ``int``) across the padding the following
#:   pointer's alignment demands -- 4 bytes of it on LP64, none on ILP32.
#: * ``name`` follows the two ``list`` pointers.
#: * ``name_len`` is ``MODULE_NAME_LEN``, defined as
#:   ``64 - sizeof(unsigned long)``, so it *shrinks* as the width grows.
#:
#: Both rows are measured, not derived.  The 64-bit row is the one this table
#: has always carried; the 32-bit row was read out of two real Volatility 2
#: ``module.dwarf`` files twelve years apart -- Debian 2.6.26 i386 and Debian
#: 4.19 i686 -- via `pakunoda.recovery.dwarfdump_profile`, which report
#: identical member offsets (0, 4, 12, and a 60-byte ``name`` ending where
#: ``mkobj`` begins at 72) despite disagreeing about ``sizeof(struct module)``
#: itself (576 against 512).  That the head region held still across those two
#: builds is the same stability the 64-bit row rests on.
#:
#: Offsets are deliberately *not* computed from ``pointer_size``.  Arithmetic
#: would be a guess dressed as a derivation: these values depend on member
#: order and on the padding a compiler inserts, neither of which the pointer
#: width determines.  A width with no row here declines (see
#: `resolve_module_layout`), because a wrong offset walks the module ring into
#: unrelated memory and produces confident nonsense that nothing downstream
#: can detect.
#:
#: ``name_len`` is the one column that argument does not cover, since a
#: preprocessor macro has no padding to be surprised by, and
#: ``data_symbols._module_name_len`` does compute it as ``64 - pointer_size``
#: on the BTF path.  It stays a literal here anyway, and the two routes stay
#: separate on purpose.  This row is read the same way its neighbours are --
#: ``TestI386RowMatchesTheDwarfGroundTruth`` pins it as the DWARF gap between
#: ``name`` and ``mkobj``, not against the macro -- so the macro agreeing with
#: the measurement is a cross-check between the BTF and no-BTF regimes rather
#: than one of them restating the other.  Formularising it would turn that
#: check into a tautology.
_MODULE_LAYOUTS: Mapping[tuple[str, int], _ModuleLayout] = MappingProxyType(
    {
        ("2.6-6.99", 8): _ModuleLayout(state_off=0, list_off=8, name_off=24, name_len=56),
        ("2.6-6.99", 4): _ModuleLayout(state_off=0, list_off=4, name_off=12, name_len=60),
    }
)

#: The version-range label used when no version hint is given or no range
#: matches it.  It selects only the *version* half of a layout key; the width
#: half never has a default, because guessing it is the bug this table's
#: two-part key exists to prevent.
_DEFAULT_LAYOUT_LABEL = "2.6-6.99"


def resolve_module_layout(
    version_hint: str | None = None, *, pointer_size: int
) -> _ModuleLayout | None:
    """The `_ModuleLayout` for *version_hint* at *pointer_size*, or None.

    *version_hint* is a kernel release string (``"5.15.0-173-generic"``,
    ``"6.8"``); only its leading ``major.minor`` is compared against the
    inclusive range each `_MODULE_LAYOUTS` label declares.  *pointer_size* is
    the architecture's pointer width in bytes, and it is keyword-only and
    required so that no caller can reach a row without saying which width it
    means -- the LP64 row answering a 32-bit dump was exactly the defect this
    signature forecloses.

    The two halves of the key fail differently, and on purpose.  An absent,
    unparsable, or unmatched *version* falls back to `_DEFAULT_LAYOUT_LABEL`:
    the head region (``state``, ``list``, ``name``) has not moved across the
    supported range, so the version is a refinement the table is prepared to
    do without, and the ring-confirmation gate downstream is what rejects a
    wrong choice.  An unknown *pointer_size* returns None instead, because
    that is a different kind of ignorance: the version selects among shapes
    that happen to agree, while the width selects among shapes that are known
    to differ at every member past the first.  Answering it from another
    width's row is not a coarser answer, it is a wrong one.

    A None return is the caller's cue to decline via
    `MODULE_LIST_UNKNOWN_LAYOUT_WARNING` rather than to substitute a row.
    """
    version = _parse_version(version_hint) if version_hint is not None else None
    if version is not None:
        for (label, width), layout in _MODULE_LAYOUTS.items():
            if width != pointer_size:
                continue
            bounds = _parse_range(label)
            if bounds is not None and bounds[0] <= version <= bounds[1]:
                return layout
    return _MODULE_LAYOUTS.get((_DEFAULT_LAYOUT_LABEL, pointer_size))


def _parse_version(text: str) -> tuple[int, int] | None:
    """``(major, minor)`` from a release string, or None when it has no digits."""
    parts = re.findall(r"\d+", text)
    if not parts:
        return None
    return int(parts[0]), int(parts[1]) if len(parts) > 1 else 0


def _parse_range(
    label: str,
) -> tuple[tuple[int, int], tuple[int, int]] | None:
    """The inclusive ``(lo, hi)`` version bounds a table label declares, or None."""
    lo_text, sep, hi_text = label.partition("-")
    if not sep:
        return None
    lo = _parse_version(lo_text)
    hi = _parse_version(hi_text)
    if lo is None or hi is None:
        return None
    return lo, hi


@dataclass(frozen=True)
class _Candidate:
    """One physical offset that reads as a ``struct module`` head region."""

    phys: int
    next_va: int
    prev_va: int


class _RingVerdict(Enum):
    """What walking one nominated head's ring established."""

    CONFIRMED = auto()
    UNTRANSLATABLE = auto()
    UNCONFIRMED = auto()


def recover_modules_symbol(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> tuple[int | None, str]:
    """Return the ``modules`` head's runtime VA, or None and why it was refused.

    The returned address is a *runtime* VA, matching the convention of the
    other recoveries in this package: the single caller de-shifts it into the
    link frame exactly once, alongside every other recovered address.

    *read_ptr* reads a pointer at a *physical* address; *va_to_phys*
    translates a kernel VA to physical, answering None where it cannot --
    both are injected so the walk is testable against dicts and so this
    module never assumes a translator the no-BTF branch may not have.
    *va_pa_delta* is the kernel-image mapping delta, used only for addresses
    inside the image window (the head lives in ``.data``); it is never
    applied to vmalloc, where a delta is meaningless.  *config* is accepted
    for signature uniformity with the package's other recoveries and unused.

    *version_hint* is the captured kernel's release.  It answers two questions
    at once and both must be asked of the same release: which ``struct
    module`` layout to read (`resolve_module_layout`, whose other half of the
    key is ``arch.pointer_size``, supplied here), and which generation of
    the kernel-image window separates the head from the modules on its ring.
    None means the release is unknown, leaving the default layout and the
    lowest of the architecture's candidate windows -- lowest rather than
    narrowest, the candidates being equally wide, and wrong in both directions
    rather than merely stricter, as `_in_image_window` sets out.

    A pointer width with no layout row refuses before the sweep, with
    `MODULE_LIST_UNKNOWN_LAYOUT_WARNING`: unlike the release, the width cannot
    fall back on a default, because the head-region offsets differ at every
    member past ``state``.

    *va_bits* is the kernel's virtual-address width, the other half of that
    same key: the release picks the link-base generation, the width picks the
    layout that generation sits in.  Only the window question consumes it --
    the ``struct module`` layout moves with the *pointer* width, which is
    ``arch.pointer_size`` and a different quantity: arm64 varies its address
    width across builds while its pointers stay 8 bytes wide.  It is load
    bearing on arm64, where a 39-bit build
    (Android GKI) puts its image at ``0xffffffc008000000`` while the 48-bit
    default window sits at ``0xffff800008000000``, so a head measured against
    the wrong width is never nominated however right the release was.  None
    means the architecture's default width, which is exactly the behaviour
    every caller had before this parameter existed.
    """
    del config  # accepted for uniformity with sibling recoveries; nothing here is tunable
    layout = resolve_module_layout(version_hint, pointer_size=arch.pointer_size)
    if layout is None:
        return None, MODULE_LIST_UNKNOWN_LAYOUT_WARNING.format(arch.pointer_size)
    candidates = _scan_module_candidates(dump, arch, layout)
    if not candidates:
        return None, MODULE_LIST_NO_CANDIDATES_WARNING

    to_phys = _delta_backed_translator(
        dump,
        arch,
        va_to_phys,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
    )
    confirmed, translation_blocked = _tally_rings(
        dump,
        arch,
        candidates,
        layout,
        read_ptr,
        to_phys,
        va_bits=va_bits,
        version_hint=version_hint,
    )
    return _modules_verdict(confirmed, translation_blocked, len(candidates))


def _tally_rings(
    dump: MemoryDump,
    arch: ArchDefinition,
    candidates: list[_Candidate],
    layout: _ModuleLayout,
    read_ptr: Callable[[int], int | None],
    to_phys: Callable[[int], int | None],
    *,
    va_bits: int | None,
    version_hint: str | None,
) -> tuple[list[int], bool]:
    """Walk every nominated head's ring.

    Returns the confirmed heads, and whether any walk lacked translation.
    """
    confirmed: list[int] = []
    translation_blocked = False
    for head_va in _nominated_heads(arch, candidates, va_bits=va_bits, version_hint=version_hint):
        verdict = _confirm_ring(
            dump,
            arch,
            head_va,
            layout,
            read_ptr,
            to_phys,
            va_bits=va_bits,
            version_hint=version_hint,
        )
        if verdict is _RingVerdict.CONFIRMED:
            confirmed.append(head_va)
        elif verdict is _RingVerdict.UNTRANSLATABLE:
            translation_blocked = True
    return confirmed, translation_blocked


def _modules_verdict(
    confirmed: list[int], translation_blocked: bool, candidate_count: int
) -> tuple[int | None, str]:
    """Accept the single confirmed head, or the refusal that explains why not."""
    if len(confirmed) == 1:
        logger.debug(
            "modules=%#x: ring confirmed from %d carved struct-module candidate(s)",
            confirmed[0],
            candidate_count,
        )
        return confirmed[0], PROVENANCE
    if len(confirmed) > 1:
        return None, MODULE_LIST_AMBIGUOUS_WARNING.format(len(confirmed))
    if translation_blocked:
        return None, MODULE_LIST_NO_TRANSLATION_WARNING.format(candidate_count)
    return None, MODULE_LIST_RING_UNCONFIRMED_WARNING.format(candidate_count)


def _looks_like_module_name(raw: bytes) -> bool:
    """Whether *raw* holds a plausible ``struct module.name`` value.

    First byte a letter or underscore, the rest ``[A-Za-z0-9_-]``,
    NUL-terminated within the field, at least one character long.  This is a
    deliberate reimplementation of the rule the BTF-driven twin applies in
    ``pakunoda.data_symbols._is_plausible_module_name`` -- restated here
    rather than imported because that function is private to its module.
    """
    nul = raw.find(0)
    if nul < 1:
        return False  # empty, or not NUL-terminated within the field
    name = raw[:nul]
    return name[0] in _NAME_FIRST_BYTES and all(b in _NAME_BYTES for b in name[1:])


_NAME_FIRST_BYTES = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_NAME_BYTES = _NAME_FIRST_BYTES | frozenset(b"0123456789-")


def _frame_size(layout: _ModuleLayout, ptr_size: int) -> int:
    """Bytes of one candidate frame: everything the three gates read."""
    return max(
        layout.state_off + 4,
        layout.list_off + 2 * ptr_size,
        layout.name_off + layout.name_len,
    )


def _scan_module_candidates(
    dump: MemoryDump, arch: ArchDefinition, layout: _ModuleLayout
) -> list[_Candidate]:
    """Carve every physical offset that reads as a ``struct module`` head.

    A chunked, pointer-aligned sweep in the style of the aligned-prefix
    iterator in ``recovery.hardware_anchors``: each aligned offset is
    rejected on the cheapest check first (``state``, then ``name``, then the
    two ``list`` pointers), and an all-zero chunk is skipped outright --
    zeroed memory passes the state gate (LIVE == 0) but can never hold a
    name, so nothing in it can survive.
    """
    frame = _frame_size(layout, arch.pointer_size)
    candidates: list[_Candidate] = []
    for base, chunk in iter_scan_chunks(dump, frame, arch.pointer_size):
        if chunk.count(0) == len(chunk):
            continue
        _collect_candidates(candidates, base, chunk, arch, layout, frame)
        if len(candidates) >= _MAX_CANDIDATES:
            logger.debug(
                "module carve stopped at %d candidates: the gates are "
                "matching noise, and more of it proves nothing",
                len(candidates),
            )
            break
    return candidates


def _collect_candidates(
    candidates: list[_Candidate],
    base: int,
    chunk: bytes,
    arch: ArchDefinition,
    layout: _ModuleLayout,
    frame: int,
) -> None:
    """Append every surviving frame in *chunk*, cheapest rejection first."""
    state_at = struct.Struct(arch.struct_format("I")).unpack_from
    ptr_at = struct.Struct(arch.pointer_format).unpack_from
    step = arch.pointer_size
    name_off, name_end = layout.name_off, layout.name_off + layout.name_len
    for off in range(0, len(chunk) - frame + 1, step):
        if state_at(chunk, off + layout.state_off)[0] > _MAX_MODULE_STATE:
            continue
        if not _looks_like_module_name(chunk[off + name_off : off + name_end]):
            continue
        next_va = arch.mask_pointer(ptr_at(chunk, off + layout.list_off)[0])
        prev_va = arch.mask_pointer(ptr_at(chunk, off + layout.list_off + step)[0])
        if not (arch.is_kernel_va(next_va) and arch.is_kernel_va(prev_va)):
            continue
        candidates.append(_Candidate(phys=base + off, next_va=next_va, prev_va=prev_va))
        if len(candidates) >= _MAX_CANDIDATES:
            return


def _in_image_window(
    arch: ArchDefinition,
    va: int,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> bool:
    """Whether *va* lies in the kernel image, where the ``modules`` head must.

    The discriminator this whole recovery turns on: every ``module.list``
    entry is in vmalloc/module space, and the one ring member in the image
    window is the global head in ``.data``.  That separation is now enforced
    by the window's own floor, which starts at the image base rather than at
    the start of module space, so a module address falls below the window
    instead of merely failing to reach its ceiling.  The discriminator used to
    rest entirely on that ceiling being narrow, which made it an accident of
    one constant's size; it is now a property of where the window begins.

    *version_hint* is the captured kernel's release, and it picks which
    generation of that window applies.  It is load bearing on arm64, where a
    release strictly above 6.7 links the image 1.875 GiB higher while module
    space keeps its own start: the base moves by the growth in
    ``MODULES_VSIZE``, from 128 MiB to 2 GiB, not by the 2 GiB itself.  A 6.7
    release still takes the pre-growth base, because the architecture treats
    the whole 6.2-to-6.7 span as ambiguous and answers it with the lower
    generation.  The wrong generation puts the genuine head outside the window
    and this recovery nominates nothing at all.  None asks the architecture for
    the lowest of its candidate windows.  Lowest, not narrowest: both
    candidates are exactly as wide as each other, both carrying
    ``_AARCH64_IMAGE_REACH``, so the choice is safe because either one is
    narrower than the union spanning them, not because one is narrower than the
    other.  What it leaves is a two-sided error rather than a conservative one:
    on a post-6.6 image that window sits a generation too low, so it refuses
    the genuine head and fails closed, and it accepts a module address in that
    same band as image and fails open.  Both directions need a dump with no
    vmcoreinfo and no readable release -- an Android GKI build -- because a
    note stating a module region anchors the window on the measured
    ``MODULES_END`` and never consults the generation at all.

    *va_bits* is the address width, and it selects the layout the generation is
    read within -- the second half of the key the release opens.  A 39-bit
    arm64 build's image window is 0x7fc000000000 *above* the 48-bit one
    -- 0xffffffc0... against 0xffff8000... -- so a width-less test on such a
    dump places the genuine head outside the window
    for the same reason the wrong generation does.  None asks for the
    architecture's default width, which is what this test used to do always.
    """
    return arch.is_kernel_image_va(va, va_bits=va_bits, kernel_version=version_hint)


def _nominated_heads(
    arch: ArchDefinition,
    candidates: list[_Candidate],
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> list[int]:
    """Distinct image-window VAs the candidates' ring pointers nominate.

    Only the two modules adjacent to the head point at it, so most candidates
    nominate nothing.  Ordered by nomination count (a genuine head is named
    twice, once by each neighbour) then by address for determinism, and
    capped so noise cannot buy unbounded ring walks.

    *version_hint* and *va_bits* both reach `_in_image_window` and together
    decide which VAs are eligible to be nominated at all.
    """
    counts: dict[int, int] = {}
    for candidate in candidates:
        for va in (candidate.next_va, candidate.prev_va):
            if _in_image_window(arch, va, va_bits=va_bits, version_hint=version_hint):
                counts[va] = counts.get(va, 0) + 1
    ordered = sorted(counts, key=lambda va: (-counts[va], va))
    return ordered[:_MAX_HEAD_CANDIDATES]


def _delta_backed_translator(
    dump: MemoryDump,
    arch: ArchDefinition,
    va_to_phys: Callable[[int], int | None],
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> Callable[[int], int | None]:
    """Extend *va_to_phys* with the image delta, for image-window VAs only.

    The head lives in ``.data``, which a kernel-image delta translates even
    when no walker-backed *va_to_phys* exists.  The delta is never applied
    outside the image window -- for vmalloc it fabricates plausible garbage
    -- and a delta result is only trusted when it lands inside a mapped
    physical segment.

    *version_hint* and *va_bits* must be the same release and width
    `_nominated_heads` was given.  The two windows have to agree: a head
    nominated under one generation or width and then handed to a translator
    using another is refused translation and reported as untranslatable, which
    reads as a missing walker rather than as the disagreement it is.
    """

    def to_phys(va: int) -> int | None:
        phys = va_to_phys(va)
        if phys is not None:
            return phys
        if va_pa_delta is None or not _in_image_window(
            arch, va, va_bits=va_bits, version_hint=version_hint
        ):
            return None
        candidate = arch.mask_pointer(va) - va_pa_delta
        if candidate < 0 or containing_segment(dump, candidate) is None:
            return None
        return candidate

    return to_phys


def _confirm_ring(
    dump: MemoryDump,
    arch: ArchDefinition,
    head_va: int,
    layout: _ModuleLayout,
    read_ptr: Callable[[int], int | None],
    to_phys: Callable[[int], int | None],
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> _RingVerdict:
    """Walk the ring anchored at *head_va*; conclusive confirmation or refusal.

    CONFIRMED only when the ring closes back on the head, every hop's
    ``prev`` points at the node before it (doubly-linked consistency across
    every hop, which subsumes the two-hop minimum), and every entry reads as
    a ``struct module``.  UNTRANSLATABLE when a node's VA has no physical
    address -- the vmalloc-without-a-walker case, reported separately because
    nothing was disproved.  Everything else is UNCONFIRMED: the memory was
    read and the ring did not close as a list of modules.

    An empty ring (``head.next == head``) is UNCONFIRMED, not confirmed: a
    ring with no modules on it proves nothing about what the head is, and
    every static ``list_head`` in ``.data`` heads one.

    *version_hint* and *va_bits* together select the same image window the head
    was nominated under, because the walk rejects a ring node that falls inside
    it: a wider or lower window here would refuse a genuine module's ``list``
    field, and a narrower one would let a second static ``list_head`` pass as a
    module.
    """
    head = _read_ring_head(arch, head_va, read_ptr, to_phys)
    if isinstance(head, _RingVerdict):
        return head
    first, head_prev = head
    node = arch.mask_pointer(first)
    expected_prev = head_va
    for _ in range(_MAX_RING_ENTRIES):
        if node == head_va:
            return _closing_verdict(arch, head_va, head_prev, expected_prev)
        hop = _follow_ring_node(
            dump,
            arch,
            node,
            expected_prev,
            layout,
            read_ptr,
            to_phys,
            va_bits=va_bits,
            version_hint=version_hint,
        )
        if isinstance(hop, _RingVerdict):
            return hop
        expected_prev, node = node, arch.mask_pointer(hop)
    return _RingVerdict.UNCONFIRMED


def _read_ring_head(
    arch: ArchDefinition,
    head_va: int,
    read_ptr: Callable[[int], int | None],
    to_phys: Callable[[int], int | None],
) -> tuple[int, int] | _RingVerdict:
    """The head's raw ``(next, prev)``, or the verdict when either is unreadable."""
    first = read_ptr_at_va(head_va, read_ptr, to_phys)
    head_prev = read_ptr_at_va(head_va + arch.pointer_size, read_ptr, to_phys)
    if first is None or head_prev is None:
        if to_phys(head_va) is None:
            return _RingVerdict.UNTRANSLATABLE
        return _RingVerdict.UNCONFIRMED
    return first, head_prev


def _closing_verdict(
    arch: ArchDefinition, head_va: int, head_prev: int, expected_prev: int
) -> _RingVerdict:
    """The verdict once the walk is back at the head: confirmed only if closed and non-empty."""
    closed_and_nonempty = arch.mask_pointer(head_prev) == expected_prev and expected_prev != head_va
    return _RingVerdict.CONFIRMED if closed_and_nonempty else _RingVerdict.UNCONFIRMED


def _follow_ring_node(
    dump: MemoryDump,
    arch: ArchDefinition,
    node: int,
    expected_prev: int,
    layout: _ModuleLayout,
    read_ptr: Callable[[int], int | None],
    to_phys: Callable[[int], int | None],
    *,
    va_bits: int | None,
    version_hint: str | None,
) -> int | _RingVerdict:
    """Check one ring *node* as a module's ``list`` field.

    Returns its raw ``next``, or the verdict that ends the walk.
    """
    if _in_image_window(arch, node, va_bits=va_bits, version_hint=version_hint):
        # a module's list field cannot be in the image
        return _RingVerdict.UNCONFIRMED
    node_phys = to_phys(node)
    if node_phys is None:
        return _RingVerdict.UNTRANSLATABLE
    if not _reads_as_module(dump, arch, node_phys - layout.list_off, layout):
        return _RingVerdict.UNCONFIRMED
    node_next = read_ptr(node_phys)
    node_prev = read_ptr(node_phys + arch.pointer_size)
    if node_next is None or node_prev is None:
        return _RingVerdict.UNCONFIRMED
    if arch.mask_pointer(node_prev) != expected_prev:
        return _RingVerdict.UNCONFIRMED
    return node_next


def _reads_as_module(
    dump: MemoryDump, arch: ArchDefinition, module_phys: int, layout: _ModuleLayout
) -> bool:
    """Whether the bytes at *module_phys* read as a ``struct module`` head."""
    if module_phys < 0:
        return False
    try:
        state = dump.read_u32(module_phys + layout.state_off, arch.endianness)
        name = dump.read(module_phys + layout.name_off, layout.name_len)
    except OutOfBoundsError:
        return False
    return state <= _MAX_MODULE_STATE and _looks_like_module_name(name)
