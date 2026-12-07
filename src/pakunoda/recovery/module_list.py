"""Recover the ``modules`` list head by carving ``struct module`` from raw memory.

``modules`` is the global ``list_head`` linking every loaded ``struct module`` through its
``list`` member; Volatility needs it to enumerate modules, and it is not exported. This is the
no-BTF counterpart of `symbol_synthesis.module_ring`: the ``struct module`` head-region offsets
come from a small layout table, and the search starts from the module structs because without
kallsyms there is no ``init_task`` to anchor a ``.data`` scan on.

``struct module`` candidates are carved first by a physical sweep for the head region every
version of the struct begins with (``state``, ``list``, ``name``). The sentinel is the
``next``/``prev`` value on the ring that lands in the *kernel image* VA window: modules live
in vmalloc/module space, the global head lives in ``.data``, and no other ring member can be
in the image.

The confirmation gate is conclusive or absent. A nominated head is believed only when its
ring closes as a doubly-linked list whose every entry reads as a ``struct module``. That walk
needs VA->PA translation for vmalloc, which a kernel-image delta cannot provide, so without a
page-table walker the outcome is the ``MODULE_LIST_NO_TRANSLATION_WARNING`` refusal: a wrong
``modules`` address would make Volatility walk the wrong list.
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass
from enum import Enum, auto
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.core.reads import read_ptr_at_va
from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment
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

#: ``enum module_state`` (``include/linux/module.h``): LIVE=0, COMING=1, GOING=2,
#: UNFORMED=3, so ``MODULE_STATE_UNFORMED`` is the largest.  LIVE is
#: overwhelmingly common in a live capture, which also means state alone is a
#: weak gate -- zeroed memory passes it -- so the name gate carries the weight.
_MAX_MODULE_STATE = 3

#: Public name for the same bound, shared with `symbol_synthesis.module_ring` so the two
#: gates cannot drift apart.
MAX_MODULE_STATE = _MAX_MODULE_STATE

#: Termination bound for the ring walk. Real module counts are in the low hundreds; this only
#: stops a walk over corrupt data.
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

#: Recorded when the ring runs through memory no injected translation reaches: ``struct
#: module`` lives in vmalloc space, which a kernel-image delta cannot translate, so without a
#: page-table walker the ring cannot be read, only guessed.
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

#: Recorded when no `_MODULE_LAYOUTS` row covers the dump's pointer width. It precedes the
#: sweep and names the architecture as the cause, since the offsets depend on member order
#: and padding and cannot be derived from the width.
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

    Only the members every version of the struct begins with: ``state`` (an int), ``list``
    (two pointers) and ``name`` (``char[MODULE_NAME_LEN]``). The 5.19 ``kernel/module/``
    split and the 6.4 ``module_memory`` refactor changed only later members. Every field but
    ``state_off`` moves with the pointer width, so `_MODULE_LAYOUTS` is keyed on it too.
    """

    state_off: int
    list_off: int
    name_off: int
    name_len: int


#: Known layouts, keyed by ``(inclusive kernel-version-range label, pointer size)``. Past
#: ``state`` every offset moves with the width: ``list`` follows ``state`` across alignment
#: padding (4 bytes on LP64, none on ILP32), ``name`` follows the two ``list`` pointers, and
#: ``name_len`` is ``MODULE_NAME_LEN = 64 - sizeof(unsigned long)``. The rows are read from
#: real builds (the ILP32 row from Volatility 2 ``module.dwarf`` profiles of 2.6.26 and 4.19,
#: which agree), not computed from ``pointer_size``: the values depend on member order and
#: compiler padding, and a width with no row declines (`resolve_module_layout`). ``name_len``
#: stays a literal so it cross-checks the BTF path's ``64 - pointer_size``.
_MODULE_LAYOUTS: Mapping[tuple[str, int], _ModuleLayout] = MappingProxyType(
    {
        ("2.6-6.99", 8): _ModuleLayout(state_off=0, list_off=8, name_off=24, name_len=56),
        ("2.6-6.99", 4): _ModuleLayout(state_off=0, list_off=4, name_off=12, name_len=60),
    }
)

#: The version-range label used when no version hint is given or no range matches it. It
#: selects only the version half of a layout key; the width half never has a default.
_DEFAULT_LAYOUT_LABEL = "2.6-6.99"


def resolve_module_layout(
    version_hint: str | None = None, *, pointer_size: int
) -> _ModuleLayout | None:
    """The `_ModuleLayout` for *version_hint* at *pointer_size*, or None.

    Only *version_hint*'s leading ``major.minor`` is compared; an absent or unmatched version
    falls back to `_DEFAULT_LAYOUT_LABEL`, since the head region has not moved across the
    supported range. An unknown *pointer_size* (bytes, required) returns None, because
    another width's row is wrong rather than coarser.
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

    The result is a runtime VA, de-shifted by the caller. *read_ptr* reads a pointer at a
    *physical* address; *va_to_phys* translates a kernel VA to physical or answers None.
    *va_pa_delta* is the kernel-image mapping delta, applied only inside the image window
    (the head lives in ``.data``), never to vmalloc. *config* is accepted for signature
    uniformity and unused.

    *version_hint* (the kernel release) selects both the ``struct module`` layout
    (`resolve_module_layout`, keyed also on ``arch.pointer_size``) and the generation of the
    kernel-image window; None means the default layout and the architecture's lowest
    candidate window (see `_in_image_window`). *va_bits* is the kernel's virtual-address
    width and only affects the window: on arm64 a 39-bit build's image sits far above the
    48-bit default, so a head tested against the wrong width is never nominated. None means
    the architecture's default width. A pointer width with no layout row refuses before the
    sweep with `MODULE_LIST_UNKNOWN_LAYOUT_WARNING`.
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

    First byte a letter or underscore, the rest ``[A-Za-z0-9_-]``, NUL-terminated within the
    field, at least one character long -- the rule
    ``symbol_synthesis.module_ring._is_plausible_module_name`` applies on the BTF path.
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

    A chunked, pointer-aligned sweep, rejecting each offset on the cheapest check first
    (``state``, then ``name``, then the two ``list`` pointers). An all-zero chunk is skipped:
    zeroed memory passes the state gate (LIVE == 0) but can never hold a name.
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

    Every ``module.list`` entry is in vmalloc/module space, below the window's image-base
    floor. *version_hint* picks the window generation (on arm64 a release above 6.7 links the
    image higher); None takes the lowest, which can misjudge a later kernel only when no
    vmcoreinfo module region anchors the window. *va_bits* picks the address-width layout.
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

    Only the two modules adjacent to the head point at it, so most candidates nominate
    nothing. Ordered by nomination count (a genuine head is named by both neighbours), then by
    address, and capped so noise cannot buy unbounded ring walks. *version_hint* and *va_bits*
    reach `_in_image_window`.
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

    The delta reaches the head in ``.data`` without a walker. It is never applied outside the
    image window (for vmalloc it fabricates garbage), a result must lie in a mapped segment,
    and *version_hint*/*va_bits* must match `_nominated_heads`'s.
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

    CONFIRMED only when the ring closes back on the head, every hop's ``prev`` points at the
    node before it, and every entry reads as a ``struct module``. UNTRANSLATABLE when a node
    has no physical address (vmalloc without a walker; nothing was disproved). Everything
    else is UNCONFIRMED, including an empty ring: every static ``list_head`` in ``.data``
    heads one. *version_hint* and *va_bits* select the window the head was nominated under,
    because a ring node inside it is rejected as no module's ``list`` field.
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
