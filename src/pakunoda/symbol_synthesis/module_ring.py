"""The ``modules`` list-head scan and the module ring walk."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from itertools import compress
from operator import and_
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, Endianness, merge_spans
from pakunoda.core.reads import decode_pointer, read_ptr_at_va
from pakunoda.recovery._reads import read_phys_or_none
from pakunoda.recovery.module_list import MAX_MODULE_STATE

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump


from pakunoda._logging import synthesis_logger as logger
from pakunoda.symbol_synthesis.readers import _page_memo_translator

#: Appended to `_scan_for_modules_list`'s *refusal_sink* when more than one
#: candidate ring passed the conclusive walk.
#:
#: The kernel has exactly one ``modules`` ring, so two rings that each read as
#: loaded modules mean the scan is looking at a frame that admits impostors,
#: and neither head can be preferred over the other on the evidence held here.
#: The tie is reported rather than broken by proximity to ``init_task``.
MODULES_AMBIGUOUS_WARNING = (
    "'modules' was withheld, not merely absent: {} distinct list_head "
    "candidates near init_task each anchor a ring whose every entry reads as "
    "a loaded module, where exactly one must. Neither can be preferred over "
    "the other on the evidence this scan holds. Vol3 lsmod/check_modules will "
    "report no modules rather than pick one of them and walk it."
)


def _list_prev_off(arch: ArchDefinition, list_prev_off: int | None) -> int:
    """``offsetof(struct list_head, prev)``: the BTF figure, else one pointer in."""
    return arch.pointer_size if list_prev_off is None else list_prev_off


# ------------------------------------------------------------------
# Scan for modules list_head in .data section
# ------------------------------------------------------------------

# The kernel loader normalises a module name to an identifier, so
# `struct module.name` is alphanumerics plus `_`/`-`.  Requiring that
# rather than mere printability is what rejects a `task_struct.comm`
# such as `kworker/0:1`, whose `/` and `:` are not legal here.
_MODULE_NAME_BYTES = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


# Termination bound for the ring walk.  Real module counts are in the
# low hundreds; this only has to stop a walk over corrupt data.
_MAX_MODULE_RING = 1024


def _module_name_len(ptr_size: int) -> int:
    """Kernel ``MODULE_NAME_LEN``, defined as ``64 - sizeof(unsigned long)``.

    Derived rather than assumed: it is 56 on LP64 and 60 on a 32-bit
    kernel, and getting it wrong makes a name that fills the field read as
    unterminated, which rejects the whole ring.
    """
    return 64 - ptr_size


def _is_plausible_module_name(name: bytes) -> bool:
    """Whether *name* could be a `struct module.name` value."""
    return bool(name) and all(b in _MODULE_NAME_BYTES for b in name)


def _read_module_name(
    dump: MemoryDump,
    mod_list_phys: int,
    mod_list_off: int,
    mod_name_off: int,
    name_len: int,
) -> bytes | None:
    """Read the name of the module whose `list` member is at *mod_list_phys*."""
    mod_base_phys = mod_list_phys - mod_list_off
    if mod_base_phys < 0:
        return None
    try:
        raw = dump.read(mod_base_phys + mod_name_off, name_len)
    except Exception:
        return None
    nul = raw.find(b"\x00")
    if nul < 1:
        return None
    return raw[:nul]


#: ``enum module_state`` as stored, one compiled `struct.Struct` per byte order:
#: `_has_module_state` runs once per ring member.
_MODULE_STATE_FORMATS: Mapping[Endianness, struct.Struct] = MappingProxyType(
    {order: struct.Struct(f"{order.value}I") for order in Endianness},
)


def _has_module_state(
    dump: MemoryDump,
    arch: ArchDefinition,
    mod_list_phys: int,
    mod_list_off: int,
    state_off: int,
) -> bool:
    """Whether the `struct module` whose `list` is at *mod_list_phys* holds a valid ``state``.

    Rejects rings of other structures with a name at the same offset (a USB FunctionFS
    ``ffs_devices`` ring, for one), whose ``state`` slot holds a kernel pointer. ``enum
    module_state`` (LIVE, COMING, GOING, plus UNFORMED from 3.8; unchanged since) shares its
    bound with the carve in `recovery.module_list`.
    """
    try:
        raw = dump.read(mod_list_phys - mod_list_off + state_off, 4)
        state = _MODULE_STATE_FORMATS[arch.endianness].unpack(raw)[0]
    except Exception:
        return False
    return bool(state <= MAX_MODULE_STATE)


def _walk_module_ring(
    probe: _ModuleRingProbe,
    sentinel_va: int,
    first_entry_va: int,
) -> int | None:
    """Count the modules on the ring anchored at *sentinel_va*, read through *probe*.

    The count when the ring closes on the sentinel and *every* member reads as a `struct
    module`, else None: any static `list_head` heads a consistent ring, and an `ftrace_events`
    member can carry printable bytes at the `name` offset. Each member must also appear once
    and lie outside the kernel image (`module_alloc` never returns image memory); the
    sentinel, a static `.data` object, is exempt, since the loop returns on it first.

    *probe.in_image* is `VirtualTranslator.in_image_window`, which prefers the image range
    established for this dump: a derived window contains a non-KASLR x86_64 kernel's
    `MODULES_VADDR`, and ``MapRegime.IMAGE`` never occurs on x86-32, whose linear window
    contains the image. A member *probe* cannot translate makes this decline.
    """
    dump, arch, layout = probe.dump, probe.arch, probe.layout
    ptr_fmt, ptr_size = arch.pointer_format, arch.pointer_size
    name_len = _module_name_len(ptr_size)
    seen: set[int] = set()
    entry_va = first_entry_va
    for count in range(1, _MAX_MODULE_RING + 1):
        if probe.in_image(entry_va) or entry_va in seen:
            return None
        seen.add(entry_va)
        entry_phys = probe.va_to_phys(entry_va)
        if entry_phys is None or entry_phys < 0:
            return None
        next_va = _next_module_on_ring(
            dump,
            arch,
            entry_phys,
            ptr_fmt,
            ptr_size,
            layout.list_off,
            layout.name_off,
            name_len,
            layout.state_off,
        )
        if next_va is None or next_va == sentinel_va:
            return None if next_va is None else count
        entry_va = next_va
    return None


def _next_module_on_ring(
    dump: MemoryDump,
    arch: ArchDefinition,
    entry_phys: int,
    ptr_fmt: str,
    ptr_size: int,
    mod_list_off: int,
    mod_name_off: int,
    name_len: int,
    mod_state_off: int | None,
) -> int | None:
    """The masked ``list.next`` of the ring member at *entry_phys*, or None.

    None when the member does not read as a ``struct module`` (an
    unterminated or non-identifier name, or an out-of-range ``state`` when
    *mod_state_off* is known) or its ``next`` cannot be read. Positional
    parameters on purpose: this runs once per ring member inside
    `_walk_module_ring`'s loop.
    """
    name = _read_module_name(dump, entry_phys, mod_list_off, mod_name_off, name_len)
    if name is None or not _is_plausible_module_name(name):
        return None
    if mod_state_off is not None and not _has_module_state(
        dump,
        arch,
        entry_phys,
        mod_list_off,
        mod_state_off,
    ):
        return None
    try:
        raw_next = struct.unpack(ptr_fmt, dump.read(entry_phys, ptr_size))[0]
    except Exception:
        return None
    return arch.mask_pointer(raw_next)


def _scan_for_modules_list(
    probe: _ModuleRingProbe,
    init_task_phys: int,
    *,
    va_pa_delta: int,
    extra_ranges: Sequence[tuple[int, int]] = (),
    has_regime: Callable[[int], bool] | None = None,
    refusal_sink: list[str] | None = None,
    validated_sink: list[int] | None = None,
) -> int | None:
    """The runtime VA of the ``modules`` list_head, found by scanning ``.data``, or None.

    A head's first entry must point back (``prev``) and its whole ring read as modules
    (:func:`_walk_module_ring`). *va_pa_delta* gives the sentinel's runtime VA; *probe*
    translates members wherever they live; *has_regime* drops first entries no regime
    claims. ±4 MiB around *init_task_phys* is scanned first, and *extra_ranges* (physical
    ``[start, end)``) only when that validates nothing, so a rival ring beyond a radius
    that validated one goes unseen. Exactly one ring must validate in
    the answering stage: more goes to *refusal_sink* as :data:`MODULES_AMBIGUOUS_WARNING`;
    *validated_sink* receives every head that validated there.
    """
    validating = _first_validating_stage(
        probe,
        _modules_scan_stages(init_task_phys, extra_ranges, probe.arch.pointer_size),
        va_pa_delta=va_pa_delta,
        next_ok=_first_entry_filter(probe.in_image, has_regime),
    )
    if validated_sink is not None:
        validated_sink.extend(validating)
    return _single_validating_ring(validating, refusal_sink)


def _first_entry_filter(
    in_image: Callable[[int], bool],
    has_regime: Callable[[int], bool] | None,
) -> Callable[[int], bool]:
    """The prefilter on a candidate's first entry (``list.next``).

    `ring_length` rejects an image-resident first entry before anything else;
    asked here once per distinct value instead of once per candidate.
    """

    def first_entry_ok(word: int) -> bool:
        return not in_image(word) and (has_regime is None or has_regime(word))

    return first_entry_ok


def _first_validating_stage(
    probe: _ModuleRingProbe,
    stages: Sequence[Sequence[tuple[int, int]]],
    *,
    va_pa_delta: int,
    next_ok: Callable[[int], bool],
) -> list[int]:
    """The validating heads of the first stage in *stages* that has any, else []."""
    validating: list[int] = []
    for ranges in stages:
        validating = _validating_module_heads(
            probe,
            ranges,
            va_pa_delta=va_pa_delta,
            next_ok=next_ok,
        )
        if validating:
            break
    return validating


def _validating_module_heads(
    probe: _ModuleRingProbe,
    ranges: Sequence[tuple[int, int]],
    *,
    va_pa_delta: int,
    next_ok: Callable[[int], bool],
) -> list[int]:
    """Runtime VAs of every slot in *ranges* heading a ring *probe* accepts."""
    validating: list[int] = []
    slots = _list_head_slots(probe.dump, probe.arch, ranges, next_ok=next_ok)
    for candidate_phys, next_m, prev_m in slots:
        # Sentinel is in .data (kernel image), so use the image delta.
        candidate_va = candidate_phys + va_pa_delta
        if next_m == candidate_va and prev_m == candidate_va:
            continue  # empty list -- indistinguishable from any other here
        ring_len = probe.ring_length(candidate_va, next_m)
        if ring_len is None:
            continue
        validating.append(candidate_va)
        logger.debug(
            "modules candidate at phys %#x (VA %#x, modules on ring=%d)",
            candidate_phys,
            candidate_va,
            ring_len,
        )
    return validating


def _single_validating_ring(
    validating: list[int],
    refusal_sink: list[str] | None,
) -> int | None:
    """The one validating head, or None (reporting ambiguity to *refusal_sink*)."""
    if len(validating) > 1:
        if refusal_sink is not None:
            refusal_sink.append(MODULES_AMBIGUOUS_WARNING.format(len(validating)))
        return None
    if not validating:
        return None
    logger.info(
        "Found modules list_head via .data scan: VA=%#x "
        "(the only candidate whose whole ring reads as modules)",
        validating[0],
    )
    return validating[0]


#: Bytes the ``modules`` prefilter unpacks per read. Chunked so a range that
#: crosses an unreadable stretch loses one chunk rather than the whole range.
_MODULES_SCAN_CHUNK = 1 << 20


#: The first-stage radius around init_task. The data window is added to it,
#: never substituted for it, so a ``modules`` inside this radius is found
#: whatever the window covers.
_MODULES_LEGACY_RADIUS = 4 * 1024 * 1024


def _modules_scan_ranges(
    init_task_phys: int,
    extra_ranges: Sequence[tuple[int, int]],
    pointer_size: int,
) -> list[tuple[int, int]]:
    """Merged, pointer-aligned physical ``[start, end)`` ranges the scan reads."""
    legacy = (init_task_phys - _MODULES_LEGACY_RADIUS, init_task_phys + _MODULES_LEGACY_RADIUS)
    return merge_spans(
        [
            (max(0, start - start % pointer_size), end)
            for start, end in (legacy, *extra_ranges)
            if end > start
        ]
    )


def _modules_scan_stages(
    init_task_phys: int,
    extra_ranges: Sequence[tuple[int, int]],
    pointer_size: int,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """The legacy radius, then whatever *extra_ranges* add beyond it."""
    legacy = _modules_scan_ranges(init_task_phys, (), pointer_size)
    widened = _modules_scan_ranges(init_task_phys, extra_ranges, pointer_size)
    return legacy, _spans_outside(widened, legacy)


def _spans_outside(
    spans: Sequence[tuple[int, int]],
    excluded: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    """The parts of *spans* (``[start, end)``) that no span in *excluded* covers."""
    remaining = list(spans)
    for cut_start, cut_end in excluded:
        remaining = [
            piece
            for start, end in remaining
            for piece in ((start, min(end, cut_start)), (max(start, cut_end), end))
            if piece[1] > piece[0]
        ]
    return remaining


def _list_head_slots(
    dump: MemoryDump,
    arch: ArchDefinition,
    ranges: Sequence[tuple[int, int]],
    *,
    next_ok: Callable[[int], bool] | None = None,
) -> Iterator[tuple[int, int, int]]:
    """``(phys, next, prev)`` for every pointer-aligned slot holding two kernel VAs.

    The per-slot test runs in C (`set` membership mapped over the unpacked
    words), so widening the window to the data span costs unpack time rather
    than a Python iteration per slot. *next_ok* further filters ``next``, once
    per distinct value.
    """
    for range_start, range_end in ranges:
        for chunk_start in range(range_start, range_end, _MODULES_SCAN_CHUNK):
            span = min(_MODULES_SCAN_CHUNK, range_end - chunk_start)
            words = _read_words(dump, arch, chunk_start, span)
            for index in _kernel_pointer_pairs(words, arch, next_ok=next_ok):
                yield (
                    chunk_start + index * arch.pointer_size,
                    arch.mask_pointer(words[index]),
                    arch.mask_pointer(words[index + 1]),
                )


def _read_words(
    dump: MemoryDump,
    arch: ArchDefinition,
    start: int,
    span: int,
) -> tuple[int, ...]:
    """Pointer words at ``[start, start + span)`` plus one past it, if readable."""
    size = arch.pointer_size
    for length in (span + size, span):
        raw = read_phys_or_none(dump, start, length)
        if raw is None:
            continue
        count = len(raw) // size
        return struct.unpack_from(arch.struct_format(f"{count}{arch.pointer_format[-1]}"), raw)
    return ()


def _kernel_pointer_pairs(
    words: Sequence[int],
    arch: ArchDefinition,
    *,
    next_ok: Callable[[int], bool] | None = None,
) -> list[int]:
    """Indices ``i`` where ``words[i]`` and ``words[i + 1]`` are both kernel VAs.

    *next_ok*, when given, must also accept ``words[i]``; it is asked once per
    distinct value, so it costs set-building time rather than a call per slot.
    """
    kernel_values = {word for word in set(words) if word and arch.is_kernel_va(word)}
    next_values = (
        kernel_values if next_ok is None else {word for word in kernel_values if next_ok(word)}
    )
    next_flags = map(next_values.__contains__, words)
    prev_flags = map(kernel_values.__contains__, words[1:])
    return list(compress(range(len(words) - 1), map(and_, next_flags, prev_flags)))


@dataclass(frozen=True)
class ModuleRingLayout:
    """The byte offsets the module-ring proof reads, from BTF."""

    #: ``offsetof(struct module, list)``.
    list_off: int
    #: ``offsetof(struct module, name)``.
    name_off: int
    #: ``offsetof(struct list_head, prev)``; None means one pointer in.
    list_prev_off: int | None = None
    #: ``offsetof(struct module, state)``; None skips the state check.
    state_off: int | None = None


@dataclass(frozen=True)
class _ModuleRingProbe:
    """Judges whether a ``list_head`` heads the loaded-module ring.

    Shared by the scan and the code-xref route so both apply the same proof:
    ``next->prev`` points back, the first name reads as a module, and then
    :func:`_walk_module_ring` reads the whole ring.
    """

    dump: MemoryDump
    arch: ArchDefinition
    va_to_phys: Callable[[int], int | None]
    layout: ModuleRingLayout
    in_image: Callable[[int], bool]

    @classmethod
    def memoized(
        cls,
        dump: MemoryDump,
        arch: ArchDefinition,
        va_to_phys: Callable[[int], int | None],
        layout: ModuleRingLayout,
        in_image: Callable[[int], bool],
    ) -> _ModuleRingProbe:
        """A probe whose *va_to_phys* is memoised per page (`_page_memo_translator`)."""
        return cls(dump, arch, _page_memo_translator(va_to_phys, arch.page_size), layout, in_image)

    @property
    def prev_off(self) -> int:
        """``offsetof(struct list_head, prev)``: the BTF figure, else one pointer in."""
        return _list_prev_off(self.arch, self.layout.list_prev_off)

    def ring_length(self, head_va: int, first_va: int) -> int | None:
        """Modules on the ring from *head_va* via *first_va*, or None if not one.

        An image-resident first entry is rejected before any translation (no `struct module` lives
        in the image), which spares a page-table walk for every static ``list_head`` in ``.data``.
        The first entry's name is judged by the walk itself, as its first member.
        """
        if self._linked_first_entry(head_va, first_va) is None:
            return None
        return _walk_module_ring(self, head_va, first_va)

    def _linked_first_entry(self, head_va: int, first_va: int) -> int | None:
        """*first_va*'s physical address, if it is off-image and its ``prev`` is *head_va*."""
        if self.in_image(first_va):
            return None
        first_phys = self._non_negative_phys(first_va)
        if first_phys is None:
            return None
        if self._read_ptr(first_phys + self.prev_off) != head_va:
            return None
        return first_phys

    def accepts_head(self, head_va: int) -> bool:
        """Whether the ring headed at *head_va* reads as loaded modules."""
        first = self.read_ptr_at_va(head_va)
        return first is not None and self.ring_length(head_va, first) is not None

    def read_ptr_at_va(self, va: int) -> int | None:
        """The pointer stored at *va* (`decode_pointer`: 0 for NULL), or None."""
        return read_ptr_at_va(va, self._read_ptr, self._non_negative_phys)

    def _non_negative_phys(self, va: int) -> int | None:
        """*va*'s physical address, or None when untranslatable or negative."""
        phys = self.va_to_phys(va)
        return None if phys is None or phys < 0 else phys

    def _read_ptr(self, phys: int) -> int | None:
        return decode_pointer(read_phys_or_none(self.dump, phys, self.arch.pointer_size), self.arch)
