"""The ``modules`` list-head scan and the module ring walk.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from itertools import compress
from operator import and_
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import ArchDefinition, Endianness, merge_spans
from pakunoda.recovery._reads import (
    decode_pointer,
    read_phys_or_none,
)
from pakunoda.recovery.module_list import MAX_MODULE_STATE

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.readers import _page_memo_translator

#: Appended to `_scan_for_modules_list`'s *refusal_sink* when more than one
#: candidate ring passed the conclusive walk.
#:
#: The kernel has exactly one ``modules`` ring, so two rings that each read as
#: loaded modules mean the scan is looking at a frame that admits impostors,
#: and neither head can be preferred over the other on the evidence held here.
#: R112: multiplicity used to be resolved by proximity to ``init_task`` -- the
#: nearest validating candidate won and the rest were never walked -- which
#: made a second validating ring invisible rather than disqualifying. Two dumps
#: in the corpus carry one, so the tie is real and has to be reported as a
#: refusal.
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

    A ring check alone cannot tell a module from a structure that keeps a
    name at the same offset from its list entry: on Pixel 7 Android the USB
    FunctionFS ``ffs_devices`` ring ("ptp", "mtp", "adb") passed every other
    check and was published as `modules` (R249). Its slot at ``state`` holds
    a kernel pointer, never a small enum value. ``enum module_state`` (LIVE,
    COMING, GOING, plus UNFORMED from 3.8; unchanged since) shares its bound
    with the carve in `recovery.module_list`.
    """
    try:
        raw = dump.read(mod_list_phys - mod_list_off + state_off, 4)
        state = _MODULE_STATE_FORMATS[arch.endianness].unpack(raw)[0]
    except Exception:
        return False
    return bool(state <= MAX_MODULE_STATE)


def _walk_module_ring(
    dump: MemoryDump,
    arch: ArchDefinition,
    sentinel_va: int,
    first_entry_va: int,
    *,
    ptr_fmt: str,
    ptr_size: int,
    va_to_phys: Any,
    mod_list_off: int,
    mod_name_off: int,
    in_image: Callable[[int], bool],
    mod_state_off: int | None = None,
) -> int | None:
    """Count the modules on the ring anchored at *sentinel_va*.

    Returns the entry count when the ring closes back on the sentinel and
    *every* entry reads as a `struct module`, otherwise None.

    Checking one entry is not enough, because any static `list_head` in
    `.data` heads a perfectly consistent doubly-linked ring.  The decoy
    that motivated this walk is `ftrace_events`, whose members are
    `trace_event_call` structs beginning with their own `list` at offset
    0; the first of them happened to carry printable bytes at the module
    `name` offset, which was all the previous single-entry check asked
    for.  Requiring the whole ring to close and every name on it to be
    identifier-like rejects it, and rejected all 109 candidates the scan
    produced on the one dump that needs this path.

    Every ring *member* must additionally live outside the kernel image.
    A `struct module` is allocated by `module_alloc`, which never returns
    image memory, so an image-resident member proves the ring is a chain
    of static structures -- the `ftrace_events` / `event_initcall_finish`
    class -- and not the module list.  The test is deliberately never
    applied to *sentinel_va*: `modules` itself is a static `.data` object
    and is image-resident by definition. The residency test runs on members
    only: the loop returns on the sentinel before reaching it, so the
    sentinel's own image residency never disqualifies it. A member seen twice
    is rejected as well -- a ring that closes on itself, not on the sentinel.

    *in_image* is `core.translate.VirtualTranslator.in_image_window`
    rather than the architecture's window helper, because the translator
    prefers the *measured* image range whenever one was published.  A
    derived window is an approximation that a non-KASLR x86_64 kernel
    falsifies -- its `MODULES_VADDR` of `0xffffffffa0000000` sits inside
    the derived image range, so every real module address would classify
    as image-resident and the true ring would be the one rejected.

    It is also deliberately not ``regime_of(va) is MapRegime.IMAGE``, which
    is what this test used to be.  That spelling reads False for an
    image-resident address on any architecture whose linear window contains
    its image window, and x86-32 is exactly that architecture: lowmem
    ``[0xc0000000, 0xcffeffff]`` contains the image ``[0xc0100000,
    0xcc0fffff]``, ``regime`` tests linear first, and so ``MapRegime.IMAGE``
    never occurs there.  Because IMAGE is the *reject* condition here, that
    made the test fail **open** on i386 -- a decoy ring of static
    ``.data`` structures, the ``ftrace_events`` class this whole walk exists
    to reject, was no longer rejected by residency.  The predicate asks the
    image window directly and restores the rejection.

    A consequence worth stating: on current kernels `struct module` lives
    inside the module's own image in vmalloc space, which the caller's
    kernel-image delta cannot translate, so entries read as garbage and
    this returns None.  Declining is the intended outcome -- an unproven
    `modules` address makes Volatility walk the wrong list and report
    confident nonsense, which is worse than a missing symbol.
    """
    name_len = _module_name_len(ptr_size)
    seen: set[int] = set()
    entry_va = first_entry_va
    for count in range(1, _MAX_MODULE_RING + 1):
        if in_image(entry_va) or entry_va in seen:
            return None
        seen.add(entry_va)
        entry_phys = va_to_phys(entry_va)
        if entry_phys is None or entry_phys < 0:
            return None
        next_va = _next_module_on_ring(
            dump,
            arch,
            entry_phys,
            ptr_fmt,
            ptr_size,
            mod_list_off,
            mod_name_off,
            name_len,
            mod_state_off,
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
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    mod_list_off: int,
    mod_name_off: int,
    *,
    va_to_phys: Any,
    va_pa_delta: int,
    in_image: Callable[[int], bool],
    refusal_sink: list[str] | None = None,
    extra_ranges: Sequence[tuple[int, int]] = (),
    list_prev_off: int | None = None,
    has_regime: Callable[[int], bool] | None = None,
    validated_sink: list[int] | None = None,
    mod_state_off: int | None = None,
) -> int | None:
    """Find the ``modules`` list_head by scanning .data near init_task.

    The ``modules`` global is a ``list_head`` sentinel linking all
    loaded ``struct module`` instances via their ``list`` member.
    We validate candidates by following ``next`` to a putative
    module, then checking that its ``name`` field is printable
    ASCII and its ``list.prev`` points back to the sentinel
    (doubly-linked consistency).

    Those checks establish only that the candidate heads *a* consistent
    ring, which every static ``list_head`` in ``.data`` also does, so a
    surviving candidate is then handed to :func:`_walk_module_ring` to
    confirm that the whole ring reads as modules.  Without that step the
    scan picked ``event_initcall_finish`` on a
    ``CONFIG_KALLSYMS_ALL=n`` ARM64 kernel -- a ``trace_event_call`` on
    the ``ftrace_events`` chain, 0x468 bytes from ``init_task`` and so
    closer than the real sentinel -- which made Volatility's ``lsmod``
    report 1293 trace events instead of 44 modules.

    *va_to_phys* translates kernel VAs to physical addresses across every
    regime the ring crosses, so a simple kernel-image delta is insufficient.
    On current kernels ``struct module`` is embedded in the module's own
    ``module_alloc`` allocation in vmalloc space, which only a page-table
    walk resolves; on kernels old enough to have kmalloc'd it separately it
    lands in the linear map instead. Either way it is not in the image, which
    is what the residency test below relies on.

    *va_pa_delta* is the kernel-image mapping offset, used only for
    the sentinel itself (which lives in ``.data``).

    *in_image* is forwarded to :func:`_walk_module_ring`, which uses it
    to reject a ring whose members are kernel-image resident.

    *list_prev_off* is ``offsetof(struct list_head, prev)`` from BTF, or the
    pointer size when the caller has none.

    *has_regime*, when given, prefilters first entries to VAs some mapping
    regime claims (`VirtualTranslator.regime`). A ``struct module`` lives in
    vmalloc or the linear map, never outside every window (vmemmap, the
    fixmap), so this only spares the walks such a candidate would cost.

    *extra_ranges* are physical ``[start, end)`` spans scanned in addition to
    ±4 MiB around init_task -- in practice the shared data window. On
    alma-8/alma-9/rocky-9 ``modules`` sits +4.12..+4.17 MiB above init_task,
    just past the old fixed radius, which is why the radius alone missed it.

    The scan runs in two stages, and the second only when the first is empty.
    The legacy ±4 MiB radius is scanned first; *extra_ranges* (less the part
    the radius already covered) are read only when no ring validated there.
    Reading the 32 MiB window unconditionally multiplied the walked candidates
    roughly 4x (86k to 379k slots on debian-12 arm64) to answer a question the
    radius had already settled on every dump it covers. The cost of that
    choice is stated here rather than hidden: window-wide ambiguity detection
    runs only when the legacy radius is empty, so a second validating ring
    lying in the window beyond a radius that validated exactly one is never
    seen.

    Every candidate that passes the cheap structural filters is walked,
    and the symbol is published only when exactly one ring validates within
    the stage that answered. Multiplicity is a finding, not a tie to be
    broken: the kernel has one ``modules`` ring, so a second validating ring
    means the scan cannot tell which head is real, and the reason is
    appended to *refusal_sink* as :data:`MODULES_AMBIGUOUS_WARNING`.  A scan
    that validates nothing appends nothing, leaving the caller's own choice
    of cause intact.

    *validated_sink*, when given, receives every head that validated in the
    answering stage -- the rivals behind an ambiguity, so a caller holding
    independent evidence can check it against exactly this set.

    Returns the runtime VA of the sentinel, or None.
    """
    probe = _ModuleRingProbe(
        dump,
        arch,
        _page_memo_translator(va_to_phys, arch.page_size),
        mod_list_off=mod_list_off,
        mod_name_off=mod_name_off,
        in_image=in_image,
        prev_off=_list_prev_off(arch, list_prev_off),
        state_off=mod_state_off,
    )
    validating = _first_validating_stage(
        dump,
        arch,
        probe,
        _modules_scan_stages(init_task_phys, extra_ranges, arch.pointer_size),
        va_pa_delta=va_pa_delta,
        next_ok=_first_entry_filter(in_image, has_regime),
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
    dump: MemoryDump,
    arch: ArchDefinition,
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
            dump,
            arch,
            probe,
            ranges,
            va_pa_delta=va_pa_delta,
            next_ok=next_ok,
        )
        if validating:
            break
    return validating


def _validating_module_heads(
    dump: MemoryDump,
    arch: ArchDefinition,
    probe: _ModuleRingProbe,
    ranges: Sequence[tuple[int, int]],
    *,
    va_pa_delta: int,
    next_ok: Callable[[int], bool],
) -> list[int]:
    """Runtime VAs of every slot in *ranges* heading a ring *probe* accepts."""
    validating: list[int] = []
    for candidate_phys, next_m, prev_m in _list_head_slots(dump, arch, ranges, next_ok=next_ok):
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


#: The radius the scan has always covered around init_task. The data window is
#: added to it, never substituted for it, so no dump that hit inside this
#: radius before can lose ``modules`` to a window that misses it.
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
class _ModuleRingProbe:
    """Judges whether a ``list_head`` heads the loaded-module ring.

    Shared by the scan and the code-xref route so both apply the same proof:
    ``next->prev`` points back, the first name reads as a module, and then
    :func:`_walk_module_ring` reads the whole ring.
    """

    dump: MemoryDump
    arch: ArchDefinition
    va_to_phys: Callable[[int], int | None]
    mod_list_off: int
    mod_name_off: int
    in_image: Callable[[int], bool]
    #: ``offsetof(struct list_head, prev)``, from BTF where the caller has it.
    prev_off: int
    #: ``offsetof(struct module, state)`` from BTF; None skips the state check.
    state_off: int | None = None

    def ring_length(self, head_va: int, first_va: int) -> int | None:
        """Modules on the ring from *head_va* via *first_va*, or None if not one.

        An image-resident first entry is rejected before any translation: the
        walk would reject it anyway (no `struct module` lives in the image),
        and on a 32 MiB window it spares a page-table walk for every static
        ``list_head`` in ``.data``. The first entry's name is judged by the
        walk itself, as its first member.
        """
        if self._linked_first_entry(head_va, first_va) is None:
            return None
        return _walk_module_ring(
            self.dump,
            self.arch,
            head_va,
            first_va,
            ptr_fmt=self.arch.pointer_format,
            ptr_size=self.arch.pointer_size,
            va_to_phys=self.va_to_phys,
            mod_list_off=self.mod_list_off,
            mod_name_off=self.mod_name_off,
            in_image=self.in_image,
            mod_state_off=self.state_off,
        )

    def _linked_first_entry(self, head_va: int, first_va: int) -> int | None:
        """*first_va*'s physical address, if it is off-image and its ``prev`` is *head_va*."""
        if self.in_image(first_va):
            return None
        first_phys = self.va_to_phys(first_va)
        if first_phys is None or first_phys < 0:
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
        phys = self.va_to_phys(va)
        return None if phys is None or phys < 0 else self._read_ptr(phys)

    def _read_ptr(self, phys: int) -> int | None:
        return decode_pointer(read_phys_or_none(self.dump, phys, self.arch.pointer_size), self.arch)
