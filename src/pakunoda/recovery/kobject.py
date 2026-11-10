"""Recover ``module_kset``: the ``.bss`` slot holding the kset named "module".

Volatility's ``check_modules`` calls ``object_from_symbol("module_kset")``, which dereferences
one level, so the profile must carry the *pointer slot* in ``.bss``, not the ``struct kset``;
without it the plugin raises ``TypeError``. The slots above ``init_task`` are scanned and each
one pointing at a kset whose ``kobj.name`` is "module" becomes a candidate -- cheaper than
locating the string first and searching backwards.

Many slots point at the kset: every loaded module's ``module_kobject.kobj.kset``, and freed
``__init`` pages the slab recycled into the scanned range. Two predicates separate the global
from these impostors, and each covers the other's blind spot, so both apply on every
architecture:

* **Not on the kset's own ring.** ``module_kset->list`` links exactly the kobjects whose
  ``kset`` points back at it, so a slot that is some kobject's ``kset`` member has its
  container on the ring and the global does not. It misses an impostor that is no kobject.
* **Image round-trip.** An image-resident slot satisfies ``walk(phys + image_delta) == phys``;
  a recycled page's fabricated image address walks elsewhere. It misses impostors on x86_64,
  which keeps freed init pages mapped in the image alias.

Exactly one survivor is required. A kobject-with-printable-name test is not used as a gate:
it decides by sniffing bytes, with too thin a margin. Both predicates need the page-table
walker, so the recovery declines without one; the ring runs through ``struct module`` in
vmalloc space, and a ring that does not close is a refusal, because a truncated ring accepts
the impostors it never reached.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from pakunoda.core.reads import read_ptr_at_va
from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import containing_segment

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: How far above ``init_task`` the slot scan reaches when the caller has no ``__bss_stop``.
#: One-sided because ``.bss`` follows ``.data``. The preferred bound is
#: ``__bss_stop - init_task`` (`_resolve_span`), sound because ``module_kset`` lies in
#: ``[__bss_start, __bss_stop)``; merely widening this constant would admit more impostors.
_SCAN_SPAN: int = 20 * 1024 * 1024

#: Ceiling on a ``__bss_stop`` span before it is trusted as the window bound. It guards against a
#: corrupt or misparsed ``__bss_stop``, not window size (`_read_window` clamps to the
#: segment); 256 MiB is about ten times the largest distance seen.
_MAX_TRUSTED_SPAN: int = 256 * 1024 * 1024

#: Ceiling on the kset ring walk. A crash-consistent image can hold a ring that does not
#: close; real rings hold a few hundred kobjects at most, so this is far clear of them.
_MAX_RING_KOBJECTS: int = 4096

#: The name carried by the kset that ``module_kset`` points at.
_KSET_NAME: bytes = b"module"

#: Recorded when BTF does not describe the types the scan reads. Every offset comes from BTF
#: because they vary between builds: KABI padding (RHEL 8) moves ``module_kobject.mod`` and
#: ``kset.uevent_ops`` and grows ``sizeof(kobject)``.
MODULE_KSET_NO_BTF_WARNING = (
    "'module_kset' was not attempted: BTF does not describe 'struct kset', "
    "'struct kobject' or 'struct list_head' completely enough to read the "
    "offsets the scan needs. Vol3 check_modules raises TypeError without this "
    "symbol rather than reporting no modules."
)

#: Recorded when no verified page-table walker was available. Both discriminators need one,
#: and on x86_64 so does reading the kset: ``CONFIG_RANDOMIZE_MEMORY`` moves
#: ``page_offset_base``, so the linear-map formula cannot reach a ``kmalloc``ed object.
MODULE_KSET_NO_WALKER_WARNING = (
    "'module_kset' was not attempted: it is identified by walking the kset's "
    "own kobject ring and by proving the slot is resident in the kernel image, "
    "and both need a verified page-table walk that could not be built -- "
    "swapper_pg_dir was never recovered, or the walk failed to reproduce "
    "init_task's known mapping. Vol3 check_modules raises TypeError without "
    "this symbol."
)

#: Recorded when the window held no slot pointing at a kset named "module". The bound's
#: provenance is named because a ``__bss_stop`` bound means outside ``.bss`` itself, a much
#: stronger statement than the default window.
MODULE_KSET_NOT_FOUND_WARNING = (
    "'module_kset' was not recovered: no pointer-aligned slot in the {} MB "
    "above init_task (the {} bound) holds the address of a 'struct kset' "
    'whose kobj.name reads "module". Either the kset is outside that range '
    "or its name string could not be translated."
)

#: Recorded when the ring walk did not close. Distinct from ambiguity: non-membership was
#: never established for anything, and passing on a truncated ring would accept the impostors
#: it never reached.
MODULE_KSET_RING_OPEN_WARNING = (
    "'module_kset' was withheld, not merely absent: the kobject ring at "
    "kset->list did not close within {} nodes, so no candidate could be shown "
    "*not* to be a loaded module's own kobject. A truncated ring accepts the "
    "impostors it never reached."
)

#: Recorded when the candidate slots do not all name the same kset. The kernel creates one
#: kset for ``/sys/module``, so two distinct ksets named "module" mean the window is read in
#: the wrong frame and the ring to walk is not determined.
MODULE_KSET_MANY_KSETS_WARNING = (
    "'module_kset' was withheld, not merely absent: the {} candidate slots in "
    "the window name {} distinct ksets, where every dump measured names one. "
    "That means the window is not being read in the kernel's own frame, so "
    "neither the ring nor the slot is determined."
)

#: Recorded when more than one slot survived, or none did. The wording says *withheld*: the
#: right object was found but no slot proven. Publishing one anyway could name a loaded
#: module's ``kobject.kset`` field as the global.
MODULE_KSET_AMBIGUOUS_WARNING = (
    "'module_kset' was withheld, not merely absent: {} slots in the window "
    'point at a kset named "module" and {} of them survived both the ring '
    "and image-residency tests, where exactly one must. Vol3 check_modules "
    "raises TypeError rather than being given an unproven address."
)


@dataclass(frozen=True)
class _Slot:
    """A pointer-aligned slot holding the address of a kset named "module"."""

    phys: int
    va: int
    kset_va: int


@dataclass(frozen=True)
class _Layout:
    """The BTF-derived offsets the scan reads."""

    kset_list: int
    kset_kobj: int
    kobj_name: int
    kobj_entry: int
    kobj_kset: int
    list_next: int


def recover_module_kset(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    *,
    image_delta: int,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    in_image: Callable[[int], bool],
    walk: Callable[[int], int | None] | None,
    max_span: int | None = None,
) -> tuple[int | None, str]:
    """Return the slot's runtime VA, or None and the reason it was refused.

    *va_to_phys* must be the walker-backed translator: the kset is ``kmalloc``ed and
    unreachable by formula on x86_64. *walk* is the raw page-table walk, passed separately
    for the round-trip test, because the translator itself prefers a verified walk where a
    regime's constants are unproven and would otherwise compare its answer with itself.
    *max_span*, when given, is ``__bss_stop - init_task`` (see `_resolve_span`).
    """
    layout = _read_layout(btf_table)
    if layout is None:
        return None, MODULE_KSET_NO_BTF_WARNING
    if walk is None:
        return None, MODULE_KSET_NO_WALKER_WARNING

    span, provenance = _resolve_span(max_span)
    resolve = _walk_first(walk, va_to_phys)
    candidates = _named_kset_slots(
        dump,
        arch,
        init_task_phys,
        image_delta,
        layout,
        read_ptr,
        resolve,
        in_image,
        span,
    )
    if not candidates:
        return None, MODULE_KSET_NOT_FOUND_WARNING.format(
            span // (1024 * 1024),
            provenance,
        )
    return _sole_global_slot(candidates, layout, read_ptr, resolve, walk)


def _sole_global_slot(
    candidates: list[_Slot],
    layout: _Layout,
    read_ptr: Callable[[int], int | None],
    resolve: Callable[[int], int | None],
    walk: Callable[[int], int | None],
) -> tuple[int | None, str]:
    """The one candidate slot that is the global, or None and the refusal.

    Every candidate must name the same kset, whose kobject ring must close;
    then exactly one slot may pass `_is_the_global` against that ring.
    """
    named = {slot.kset_va for slot in candidates}
    if len(named) != 1:
        return None, MODULE_KSET_MANY_KSETS_WARNING.format(len(candidates), len(named))

    ring = _ring_kobjects(next(iter(named)), layout, read_ptr, resolve)
    if ring is None:
        return None, MODULE_KSET_RING_OPEN_WARNING.format(_MAX_RING_KOBJECTS)
    return _sole_survivor(candidates, layout, ring, walk)


def _sole_survivor(
    candidates: list[_Slot],
    layout: _Layout,
    ring: frozenset[int],
    walk: Callable[[int], int | None],
) -> tuple[int | None, str]:
    """The VA of the only slot `_is_the_global` accepts, or None and the refusal."""
    survivors = [slot for slot in candidates if _is_the_global(slot, layout, ring, walk)]
    if len(survivors) != 1:
        return None, MODULE_KSET_AMBIGUOUS_WARNING.format(
            len(candidates),
            len(survivors),
        )
    logger.debug(
        "module_kset=%#x -> kset %#x, sole survivor of %d slots naming it",
        survivors[0].va,
        survivors[0].kset_va,
        len(candidates),
    )
    return survivors[0].va, ""


def _walk_first(
    walk: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> Callable[[int], int | None]:
    """Resolve by page-table walk, falling back to the translator's formulas.

    Both objects read here defeat the formulas: a ``kmalloc``ed kset in a linear map
    ``CONFIG_RANDOMIZE_MEMORY`` may have moved, and ``module_kobject``s in module space.
    `VirtualTranslator.translate` prefers a walk only where constants are unproven; this
    always does. The round-trip predicate takes the raw *walk* instead, never this.
    """

    def resolve(va: int) -> int | None:
        phys = walk(va)
        return va_to_phys(va) if phys is None else phys

    return resolve


def _is_the_global(
    slot: _Slot,
    layout: _Layout,
    ring: frozenset[int],
    walk: Callable[[int], int | None],
) -> bool:
    """True when *slot* is the ``.bss`` global rather than a kobject's member.

    Membership is compared in physical space: a recycled ``__init`` page has two virtual
    identities (its linear-map address and the image address the delta arithmetic fabricates),
    and only the physical address is common to both.
    """
    return slot.phys - layout.kobj_kset not in ring and walk(slot.va) == slot.phys


def _read_layout(btf_table: BTFTypeTable) -> _Layout | None:
    """Read every offset the scan needs from BTF, or None if any is missing."""
    fields = {
        "kset_list": ("kset", "list"),
        "kset_kobj": ("kset", "kobj"),
        "kobj_name": ("kobject", "name"),
        "kobj_entry": ("kobject", "entry"),
        "kobj_kset": ("kobject", "kset"),
        "list_next": ("list_head", "next"),
    }
    offsets = {
        attr: btf_member_offset(btf_table, struct, member)
        for attr, (struct, member) in fields.items()
    }
    if any(offset is None for offset in offsets.values()):
        missing = sorted(a for a, o in offsets.items() if o is None)
        logger.debug("module_kset declined: BTF lacks %s", ", ".join(missing))
        return None
    return _Layout(**offsets)  # type: ignore[arg-type]


def _named_kset_slots(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    image_delta: int,
    layout: _Layout,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    in_image: Callable[[int], bool],
    span: int,
) -> list[_Slot]:
    """Every slot in the window whose target is a kset named "module".

    The kset is ``kmalloc``ed, so an image target is skipped before the (memoised) name check,
    which costs a page-table walk. *in_image* is `VirtualTranslator.in_image_window`, not
    ``regime(va) is MapRegime.IMAGE``, which filters nothing on x86-32, whose linear window
    contains the image.
    """
    window = _read_window(dump, init_task_phys, span)
    if window is None:
        return []
    return _scan_named_kset_slots(
        window,
        init_task_phys,
        image_delta,
        arch.pointer_size,
        struct.Struct(arch.pointer_format).unpack_from,
        arch.mask_pointer,
        arch.is_kernel_va,
        in_image,
        lambda kset_va: _kset_is_named_module(kset_va, layout, read_ptr, va_to_phys, dump),
    )


def _scan_named_kset_slots(
    window: bytes,
    init_task_phys: int,
    image_delta: int,
    ptr_size: int,
    unpack: Callable[[bytes, int], tuple[int, ...]],
    mask_pointer: Callable[[int], int],
    is_kernel_va: Callable[[int], bool],
    in_image: Callable[[int], bool],
    is_named_module: Callable[[int], bool],
) -> list[_Slot]:
    """The tight loop of `_named_kset_slots`, over hoisted locals passed in.

    *is_named_module* runs only on a memo miss, so it costs one call per
    distinct candidate address, never one per window word.
    """
    named: dict[int, bool] = {}
    slots: list[_Slot] = []
    for offset in range(0, len(window) - ptr_size + 1, ptr_size):
        raw = unpack(window, offset)[0]
        if raw == 0:
            continue
        kset_va = mask_pointer(raw)
        if not is_kernel_va(kset_va) or in_image(kset_va):
            continue
        is_named = named.get(kset_va)
        if is_named is None:
            is_named = named[kset_va] = is_named_module(kset_va)
        if not is_named:
            continue
        phys = init_task_phys + offset
        slots.append(_Slot(phys=phys, va=phys + image_delta, kset_va=kset_va))
    return slots


#: Whether a window span came from ``__bss_stop - init_task`` or the `_SCAN_SPAN` fallback;
#: the two read differently in `MODULE_KSET_NOT_FOUND_WARNING`.
SpanProvenance = Literal["measured", "default"]


def _resolve_span(max_span: int | None) -> tuple[int, SpanProvenance]:
    """The window span to use, and whether it came from ``__bss_stop`` or the fallback.

    *max_span* is trusted only when it lies in ``(0, _MAX_TRUSTED_SPAN]``; otherwise
    `_SCAN_SPAN` is used rather than a clamped value, which would be mistaken for a real
    bound in the log line and the refusal.
    """
    if max_span is not None and 0 < max_span <= _MAX_TRUSTED_SPAN:
        return max_span, "measured"
    return _SCAN_SPAN, "default"


def _read_window(
    dump: MemoryDump,
    init_task_phys: int,
    span: int,
) -> bytes | None:
    """Read the scan window, clamped to the physical range holding *init_task*.

    *span* is the already-resolved size; this only clamps it to the end of ``init_task``'s
    `physical_ranges` segment, since a read across a gap would fail. The clamp is a backstop
    against reading past the dump, not a bound on the window.
    """
    segment = containing_segment(dump, init_task_phys)
    span = min(span, segment[1] - init_task_phys) if segment is not None else 0
    if span <= 0:
        return None
    try:
        return dump.read(init_task_phys, span)
    except Exception:
        logger.debug("module_kset declined: window at %#x unreadable", init_task_phys)
        return None


def _kset_is_named_module(
    kset_va: int,
    layout: _Layout,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    dump: MemoryDump,
) -> bool:
    """True when *kset_va* reads as a kset whose ``kobj.name`` is "module".

    Further kset checks (null ``parent``, image-resident ``ktype``, a plausible ``kref``)
    rejected nothing this one does not, and a non-NULL ``sd`` test would fail closed on
    kernels whose ``kobject`` has no ``sd`` member, so none is applied.
    """
    name_va = read_ptr_at_va(kset_va + layout.kset_kobj + layout.kobj_name, read_ptr, va_to_phys)
    if name_va is None:
        return False
    name_phys = va_to_phys(name_va)
    if name_phys is None:
        return False
    try:
        return dump.read_cstring(name_phys, len(_KSET_NAME) + 1) == _KSET_NAME
    except Exception:
        return False


def _ring_kobjects(
    kset_va: int,
    layout: _Layout,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> frozenset[int] | None:
    """Walk ``kset->list``, returning each member kobject's physical address."""
    head = kset_va + layout.kset_list
    node = read_ptr_at_va(head + layout.list_next, read_ptr, va_to_phys)
    members: set[int] = set()
    for _ in range(_MAX_RING_KOBJECTS):
        if node is None:
            return None
        if node == head:
            return frozenset(members)
        kobj_phys = va_to_phys(node - layout.kobj_entry)
        if kobj_phys is None:
            return None
        members.add(kobj_phys)
        node = read_ptr_at_va(node + layout.list_next, read_ptr, va_to_phys)
    return None
