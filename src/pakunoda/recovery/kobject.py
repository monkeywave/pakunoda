"""Recover ``module_kset``: the ``.bss`` slot holding the kset named "module".

Volatility's ``check_modules`` calls ``object_from_symbol("module_kset")``, which
dereferences one level, so the address the profile must carry is the *pointer
slot* in ``.bss`` -- not the ``struct kset`` it points at.  Without it the plugin
does not degrade, it raises ``TypeError`` and prints nothing but a header.

The kset is reached the cheap way round.  The obvious reading of the problem is
to find the string "module", then the kobject whose ``name`` points at it, then
subtract ``offsetof(kset, kobj)``, then search for a slot holding the result --
which needs a whole-image string scan before it can begin.  Iterating the slots
instead and validating each one as a kset costs a single window read and two
pointer dereferences per surviving candidate, and answers the same question.

What makes the slot hard to pin down is not finding the kset but the fact that
many slots point at it.  Every loaded module's ``module_kobject.kobj.kset``
holds the same value, and freed ``__init`` pages are recycled by the slab
allocator into exactly the physical range this scan covers -- so on six of
sixteen corpus dumps the window contains genuine pointers to the right object
sitting in the wrong place.  On ``debian-12`` ARM64 there are sixty-one of them,
naming ``virtio_pci``, ``evdev``, ``kvm`` and friends.

Two predicates separate the global from the impostors, and each covers the
other's blind spot -- which is why both are applied on every architecture rather
than one being chosen per architecture:

* **Not on the kset's own ring.**  ``module_kset->list`` links precisely those
  kobjects whose ``kset`` points back at it, so a slot that is some kobject's
  ``kset`` member has its container on that ring and the ``.bss`` global does
  not.  This is a statement about what the kernel links, not about what the
  bytes look like.  It rejects 22 of 22 impostors on x86-64 and 61 of 62 on
  AArch64.
* **Image round-trip.**  A slot genuinely resident in the kernel image satisfies
  ``walk(phys + image_delta) == phys``.  A recycled page has two identities --
  the linear-map address the slab uses and the image address this arithmetic
  fabricates -- and the walk resolves the fabricated one somewhere else.  This
  rejects 62 of 62 on AArch64 and, measurably, 0 of 22 on x86-64: ``x86_64``
  leaves freed init pages mapped in the image alias, so the round-trip holds for
  them and only the ring test can tell them apart.

Measured over the sixteen ground-truth dumps, the pair leaves exactly one
survivor, equal to the ground-truth address, on all sixteen.  Neither predicate
alone does: the ring test leaves ``debian-12`` ARM64 ambiguous because one
impostor is not a kobject at all, and the round-trip test leaves every x86-64
dump that has impostors ambiguous.  A third candidate rule -- rejecting a slot
whose container reads as a kobject with a printable ``name`` -- also reaches
sixteen of sixteen, but it decides by sniffing bytes, and on six dumps the true
slot survives it only because the second byte of a translatable pointer happens
not to be printable ASCII.  That margin is too thin to gate on, so the name is
read for the log line and nothing else.

Both predicates need the page-table walker, so this recovery declines without
one.  That is not a limitation of the rule but of reach: the ring runs through
``module_kobject``s embedded in ``struct module``, which lives in vmalloc space
where no translation formula exists, and without a walk the ring stalls at the
first module and stops proving anything.  Measured, a truncated ring silently
accepts impostors -- so a ring that does not close is a refusal, never a pass.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import containing_segment, read_ptr_at_va

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: How far above ``init_task`` the slot scan reaches, when no better bound is
#: available.
#:
#: One-sided, because ``module_kset`` is above ``init_task`` on all sixteen
#: ground-truth dumps -- ``.bss`` follows ``.data`` and the sign never varies.
#: This used to be the only bound, sized off the corpus's worst case, but the
#: true corpus spread is 1.94 MiB (``debian-12`` ARM64) to 20.02 MiB
#: (``ubuntu-22.04-x86``) -- and that maximum needs 20,993,064 B, 21,544 B more
#: than a fixed 20 MiB window holds, so the recovery abstained on it. Enlarging
#: the constant is not the fix: a wider window admits more same-typed
#: candidates, which is exactly the failure mode `_is_the_global`'s two
#: predicates exist to police. So the bound is now measured per dump instead,
#: from ``__bss_stop - init_task`` in the pipeline's own kallsyms table --
#: ``module_kset`` always lies inside ``[__bss_start, __bss_stop)``, so that
#: distance is a sound, dump-specific upper bound, and it is tighter than this
#: constant on every corpus dump but the one it fixes. `_resolve_span` is where
#: the measured value (threaded in as ``max_span``) is validated and combined
#: with this constant; the constant itself is now reached only when a dump's
#: kallsyms does not carry ``__bss_stop``.
_SCAN_SPAN: int = 20 * 1024 * 1024

#: Ceiling on a *measured* span before it is trusted as the window bound.
#:
#: The measurement is ``__bss_stop - init_task``, read out of the pipeline's
#: own kallsyms table by the caller -- so a misparsed or corrupt symbol could
#: hand this function a negative or wildly oversized value instead of a real
#: one. 256 MiB is roughly 10x the corpus maximum `_SCAN_SPAN`'s comment
#: identifies, comfortable margin for a debug-heavy kernel's larger ``.bss``
#: without weakening what the cap actually guards against, which is corruption
#: rather than window size -- `_read_window`'s segment clamp already handles
#: the "don't read past mapped RAM" job, at the gigabyte scale.
_MAX_TRUSTED_SPAN: int = 256 * 1024 * 1024

#: Ceiling on the kset ring walk.
#:
#: A crash-consistent image can hold a ring that does not close, and following
#: ``next`` forever is how a missing symbol becomes a hung run.  Measured ring
#: lengths across the corpus are 73 to 167 kobjects, so this is more than an
#: order of magnitude clear of anything real.
_MAX_RING_KOBJECTS: int = 4096

#: The name carried by the kset that ``module_kset`` points at.
_KSET_NAME: bytes = b"module"

#: Recorded when BTF does not describe the types the scan reads.
#:
#: Every offset here comes from BTF because two of them are not constants:
#: ``module_kobject.mod`` is 64 on fifteen corpus dumps and 96 on RHEL 8, whose
#: KABI reservation padding also moves ``kset.uevent_ops`` from 88 to 120 and
#: inflates ``sizeof(kobject)`` from 64 to 96.  ``kobject.sd`` does not exist at
#: all on the CentOS 7 kernel.  A literal is right until it is not.
MODULE_KSET_NO_BTF_WARNING = (
    "'module_kset' was not attempted: BTF does not describe 'struct kset', "
    "'struct kobject' or 'struct list_head' completely enough to read the "
    "offsets the scan needs. Vol3 check_modules raises TypeError without this "
    "symbol rather than reporting no modules."
)

#: Recorded when no verified page-table walker was available.
#:
#: Both discriminators need one, and so does simply reading the kset on x86-64:
#: ``CONFIG_RANDOMIZE_MEMORY`` moves ``page_offset_base`` on every x86-64 dump
#: in the corpus, so the linear-map formula cannot reach a ``kmalloc``ed object,
#: and on 5-level-paging kernels the kset's address is not even inside the
#: 4-level linear range.  Guessing without the walk was measured at zero correct
#: answers on twelve of sixteen dumps.
MODULE_KSET_NO_WALKER_WARNING = (
    "'module_kset' was not attempted: it is identified by walking the kset's "
    "own kobject ring and by proving the slot is resident in the kernel image, "
    "and both need a verified page-table walk that could not be built -- "
    "swapper_pg_dir was never recovered, or the walk failed to reproduce "
    "init_task's known mapping. Vol3 check_modules raises TypeError without "
    "this symbol."
)

#: Recorded when the window held no slot pointing at a kset named "module".
#:
#: The bound is named alongside its provenance because the two read very
#: differently: a "measured" bound is ``__bss_stop - init_task``, so "outside
#: the window" means outside ``.bss`` itself -- a much stronger statement than
#: "default", where the window is just this module's corpus-fitted guess.
MODULE_KSET_NOT_FOUND_WARNING = (
    "'module_kset' was not recovered: no pointer-aligned slot in the {} MB "
    "above init_task (the {} bound) holds the address of a 'struct kset' "
    'whose kobj.name reads "module". Either the kset is outside that range '
    "or its name string could not be translated."
)

#: Recorded when the ring walk did not close.
#:
#: Distinct from ambiguity because the remedy differs: an unclosed ring means
#: non-membership was never established for anything, so every candidate is
#: unproven rather than several being equally proven.  Measured without a
#: walker, the ring stalls at the first ``struct module`` in vmalloc space --
#: 57 of 100 nodes on ``debian-12`` ARM64 -- and the impostors it never reached
#: went on to survive as false positives.  Passing on a truncated ring is
#: therefore not conservative, it is wrong.
MODULE_KSET_RING_OPEN_WARNING = (
    "'module_kset' was withheld, not merely absent: the kobject ring at "
    "kset->list did not close within {} nodes, so no candidate could be shown "
    "*not* to be a loaded module's own kobject. A truncated ring accepts the "
    "impostors it never reached."
)

#: Recorded when the surviving slots do not all name the same kset.
#:
#: Measured, they always do: on every one of the sixteen ground-truth dumps the
#: candidates hold a single distinct address, because they are the global and a
#: handful of loaded modules' ``kobject.kset`` fields, all pointing at the one
#: kset the kernel created for ``/sys/module``.  Two distinct ksets both named
#: "module" would mean the window is being read in a frame that does not match
#: the kernel, so the ring to walk is not determined and there is nothing to
#: choose between them.  An earlier version walked a ring per distinct kset,
#: which silently absorbed this case rather than reporting it.
MODULE_KSET_MANY_KSETS_WARNING = (
    "'module_kset' was withheld, not merely absent: the {} candidate slots in "
    "the window name {} distinct ksets, where every dump measured names one. "
    "That means the window is not being read in the kernel's own frame, so "
    "neither the ring nor the slot is determined."
)

#: Recorded when more than one slot survived, or none did.
#:
#: The wording has to say *withheld*: the scan found the right object and
#: refused to name a slot for it.  Publishing one anyway would put a loaded
#: module's ``kobject.kset`` field in the profile under the global's name, and
#: Volatility would dereference a pointer that happens to be correct from an
#: address that is not -- the same shape of confident nonsense that made lsmod
#: report 1293 trace events as modules.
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

    *va_to_phys* must be the walker-backed translator: the kset is ``kmalloc``ed
    and unreachable by formula on x86-64.  *walk* is the raw page-table walk,
    passed separately for the round-trip test: the translator itself now
    prefers a verified walk over the formula for both IMAGE and LINEAR wherever
    that regime's constants are unproven, so asking it for both halves of the
    comparison would make the test compare its own answer against itself and
    pass unconditionally.

    *max_span*, when given, bounds the window by a value measured from the
    dump itself -- ``__bss_stop - init_task`` -- rather than the corpus-fitted
    `_SCAN_SPAN`.  None means no measurement was available.  See
    `_resolve_span` for the sanity check applied before either value is used.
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

    The translator used to consult its walker only for vmalloc, taking a
    formula for everything else -- which was right in general and wrong for
    both objects this recovery reads.  Measured, the formula answer was
    incorrect on two of the seven corpus dumps a walker can be built for, for
    two unrelated reasons:

    * ``alma-8`` (x86-64): the kset is ``kmalloc``ed and classifies as
      ``LINEAR``, but ``CONFIG_RANDOMIZE_MEMORY`` has moved ``page_offset_base``
      away from the architecture's default, so the linear formula returns an
      address a constant 726 GiB from the object -- see
      ``VirtualTranslator.translate`` for the full measurement, which is now
      that method's own justification.  The 5-level-paging kernels used to
      escape this only by accident: their kset addresses fell outside the
      4-level linear range, classified as ``VMALLOC``, and were therefore
      already routed to the walker.  That is no longer what happens.  Since
      R82 taught ``regime()`` the LA57 window they classify ``LINEAR``, and the
      escape is no longer accidental: ``default_linear_map_base`` answers None
      for 57 bits, so ``translate`` walks first and then declines rather than
      subtracting a base drawn from the wrong layout -- the same two outcomes,
      in the same order, as the VMALLOC-without-a-formula path they used to
      take.  Nothing downstream moved, because the slot filter asks only
      whether the candidate is in the kernel image.  Read this bullet as a
      record of why the walk is preferred, not as a description of a
      classification the corpus still produces.
    * ``ubuntu-22.04`` (AArch64): the ring runs through ``module_kobject``s
      embedded in ``struct module``, which lives in module space -- and module
      space then sat *inside* the window, because that window began at
      ``MODULES_VADDR``.  A dump whose vmcoreinfo publishes no vmalloc range
      therefore classified it ``IMAGE`` and applied the image delta to it.  The
      ring diverged at node 98 of 149 and stalled two hops later, which the
      ring-open guard correctly reported as a refusal.  This particular cause
      is now closed at its source as well: `kernel_image_va_range` starts the
      window at ``KIMAGE_VADDR``, so module space falls below it rather than
      within it.

    Preferring the walk fixes both and changed no dump's answer where the
    formula was already right: 7 of 7 correct, against 5 of 7.  Both causes are
    now also handled by the shared translator itself, not only here:
    ``translate()`` prefers a verified walk over the formula wherever a
    regime's constants are unproven -- for ``IMAGE`` when ``image_va_range``
    was inferred rather than measured, and for ``LINEAR`` when
    ``linear_map_base`` is only the architecture's link-time default, which in
    this pipeline is always, since nothing measures it.  So the *answer*
    ``translate`` hands back for both causes measured above is now correct
    without this helper's help.  ``regime()`` still labels IMAGE by the old,
    unverified rule, and that residual is tracked separately.  An unmeasured
    *base* cannot contribute to it: ``regime()`` classifies LINEAR off the
    translator's resolved ``linear_map_window``, never off ``linear_map_base``,
    so the base can only ever mis-*answer*.  Do not read that as "LINEAR labels are sound",
    though -- they are not, for an unrelated reason tracked separately: the
    x86_64 direct-map window is deliberately wide enough for
    ``CONFIG_RANDOMIZE_MEMORY``, wide enough that on most 4-level dumps here the
    real ``vmalloc_base`` falls *inside* it, and ``regime()`` tests LINEAR
    first.  So vmalloc addresses on those dumps are labelled LINEAR.

    What is not redundant is the *unconditional* part of this helper: it
    prefers the walk on every call, including a regime whose constants are
    proven, which ``translate`` deliberately does not do, on the reasoning that
    where provenance is measured a walk would be slower rather than safer.  So
    two mechanisms now express one rule on different conditions, and will drift
    apart the moment either changes without the other.  Retiring this helper in
    favour of the shared rule is filed separately rather than folded in here,
    because it would change behaviour -- reverting to the formula -- on the
    three AArch64 dumps whose vmcoreinfo publishes a module range and so gives
    ``image_va_range`` a measured value.  ``linear_map_base`` is not the reason:
    nothing measures it, so there is no dump on which the LINEAR half of this
    helper differs from ``translate``.  A second, smaller reason to retire it:
    when its own walk declines, the fallback re-enters ``translate``, which
    walks the identical address with the identical walker and provably declines
    again.

    The round-trip predicate deliberately does not go through this: it takes the
    raw *walk*, because its whole question is whether the image mapping resolves,
    and a fallback would answer that question with the formula it is testing.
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

    Membership is compared in physical space.  A freed ``__init`` page recycled
    by the slab has two virtual identities -- the linear-map address its kobject
    is actually reached by, and the image address this scan's delta arithmetic
    fabricates for it -- and only the physical address is common to both.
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

    The image test is a filter on cost, not on correctness: the kset is
    ``kmalloc``ed, so a candidate pointing into the kernel image is not one
    whatever else is true of it.  *in_image* is
    `core.translate.VirtualTranslator.in_image_window` and not ``regime(va) is
    MapRegime.IMAGE``, which answers the same question only where the linear
    and image windows are disjoint -- on x86-32 the linear window contains the
    image, so the old spelling filtered nothing there and the scan paid a
    page-table walk for every image pointer it should have rejected.

    The filter matters because the window is mostly ``.data`` and ``.bss``,
    which is dense in image pointers -- roughly half a million of them pass the
    kernel-VA test on the ARM64 dumps -- and each one that reaches the name
    check costs a page-table walk under `_walk_first`.  Rejecting them by
    arithmetic is what keeps this scan from dominating the pipeline's runtime.

    The loop is written against locals rather than attribute lookups because it
    runs 2.6 million times on a full window, and the name check is memoised on
    the candidate address because the addresses repeat: 61 slots on the
    ``debian-12`` ARM64 dump hold the same kset, and each miss costs two
    translations and a string read.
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


#: Whether a window span came from a dump-specific measurement or the
#: corpus-fitted fallback. Named alongside the span because the two read very
#: differently in the log line and the refusal message -- see
#: `MODULE_KSET_NOT_FOUND_WARNING`.
SpanProvenance = Literal["measured", "default"]


def _resolve_span(max_span: int | None) -> tuple[int, SpanProvenance]:
    """The window span to use, and whether it is measured or the fallback.

    *max_span* is trusted only when it is a plausible distance: non-positive
    values cannot bound a window above `init_task`, and a value above
    `_MAX_TRUSTED_SPAN` is more likely a corrupt symbol than a real ``.bss``.
    Both fall back to the corpus-fitted `_SCAN_SPAN` rather than being clamped
    to the cap, because a silently truncated measurement would be mistaken for
    a real bound in the log line and the refusal message.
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

    *span* is the already-resolved window size; this function only clamps it to
    the segment, it does not decide what the span should be.

    The window cannot usefully cross a segment boundary -- the read would fail
    at the gap -- so stopping at the end of ``init_task``'s own range is both
    correct and the most that could have been read anyway.  That clamp is
    orders of magnitude larger than *span* is expected to be -- it stops at the
    edge of mapped RAM, gigabytes away -- so it is a backstop against reading
    past the dump, never a substitute for bounding the window.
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

    This is the one predicate that does real work.  Measured against the seven
    corroborating checks the plan proposed -- null ``parent`` and ``kset``,
    image-resident ``ktype`` and ``uevent_ops``, a consistent ``list`` ring, a
    plausible ``kref`` -- every slot those reject is already rejected here, on
    every dump.  They are kept out rather than kept as belt-and-braces because
    one of them, a non-NULL ``sd``, would have failed closed on the CentOS 7
    kernel, whose ``kobject`` has no ``sd`` member at all.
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
