"""Synthesize data symbols by following pointers from init_task.

Reads pointer fields in init_task (using BTF field offsets) from
physical memory, follows pointer chains to discover related kernel
globals (init_files, init_mm, swapper_pg_dir, init_net, modules),
and de-shifts the runtime VAs to produce ISF symbol addresses.
"""

from __future__ import annotations

import logging
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.pagetable import PageTableWalker
from pakunoda.core.symbol_invariants import symbol_span
from pakunoda.core.translate import VirtualTranslator
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.init_task import InitTaskResult, btf_member_offset
from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.recovery.fingerprints import TABLE_SIGNATURES, recover_table_symbols
from pakunoda.recovery.kobject import recover_module_kset
from pakunoda.recovery.list_sentinels import (
    NET_NAMESPACE_LIST_NO_ANCHOR_WARNING,
    recover_net_namespace_list,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

logger = logging.getLogger(__name__)

#: Every symbol `synthesize_data_symbols` is able to produce.
#:
#: The caller decides whether to run the synthesis at all, and which refusals
#: are worth reporting, from what it is missing out of this set -- so the set
#: has to live with the code that produces it. It used to be a second literal
#: list at the call site in `pipeline.py`, and it went stale the first time this
#: module learned new symbols: three names were added here while the caller
#: still asked for five, which silently dropped every refusal about the new
#: three and skipped the synthesis outright on any dump whose kallsyms happened
#: to carry the old five. The fingerprint half is derived from the signatures
#: rather than restated, so adding a table entry cannot reintroduce the drift.
SYNTHESIZABLE_SYMBOLS: frozenset[str] = frozenset(
    {
        "init_files",
        "init_mm",
        "swapper_pg_dir",
        "init_net",
        "modules",
        "module_kset",
        "net_namespace_list",
    }
    | {signature.symbol for signature in TABLE_SIGNATURES}
)

# Where the kernel image sits is a property of the architecture, not of this
# module: `ArchDefinition.kernel_image_va_range` answers it as an inclusive
# window keyed on the address width and the kernel release, and it declines
# outright at a width it does not model. A module-level literal here read as
# ARM64-only but was applied to every 64-bit architecture, which is the defect
# `core.translate` replaces. The window supersedes the bare floor this comment
# used to name, and supersedes it in both directions: a floor alone failed open,
# so a module or vmalloc address above it read as image, and on AArch64 that
# floor was a 48-bit literal that sits 127.75 TiB away from a 39-bit kernel's
# real image. Neither error is expressible once both bounds move together.

#: Appended to *warning_sink* when a borrowed ``active_mm`` had to be withdrawn.
#:
#: The address is not merely unproven, it is known to be the wrong object: on
#: swapper, ``active_mm`` points at whichever process ran last, so it is a slab
#: ``mm_struct`` rather than the static ``init_mm``. Emitting it put a
#: linear-map address in the profile under a static symbol's name, which is the
#: R16 defect. Withdrawal makes the failure visible instead of plausible.
INIT_MM_WITHDRAWN_WARNING = (
    "'init_mm' was withdrawn, not merely absent: init_task.active_mm held "
    "{:#x}, which is the mm_struct of the last process to run rather than the "
    "static init_mm, and the .data scan near init_task could not identify the "
    "real one. Emitting a slab address under a static symbol's name would make "
    "Volatility read a live process's page tables as the kernel's."
)

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when it could not even
#: read its scan window from the dump.
#:
#: Distinct from a scan that read successfully and rejected every candidate:
#: an exception here means the window this function wants to examine is not
#: part of the dump at all, so no candidate mm_struct was ever inspected. R39.
INIT_MM_SCAN_UNREADABLE_WARNING = (
    "the {}-byte .data window around init_task at physical {:#x} could not "
    "be read from the dump"
)

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when the dump answered
#: the read but supplied fewer bytes than the scan's own field layout needs.
#:
#: A short read has the same consequence as
#: :data:`INIT_MM_SCAN_UNREADABLE_WARNING` -- no candidate was inspected --
#: but a different cause: the window exists, it is simply too close to a
#: physical boundary to hold every field the filters read. Production
#: `MemoryDump.read` always raises rather than truncating, so this path is a
#: defensive one, exercised directly rather than through a real dump. R39.
INIT_MM_SCAN_TRUNCATED_WARNING = (
    "the .data scan around init_task read only {} of the {} bytes its field "
    "layout requires"
)

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when candidates passed
#: the structural filters but none, or more than one, carried the
#: independently-known ``swapper_pg_dir``.
#:
#: Also what `logger.warning` reports, under its own "init_mm not confirmed"
#: headline, so the log and the refusal cannot drift apart on the evidence --
#: the failure this constant exists to fix was one string reaching `logger`
#: and a different, generic one (or none) reaching the refusal.
#:
#: Phrased as a bare evidence clause, like its three siblings above, because
#: both consumers embed it in a sentence that has already named the symbol.
#: Carrying its own "init_mm not confirmed:" headline made the composed
#: refusals read "'init_mm' was not identified: init_mm not confirmed: ..."
#: -- the headline belongs to the log line, which has no other subject. R39.
INIT_MM_SCAN_NOT_CONFIRMED_WARNING = (
    "{} of {} candidates in the window carry pgd {:#x}, so the window does "
    "not identify it"
)

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when the scan ran to
#: completion and no slot in the window passed the structural filters at all,
#: with no independently-known ``swapper_pg_dir`` available to confirm a
#: nearest guess against even if one had. R39.
INIT_MM_SCAN_NO_CANDIDATE_WARNING = (
    "no mm_struct in the .data scan's {}-byte window around init_task had a "
    "page-aligned, kernel-image pgd with plausible mm_count and mm_users, "
    "and no independently-known swapper_pg_dir was available to confirm a "
    "nearest guess against"
)

#: Filed against ``swapper_pg_dir`` when `_scan_for_init_mm` returned None,
#: which means this recovery has no ``init_mm.pgd`` to report
#: ``swapper_pg_dir`` from.
#:
#: ``swapper_pg_dir`` is derived here from ``init_mm.pgd``; it is never looked
#: up on its own, so the honest claim is narrower than "swapper_pg_dir is
#: missing". ``expected_pgd_va`` is read from vmcoreinfo's own published
#: ``swapper_pg_dir``, so on exactly the dumps where this fires, vmcoreinfo
#: *does* know the value, and ``pipeline.py`` adopts it there through a
#: separate, independent path. This text therefore says only that this
#: *route* produced nothing -- it must never assert the symbol is absent from
#: the profile, which is the whole point of R39.
#:
#: There are now two such separate paths, not one. Beside vmcoreinfo,
#: `ArchDefinition.required_symbol_aliases` supplies the value on x86_64
#: straight from ``init_top_pgt``, because ``#define swapper_pg_dir
#: init_top_pgt`` makes them one object; `pipeline.py` applies that in the
#: kallsyms block, before this recovery runs. So on x86_64 the profile
#: normally *already* carries the symbol when this warning is filed, which
#: makes the narrow wording more load-bearing rather than less.
SWAPPER_PG_DIR_DECLINED_WARNING = (
    "'swapper_pg_dir' was not produced by this recovery: it is derived from "
    "init_mm.pgd, and init_mm could not be identified here because {}. This "
    "says only that this route produced nothing, not that swapper_pg_dir is "
    "absent from the profile -- vmcoreinfo, when it publishes the symbol, "
    "reaches the ISF through a separate path."
)

#: Filed against ``init_mm`` when `_scan_for_init_mm` returned None and there
#: was no borrowed ``active_mm`` value in ``synthesized`` to withdraw -- i.e.
#: init_task had no readable ``mm``/``active_mm`` pointer at all, so this scan
#: was the only route that could have named ``init_mm``. Distinct from
#: :data:`INIT_MM_WITHDRAWN_WARNING`, which covers the other shape: a borrowed
#: value existed and had to be retracted. R39.
INIT_MM_NOT_IDENTIFIED_WARNING = (
    "'init_mm' was not identified: {}."
)

#: Appended to *warning_sink* when the ``modules`` scan ran with a verified
#: page-table walk and still proved nothing.
#:
#: The distinction the wording has to carry is that the symbol was refused, not
#: missed: `_walk_module_ring` accepts a candidate only when the whole ring reads
#: as ``struct module``. Emitting the nearest unproven one anyway is what made
#: Volatility walk the ``ftrace_events`` chain and report 1293 trace events as
#: loaded modules.
#:
#: The earlier text blamed the kernel-image mapping's inability to reach vmalloc,
#: which was the universal cause until the page-table walker landed and is now
#: the *other* warning below. Keeping one message for both would leave a dump
#: whose page tables were unreadable indistinguishable from one that simply has
#: no module list where the scan looked.
MODULES_WITHHELD_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan near init_task "
    "found no list_head whose whole ring reads as loaded modules, even though "
    "the page-table walk could reach the vmalloc allocations they live in. Vol3 "
    "lsmod/check_modules will report no modules rather than walk an unproven "
    "list and print confident nonsense."
)

#: Appended when the scan proved nothing *and* had no page-table walk to do it
#: with. Strictly weaker than the message above: the scan still ran and still
#: rejected what it saw, but a `struct module` in vmalloc has no fixed offset
#: from physical memory, so any candidate whose ring lives there could not be
#: read at all rather than read and refused. Saying which of the two happened is
#: the difference between "this kernel has no module list where we looked" and
#: "we could not look".
MODULES_UNREACHABLE_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan near init_task "
    "found no list_head whose whole ring reads as loaded modules, and no "
    "verified page-table walk was available for this dump -- either "
    "swapper_pg_dir is unknown, or the kernel uses a paging layout this tool "
    "declines to guess at (a 16K/64K granule or a 39-bit VA on AArch64). Any "
    "'struct module' in vmalloc was therefore unreadable rather than rejected. "
    "Vol3 lsmod/check_modules will report no modules."
)


#: Recorded when the ``modules`` scan could not be attempted at all.
#:
#: The ring is proved by following ``next`` into a ``struct module`` and
#: reading its ``name``, so without both BTF offsets there is no test to apply
#: and the scan is skipped rather than failed. Distinct from the two refusals
#: above, which mean candidates were examined and rejected.
MODULES_NO_BTF_WARNING = (
    "'modules' was not attempted: BTF does not describe 'struct module.list' "
    "and 'struct module.name', which is what the .data scan uses to prove a "
    "candidate list_head really is the module list. Vol3 lsmod/check_modules "
    "will report no modules."
)

#: Recorded when the table fingerprints could not be attempted at all.
#:
#: They are the one recovery here that needs kallsyms' own symbol table -- it
#: supplies the `_etext` bound and the address every signature member must
#: hold -- so a caller that passes none skips them entirely. That skip used to
#: be silent, which reads identically to a fingerprint that ran and declined.
FINGERPRINTS_NO_SYMBOLS_WARNING = (
    "was not attempted: identifying a function-pointer table needs kallsyms' "
    "symbol table, for the '_etext' search bound and for the address each "
    "signature member must contain, and no symbol table was supplied to the "
    "synthesis."
)

#: The backstop's message, for a symbol that went missing with nothing to say.
#:
#: Its presence in ``metadata["symbol_refusals"]`` is a defect report about
#: this module rather than a finding about the dump: it means a precondition
#: declined without naming itself, and the fix is to make that branch speak,
#: not to reword this. Roadmap R26.
UNEXPLAINED_ABSENCE_WARNING = (
    "'{}' was not recovered and no step recorded why. This is a gap in this "
    "module's own reporting rather than a statement about the dump: some "
    "precondition -- a BTF member that is absent, a pointer that did not "
    "translate -- declined without naming itself."
)


@dataclass(frozen=True)
class _RefusalReporter:
    """Where a deliberate refusal goes, and who is allowed to hear about it.

    Two sinks, because they answer different questions.

    *warning_sink* is the production channel and stays filtered by *needed*.
    Both guards matter and both used to be written out at each call site. The
    sink may be absent, and every scan here runs whether or not kallsyms
    already answered -- so a caller that already has the symbol must not be
    told the symbol it has was withheld.

    *refusal_sink* is the diagnostic channel and is deliberately unfiltered.
    That filter silences exactly the population a reproduction gate probes: a
    gate runs the recoveries on the dumps where kallsyms already knows the
    answer, so ``needed`` excludes every symbol under test and no refusal
    survives to explain an abstention. Roadmap R24(b). Keeping the two channels
    separate is what lets the gate see everything without production warnings
    changing behaviour with a config flag.

    Binding the three together once beats threading them as three parallel
    parameters through every recovery and its helpers: the trio was identical
    at four of five call sites, and a third sink would otherwise be a five-site
    edit plus another parameter on `_fingerprint_tables`.
    """

    warning_sink: list[str] | None = None
    needed: Collection[str] | None = None
    refusal_sink: dict[str, str] | None = None
    #: Every name this reporter has already said something about. Tracked here
    #: rather than read back out of `refusal_sink`, because the sink is
    #: optional and the backstop must behave identically without it.
    _explained: set[str] = field(default_factory=set)

    def refuse(self, name: str, refusal: str) -> None:
        """Record that *name* was declined, telling a caller that wanted it."""
        self._record(name, refusal, warn=self._wants(name))

    def refuse_if_unexplained(self, name: str, refusal: str) -> None:
        """Record *refusal* only if nothing has already accounted for *name*.

        The backstop's method. A specific reason always beats this one, so a
        recovery that already refused keeps its own wording.
        """
        if name in self._explained:
            return
        self.refuse(name, refusal)

    def withdraw(self, name: str, refusal: str) -> None:
        """Record that a value already produced for *name* was retracted.

        Named rather than expressed as ``needed=None`` at the call site, which
        is what this used to be. A withdrawal is not a decline: the other
        recoveries refuse to answer a question kallsyms may already have
        answered, so reporting them is rightly gated on the caller missing the
        symbol. This one takes back a value this module itself produced, and
        every caller has to hear that regardless of what it holds. Encoding
        that by lying about the caller's state gave ``needed=None`` two
        meanings in one function and left the invariant living in a comment.
        """
        self._record(name, refusal, warn=True)

    def _wants(self, name: str) -> bool:
        """Whether the caller asked about *name*, or asked about nothing."""
        return self.needed is None or name in self.needed

    def _record(self, name: str, refusal: str, *, warn: bool) -> None:
        """Write to the diagnostic channel always, the warning channel if told."""
        self._explained.add(name)
        if self.refusal_sink is not None:
            self.refusal_sink[name] = refusal
        if not warn or self.warning_sink is None:
            return
        logger.warning(refusal)
        self.warning_sink.append(refusal)


def synthesize_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    *,
    warning_sink: list[str] | None = None,
    refusal_sink: dict[str, str] | None = None,
    vmcoreinfo: VMCoreinfoFacts | None = None,
    needed: Collection[str] | None = None,
    symbols: Mapping[str, int] | None = None,
    inferred_va_bits: int | None = None,
    kernel_version: str | None = None,
) -> dict[str, int]:
    """Follow pointers from init_task to synthesize missing data symbols.

    Uses BTF field offsets to read pointer fields from init_task in
    physical memory, then de-shifts the runtime VAs to produce ISF
    symbol addresses.

    Pointer chains::

        init_task.files      -> init_files   (files_struct)
        init_task.active_mm  -> init_mm      (mm_struct)
        init_mm.pgd          -> swapper_pg_dir (page table base)
        init_task.nsproxy    -> nsproxy.net_ns -> init_net (struct net)
        .data scan near init_task -> modules  (list_head sentinel)

    Not every symbol is reachable from ``init_task``, and the last step is not
    a pointer chain at all: a statically allocated function-pointer table has
    nothing pointing *at* it, so `recover_table_symbols` identifies it by the
    functions it points at instead::

        [_etext, _etext + 32 MiB) fingerprint -> socket_file_ops

    Note: init_task.mm is NULL for kernel threads (PID 0 = swapper).
    We use active_mm instead, which always points to init_mm.

    All steps are wrapped in try/except for graceful degradation —
    partial results are still useful (e.g. init_files alone unblocks
    Vol3 ASLR shift computation).

    *warning_sink*, when given, receives the refusals this function makes
    deliberately -- :data:`MODULES_WITHHELD_WARNING` and
    :data:`INIT_MM_WITHDRAWN_WARNING`. It is an out-parameter for the same
    reason ``extract_and_deshift_kallsyms`` takes one: this function has no
    ``PipelineResult`` to write warnings into, and its plain ``dict`` return is
    what callers and tests depend on. Without it a deliberate refusal is
    indistinguishable to the caller from a symbol that was never looked for.

    *needed*, when given, names the symbols the caller was actually missing.
    Refusals of anything else are not reported, because the ``modules`` scan
    runs whether or not kallsyms already answered and a caller that has the
    symbol must not be told it was withheld.

    *refusal_sink*, when given, receives ``{symbol: reason}`` for every refusal
    made here, *unfiltered by* ``needed``. It exists because the filter above,
    correct as it is for production warnings, blinds the one caller that needs
    to see everything: a reproduction gate deliberately runs these recoveries on
    dumps whose kallsyms already answered, which makes ``needed`` empty and
    every refusal invisible. Without it an abstention has no recorded cause.

    *vmcoreinfo*, when given, supplies the kernel's own layout constants to the
    address translation, and its ``swapper_pg_dir`` is what turns the
    ``init_mm`` scan from a nearest-neighbour guess into a unique match.

    *symbols*, when given, are the de-shifted addresses kallsyms already
    resolved. The pointer chains do not need them, but the table fingerprints
    do: they are what supply the ``_etext`` bound and the address every
    signature member must hold. They also let the ``module_kset`` scan measure
    its own window from ``__bss_stop - init_task`` instead of using the
    corpus-fitted default. Without *symbols* the fingerprints are skipped and
    the window falls back to the default, which is why it is optional rather
    than required.

    *inferred_va_bits*, when given, is the virtual address width the KASLR
    de-shift deduced from the link base that explained ``_text``. It is used
    only where *vmcoreinfo* published no width of its own, and it exists for the
    kernels where none ever will: an Android GKI build has ``CONFIG_KEXEC`` and
    ``CONFIG_CRASH_DUMP`` unset, so it writes no vmcoreinfo note at all, and
    without this the translator would take the 48-bit default on a 39-bit
    kernel. A disagreement between the two sources is reported through
    *warning_sink* rather than silently resolved.

    *kernel_version*, when given, is the kernel release the banner or the
    utsname carve already yielded. It settles the *generation* half of the key
    the kernel-image window is drawn from, whose other half *inferred_va_bits*
    already is: on arm64 the image link base moved 1.875 GiB upwards when
    ``MODULES_VSIZE`` grew from 128 MiB to 2 GiB between 6.5 and 6.6 -- the
    base moves by the growth, not by the 2 GiB -- so an address width on its own
    names two disjoint windows and only the release chooses between them. It is
    preferred over ``vmcoreinfo.osrelease``, which is consulted only when this
    argument is None and a note was parsed, because the caller read its release
    from the banner of the kernel that is in the dump while a note is a separate
    artifact a mismatched capture can carry from another build. With neither,
    the architecture answers with the lowest of its candidate windows -- lowest
    rather than narrowest, the candidates being equally wide -- which is still a
    subset of what the old bare floor admitted and so cannot newly accept an
    address this function used to reject.
    """
    import struct as _struct

    reporter = _RefusalReporter(warning_sink, needed, refusal_sink)
    synthesized: dict[str, int] = {}
    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format
    delta = init_task.va_to_pa_delta

    # A kernel has more than one mapping of itself, and which one an address
    # belongs to decides the arithmetic:
    #
    #   Kernel image:  phys = va - image_delta
    #   Linear map:    phys = (va - linear_map_base) + phys_offset
    #   vmalloc:       no formula exists; only a page-table walk answers it
    #
    # init_task sits in the image (.data), but active_mm may point at an
    # mm_struct the slab allocator placed in the linear map, and `struct
    # module` lives in vmalloc. `VirtualTranslator` owns all three, reading its
    # ranges off the ArchDefinition rather than from literals here -- which is
    # what fixes the defect this used to carry: the old branch tested
    # `va < 0xFFFF_8000_0000_0000` under a 64-bit guard, and since every x86_64
    # kernel VA is above that literal, an x86_64 direct-map pointer silently
    # took the kernel-image delta.
    #
    # PHYS_OFFSET (memstart_addr) is the physical address the linear map starts
    # at -- the first LiME segment's base. vmcoreinfo publishes it outright
    # where it is available; this is the inferred fallback.
    phys_ranges = dump.format.physical_ranges()
    inferred_phys_offset = min(start for start, _ in phys_ranges) if phys_ranges else 0
    # Settled once, here, so that every kernel-image window this function draws
    # -- the translator's, the `init_mm.pgd` test's and the `.data` scan's -- is
    # keyed on the same release. The explicit argument wins over the note for
    # the reason the docstring gives; the note is still better than nothing,
    # which is what the fallback is for. An empty ``osrelease`` is no release at
    # all, and passing "" would key the generation table on a string that
    # matches no version.
    release = kernel_version
    if release is None and vmcoreinfo is not None:
        release = vmcoreinfo.osrelease or None
    translator = VirtualTranslator.for_dump(
        arch,
        image_delta=delta,
        phys_offset=inferred_phys_offset,
        vmcoreinfo=vmcoreinfo,
        # Second-choice width, consulted only where the note published none. On
        # a kernel that writes no vmcoreinfo at all -- Android GKI, which builds
        # with CONFIG_KEXEC and CONFIG_CRASH_DUMP unset -- it is the only source
        # there is, and the difference it makes is the whole linear map: 39-bit
        # PAGE_OFFSET is 0xffffff8000000000, not the 48-bit default.
        inferred_va_bits=inferred_va_bits,
        # The generation half of the kernel-image window's key. Without it a
        # post-6.6 arm64 dump is classified against the pre-6.6 window, which
        # is 1.875 GiB below where its image actually is -- 0x78000000, the
        # growth in MODULES_VSIZE from 128 MiB to 2 GiB.
        kernel_version=release,
    ).with_image_delta(delta)
    # Reported, not resolved. `for_dump` prefers vmcoreinfo, but a translator
    # built on two sources that contradict each other is a fact the caller has
    # to see: which reading is right changes the level count and the linear map,
    # and no downstream check can tell a wrong width from a right one.
    #
    # Logged whether or not there is a sink, unlike the refusals above. A
    # refusal without a sink is a caller that asked for less; a contradiction in
    # the layout the whole translation rests on is not, and there is no other
    # channel -- `for_dump` renders the sentence but deliberately does not
    # report it.
    conflict_warning = translator.va_bits_conflict_warning
    if conflict_warning is not None:
        logger.warning("%s", conflict_warning)
        if warning_sink is not None:
            warning_sink.append(conflict_warning)

    def _va_to_phys(va: int) -> int | None:
        """Convert a kernel VA to a physical address, or None if unreachable.

        None means one of three things -- not a kernel address, a regime whose
        constants are unknown, or vmalloc -- and declining beats guessing for
        all three. Callers needing to tell them apart ask
        ``translator.regime``.
        """
        return translator.translate(va)

    def _read_ptr(phys: int) -> int | None:
        """Read a pointer at *phys*, mask tags, validate as kernel VA."""
        try:
            raw = _struct.unpack(
                ptr_fmt, dump.read(phys, ptr_size),
            )[0]
        except Exception:
            return None
        if raw == 0:
            return None
        masked = arch.mask_pointer(raw)
        return masked if arch.is_kernel_va(masked) else None

    def _de_shift(runtime_va: int) -> int:
        """Convert runtime VA to de-shifted ISF base VA.

        Delegates so the de-shift arithmetic exists once in the codebase. The
        outer `mask_pointer` is what makes the delegation behaviour-identical:
        at shift 0 `deshift_va` returns the value untouched, where this used to
        mask it, and masking is idempotent on every architecture that defines
        one. `deshift_va` additionally leaves a non-kernel-VA alone, which is a
        no-op on the four pointer-derived call sites here -- `_read_ptr`
        already gates on `is_kernel_va` -- and on the two scanner-derived ones
        it can only avoid pushing an already-suspect value further out of range.
        """
        return arch.mask_pointer(arch.deshift_va(runtime_va, kaslr_shift))

    # --- init_files: init_task.files -> files_struct ---
    files_off = btf_member_offset(btf_table, "task_struct", "files")
    if files_off is not None:
        files_va = _read_ptr(init_task.phys + files_off)
        if files_va is not None:
            synthesized["init_files"] = _de_shift(files_va)
            logger.debug(
                "Pointer-following: init_task.files=%#x -> init_files=%#x",
                files_va, synthesized["init_files"],
            )

    # --- init_mm: init_task.active_mm -> mm_struct ---
    # (init_task.mm is NULL because swapper is a kernel thread)
    mm_va: int | None = None
    for mm_field in ("active_mm", "mm"):
        mm_off = btf_member_offset(btf_table, "task_struct", mm_field)
        if mm_off is not None:
            mm_va = _read_ptr(init_task.phys + mm_off)
            if mm_va is not None:
                synthesized["init_mm"] = _de_shift(mm_va)
                logger.debug(
                    "Pointer-following: init_task.%s=%#x -> init_mm=%#x",
                    mm_field, mm_va, synthesized["init_mm"],
                )
                break

    # --- swapper_pg_dir: init_mm.pgd -> pgd_t* ---
    #
    # On swapper (PID 0), active_mm borrows the LAST running
    # process's mm — it is NOT necessarily the static init_mm.
    # init_mm.pgd → swapper_pg_dir (kernel-image VA, 0xffff8000…),
    # whereas a user mm.pgd → user page table (linear-map VA,
    # 0xffff0000…).  We try active_mm first; if the pgd is in the
    # linear map we fall back to scanning .data for the real init_mm.
    pgd_off = btf_member_offset(btf_table, "mm_struct", "pgd")
    swapper_pgd_va: int | None = None

    # Resolved once, above the branch that reads it, and asked with the same
    # width and release the translator was built from so the two cannot disagree
    # about where the image is. None means the architecture declines to place
    # the image at this width; the branch below then falls through to the .data
    # scan, which is the fail-closed reading -- adopting a pgd the architecture
    # cannot place would name `swapper_pg_dir` from whichever mapping happened
    # to sit above a floor.
    image_window = arch.kernel_image_va_range(
        va_bits=translator.va_bits, kernel_version=release
    )

    if mm_va is not None and pgd_off is not None:
        mm_phys = _va_to_phys(mm_va)
        if mm_phys is not None:
            pgd_va = _read_ptr(mm_phys + pgd_off)
            if pgd_va is not None:
                # Check: is pgd inside the kernel-image window?  If yes this
                # is the real init_mm and pgd == swapper_pg_dir.  The upper
                # bound is what the bare floor never had: a user mm's pgd in
                # the linear map fell below the floor and was rejected, but a
                # module or vmalloc pgd above it was accepted as image and
                # emitted under a static symbol's name.
                if image_window is not None and (
                    image_window[0] <= pgd_va <= image_window[1]
                ):
                    swapper_pgd_va = pgd_va
                    logger.debug(
                        "Pointer-following: init_mm.pgd=%#x "
                        "(kernel-image range) -> swapper_pg_dir",
                        pgd_va,
                    )
                else:
                    # active_mm is a user-space mm.  Need to find
                    # the static init_mm by scanning .data.
                    logger.debug(
                        "active_mm.pgd=%#x is linear-map (user mm);"
                        " falling back to init_mm scan", pgd_va,
                    )

    # Fallback: scan .data near init_task for init_mm.
    #
    # Reaching here means `active_mm` was a *user* mm_struct -- swapper borrows
    # the last running process's mm -- so `synthesized["init_mm"]` currently
    # holds a slab address, which is the R16 defect: Pakunoda emitted
    # `0xffff0000c4bf70c0` where ground truth has `0xffff8000098dc448`. The scan
    # below finds the real init_mm, and what it finds must *overwrite* the
    # borrowed one rather than fill a gap.
    #
    # Empirical distance from init_task to init_mm is 800 KB - 1.6 MB, so a
    # ±4 MB window covers it.
    # An independently-known swapper_pg_dir turns the scan from a
    # nearest-neighbour guess into a unique match. vmcoreinfo publishes it
    # on both architectures; its symbols are in the link frame, so
    # re-shifting puts it in the frame the scan reads.
    #
    # Hoisted above the `active_mm` scan-fallback branch so it is available
    # whenever vmcoreinfo publishes the symbol, independent of `pgd_off`: it
    # also serves as a walker anchor of last resort below, for the dumps
    # where `active_mm` borrows a user mm and the .data scan's uniqueness
    # rule correctly declines to name a candidate.
    expected_pgd_va: int | None = None
    if vmcoreinfo is not None:
        published = vmcoreinfo.symbols.get("swapper_pg_dir")
        if published is not None:
            expected_pgd_va = arch.reshift_va(published, kaslr_shift)

    if swapper_pgd_va is None and pgd_off is not None:
        mm_count_off = btf_member_offset(btf_table, "mm_struct", "mm_count")
        mm_users_off = btf_member_offset(btf_table, "mm_struct", "mm_users")

        # Collects the scan's own reason for returning None, so the two
        # refusals below can name a cause instead of falling through to the
        # generic backstop. R39: `_scan_for_init_mm` used to compute exactly
        # this and hand it only to `logger`, where no artifact could read it.
        init_mm_scan_causes: list[str] = []
        candidate = _scan_for_init_mm(
            dump, arch, init_task.phys, pgd_off,
            image_delta=delta,
            mm_count_off=mm_count_off,
            mm_users_off=mm_users_off,
            expected_pgd_va=expected_pgd_va,
            refusal_sink=init_mm_scan_causes,
            # The scan filters candidates on a kernel-image window, so it needs
            # the same two halves of that window's key this function settled
            # above. Defaulting them would hand a 39-bit kernel the 48-bit
            # window and reject every real candidate.
            va_bits=translator.va_bits,
            kernel_version=release,
        )
        if candidate is not None:
            swapper_pgd_va = candidate.pgd_va
            synthesized["init_mm"] = _de_shift(candidate.mm_va)
            logger.info(
                "init_mm from .data scan: %#x (%s)",
                synthesized["init_mm"],
                "confirmed against swapper_pg_dir"
                if candidate.confirmed
                else "nearest candidate, unconfirmed",
            )
        else:
            # `_scan_for_init_mm` always appends exactly one cause on a None
            # return, so this is never empty here.
            scan_cause = init_mm_scan_causes[0]

            # swapper_pg_dir is derived from init_mm.pgd and nothing else, so
            # a failure to identify init_mm here means this recovery -- not
            # necessarily the profile -- has nothing for swapper_pg_dir.
            # `swapper_pgd_va` is still None at this point (R40 stays closed:
            # nothing below assigns it from `expected_pgd_va` or anywhere
            # else), so the symbol genuinely is not produced by this route.
            reporter.refuse(
                "swapper_pg_dir",
                SWAPPER_PG_DIR_DECLINED_WARNING.format(scan_cause),
            )
            if "init_mm" in synthesized:
                # The scan ran because active_mm was a user mm, and it could
                # not identify init_mm either. Keeping the borrowed slab
                # address would publish a linear-map value as a static kernel
                # symbol, which is what `find_layout_anomalies` exists to
                # catch. Withdraw it: absent is a clean failure, wrong is
                # Volatility reading garbage. A withdrawal is semantically
                # distinct from a decline, so it keeps its own wording rather
                # than the scan's cause.
                withdrawn = synthesized.pop("init_mm")
                logger.warning(
                    "Withdrawing init_mm=%#x: it is init_task.active_mm, a "
                    "borrowed user mm_struct, and the .data scan could not "
                    "identify the real init_mm",
                    withdrawn,
                )
                reporter.withdraw(
                    "init_mm", INIT_MM_WITHDRAWN_WARNING.format(withdrawn),
                )
            else:
                # Nothing was ever borrowed -- active_mm/mm did not resolve at
                # all -- so this scan was the only route that could have named
                # init_mm, and it just said why it could not.
                reporter.refuse(
                    "init_mm", INIT_MM_NOT_IDENTIFIED_WARNING.format(scan_cause),
                )

    if swapper_pgd_va is not None:
        synthesized["swapper_pg_dir"] = _de_shift(swapper_pgd_va)
        logger.debug(
            "swapper_pg_dir=%#x (runtime VA %#x)",
            synthesized["swapper_pg_dir"], swapper_pgd_va,
        )

    # --- init_net: init_task.nsproxy -> nsproxy.net_ns -> net ---
    # Vol3 sockstat needs init_net to access network namespace data.
    init_net_va, init_net_refusal = _follow_nsproxy_to_init_net(
        btf_table, init_task.phys,
        btf_member_offset, _read_ptr, _va_to_phys,
    )
    if init_net_va is None:
        reporter.refuse("init_net", init_net_refusal)
    else:
        synthesized["init_net"] = _de_shift(init_net_va)
        logger.debug(
            "Pointer-following: init_task.nsproxy"
            ".net_ns=%#x -> init_net=%#x",
            init_net_va, synthesized["init_net"],
        )

    # --- net_namespace_list: the one static node on init_net's own ring ---
    # Vol3 sockstat reads this for every socket it finds, after socket_file_ops
    # and sockfs_dentry_operations, so the cell stays at zero rows without it.
    # No scan is needed: init_net is on the ring, so the sentinel is reached by
    # walking rather than searched for.
    if init_net_va is None:
        # Silent until R24(b) made abstentions legible, and then immediately
        # the largest single group in the corpus: 7 of the 20 dumps abstained
        # on `net_namespace_list` with no recorded cause, because the walk
        # below never ran and only the walk knows how to refuse. An unentered
        # branch has to state itself, or it reads as a recovery that looked.
        reporter.refuse(
            "net_namespace_list",
            f"{NET_NAMESPACE_LIST_NO_ANCHOR_WARNING} {init_net_refusal}",
        )
    else:
        sentinel_va, refusal = recover_net_namespace_list(
            init_net_va,
            btf_table=btf_table,
            read_ptr=_read_ptr,
            va_to_phys=_va_to_phys,
            regime_of=translator.regime,
        )
        if sentinel_va is not None:
            synthesized["net_namespace_list"] = _de_shift(sentinel_va)
            logger.debug(
                "net_namespace_list=%#x (runtime VA %#x)",
                synthesized["net_namespace_list"], sentinel_va,
            )
        else:
            reporter.refuse("net_namespace_list", refusal)

    # --- modules: scan .data near init_task for modules list_head ---
    # Vol3 check_modules needs the 'modules' symbol to walk the
    # loaded module list.  The sentinel is a standalone list_head in
    # .data — not reachable from init_task via pointer chains.
    # We scan ±4 MB and validate by following next→struct module.name.
    # Built once, here, because this is the first moment it can be: its anchor
    # is `swapper_pg_dir`, which the pointer-following above recovers. Both the
    # `modules` ring walk and `module_kset` need it, and verifying the same walk
    # twice would buy nothing.
    vmcoreinfo_pgd_fallback: list[tuple[str, int]] = []
    if expected_pgd_va is not None:
        vmcoreinfo_pgd_fallback.append(("vmcoreinfo swapper_pg_dir", expected_pgd_va))
    walker = _build_verified_walker(
        dump, translator, init_task, swapper_pgd_va, arch,
        page_size=vmcoreinfo.page_size if vmcoreinfo is not None else None,
        fallback_anchors=vmcoreinfo_pgd_fallback,
    )
    walking_translator = (
        translator if walker is None else translator.with_walker(walker)
    )

    mod_list_off = btf_member_offset(btf_table, "module", "list")
    mod_name_off = btf_member_offset(btf_table, "module", "name")
    if mod_list_off is None or mod_name_off is None:
        reporter.refuse("modules", MODULES_NO_BTF_WARNING)
    else:
        modules_va, refusal = _recover_modules(
            dump, arch, init_task, walking_translator,
            mod_list_off=mod_list_off,
            mod_name_off=mod_name_off,
            va_pa_delta=delta,
        )
        if modules_va is not None:
            synthesized["modules"] = _de_shift(modules_va)
            logger.debug(
                "modules list_head=%#x (runtime VA %#x)",
                synthesized["modules"], modules_va,
            )
        else:
            # One warning for the decision, not one per rejected candidate: the
            # scan rejects every candidate in the window for the same single
            # reason.
            reporter.refuse("modules", refusal)

    # --- module_kset: the .bss slot holding the kset named "module" ---
    # Vol3 check_modules does not degrade without this symbol, it raises
    # TypeError and prints a header and nothing else -- so the cell reads as an
    # empty healthy result when it is actually a crash. The slot is found by
    # scanning above init_task rather than by following a chain, because nothing
    # in the profile points at a .bss global; what identifies it among the many
    # slots holding the same kset address is that it is not itself a member of
    # any kobject on that kset's ring.
    #
    # The scan window is bounded by _SCAN_SPAN unless kallsyms also carries
    # __bss_stop, in which case __bss_stop - init_task is a tighter,
    # dump-specific bound: module_kset always lies inside
    # [__bss_start, __bss_stop). Because the kernel image is mapped linearly,
    # that distance equals the physical distance above init_task.phys, which is
    # the frame recover_module_kset needs -- see `symbol_span` for why the
    # subtraction is sound in the first place. That is also why the two
    # operands are read from the same `symbols` dict rather than mixed with
    # init_task.phys or a runtime VA.
    module_kset_max_span = (
        symbol_span(symbols, "init_task", "__bss_stop") if symbols is not None else None
    )
    kset_slot_va, refusal = recover_module_kset(
        dump, arch, init_task.phys,
        image_delta=delta,
        btf_table=btf_table,
        read_ptr=_read_ptr,
        va_to_phys=walking_translator.translate,
        regime_of=walking_translator.regime,
        walk=None if walker is None else walker.walk,
        max_span=module_kset_max_span,
    )
    if kset_slot_va is not None:
        synthesized["module_kset"] = _de_shift(kset_slot_va)
        logger.debug(
            "module_kset=%#x (runtime VA %#x)",
            synthesized["module_kset"], kset_slot_va,
        )
    else:
        reporter.refuse("module_kset", refusal)

    # --- function-pointer tables: identify by what they point at ---
    # `socket_file_ops` has nothing pointing at it, so no chain reaches it and
    # no window scan can validate it structurally the way a list_head ring can.
    # What identifies it is its contents, and on a CONFIG_KALLSYMS_ALL=n kernel
    # those contents are exactly the symbols that survived.
    if symbols is not None:
        _fingerprint_tables(
            dump, arch, symbols, kaslr_shift, btf_table,
            _va_to_phys, _de_shift,
            synthesized=synthesized,
            reporter=reporter,
        )
    else:
        for signature in TABLE_SIGNATURES:
            reporter.refuse(
                signature.symbol,
                f"'{signature.symbol}' {FINGERPRINTS_NO_SYMBOLS_WARNING}",
            )

    # --- backstop: refusal totality, structurally rather than per-branch ---
    # Every recovery above has the shape `if <precondition>: produce ... else:
    # (nothing)`, and only the ones that got as far as reading memory ever
    # learned to refuse. That left a symbol able to go missing in silence
    # whenever BTF lacked a member or a pointer failed to translate -- and
    # `refusal_sink` exists precisely so an abstention can be explained, so a
    # hole in it is worse than no channel at all. Rather than hand-write an
    # else-branch per precondition and rediscover the next omission the same
    # way (7 dumps abstaining with no recorded cause), this sweeps up whatever
    # is left. A specific reason always wins; this one only ever fills a gap,
    # and a `refusal_sink` entry naming it is a defect report about this
    # module. Roadmap R26.
    for name in sorted(SYNTHESIZABLE_SYMBOLS - synthesized.keys()):
        reporter.refuse_if_unexplained(name, UNEXPLAINED_ABSENCE_WARNING.format(name))

    return synthesized


def _fingerprint_tables(
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
    de_shift: Callable[[int], int],
    *,
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """Record every fingerprinted table, and report the refusals worth hearing.

    Extracted so `synthesize_data_symbols` keeps one shape per recovery: decide,
    de-shift, and report a refusal only to a caller that wanted the symbol.
    """
    recovered, refusals = recover_table_symbols(
        dump, arch,
        symbols=symbols,
        kaslr_shift=kaslr_shift,
        btf_table=btf_table,
        va_to_phys=va_to_phys,
    )
    for name, runtime_va in recovered.items():
        synthesized[name] = de_shift(runtime_va)
        logger.debug(
            "%s=%#x (runtime VA %#x)", name, synthesized[name], runtime_va,
        )
    for name, refusal in refusals.items():
        reporter.refuse(name, refusal)


def _recover_modules(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    walking_translator: VirtualTranslator,
    *,
    mod_list_off: int,
    mod_name_off: int,
    va_pa_delta: int,
) -> tuple[int | None, str]:
    """Return the ``modules`` sentinel VA, or None and the reason it was refused.

    The walker is built by the caller rather than here, because ``module_kset``
    needs the same one: its anchor is ``swapper_pg_dir``, which the
    pointer-following above is what recovers, so there is exactly one moment at
    which a verified walk becomes possible and both recoveries want it.
    Attaching it gives ``translate`` the one regime it has never been able to
    answer, so the ring walk reads real ``struct module`` objects instead of
    failing every candidate.

    It is attached, never required: a walker adds reach and must not remove any.
    A ring the image or linear regimes could already prove stays provable when
    no walk is available -- which is also why the two refusals differ. "Nothing
    could be read" and "everything was read and rejected" are different findings
    about a dump, and the caller reports whichever actually happened.
    """
    modules_va = _scan_for_modules_list(
        dump, arch, init_task.phys,
        mod_list_off, mod_name_off,
        va_to_phys=walking_translator.translate,
        va_pa_delta=va_pa_delta,
    )
    # Asked of the translator rather than tracked beside it: hoisting the walker
    # to the caller gave this function two ways to answer "was a walk
    # available", and the refusal text turns on exactly that fact.
    refusal = (
        MODULES_UNREACHABLE_WARNING
        if walking_translator.walker is None
        else MODULES_WITHHELD_WARNING
    )
    return modules_va, refusal


def _build_verified_walker(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    swapper_pgd_va: int | None,
    arch: ArchDefinition,
    *,
    page_size: int | None = None,
    fallback_anchors: Sequence[tuple[str, int]] = (),
) -> PageTableWalker | None:
    """Build a page-table walker anchored at *swapper_pgd_va*, or None.

    Returns None at every step that cannot be taken honestly: no anchor, a
    paging layout the architecture declines to state, an anchor the image delta
    cannot place in physical memory, or a walk that fails to reproduce a mapping
    already known. The last is the one that matters -- the granule and level
    count are assumptions unless vmcoreinfo published them, and `init_task`
    gives a virtual address whose physical address is known independently, so
    the assumption becomes a checked fact before anything relies on it.

    *swapper_pgd_va* (labelled ``"init_mm.pgd"``) is tried first, then each of
    *fallback_anchors* in order -- e.g. vmcoreinfo's own `swapper_pg_dir`, for
    the dumps where `active_mm` borrows a user mm and the .data scan cannot
    uniquely confirm the real `init_mm`. A hinted anchor is not trusted on
    vmcoreinfo's say-so: it is only ever used to build a walker, and the walker
    is discarded unless `self_test` proves it reproduces `init_task`'s known
    mapping, exactly like the primary anchor. Candidates are tried in order and
    the first one whose walker passes `self_test` wins, so a primary that
    self-tests is used exactly as it always was: no fallback is consulted, and
    no fallback address is ever preferred over a primary that works.

    What `self_test` proves is narrower than it sounds: it shows the candidate
    is *a* page-table root that maps kernel and vmalloc space correctly, not
    that the candidate is specifically `swapper_pg_dir` -- in Linux every
    process's top-level table maps those ranges identically, so any process's
    root passes the same test. That is sufficient here, since the walker's
    whole job is translating kernel and vmalloc addresses -- and it is exactly
    why a fallback anchor is never written into `synthesized["swapper_pg_dir"]`:
    doing so would put an unproven identity under a static symbol's name, the
    same failure `INIT_MM_WITHDRAWN_WARNING` exists to prevent.
    """
    candidates: list[tuple[str, int]] = []
    if swapper_pgd_va is not None:
        candidates.append(("init_mm.pgd", swapper_pgd_va))
    candidates.extend(fallback_anchors)
    if not candidates:
        return None

    fmt = translator.walk_anchor_format(page_size)
    if fmt is None:
        logger.debug("No paging format for %s; page-table walk declined", arch.name)
        return None

    known_va = init_task.phys + init_task.va_to_pa_delta
    for provenance, anchor_va in candidates:
        pgd_phys = translator.translate(anchor_va)
        if pgd_phys is None:
            continue

        walker = PageTableWalker(
            dump=dump, fmt=fmt, pgd_phys=pgd_phys, endian=arch.endianness.value,
        )
        if not walker.self_test(known_va, init_task.phys):
            logger.info(
                "Page-table walk rejected: anchored at %#x (%s) it could not "
                "reproduce init_task's known mapping %#x -> %#x",
                pgd_phys, provenance, known_va, init_task.phys,
            )
            continue
        logger.debug(
            "Page-table walker verified: %d levels, anchor %#x (%s)",
            fmt.levels, pgd_phys, provenance,
        )
        return walker

    return None


# ------------------------------------------------------------------
# Pointer-chain helpers
# ------------------------------------------------------------------


def _follow_nsproxy_to_init_net(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    _btf_member_offset: Any,
    _read_ptr: Any,
    _va_to_phys: Any,
) -> tuple[int | None, str]:
    """Follow init_task.nsproxy -> nsproxy.net_ns to find init_net VA.

    Returns ``(runtime VA, "")`` on success, or ``(None, reason)`` naming which
    of the four steps failed.

    It returned a bare ``None`` until R26. Four distinct failures collapsed
    into one absent key, and because `net_namespace_list` is walked *from*
    `init_net`, that silence propagated: the walk was never entered, only the
    walk knew how to refuse, and 7 of the 20 corpus dumps abstained on
    `net_namespace_list` with no recorded cause at all -- the largest
    unexplained group in the first instrumented run. Naming the step is the
    difference between "this kernel does not describe nsproxy in BTF" and "the
    pointer was there but did not translate".
    """
    nsproxy_off = _btf_member_offset(btf_table, "task_struct", "nsproxy")
    if nsproxy_off is None:
        return None, (
            "BTF does not describe 'task_struct.nsproxy', so the chain to "
            "init_net has no first step."
        )
    nsproxy_va = _read_ptr(init_task_phys + nsproxy_off)
    if nsproxy_va is None:
        return None, (
            f"init_task.nsproxy (at +{nsproxy_off}) did not read as a kernel "
            f"pointer, so init_net could not be reached."
        )
    nsproxy_phys = _va_to_phys(nsproxy_va)
    if nsproxy_phys is None:
        return None, (
            f"init_task.nsproxy={nsproxy_va:#x} could not be translated to a "
            f"physical address; the nsproxy lives in a mapping regime this "
            f"dump does not let us follow."
        )
    net_ns_off = _btf_member_offset(btf_table, "nsproxy", "net_ns")
    if net_ns_off is None:
        return None, (
            "BTF does not describe 'nsproxy.net_ns', so the second step of "
            "the chain to init_net cannot be taken."
        )
    result: int | None = _read_ptr(nsproxy_phys + net_ns_off)
    if result is None:
        return None, (
            f"nsproxy.net_ns (at +{net_ns_off}) did not read as a kernel "
            f"pointer, so init_net could not be identified."
        )
    return result, ""


# ------------------------------------------------------------------
# Scan for init_mm in .data section
# ------------------------------------------------------------------


@dataclass(frozen=True)
class InitMmCandidate:
    """One ``mm_struct`` in the scan window that could be ``init_mm``.

    Both addresses are runtime VAs. ``mm_va`` is the thing the scan used to
    compute and then discard: `init_mm` itself, which the caller needs and
    which nothing else in the pipeline can supply on a
    ``CONFIG_KALLSYMS_ALL=n`` kernel.
    """

    mm_va: int
    pgd_va: int
    distance: int
    #: True when the candidate's ``pgd`` matched an independently-known
    #: ``swapper_pg_dir``, which is a proof rather than a preference.
    confirmed: bool = False


def _scan_for_init_mm(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    image_delta: int,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
    expected_pgd_va: int | None = None,
    refusal_sink: list[str] | None = None,
    va_bits: int | None = None,
    kernel_version: str | None = None,
) -> InitMmCandidate | None:
    """Find ``init_mm`` by scanning ``.data`` near ``init_task``.

    Every candidate is an ``mm_struct`` whose ``pgd`` points into the kernel
    image and is page-aligned, with plausible ``mm_count`` and ``mm_users``.
    That is a filter, not an identification: measured on
    ``debian-12_6.1.0-28-arm64``, **1132** slots in the 8 MB window pass it.
    The predecessor of this function narrowed those to one by taking whichever
    was physically closest to ``init_task``, while its docstring claimed to
    have found "the unique ``mm_struct``" -- a nearest-neighbour guess
    presented as a proof.

    *expected_pgd_va* turns it back into a proof. ``swapper_pg_dir`` is known
    independently -- vmcoreinfo publishes it, and the ``active_mm`` chain
    supplies it whenever that chain lands on the real ``init_mm`` -- and on the
    same dump **exactly one** slot in the whole window holds a ``pgd`` equal to
    it. Requiring a unique match makes the answer verifiable; more than one
    match, or none, means the window does not settle it and the caller is told
    so rather than handed a neighbour.

    Without *expected_pgd_va* the old closest-wins rule still applies, because
    a guess beats nothing when ``swapper_pg_dir`` is genuinely unknown, but the
    result is marked ``confirmed=False`` so a caller can tell the two apart.

    Scans ±4 MB around *init_task_phys* at pointer alignment. *image_delta*
    converts a physical slot back to its runtime VA; ``init_mm`` is a static
    ``.data`` symbol, so the kernel-image regime is the right one.

    *va_bits* and *kernel_version* are the two halves of the key the kernel-image
    window is drawn from, and a caller that has them must pass them, because the
    ``pgd`` filter below is a *window* and no longer a floor. The two fail in
    opposite directions: a floor set for the wrong address width failed open and
    merely let extra candidates through, whereas a window set for the wrong
    width rejects every real one. A 39-bit arm64 kernel maps its image at
    ``0xffffffc0…`` and the 48-bit default window sits 127.75 TiB away from it,
    so the width is not a detail this scan can afford to default. Both may be
    None, and the architecture then answers with the lowest of its candidate
    windows -- lowest rather than narrowest, the candidates being equally wide;
    where it cannot place the image at that width at all it answers None, and
    this function refuses rather than scanning with no upper bound.

    *refusal_sink*, when given, receives the specific reason on every ``None``
    return -- one of :data:`INIT_MM_SCAN_UNREADABLE_WARNING`,
    :data:`INIT_MM_SCAN_TRUNCATED_WARNING`,
    :data:`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`, or
    :data:`INIT_MM_SCAN_NO_CANDIDATE_WARNING`. Optional, and appending is the
    only thing it is used for: this function's own return value is unchanged
    by whether a sink was given, so the one existing caller that does not need
    the cause (:func:`_scan_for_kernel_pgd`) is untouched. R39.
    """
    import struct as _struct

    SCAN_RADIUS = 4 * 1024 * 1024
    STEP = 8  # pointer-aligned (mm_struct may not be cache-line aligned)
    endian = arch.endianness.value
    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format
    i32_fmt = f"{endian}i"

    # Determine the maximum field offset we need to read.
    max_field = pgd_byte_offset + ptr_size
    if mm_count_off is not None:
        max_field = max(max_field, mm_count_off + 4)
    if mm_users_off is not None:
        max_field = max(max_field, mm_users_off + 4)

    scan_start = max(0, init_task_phys - SCAN_RADIUS)
    scan_size = 2 * SCAN_RADIUS
    need = scan_size + max_field

    # Resolved before the read, because a window the architecture declines to
    # state is not something the scan can work around: every slot would fail the
    # filter below, at the cost of an 8 MB read on the way to the same answer.
    # The cause is filed as the no-candidate one rather than under a fifth
    # constant, because that is precisely what happened -- the window admitted
    # nothing -- and a caller composing a refusal needs the outcome, not the
    # internal reason the bound was unavailable.
    image_window = arch.kernel_image_va_range(
        va_bits=va_bits, kernel_version=kernel_version
    )
    if image_window is None:
        if refusal_sink is not None:
            refusal_sink.append(
                INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size),
            )
        return None
    image_lo, image_hi = image_window

    try:
        window = dump.read(scan_start, need)
    except Exception:
        if refusal_sink is not None:
            refusal_sink.append(
                INIT_MM_SCAN_UNREADABLE_WARNING.format(need, scan_start),
            )
        return None
    if len(window) < max_field:
        if refusal_sink is not None:
            refusal_sink.append(
                INIT_MM_SCAN_TRUNCATED_WARNING.format(len(window), max_field),
            )
        return None

    confirmed: list[InitMmCandidate] = []
    nearest: InitMmCandidate | None = None
    passing = 0

    for off in range(0, len(window) - max_field, STEP):
        pgd_val = _struct.unpack_from(ptr_fmt, window, off + pgd_byte_offset)[0]
        if pgd_val == 0:
            continue
        masked = arch.mask_pointer(pgd_val)
        # Must be inside the kernel-image window AND page-aligned (≥4 KB).
        # The bounds are read from locals rather than re-asked per slot: this
        # loop body runs a million times over the 8 MB window.
        if not (image_lo <= masked <= image_hi) or (masked & 0xFFF) != 0:
            continue

        # Validate mm_count: init_mm has mm_count ≥ 1 (always
        # referenced by the kernel).  Upper bound filters noise.
        if mm_count_off is not None:
            mm_count = _struct.unpack_from(
                i32_fmt, window, off + mm_count_off,
            )[0]
            if mm_count < 1 or mm_count > 10:
                continue

        # Validate mm_users: init_mm has mm_users ≥ 1.  Upper
        # bound 1000 is generous (typical value is 2).
        if mm_users_off is not None:
            mm_users = _struct.unpack_from(
                i32_fmt, window, off + mm_users_off,
            )[0]
            if mm_users < 1 or mm_users > 1000:
                continue

        passing += 1
        candidate_phys = scan_start + off
        candidate = InitMmCandidate(
            mm_va=arch.mask_pointer(candidate_phys + image_delta),
            pgd_va=masked,
            distance=abs(candidate_phys - init_task_phys),
            confirmed=expected_pgd_va is not None and masked == expected_pgd_va,
        )
        if candidate.confirmed:
            confirmed.append(candidate)
        if nearest is None or candidate.distance < nearest.distance:
            nearest = candidate

    if expected_pgd_va is not None:
        if len(confirmed) == 1:
            logger.info(
                "init_mm confirmed at %#x: its pgd is swapper_pg_dir %#x, "
                "uniquely among %d candidates in the window",
                confirmed[0].mm_va, expected_pgd_va, passing,
            )
            return confirmed[0]
        # Single source of truth for both audiences: `logger` and
        # `refusal_sink` must never be able to drift apart on why this
        # declined. R39.
        cause = INIT_MM_SCAN_NOT_CONFIRMED_WARNING.format(
            len(confirmed), passing, expected_pgd_va,
        )
        # The log line carries the headline the refusals supply themselves.
        logger.warning("init_mm not confirmed: %s", cause)
        if refusal_sink is not None:
            refusal_sink.append(cause)
        return None

    if nearest is not None:
        logger.info(
            "init_mm guessed at %#x (pgd %#x, %d bytes from init_task, "
            "nearest of %d candidates -- no swapper_pg_dir to confirm against)",
            nearest.mm_va, nearest.pgd_va, nearest.distance, passing,
        )
        return nearest

    if refusal_sink is not None:
        refusal_sink.append(INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size))
    return None


def _scan_for_kernel_pgd(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
    va_bits: int | None = None,
    kernel_version: str | None = None,
) -> int | None:
    """Return just the ``swapper_pg_dir`` VA from :func:`_scan_for_init_mm`.

    The original entry point, kept because the pgd is all several callers want.
    It cannot confirm anything -- confirmation needs an ``expected_pgd_va``,
    and a caller asking for the pgd is by definition the one that does not have
    it -- so this is always the nearest-candidate guess.

    *va_bits* and *kernel_version* are forwarded unchanged to the scan, and they
    are published here rather than left to the default so that a caller of this
    thinner entry point is not silently held to the 48-bit window while the
    caller of the wider one is not. Their meaning belongs to
    :func:`_scan_for_init_mm`, which documents what a wrong width costs.
    """
    candidate = _scan_for_init_mm(
        dump, arch, init_task_phys, pgd_byte_offset,
        image_delta=0,
        mm_count_off=mm_count_off,
        mm_users_off=mm_users_off,
        va_bits=va_bits,
        kernel_version=kernel_version,
    )
    return None if candidate is None else candidate.pgd_va


# ------------------------------------------------------------------
# Scan for modules list_head in .data section
# ------------------------------------------------------------------

# The kernel loader normalises a module name to an identifier, so
# `struct module.name` is alphanumerics plus `_`/`-`.  Requiring that
# rather than mere printability is what rejects a `task_struct.comm`
# such as `kworker/0:1`, whose `/` and `:` are not legal here.
_MODULE_NAME_BYTES = frozenset(
    b"abcdefghijklmnopqrstuvwxyz"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    b"0123456789_-"
)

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

    A consequence worth stating: on current kernels `struct module` lives
    inside the module's own image in vmalloc space, which the caller's
    kernel-image delta cannot translate, so entries read as garbage and
    this returns None.  Declining is the intended outcome -- an unproven
    `modules` address makes Volatility walk the wrong list and report
    confident nonsense, which is worse than a missing symbol.
    """
    import struct as _struct

    name_len = _module_name_len(ptr_size)
    seen: set[int] = set()
    entry_va = first_entry_va
    for count in range(1, _MAX_MODULE_RING + 1):
        if entry_va in seen:
            return None  # a ring that closes on itself, not on the sentinel
        seen.add(entry_va)
        entry_phys = va_to_phys(entry_va)
        if entry_phys is None or entry_phys < 0:
            return None
        name = _read_module_name(
            dump, entry_phys, mod_list_off, mod_name_off, name_len,
        )
        if name is None or not _is_plausible_module_name(name):
            return None
        try:
            raw_next = _struct.unpack(
                ptr_fmt, dump.read(entry_phys, ptr_size),
            )[0]
        except Exception:
            return None
        entry_va = arch.mask_pointer(raw_next)
        if entry_va == sentinel_va:
            return count
    return None


def _scan_for_modules_list(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    mod_list_off: int,
    mod_name_off: int,
    *,
    va_to_phys: Any,
    va_pa_delta: int,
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

    *va_to_phys* translates kernel VAs to physical addresses,
    handling both kernel-image and linear-map regions on ARM64.
    Module structs are slab-allocated and may reside in the linear
    map, so a simple kernel-image delta is insufficient.

    *va_pa_delta* is the kernel-image mapping offset, used only for
    the sentinel itself (which lives in ``.data``).

    Returns the runtime VA of the sentinel, or None.
    """
    import struct as _struct

    SCAN_RADIUS = 4 * 1024 * 1024
    STEP = 8
    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format

    scan_start = max(0, init_task_phys - SCAN_RADIUS)
    scan_size = 2 * SCAN_RADIUS
    lh_size = 2 * ptr_size  # next + prev

    try:
        window = dump.read(scan_start, scan_size + lh_size)
    except Exception:
        return None
    if len(window) < lh_size:
        return None

    best_va: int | None = None
    best_dist = scan_size

    for off in range(0, len(window) - lh_size, STEP):
        next_val = _struct.unpack_from(ptr_fmt, window, off)[0]
        prev_val = _struct.unpack_from(
            ptr_fmt, window, off + ptr_size,
        )[0]
        if next_val == 0 or prev_val == 0:
            continue
        next_m = arch.mask_pointer(next_val)
        prev_m = arch.mask_pointer(prev_val)
        if not arch.is_kernel_va(next_m) or not arch.is_kernel_va(prev_m):
            continue

        candidate_phys = scan_start + off
        # Sentinel is in .data (kernel image), so use the image delta.
        candidate_va = candidate_phys + va_pa_delta

        if next_m == candidate_va and prev_m == candidate_va:
            continue  # empty list -- no modules loaded

        # Module structs may be in a different VA region (linear map
        # on ARM64), so use the region-aware va_to_phys converter.
        mod_list_phys = va_to_phys(next_m)
        if mod_list_phys is None or mod_list_phys < 0:
            continue

        # Doubly-linked invariant: module.list.prev must point back
        # to the sentinel VA for this to be a valid list_head pair.
        try:
            prev_of_next = _struct.unpack(
                ptr_fmt,
                dump.read(mod_list_phys + ptr_size, ptr_size),
            )[0]
        except Exception:
            continue
        if arch.mask_pointer(prev_of_next) != candidate_va:
            continue

        name = _read_module_name(
            dump, mod_list_phys, mod_list_off, mod_name_off,
            _module_name_len(ptr_size),
        )
        if name is None or not _is_plausible_module_name(name):
            continue

        # Checked before the ring walk, not after: the walk's only effect
        # is to accept or reject, so a candidate already farther from
        # init_task than the incumbent can never win and need not be
        # walked.  On the one dump that needs this path that prunes about
        # half of the walks.
        dist = abs(candidate_phys - init_task_phys)
        if dist >= best_dist:
            continue

        # Everything above validates that this is *a* consistent
        # doubly-linked ring, which any static list_head also is.  Walk
        # the whole ring and require every entry to read as a module
        # before believing it is *the* module list.
        ring_len = _walk_module_ring(
            dump, arch, candidate_va, next_m,
            ptr_fmt=ptr_fmt,
            ptr_size=ptr_size,
            va_to_phys=va_to_phys,
            mod_list_off=mod_list_off,
            mod_name_off=mod_name_off,
        )
        if ring_len is None:
            continue

        best_dist = dist
        best_va = candidate_va
        logger.debug(
            "modules candidate at phys %#x (VA %#x, "
            "first module=%s, modules on ring=%d, dist=%d)",
            candidate_phys, candidate_va,
            name.decode("ascii", errors="replace"), ring_len, dist,
        )

    if best_va is not None:
        logger.info(
            "Found modules list_head via .data scan: "
            "VA=%#x (%d bytes from init_task)",
            best_va, best_dist,
        )
    return best_va
