"""Synthesize data symbols by following pointers from init_task.

Reads pointer fields in init_task (using BTF field offsets) from
physical memory, follows pointer chains to discover related kernel
globals (init_files, init_mm, swapper_pg_dir, init_net, modules, and
the namespace and credential family around init_pid_ns), and
de-shifts the runtime VAs to produce ISF symbol addresses.
"""

from __future__ import annotations

import logging
import struct
from bisect import bisect_right
from collections.abc import Collection
from dataclasses import dataclass, field, replace
from functools import cache, cached_property
from itertools import compress, islice
from operator import and_
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, TypeVar

from pakunoda.arch.base import ArchDefinition, merge_spans
from pakunoda.arch.data_refs import MAX_SWEEP_BYTES
from pakunoda.core.constants import TIMEKEEPING_ALTERNATIVE_GROUP, group_is_answered
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.pagetable import PageTableWalker
from pakunoda.core.symbol_invariants import symbol_span
from pakunoda.core.translate import MapRegime, VirtualTranslator
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.init_task import InitTaskResult, btf_member_offset, btf_named_container
from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.recovery._reads import (
    SegmentIndex,
    decode_pointer,
    is_printable_text,
    linear_window,
    read_c_string,
    read_phys_or_none,
)
from pakunoda.recovery.code_anchored import (
    LabelledBody,
    ModulesHeadChecks,
    named_modules_functions_absent,
    recover_log_buf,
    recover_modules_by_xref,
    recover_symbol_get_bodies,
)
from pakunoda.recovery.etext import recover_etext
from pakunoda.recovery.fingerprints import (
    ARRAY_SIGNATURE_SYMBOLS,
    NEVER_ASSIGNED_SIGNATURES,
    TABLE_SEARCH_SPAN,
    TABLE_SIGNATURES,
    recover_array_symbols,
    recover_table_symbols,
    search_window_bounds,
)
from pakunoda.recovery.ftrace_mod_maps import (
    FTRACE_MOD_MAPS_NO_BODY_WARNING,
    recover_ftrace_mod_maps,
)
from pakunoda.recovery.ftrace_ops import FTRACE_PAIR, recover_ftrace_pair
from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
    AnchorResult,
    idt_geometry,
    idt_table_symbol,
)
from pakunoda.recovery.idt_descr import recover_idt_table_via_descr
from pakunoda.recovery.kobject import _SCAN_SPAN as _BSS_SCAN_SPAN
from pakunoda.recovery.kobject import recover_module_kset
from pakunoda.recovery.list_sentinels import (
    NET_NAMESPACE_LIST_NO_ANCHOR_WARNING,
    SUPER_BLOCKS_NO_ANCHOR_WARNING,
    recover_net_namespace_list,
    recover_super_blocks,
    tolerating_list_poison2,
)
from pakunoda.recovery.mod_tree import recover_mod_tree
from pakunoda.recovery.module_list import MAX_MODULE_STATE
from pakunoda.recovery.module_symbols import read_loaded_modules
from pakunoda.recovery.mount_hash import (
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    SCAN_NOTE,
    MembershipInputs,
    recover_mount_hashtables,
)
from pakunoda.recovery.mount_namespace import mount_hash_nodes
from pakunoda.recovery.notifier_heads import (
    KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING,
    recover_keyboard_notifier_list,
)
from pakunoda.recovery.proc_modules import ProcModulesReads, recover_proc_modules_bodies
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    ProcNetInputs,
    ProcNetOutcome,
    capture_specific_warning,
    missing_names,
    resolve_proc_net,
)
from pakunoda.recovery.prog_idr import recover_prog_idr
from pakunoda.recovery.sched_classes import class_symbol, recover_sched_classes
from pakunoda.recovery.sockfs_ops import SOCKFS_OPS_SYMBOLS, recover_sockfs_ops
from pakunoda.recovery.sys_call_table_end import (
    MAX_PADDING_WORDS,
    PAKUNODA_SYS_CALL_TABLE_END,
    VDSO_MAPPING,
    recover_sys_call_table_end,
)
from pakunoda.recovery.sys_call_table_name_free import (
    NameFreeInputs,
    measure_table_length,
    with_name_free_tables,
)
from pakunoda.recovery.sysctl_root import recover_sysctl_table_root
from pakunoda.recovery.text_extent import TextExtent, kernel_text_extent, window_after_text
from pakunoda.recovery.timekeeping import (
    TimekeeperLayout,
    TimekeepingResult,
    Verdict,
    recover_timekeeper,
)
from pakunoda.recovery.tty_drivers import TTY_DRIVERS_NO_BODY_WARNING, recover_tty_drivers

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.module_symbols import ModuleRegion
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: R242's statics named here, where their recoveries are wired; each
#: recovery module names its own symbol only inside its refusal sentences.
MOD_TREE = "mod_tree"
PROG_IDR = "prog_idr"
KEYBOARD_NOTIFIER_LIST = "keyboard_notifier_list"
TTY_DRIVERS = "tty_drivers"
FTRACE_MOD_MAPS = "ftrace_mod_maps"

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
        # The namespace and credential family, all statically linked globals
        # one or two dereferences from `init_task`. `init_pid_ns` is the reason
        # the family is here: `linux.pidhashtable` requires it outright and it
        # had no recovery of any kind, while sitting one pointer away from data
        # `_follow_nsproxy_to_init_net` was already reading and discarding.
        "init_nsproxy",
        "init_fs",
        "init_cred",
        "init_pid_ns",
        "init_user_ns",
        # The root of the I/O memory tree. `linux.iomem` lists it as a hard
        # requirement and nothing points *at* it, so it is identified by the
        # field values only a tree root can hold -- see
        # `_scan_for_iomem_resource`.
        "iomem_resource",
        # Statics a CONFIG_KALLSYMS_ALL=n kernel leaves unnamed, each reached
        # by its own evidence: `super_blocks` by walking the superblock ring
        # out of `init_fs`, `sysctl_table_root` by its self-pointing
        # initializer, `log_buf`/`log_buf_len` by decoding their getters, and
        # the two mount hash tables by xref or a value-cluster scan. The four
        # `*_seq_afinfo` names are walked to from init_net's /proc/net.
        "super_blocks",
        "sysctl_table_root",
        "log_buf",
        "log_buf_len",
        MOUNT_HASHTABLE,
        MOUNTPOINT_HASHTABLE,
        # R242: the root of the module latch tree, which nine module-scanning
        # plugins need. Demanded only where BTF defines `struct mod_tree_root`
        # (`config_inapplicable_symbols`) and from 4.15 (`SYMBOL_RELEASE_RANGES`).
        MOD_TREE,
    }
    | frozenset(SEQ_AFINFO_SYMBOLS)
    | {signature.symbol for signature in TABLE_SIGNATURES}
    # Both halves are derived rather than restated, for the reason the comment
    # above gives: a literal here went stale the first time the producing
    # module learned a new name. `ARRAY_SIGNATURE_SYMBOLS` is the pointer
    # arrays `recover_array_symbols` identifies by ABI index (``sys_call_table``);
    # `HARDWARE_ANCHOR_SYMBOLS` is the CPU-mandated tables that are themselves
    # symbols (``idt_table``). The latter is the only entry here that needs
    # neither BTF nor a symbol table to reach.
    | ARRAY_SIGNATURE_SYMBOLS
    | HARDWARE_ANCHOR_SYMBOLS
)

#: The nine ``*_seq_ops`` Volatility 3's ``check_afinfo`` reads on >= 4.18,
#: walked to from init_net's /proc/net (``pde->seq_ops``). They are kept out of
#: `SYNTHESIZABLE_SYMBOLS` on purpose: the plugin is optional, and on a
#: ``CONFIG_KALLSYMS_ALL=y`` kernel with ipv6 or af_packet built as a module
#: ``tcp6_seq_ops``/``packet_seq_ops`` are module objects that no vmlinux table
#: carries -- in the demand set they would hold the gate open on every such
#: dump and pay the whole synthesis for one optional plugin. The pipeline gives
#: them a cheap tier of their own instead (`Pipeline._merge_proc_net_objects`).
#: They are still completion targets: the text reader refuses them, verify mode
#: blinds them, and the completion matrix scores them as optional rows.
PROC_NET_OPTIONAL: frozenset[str] = frozenset(SEQ_OPS_SYMBOLS)

#: The core timekeeper, ``linux.boottime``'s anchor, as one *alternative group*.
#:
#: Up to 6.16 the object is ``tk_core``; from 6.17 ``tk_core`` is a ``#define``
#: for ``timekeeper_data[TIMEKEEPER_CORE]``, so kallsyms never carries it even
#: with ``CONFIG_KALLSYMS_ALL=y`` and the table holds ``timekeeper_data``
#: instead. Either name answers the question, so the timekeeping recovery runs
#: only when *neither* is present (`timekeeping_group_missing`), and verify mode
#: blinds both -- otherwise the emitter's ``tk_core`` alias
#: (`ISFGenerator._prove_tk_core_alias`) would rebuild ``tk_core`` from an
#: oracle ``timekeeper_data``. Optional for the same reason as the seq_ops: one
#: optional plugin must not hold the demand gate open.
#: Derived from `core.constants.TIMEKEEPING_ALTERNATIVE_GROUP`, the group
#: `SYMBOL_ALTERNATIVE_GROUPS` registers, so the two cannot name different objects.
TIMEKEEPING_SYMBOLS: frozenset[str] = frozenset().union(*TIMEKEEPING_ALTERNATIVE_GROUP)

#: Every scheduling-class label a kernel's class order can hold; ``ext`` only
#: with sched_ext. `recover_sched_classes` publishes the kernel's own subset.
_SCHED_CLASS_LABELS = ("stop", "dl", "rt", "fair", "ext", "idle")
SCHED_CLASS_SYMBOLS: frozenset[str] = frozenset(map(class_symbol, _SCHED_CLASS_LABELS))

#: R242's static objects: statics a ``CONFIG_KALLSYMS_ALL=n`` kernel leaves
#: unnamed, each reached by its own code or structural route (design note §5).
#: Optional for the reason the seq_ops are: each serves one optional plugin
#: (ebpf, keyboard_notifiers, tty_check, check_ftrace, psscan, check_syscall,
#: pscallstack's ftrace module-map pass),
#: so none may hold the demand gate open. They get the cheap post-merge tier
#: `Pipeline._merge_static_objects`. ``vdso_mapping`` is here so verify mode
#: blinds it, but only the sys_call_table-end step ever produces it, and the
#: tier never seeks it (`STATIC_OBJECT_TIER_SYMBOLS`); the Pakunoda marker
#: `PAKUNODA_SYS_CALL_TABLE_END` is no kernel symbol and is in no set at all.
STATIC_OBJECT_OPTIONAL: frozenset[str] = (
    frozenset({PROG_IDR, KEYBOARD_NOTIFIER_LIST, TTY_DRIVERS, FTRACE_MOD_MAPS,
               *FTRACE_PAIR, VDSO_MAPPING})
    | SCHED_CLASS_SYMBOLS
)

#: The names the static-object steps and tier look for when a table lacks them.
STATIC_OBJECT_TIER_SYMBOLS: frozenset[str] = STATIC_OBJECT_OPTIONAL - {VDSO_MAPPING}

#: Symbols `synthesize_data_symbols` also produces, but which never open the
#: caller's demand gate and are never swept by the refusal backstop: the
#: /proc/net seq_ops (`PROC_NET_OPTIONAL`), the timekeeper group
#: (`TIMEKEEPING_SYMBOLS`) and R242's static objects (`STATIC_OBJECT_OPTIONAL`).
#: Each family has its own cheap post-merge tier
#: (`Pipeline._merge_proc_net_objects`, `Pipeline._merge_timekeeping_objects`,
#: `Pipeline._merge_static_objects`); code that means one family uses that
#: family's set, never this union.
OPTIONAL_SYNTHESIZABLE_SYMBOLS: frozenset[str] = (
    PROC_NET_OPTIONAL | TIMEKEEPING_SYMBOLS | STATIC_OBJECT_OPTIONAL
)

#: Every name the synthesis derives, demanded or optional: what no recovery may
#: read back out of the symbol table it is handed.
COMPLETION_TARGETS: frozenset[str] = SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS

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
#: completion and no slot in the window passed the structural filters at all.
#: Says nothing about whether a ``swapper_pg_dir`` was known, because this
#: constant is also filed on the ``image_window is None`` path where one may
#: well be -- an emptiness claim, not a confirmation one. R39.
INIT_MM_SCAN_NO_CANDIDATE_WARNING = (
    "no mm_struct in the .data scan's {}-byte window around init_task had a "
    "page-aligned, kernel-image pgd with plausible mm_count and mm_users"
)

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when every candidate
#: carrying the known ``swapper_pg_dir`` turned out not to head its own
#: ``mmlist``.
#:
#: This is the R23 defect stated as a refusal. ``tboot_mm``
#: (``arch/x86/kernel/tboot.c``) is declared with ``.pgd = swapper_pg_dir``,
#: ``.mm_users = ATOMIC_INIT(2)`` and ``.mm_count = ATOMIC_INIT(1)``, so it
#: passes every filter this scan had and it carries the *same* pgd as the real
#: ``init_mm``: measured byte-identical pgd on all nine x86-64 corpus images
#: that have a paired ISF. The page-table walker cannot separate them either,
#: because they share one page table, and every Linux PGD maps the kernel half
#: identically -- ``PageTableWalker.self_test`` checks granule and level count,
#: not identity. Reaching this refusal therefore means the window held the twin
#: and not the original, which is what happens when ``init_mm`` sits outside
#: the scan radius. Filed rather than resolved by proximity, because on those
#: three images the twin is the *nearer* of the two.
#:
#: The wording says "could not be shown to" rather than "is a twin" on purpose.
#: `_heads_its_own_list` fails closed, so a candidate whose ``mmlist`` neighbour
#: could not be read lands in the same bucket as one that was proved unlinked,
#: and the two are not the same finding. Every corpus image measured has an
#: empty ``mmlist``, where the test needs no read at all, so the distinction is
#: defensive -- but a refusal that asserts an identification it did not make is
#: the failure this whole item exists to remove.
INIT_MM_SCAN_UNLINKED_TWIN_WARNING = (
    "{count} of {passing} candidates in the window carry pgd {pgd:#x} and not "
    "one of them ({addresses}) could be shown to head its own mmlist. A "
    "statically initialised twin cannot -- tboot_mm is declared with init_mm's "
    "pgd and with .mmlist = LIST_HEAD_INIT(init_mm.mmlist) -- and neither can "
    "a candidate whose mmlist neighbour was unreadable, so this window does "
    "not identify init_mm"
)

#: Filed against ``init_mm`` and ``swapper_pg_dir`` when candidates passed the
#: structural filters but nothing could confirm one: no independently-known
#: ``swapper_pg_dir`` was available, so the field could only be *ranked*.
#:
#: Ranking is by distance from ``init_task``, and distance is not evidence of
#: identity -- the filters admit 1132 slots on ``debian-12_6.1.0-28-arm64``.
#: Publishing the winner would put an unproven identity under a static
#: symbol's name, which is the failure :data:`INIT_MM_WITHDRAWN_WARNING`
#: prevents on the other route. The candidate is still handed to
#: `_build_verified_walker` as a hinted anchor, where ``self_test`` must
#: reproduce ``init_task``'s mapping before it is used.
#:
#: Phrased as a bare evidence clause, like its siblings above, because both
#: consumers embed it in a sentence that has already named the symbol.
INIT_MM_UNCONFIRMED_WARNING = (
    "{} candidates in the window passed the structural filters and no "
    "independently-known swapper_pg_dir was available to confirm one, so "
    "mm_struct {:#x} (pgd {:#x}) at {} bytes from init_task is the nearest "
    "rather than the identified one; distance does not identify a static "
    "symbol"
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

#: Refusal when the ``.data`` scan and the code xref (`recover_modules_by_xref`)
#: each prove a different ``modules`` head. The kernel has one; two proofs that
#: disagree mean one route admitted an impostor, and nothing here says which.
MODULES_ROUTES_DISAGREE_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan proved a ring "
    "at {:#x} but the code that takes &modules confirms {:#x}. Vol3 "
    "lsmod/check_modules will report no modules rather than pick one."
)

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


#: The xref note an ambiguous scan carries when the code that takes
#: ``&modules`` confirms a head that is *not* one of the scan's rival heads.
#: Such a head is not adopted: the scan's ambiguity says its frame admits
#: impostors, and a head from outside the set it validated resolves nothing.
MODULES_XREF_OUTSIDE_RIVALS_NOTE = (
    "confirms {:#x}, which is not one of the rival heads the .data scan "
    "validated, so it does not resolve the ambiguity"
)

#: Prefix of the note recording why the /proc/modules chain yielded no or
#: partial bodies, appended to the code-xref part of a ``modules`` refusal.
MODULES_PROC_CHAIN_NOTE = "/proc/modules chain: {}"

#: Prefix of the note recording why the ``__symbol_get`` -> callee chain
#: yielded no or partial bodies, in the style of `MODULES_PROC_CHAIN_NOTE`.
MODULES_SYMBOL_GET_CHAIN_NOTE = "__symbol_get chain: {}"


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

#: Recorded when a table lacking ``mod_tree`` meets BTF without its root.
#:
#: ``mod_tree`` is demanded, so it may not go missing in silence (roadmap
#: R26): BTF that defines no `struct mod_tree_root` describes a build with no
#: module latch tree, and that is the reason. Never recorded when the table
#: already names ``mod_tree`` -- the step is gap-only. Roadmap R242.
MOD_TREE_NOT_APPLICABLE_WARNING = (
    "'mod_tree' was not recovered: BTF defines no struct mod_tree_root "
    "(CONFIG_MODULES=n or no latch tree)"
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

#: Said of one derivation that read something outside the kernel image.
#:
#: Phrased as a bare evidence clause, like the ``_scan_for_init_mm`` causes
#: above, because every consumer embeds it in a sentence that has already named
#: the symbol and the derivation.
#:
#: ``init_nsproxy``, ``init_fs``, ``init_cred``, ``init_pid_ns`` and
#: ``init_user_ns`` are statically linked globals, so their addresses are image
#: addresses by construction. The pointer fields that reach them are not:
#: ``active_mm`` already taught this module what a borrowed slab address does
#: when it is published under a static symbol's name -- Volatility reads a live
#: process's object as the kernel's, which is the R16 defect. Residency is the
#: cheapest test that separates the two, and it is a *rejection* rather than a
#: selector: it can only remove an answer, never promote one.
OFF_IMAGE_SILENCE = (
    "it read as {value:#x}, which is outside the kernel-image window "
    "[{low:#x}, {high:#x}]; a statically linked global is an image address by "
    "construction, so this pointer is holding some other object"
)

#: Said of one derivation whose answer could not be residency-tested at all.
#:
#: `ArchDefinition.kernel_image_va_range` returns None when it cannot place the
#: image at this address width, and a caller must refuse rather than fall
#: through -- accepting an address the architecture cannot place is the failure
#: that None exists to prevent. Distinct from
#: :data:`OFF_IMAGE_SILENCE`, which is a measured rejection.
NO_IMAGE_WINDOW_SILENCE = (
    "it read as {value:#x}, and the architecture declines to place the kernel "
    "image at this address width, so no residency test could be applied"
)

#: Filed against a one-hop static global that no step could produce.
#:
#: The whole reason lives in the composed *source* and *silence*: which
#: derivation was walked, and what it hit. Naming the route matters because the
#: three symbols on this path fail for three different reasons on real dumps --
#: a pre-BTF kernel has no ``task_struct.fs`` member described, a truncated
#: dump has the member and no readable pointer, and an over-wide window has
#: both and an address it cannot place.
STATIC_GLOBAL_WITHHELD_WARNING = (
    "'{symbol}' was withheld, not merely absent: {source} -- {silence}."
)

#: Filed against a hardware-carved table that could not be published.
#:
#: Deliberately not :data:`STATIC_GLOBAL_WITHHELD_WARNING`, whose "was
#: withheld, not merely absent" opens a claim this route usually cannot make.
#: The dominant silence here is that no carve ran at all -- the sweep is gated
#: on the run holding no KASLR slide, because it visits every aligned frame in
#: the image -- and "withheld" would report an abstention as a refusal.
HARDWARE_TABLE_WITHHELD_WARNING = (
    "'{symbol}' was not recovered from hardware geometry: {source} -- {silence}."
)

#: Said of the hardware-anchor derivation when no table was carved at all.
#:
#: Not a statement about the dump. `Pipeline._maybe_carve_hardware_anchor` runs
#: the sweep only when no sharper source has already produced a KASLR slide,
#: so on the common dump -- kallsyms present, slide resolved -- this silence is
#: the *expected* one and says only that the cheaper path already answered.
HARDWARE_ANCHOR_NOT_CARVED_SILENCE = (
    "no CPU-mandated table was carved from this dump, so the geometry that "
    "locates one without symbols or BTF never ran or never validated a frame"
)

#: Said when a table was carved, but it is not the one this symbol names.
#:
#: What fires on aarch64. Its vector table is carved successfully and yields a
#: physical text base, but the kernel calls it ``vectors``, no Volatility
#: plugin asks for it, and the PC-relative branches reveal no absolute virtual
#: address to publish -- so `_AArch64VectorStrategy.table_symbol` is None and
#: this names what was found instead of implying ``idt_table`` was looked for
#: and missed.
HARDWARE_ANCHOR_OTHER_TABLE_SILENCE = (
    "the carve produced {provenance}, whose table is not '{symbol}'"
)

#: Said when the carved table's address does not survive the round trip.
#:
#: The carve reports a *physical* address, and a symbol is a virtual one. The
#: kernel image is mapped with a single fixed delta, so the conversion is an
#: addition -- but an addition is not evidence, and publishing its result
#: unchecked is how a physical offset reaches a profile dressed as a VA. The
#: gate is that translating the candidate back through the same
#: `VirtualTranslator` every other recovery here uses must return the physical
#: address the carve actually read its 256 gates from.
HARDWARE_ANCHOR_UNTRANSLATED_SILENCE = (
    "the table carved at physical {phys:#x} reads as {value:#x} under the "
    "kernel-image delta, and translating that back gives {back} rather than "
    "{phys:#x}, so the two frames do not agree about where this table is"
)

#: The name ``recovery.idt_descr`` recovers on x86. Only an architecture whose
#: carve strategy publishes an IDT geometry has a descriptor to follow, and the
#: table that geometry describes is this one there. Kept as a named value for
#: readers; `_idt_descr_derivation` asks the strategy (`idt_table_symbol`), so no
#: architecture's table name is decided in this generic module.
IDT_TABLE_SYMBOL = "idt_table"

#: Said of the descriptor route when no linearly mapped data window exists.
IDT_DESCR_NO_WINDOW_SILENCE = (
    "no linearly mapped data window was established to scan for the "
    "descriptor pointer"
)

#: Said when the descriptor route and the page carve both answer, differently.
#:
#: The two are independent -- one follows the kernel's own ``lidt`` operand,
#: the other judges every page by gate geometry -- so a disagreement means one
#: of them landed on a byte copy (``debug_idt_table`` before 5.5 is one), and
#: choosing either would hide which.
IDT_ROUTES_DISAGREE_SILENCE = (
    "the descriptor route reads {descr:#x} and the page carve reads "
    "{carve:#x}; two independent routes that disagree publish neither"
)

#: Said when BTF cannot describe the fields the ``iomem_resource`` scan reads.
#:
#: Nothing in the kernel points at ``iomem_resource``: it is the root of the
#: I/O memory tree, so every ``struct resource`` reachable from it is a
#: *child*, and children are exactly what must not be published under its name.
#: It is therefore identified by its own field values, which means the layout
#: has to be known and a pre-BTF kernel gets this silence rather than a guess.
IOMEM_NO_BTF_SILENCE = (
    "BTF does not describe struct resource's {} member, and the root of the "
    "I/O memory tree is identified by its field values rather than by anything "
    "pointing at it"
)

#: Said when ``start`` and ``end`` are not adjacent same-width fields.
#:
#: ``resource_size_t`` is 4 bytes on a 32-bit kernel without PAE and 8
#: everywhere else, and ``struct resource`` opens with ``start`` immediately
#: followed by ``end`` on every release from 2.6 to 6.x. That adjacency is how
#: this scan learns the width without a second BTF query, so a layout where it
#: does not hold is one this scan has no right to read.
IOMEM_ODD_FIELD_WIDTH_SILENCE = (
    "BTF puts struct resource's 'end' {} bytes after its 'start', and "
    "resource_size_t is 4 or 8 bytes wide on every port"
)

#: Said when the ``iomem_resource`` scan window could not be read.
#: The counterpart of :data:`INIT_MM_SCAN_UNREADABLE_WARNING` for this scan:
#: the window is not part of the dump, so no candidate was ever inspected.
IOMEM_SCAN_UNREADABLE_SILENCE = (
    "the {}-byte .data window around init_task at physical {:#x} could not be "
    "read from the dump"
)

#: Said when the window was read and nothing in it is the tree root.
#:
#: The four tests are quoted in the text because each one rejects a different
#: impostor and an operator reading a refusal needs to know which held. A child
#: node has a non-NULL ``parent``; ``ioport_resource``, which sits 64 bytes
#: away in the same ``.data`` and shares ``start == 0`` and a NULL parent, has
#: ``end == 0xffff`` and is named ``"PCI IO"``.
IOMEM_SCAN_NO_CANDIDATE_SILENCE = (
    "no struct resource in the {}-byte window around init_task is a tree root: "
    "none has start 0, an all-ones end of at least 32 bits, a NULL parent and "
    "a name reading {!r}"
)

#: Said when more than one slot in the window passes the root-of-the-tree test.
#:
#: Refused rather than resolved, like every other ambiguity in this module.
#: There is exactly one root of the I/O memory tree, so a second match means
#: the test is not the discriminator it is claimed to be, and preferring the
#: one nearer ``init_task`` would publish a proximity guess as an identification.
IOMEM_SCAN_AMBIGUOUS_SILENCE = (
    "{count} slots in the window pass the root-of-the-tree test ({addresses}), "
    "where exactly one must, so the window does not identify it"
)

#: Said of the children-up ``iomem_resource`` derivation, each with its reason.
#:
#: The second derivation tests the root scan's candidate by evidence the scan
#: never read: the candidate's ``child`` pointer and, down the sibling chain,
#: every top-level child's ``parent`` and ``name``. A genuine root is the
#: parent of every one of its children; a byte copy or a stale initialiser has
#: no children whose ``parent`` names it.
IOMEM_CHILDREN_NO_CANDIDATE_SILENCE = (
    "there is no root candidate to test, because the .data scan did not answer"
)
IOMEM_CHILDREN_NO_BTF_SILENCE = (
    "BTF does not describe struct resource's {} member, which the walk down "
    "the root's children reads"
)
IOMEM_CHILDREN_BROKEN_SILENCE = (
    "the child chain under {root:#x} breaks at {node:#x}: {why}"
)
IOMEM_CHILDREN_TOO_FEW_SILENCE = (
    "the candidate at {root:#x} has {count} top-level child(ren) naming it as "
    "parent, and at least {needed} must"
)

#: Filed when every independent derivation of a corroborated symbol was silent.
#:
#: Distinct from :data:`CORROBORATION_SINGLE_SOURCE_WARNING` in what it says
#: about the dump: nothing was read, so nothing was rejected. The silences are
#: listed in full because they are the only content -- "this kernel predates
#: ``task_struct.thread_pid``" and "the nsproxy pointer was NULL" are different
#: findings and a summary count would erase both.
CORROBORATION_NO_SOURCE_WARNING = (
    "'{symbol}' was not recovered: none of its {total} independent "
    "derivations produced an address. {silences}"
)

#: Filed when exactly one derivation answered and nothing could confirm it.
#:
#: The acceptance rule here is two agreeing sources, and this is the refusal
#: that rule generates most often. One reading is not a recovery: a single
#: wrong BTF offset, or one stale pointer in a crash-time dump, publishes the
#: wrong object under a static symbol's name with nothing to contradict it --
#: and ``init_pid_ns`` is a *hard* requirement of ``linux.pidhashtable``, so a
#: wrong value there is not a missing plugin but a lying one.
CORROBORATION_SINGLE_SOURCE_WARNING = (
    "'{symbol}' was withheld, not merely absent: only one of its {total} "
    "independent derivations answered ({reading}), and one reading is not a "
    "recovery -- nothing here could contradict a wrong BTF offset or a stale "
    "pointer. {silences}"
)

#: Filed when two or more derivations answered and disagreed.
#:
#: Loudly, and without a tie-break. Proximity, source order and "prefer the
#: exported one" are all available and all wrong: two structural routes to one
#: static global that return different addresses mean either this tool reads a
#: member incorrectly or the dump is inconsistent, and both are defects that a
#: silently chosen winner would hide. This is the one refusal in this module
#: that reports a bug rather than a limit.
CORROBORATION_DISAGREEMENT_WARNING = (
    "'{symbol}' was withheld, not merely absent: {answered} independent "
    "derivations answered and they do not agree ({readings}). A disagreement "
    "between independent derivations is a defect signal about this tool or "
    "about the dump, not a tie to be broken on proximity or on source order."
)

#: Filed when the agreed ``init_pid_ns`` address could not be inspected.
#:
#: The structural gates below are what turn two agreeing readings into an
#: accepted symbol, so an address that cannot be read is not an accepted
#: symbol: the gates did not pass, they never ran.
PID_NAMESPACE_UNREADABLE_WARNING = (
    "'{symbol}' was withheld, not merely absent: the agreed address {value:#x} "
    "could not be read as a pid_namespace, so the level and child_reaper "
    "checks that confirm the *initial* namespace never ran."
)

#: Filed when the agreed ``init_pid_ns`` candidate is some other namespace.
#:
#: ``level`` is the depth in the pid-namespace hierarchy and the initial
#: namespace is its root. A container's ``pid_namespace`` agrees with the
#: initial one on every other structural property and differs here, which is
#: exactly what makes this a useful gate on a dump taken from a container host.
PID_NAMESPACE_LEVEL_WARNING = (
    "'{symbol}' was withheld, not merely absent: the pid_namespace at "
    "{value:#x} has level={level}, and the initial namespace is the root of "
    "the hierarchy, so its level is 0. Volatility would walk a container's "
    "namespace as if it were the host's."
)

#: Filed when the agreed ``init_pid_ns`` candidate has no usable ``child_reaper``.
#:
#: Every live pid_namespace has the task that inherits its orphans -- PID 1 for
#: the initial one -- so a candidate whose ``child_reaper`` is not a kernel
#: pointer into readable memory is not a pid_namespace at all, however well the
#: two derivations that produced it agreed.
PID_NAMESPACE_CHILD_REAPER_WARNING = (
    "'{symbol}' was withheld, not merely absent: the pid_namespace at "
    "{value:#x} has a child_reaper that does not read as a task_struct "
    "({detail}). Every live pid_namespace has one."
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
    #: The warning lines filed per name, so `supersede` can take them back.
    _warned: dict[str, list[str]] = field(default_factory=dict)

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
        self._warned.setdefault(name, []).append(refusal)

    def supersede(self, name: str) -> None:
        """Take back what was filed for *name*: a later route has answered it (R249).

        A refusal is a claim that the symbol was not produced; once a later
        route publishes it, leaving the refusal in either channel would
        contradict the result.
        """
        self._explained.discard(name)
        if self.refusal_sink is not None:
            self.refusal_sink.pop(name, None)
        for line in self._warned.pop(name, []):
            if self.warning_sink is not None and line in self.warning_sink:
                self.warning_sink.remove(line)


@dataclass(frozen=True)
class DerivationSource:
    """One independent answer to "where does this static global live?".

    Corroboration has to report *silence* as precisely as it reports an
    address. "BTF does not describe ``task_struct.thread_pid`` on this kernel"
    and "the member is there and the pointer was NULL" are different findings
    about a dump, and a bare ``int | None`` per source throws the difference
    away -- which is the same reporting hole `UNEXPLAINED_ABSENCE_WARNING`
    exists to backstop, reintroduced one level down.

    ``va`` is always a *runtime* VA, never a de-shifted one, so sources derived
    by walking memory and sources restated from an already-de-shifted symbol
    table are comparable at all. The single caller de-shifts once, at the end.
    """

    #: The route walked, e.g. ``"init_task.nsproxy -> nsproxy.net_ns"``. It
    #: appears verbatim in refusals, and `_dereference` extends it one arrow at
    #: a time so a failure three hops down still prints the whole route.
    name: str
    va: int | None = None
    #: Why this source did not answer. Empty exactly when ``va`` is not None.
    silence: str = ""


@dataclass(frozen=True)
class NsproxyChain:
    """Everything one walk of ``init_task.nsproxy`` is able to name.

    The walk used to return ``init_net`` alone and drop the intermediate
    ``nsproxy`` pointer on the floor. That made ``init_nsproxy`` -- a global
    Volatility types and dwarf2json emits -- unrecoverable for want of a read
    the module was already performing, and it cost the pid-namespace recovery
    its cheapest derivation, since ``nsproxy.pid_ns_for_children`` is one more
    dereference from a pointer that was already in hand.

    Two refusals rather than one, because the two symbols fail independently: a
    walk that reaches ``nsproxy`` and then finds ``nsproxy.net_ns`` NULL has
    *named* ``init_nsproxy`` and *refused* ``init_net``, and a single reason
    string cannot say that.
    """

    nsproxy_va: int | None
    nsproxy_refusal: str
    init_net_va: int | None
    init_net_refusal: str

    def as_source(self) -> DerivationSource:
        """The ``nsproxy`` pointer as a corroboration source."""
        return DerivationSource(
            "init_task.nsproxy", self.nsproxy_va, self.nsproxy_refusal,
        )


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
    hardware_anchor: AnchorResult | None = None,
    carve_hardware_anchor: Callable[[], AnchorResult | None] | None = None,
    metadata_sink: dict[str, Any] | None = None,
    force_proc_net: bool = False,
    force_timekeeping: bool = False,
    seek_hardware_tables: bool = True,
    ksymtab_values: Collection[int] | None = None,
    ksymtab_table_va: int | None = None,
) -> dict[str, int]:
    """Follow pointers from init_task to synthesize missing data symbols.

    Uses BTF field offsets to read pointer fields from init_task in
    physical memory, then de-shifts the runtime VAs to produce ISF
    symbol addresses.

    Pointer chains::

        init_task.files      -> init_files   (files_struct)
        init_task.active_mm  -> init_mm      (mm_struct)
        init_mm.pgd          -> swapper_pg_dir (page table base)
        init_task.nsproxy    -> init_nsproxy  (struct nsproxy)
        init_task.nsproxy    -> nsproxy.net_ns -> init_net (struct net)
        init_task.fs         -> init_fs      (fs_struct)
        init_task.cred       -> init_cred    (struct cred)
        .data scan near init_task -> modules  (list_head sentinel)

    Two of them are not single chains but *corroborations*: an address is
    published only when two independent derivations agree on it and it is
    kernel-image-resident. ``init_pid_ns`` is a hard requirement of Vol3
    ``linux.pidhashtable``, which does not degrade on a wrong namespace -- it
    walks it and prints a container's processes as the host's -- so a lone
    reading is refused::

        init_task.nsproxy    -> nsproxy.pid_ns_for_children  \
        init_task.thread_pid -> pid.numbers[0].ns             > init_pid_ns
        the symbol table's 'init_pid_ns' (kallsyms/__ksymtab) /

        init_pid_ns.user_ns                                  \
        init_task.cred -> cred.user_ns                        > init_user_ns
        the symbol table's 'init_user_ns'                     /

    Not every symbol is reachable from ``init_task``, and the last steps are
    not pointer chains at all. A statically allocated function-pointer table
    has nothing pointing *at* it, so `recover_table_symbols` and
    `recover_array_symbols` identify one by the functions it points at instead,
    the first by struct-member fingerprint and the second by ABI index::

        [_etext, _etext + 32 MiB) fingerprint       -> socket_file_ops
        [_etext, _etext + 32 MiB) syscall numbering -> sys_call_table

    The root of the I/O memory tree has nothing pointing at it either, and is
    identified by the field values only a root can hold. The x86-64 IDT is
    found by CPU-mandated geometry, with no symbol table and no BTF at all::

        .data scan near init_task -> iomem_resource
        idt_descr -> RO alias     -> idt_table  (else the hardware-anchor carve)

    Note: init_task.mm is NULL for kernel threads (PID 0 = swapper), so
    ``active_mm`` is tried first. It does *not* always point at ``init_mm``, and
    the claim that it does used to sit here in contradiction with
    :data:`INIT_MM_WITHDRAWN_WARNING` two hundred lines above. Measured on
    ``alma-8_4.18.0-553.16.1.el8_10``: of the 90 tasks on the ring with
    ``mm == NULL``, 89 hold ``active_mm == NULL`` -- ``context_switch`` clears
    it when it switches *away* from a kernel thread -- and the one that does
    not is swapper itself, holding ``0xffff89368876b600``, a slab
    ``mm_struct`` borrowed from the last process to run. The withdrawal path
    below exists for exactly that reading, and it is why a majority vote over
    kernel threads' ``active_mm`` is not the discriminator it looks like:
    almost every witness abstains and the loudest one is wrong. The
    discriminator is `_heads_its_own_list`.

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

    *hardware_anchor*, when given, is the CPU-mandated table
    `carve_hardware_anchors` located, and it is the one input here that needs
    neither BTF nor a symbol table: the carve identifies the x86-64 IDT by gate
    geometry alone. Its ``table_phys`` is converted to a virtual address and
    published as ``idt_table``, a hard requirement of ``linux.check_idt``. Its
    ``kaslr_slide`` is deliberately ignored -- see
    `_recover_hardware_anchor_table` for why the coarse slide must not be used
    where the exact image delta is already in hand.

    *carve_hardware_anchor*, when given, carves that table on demand. It is
    called only when *hardware_anchor* is None and the cheaper
    ``idt_descr`` pointer route (`recovery.idt_descr`) did not answer, so the
    caller can defer a whole-dump sweep to the one case that still needs it.
    When both routes answer they must agree, or ``idt_table`` is refused.

    *metadata_sink*, when given, receives run records that are neither symbols
    nor refusals -- today `CAPTURE_SPECIFIC_PROVENANCE_KEY`, written only when
    a module-resident /proc/net object (and its module handlers) was published.
    Such addresses are valid for this capture only, so the same event also
    appends one `capture_specific_warning` to *warning_sink*, unfiltered by
    *needed* like a withdrawal: it describes the profile, not a refusal.

    *force_proc_net* (``extract --force-recovery proc-net``) resolves every
    /proc/net name, not only the ones *symbols* lacks, so each answer can be
    cross-checked against the table. Production mode: *symbols* is not blinded.

    *force_timekeeping* (``extract --force-recovery synthesis``) recovers the
    timekeeper group even when the table already names ``tk_core`` or
    ``timekeeper_data``, so the answer can be cross-checked against it.
    Without it the step runs only when the table holds neither name.

    *seek_hardware_tables* False skips the ``idt_descr`` window scan: the caller
    holds every hardware table already and nothing forces the route
    (`pipeline._seeks_hardware_tables`, the same gate as the deferred carve).

    *ksymtab_values* and *ksymtab_table_va* are the carved ``__ksymtab``'s
    export VAs and the table's own VA, both in the **runtime** frame, and None
    where no carve named anything. They only sanity-check the page-table
    ``.text`` extent (`kernel_text_extent`); nothing is adopted from them here.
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
    # PHYS_OFFSET (memstart_addr) is inferred in `_dump_translator`.
    #
    # Settled once, here, so that every kernel-image window this function draws
    # -- the translator's, the `init_mm.pgd` test's and the `.data` scan's -- is
    # keyed on the same release. The explicit argument wins over the note for
    # the reason the docstring gives; the note is still better than nothing,
    # which is what the fallback is for. An empty ``osrelease`` is no release at
    # all, and passing "" would key the generation table on a string that
    # matches no version.
    release = _settled_release(kernel_version, vmcoreinfo)
    translator = _dump_translator(
        dump, arch, delta, vmcoreinfo=vmcoreinfo,
        inferred_va_bits=inferred_va_bits, release=release, kaslr_shift=kaslr_shift,
    )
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

    def _read_u32(phys: int) -> int | None:
        """Read a 32-bit unsigned field at *phys*, or None if unreadable.

        The scalar counterpart of `_read_ptr`, added for the one structural
        gate that reads a count rather than an address:
        ``pid_namespace.level``. It applies no validity test of its own,
        because every value a u32 can hold is a legal one -- the gate that
        calls it owns the judgement, and conflating "could not read" with
        "read zero" is precisely what its None return prevents.
        """
        try:
            value: int = _struct.unpack(
                f"{arch.endianness.value}I", dump.read(phys, 4),
            )[0]
        except Exception:
            return None
        return value

    frame = _KaslrFrame(arch, kaslr_shift)
    _reshift, _de_shift = frame.reshift, frame.deshift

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
    # Withheld from `synthesized`; offered to the walker, which self-tests it.
    unconfirmed_pgd_hint: int | None = None

    # Resolved once, above the branch that reads it, and asked with the same
    # width and release the translator was built from so the two cannot disagree
    # about where the image is. None means the architecture declines to place
    # the image at this width; the branch below then falls through to the .data
    # scan, which is the fail-closed reading -- adopting a pgd the architecture
    # cannot place would name `swapper_pg_dir` from whichever mapping happened
    # to sit above a floor. Every address tested against it is read out of live
    # memory, so it is the runtime window: the link one moved by the slide
    # (R233 -- on sonic-master's 0x20aa5ae00000 slide the link window refused
    # every pointer into the running image).
    image_window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=translator.va_bits, kernel_version=release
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
    # How far out the scan looks, and why, is settled by
    # :data:`_INIT_MM_SCAN_RADIUS`. The figure that used to stand here --
    # "800 KB - 1.6 MB, so a +/-4 MB window covers it" -- was measured on too
    # few images: `alma-9` and `rocky-9` put init_mm 4.38 MiB out, outside that
    # window, which is half of how R23 happened.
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
        # The one member that separates `init_mm` from `tboot_mm`; every other
        # field the scan reads is byte-identical between them by declaration.
        mmlist_off = btf_member_offset(btf_table, "mm_struct", "mmlist")

        @cache
        def _mmlist_translate() -> Callable[[int], int | None]:
            """The translator for the `mmlist` neighbour read, walking where it can (R249).

            The neighbour is a slab ``mm_struct`` in the linear map, and this
            runs before the pipeline's own walker exists: with a randomised
            linear map the arithmetic answer is not even in the dump (measured
            on Ubuntu 6.5.0-41 and 6.14.0-37, where swap keeps ``mmlist``
            non-empty), so the real `init_mm` failed closed. A walker anchored
            at vmcoreinfo's `swapper_pg_dir` -- the pgd every candidate here
            must already carry -- is built once and kept only if it self-tests;
            otherwise this is ``translator.translate`` unchanged.
            """
            if expected_pgd_va is None:
                return _va_to_phys
            return (_self_tested_translator(
                dump, translator, init_task, expected_pgd_va, arch, vmcoreinfo,
            ) or translator).translate

        def _read_ptr_at_va(va: int) -> int | None:
            """Read a pointer at runtime VA *va*, or None if it is unreachable.

            The `mmlist` gate needs it only for a *non-empty* list, where the
            neighbour is a slab ``mm_struct`` in the linear map rather than a
            static one in the image. Composed from the two helpers above so the
            regime decision stays in `VirtualTranslator` and is not duplicated
            here.
            """
            phys = _mmlist_translate()(va)
            return None if phys is None else _read_ptr(phys)

        # Collects the scan's own reason for returning None, so the two
        # refusals below can name a cause instead of falling through to the
        # generic backstop. R39: `_scan_for_init_mm` used to compute exactly
        # this and hand it only to `logger`, where no artifact could read it.
        init_mm_scan_causes: list[str] = []
        init_mm_candidates: list[InitMmCandidate] = []
        candidate = _scan_for_init_mm(
            dump, arch, init_task.phys, pgd_off,
            image_delta=delta,
            mm_count_off=mm_count_off,
            mm_users_off=mm_users_off,
            mmlist_off=mmlist_off,
            expected_pgd_va=expected_pgd_va,
            refusal_sink=init_mm_scan_causes,
            read_ptr_at_va=_read_ptr_at_va,
            # The scan filters candidates on a kernel-image window, so it needs
            # the same two halves of that window's key this function settled
            # above. Defaulting them would hand a 39-bit kernel the 48-bit
            # window and reject every real candidate.
            va_bits=translator.va_bits,
            kernel_version=release,
            kaslr_shift=kaslr_shift,
            candidate_sink=init_mm_candidates,
        )
        if expected_pgd_va is None and (candidate is None or not candidate.confirmed):
            candidate = _confirm_init_mm_by_walker(
                init_mm_candidates,
                lambda pgd: _build_verified_walker(
                    dump, translator, init_task, pgd, arch,
                    page_size=None if vmcoreinfo is None else vmcoreinfo.page_size),
                lambda c, walker: _mm_heads_own_list(
                    c, mmlist_off, dump, arch,
                    _with_measured_walker(translator, walker, init_task).translate),
            ) or candidate
        if candidate is not None and candidate.confirmed:
            swapper_pgd_va = candidate.pgd_va
            synthesized["init_mm"] = _de_shift(candidate.mm_va)
            logger.info(
                "init_mm from .data scan: %#x (confirmed against "
                "swapper_pg_dir)",
                synthesized["init_mm"],
            )
        else:
            if candidate is not None:
                # Ranked, not identified. It is withheld from `synthesized`
                # and offered to the walker, which can test it.
                unconfirmed_pgd_hint = candidate.pgd_va
            # `_scan_for_init_mm` appends exactly one cause whenever it
            # declines to identify, so this is never empty here.
            scan_cause = init_mm_scan_causes[0]

            # swapper_pg_dir is derived from init_mm.pgd and nothing else, so
            # a failure to identify init_mm here means this recovery -- not
            # necessarily the profile -- has nothing for swapper_pg_dir.
            # `swapper_pgd_va` is still None at this point (R40 stays closed:
            # nothing below assigns it from `expected_pgd_va` or anywhere
            # else), so the symbol genuinely is not produced by this route.
            # An unconfirmed candidate does not change that: it reaches the
            # walker as a hint and never `synthesized`.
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
    nsproxy_chain = _follow_nsproxy_to_init_net(
        btf_table, init_task.phys,
        btf_member_offset, _read_ptr, _va_to_phys,
    )
    init_net_va = nsproxy_chain.init_net_va
    init_net_refusal = nsproxy_chain.init_net_refusal
    if init_net_va is None:
        reporter.refuse("init_net", init_net_refusal)
    else:
        synthesized["init_net"] = _de_shift(init_net_va)
        logger.debug(
            "Pointer-following: init_task.nsproxy"
            ".net_ns=%#x -> init_net=%#x",
            init_net_va, synthesized["init_net"],
        )

    # `net_namespace_list` is walked from init_net *after* the verified
    # walker exists: the ring's other nodes are slab netns objects.

    # --- the namespace and credential family ---
    #
    # Placed here, and not beside `init_files` where the other one-hop chains
    # live, for two reasons that both bind it to this point in the function.
    # The residency gate every symbol below shares needs `image_window`, which
    # is settled with the `swapper_pg_dir` work above; and `init_nsproxy` is
    # the pointer the `init_net` walk has just read, so reading it a second
    # time would be nothing but a second chance to disagree with ourselves.
    #
    # The one-hop globals below sit *above* the page-table walker built for
    # `modules`: each is read out of init_task, which is image-resident, so
    # the image regime reaches them without waiting on a walk that may never
    # be available. `init_pid_ns` and `init_user_ns` do not: their
    # derivations and plausibility gate dereference slab objects (struct pid,
    # the child_reaper task) in the linear map, which on an LA57 or
    # CONFIG_RANDOMIZE_MEMORY kernel only a verified walk translates. They are
    # recovered after the walker, by `_recover_pid_and_user_ns_step`.
    def _adopt_static_global(
        symbol: str,
        source: DerivationSource,
        *,
        withheld: str = STATIC_GLOBAL_WITHHELD_WARNING,
    ) -> DerivationSource:
        """Publish *source* under *symbol*, or refuse it, applying residency.

        Returns the (possibly silenced) source rather than the address, so a
        later derivation that builds on this one inherits the reason it failed
        instead of inventing a new one.

        *withheld* is the sentence a refusal is composed into. It is a
        parameter for one caller, the hardware-carved table below, whose
        dominant silence is "the carve never ran" -- an abstention that the
        default's "was withheld, not merely absent" would misreport as a
        refusal. Everything else keeps the default, and the composition itself
        (symbol, source, silence) stays in one place.
        """
        resident = _only_if_image_resident(source, image_window)
        if resident.va is None:
            reporter.refuse(symbol, withheld.format(
                symbol=symbol, source=resident.name, silence=resident.silence,
            ))
            return resident
        synthesized[symbol] = _de_shift(resident.va)
        logger.debug(
            "%s=%#x (runtime VA %#x) via %s",
            symbol, synthesized[symbol], resident.va, resident.name,
        )
        return resident

    _adopt_static_global("init_nsproxy", nsproxy_chain.as_source())
    # Kept, not discarded: its runtime VA anchors the `super_blocks` walk.
    init_fs_source = _adopt_static_global(
        "init_fs", _init_task_pointer(btf_table, init_task.phys, "fs", _read_ptr),
    )
    # `init_fs_source` is consumed below, after the verified walker exists:
    # the superblock ring is slab, reached through the linear map, and on a
    # CONFIG_RANDOMIZE_MEMORY or LA57 kernel only a walk translates it.
    init_cred_source = _adopt_static_global(
        "init_cred", _init_task_pointer(btf_table, init_task.phys, "cred", _read_ptr),
    )

    # --- modules: scan .data near init_task for modules list_head ---
    # Vol3 check_modules needs the 'modules' symbol to walk the
    # loaded module list.  The sentinel is a standalone list_head in
    # .data — not reachable from init_task via pointer chains.
    # We scan ±4 MB and validate by following next→struct module.name.
    # Built once, here, because this is the first moment it can be: its anchor
    # is `swapper_pg_dir`, which the pointer-following above recovers. Both the
    # `modules` ring walk and `module_kset` need it, and verifying the same walk
    # twice would buy nothing.
    hinted_pgd_anchors: list[tuple[str, int]] = []
    if expected_pgd_va is not None:
        hinted_pgd_anchors.append(("vmcoreinfo swapper_pg_dir", expected_pgd_va))
    if unconfirmed_pgd_hint is not None:
        # The .data scan's nearest candidate, withheld from `synthesized`
        # because nothing confirmed it. It reaches the walker on exactly the
        # terms vmcoreinfo's value does -- a hint that must self-test against
        # init_task's known mapping. The list never holds both, and that is
        # structural rather than lucky: a hint exists only when the candidate
        # was unconfirmed, which happens only on the `expected_pgd_va is None`
        # path, which is the same condition that leaves the branch above
        # unentered.
        hinted_pgd_anchors.append(
            ("unconfirmed init_mm.pgd", unconfirmed_pgd_hint),
        )
    # Rebound, not shadowed: `_va_to_phys` and every step below read
    # `translator`, so from here on all of them translate through the verified
    # walk without each choosing between two translators. The walker only adds
    # reach (`VirtualTranslator.translate` falls back to its arithmetic).
    translator = _attach_verified_walker(
        dump, translator, init_task, swapper_pgd_va, arch,
        vmcoreinfo=vmcoreinfo, fallback_anchors=hinted_pgd_anchors,
    )
    walker = translator.walker
    publication = _Publication(synthesized, reporter, _de_shift)
    # Runtime frame. A memoised thunk for the CONFIG_KALLSYMS=n recoveries
    # that need a text bound and have no `_etext`: the walk runs at most once,
    # and only when one of them asks. Deliberately *not* fed to
    # `_search_window`, `_data_window` or `_kernel_text_predicate`, which are
    # shared and keep reading `_etext` alone. Never emitted into the ISF: it
    # is a page bound, not `_etext`.
    text_extent = _measure_text_extent(
        walker, vmcoreinfo, symbols, arch, _reshift,
        ksymtab_values=ksymtab_values, ksymtab_table_va=ksymtab_table_va,
    )

    # --- the namespace family that follows slab pointers ---
    # Read through the walking translator, like `super_blocks` below: netns
    # ring nodes, `struct pid` and the child_reaper task are all slab, and on
    # an LA57 kernel (no default linear base) or a CONFIG_RANDOMIZE_MEMORY one
    # (a default base that is wrong) only a verified walk reaches them.
    init_net_source = DerivationSource("init_net", init_net_va, init_net_refusal)
    _recover_net_namespace_list_step(
        init_net_source, btf_table,
        tolerating_list_poison2(_read_ptr, _raw_word_reader(dump, arch)),
        translator, publication,
    )
    _recover_pid_and_user_ns_step(
        btf_table, init_task.phys, nsproxy_chain, init_cred_source,
        _PhysReads(_read_ptr, _read_u32), translator,
        image_window=image_window,
        symbols=symbols,
        reshift=_reshift,
        out=publication,
    )

    # One reader, one text reader and one data window, shared by `modules` and
    # every CONFIG_KALLSYMS_ALL=n recovery further down.
    # The page memo lives exactly as long as this reader -- one synthesis --
    # so the data window idt_descr, sysctl_root and the mount hashes all read
    # is translated and fetched once.
    reader = _VaReader(dump, arch, translator.translate, _read_ptr,
                       page_memo=_PageMemo(arch.page_size))
    in_image = translator.in_image_window
    read_function = (
        None if symbols is None else _function_reader(symbols, _reshift, reader)
    )
    data_window = _data_window(
        symbols, arch, kaslr_shift, translator.translate, init_task.phys + delta,
    )
    # R242's inputs, bound once: the swept bodies are lazy, so a run whose
    # table lacks no R242 name never sweeps a function.
    is_kernel_text = _kernel_text_predicate(symbols, _reshift, in_image, arch)
    static_inputs = _StaticObjectInputs(
        btf_table, reader,
        _swept_bodies(read_function, symbols, _reshift, is_kernel_text, arch),
        is_kernel_text, data_window, init_task.phys + delta,
    )
    # Gap-only, as the timekeeping step: a name the table holds is not sought.
    present = None if symbols is None or force_timekeeping else symbols.keys()

    # --- idt_table: the descriptor pointer first, the page carve second ---
    #
    # Placed after the walker, not beside the one-hop globals where the carve
    # alone used to be published: the descriptor route follows
    # ``idt_descr.address`` into the CPU entry area (or the 3.10-4.14 fixmap),
    # which no arithmetic regime reaches -- only a page-table walk does. It is
    # tried first because it reads one data window instead of every page of
    # the dump; the full-dump carve is asked for only when it stays silent, so
    # a run that needs ``idt_table`` and answers it here never pays the sweep.
    hardware_supply = _HardwareAnchorSupply(hardware_anchor, carve_hardware_anchor)
    for table_symbol in sorted(HARDWARE_ANCHOR_SYMBOLS):
        descr = None if not seek_hardware_tables else _idt_descr_derivation(
            table_symbol, arch, dump,
            window=data_window,
            reader=reader,
            in_image=translator.in_image_window,
            image_va_for_phys=_image_va_for_phys(arch, translator, delta),
            text_names=_idt_handler_names(arch, symbols, _reshift),
        )
        _adopt_static_global(
            table_symbol,
            _recover_hardware_table(
                table_symbol, arch, hardware_supply, descr,
                image_delta=delta,
                va_to_phys=_va_to_phys,
            ),
            withheld=HARDWARE_TABLE_WITHHELD_WARNING,
        )

    # --- iomem_resource: independent derivations that have to agree ---
    # Below the walker since W4b: the children-up derivation follows the
    # root's top-level children, which are slab or memblock allocations in
    # the linear map, and on a CONFIG_RANDOMIZE_MEMORY or LA57 kernel only a
    # verified walk reaches them. The root scan itself reads the image.
    # Corroborated, unlike `idt_table`, because both of its sources survive the
    # regime that motivates the recovery: the symbol is `EXPORT_SYMBOL`ed on all
    # 18 ground-truth profiles, so `__ksymtab` reaches it even under
    # CONFIG_KALLSYMS=n, and the structural scan needs only BTF. Two sources
    # that both speak is the case the acceptance rule was written for.
    iomem_va, iomem_refusal = _recover_iomem_resource(
        dump, arch, init_task.phys,
        image_delta=delta,
        btf_table=btf_table,
        va_to_phys=translator.translate,
        image_window=image_window,
        symbols=symbols,
        reshift=_reshift,
    )
    if iomem_va is None:
        reporter.refuse("iomem_resource", iomem_refusal)
    else:
        synthesized["iomem_resource"] = _de_shift(iomem_va)
        logger.debug(
            "iomem_resource=%#x (runtime VA %#x)",
            synthesized["iomem_resource"], iomem_va,
        )

    mod_list_off = btf_member_offset(btf_table, "module", "list")
    mod_name_off = btf_member_offset(btf_table, "module", "name")
    # The runtime head, or why there is none: the /proc/net step below reads
    # loaded modules from it when an object it walks to is module-resident.
    modules_head: int | str = MODULES_NO_BTF_WARNING
    if mod_list_off is None or mod_name_off is None:
        reporter.refuse("modules", MODULES_NO_BTF_WARNING)
    else:
        # Bodies reached by address (/proc/modules -> modules_op.start/.next,
        # __symbol_get -> find_symbol), asked for only when no named modules
        # function reads at all.
        extra_bodies = _gated_extra_bodies(
            read_function,
            lambda functions: _proc_modules_bodies(
                init_net_source, btf_table, reader, functions,
                in_image, lambda: _kernel_text_predicate(symbols, _reshift, in_image, arch),
                text_extent,
            ),
            _symbol_get_bodies,
        )
        modules_va, refusal = _recover_modules(
            dump, arch, init_task, translator,
            mod_list_off=mod_list_off,
            mod_name_off=mod_name_off,
            va_pa_delta=delta,
            data_window=data_window,
            read_function=read_function,
            list_prev_off=btf_member_offset(btf_table, "list_head", "prev"),
            extra_bodies=extra_bodies,
            mod_state_off=btf_member_offset(btf_table, "module", "state"),
            in_image=_page_memo_in_image_by_walk(translator, arch.page_size),
        )
        modules_head = modules_va if modules_va is not None else refusal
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

    # R242: `mod_tree`, right after the `modules` head that seeds its
    # latch-tree route. Not sought where BTF lacks `struct mod_tree_root` or
    # the table already names it, and then not swept by the backstop either.
    mod_tree_sought = _mod_tree_sought(btf_table, present)
    if mod_tree_sought:
        _recover_mod_tree_step(
            static_inputs,
            _loaded_module_regions(
                _modules_head_va(modules_head, symbols, _reshift), btf_table, reader),
            arch.module_va_range(va_bits=translator.va_bits, kernel_version=release)
            or published_module_window(vmcoreinfo),
            publication, metadata_sink,
        )
    elif present is None or MOD_TREE not in present:
        # Demanded, so inapplicable is said aloud; only the optional
        # families stay silent when BTF excuses them (R242).
        reporter.refuse(MOD_TREE, MOD_TREE_NOT_APPLICABLE_WARNING)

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
        va_to_phys=translator.translate,
        in_image=translator.in_image_window,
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
    #
    # `sys_call_table` is recovered right beside them and under the same
    # precondition, because it is the same kind of object reached by a
    # different key: `recover_array_symbols` needs no BTF -- an ABI index times
    # the pointer size is the offset -- but it does need the symbol table, for
    # the `_etext` search bound and for the `__x64_sys_*` handler addresses each
    # entry must hold. So both live inside this one `symbols is not None` gate
    # rather than each restating it.
    # Bound once: the sys_call_table-end step below measures the same table.
    name_free = NameFreeInputs(
        dump=dump,
        arch=arch,
        release=release,
        text_extent=text_extent,
        read_code=reader.raw,
        va_to_phys=reader.translate,
    )
    if symbols is not None:
        _fingerprint_tables(
            dump, arch, symbols, kaslr_shift, btf_table,
            _va_to_phys, _de_shift,
            synthesized=synthesized,
            reporter=reporter,
        )
        _array_tables(
            symbols, kaslr_shift, _va_to_phys,
            name_free,
            de_shift=_de_shift,
            synthesized=synthesized,
            reporter=reporter,
        )
    else:
        fingerprinted = (
            {signature.symbol for signature in TABLE_SIGNATURES}
            | ARRAY_SIGNATURE_SYMBOLS
        )
        for fingerprint_symbol in sorted(fingerprinted):
            reporter.refuse(
                fingerprint_symbol,
                f"'{fingerprint_symbol}' {FINGERPRINTS_NO_SYMBOLS_WARNING}",
            )

    # --- the CONFIG_KALLSYMS_ALL=n statics: walked, decoded and scanned ---
    # All read through the walking translator. Every one of them follows a
    # pointer into the slab (superblocks, /proc/net entries) or into memory
    # `alloc_large_system_hash` placed (memblock or vmalloc), and on a
    # CONFIG_RANDOMIZE_MEMORY or LA57 kernel the linear map's base is unproven
    # arithmetic that only a verified walk replaces. One reader, one
    # publication point, and one text reader shared by every code-anchored
    # route, which is disabled -- not faked -- without a symbol table. (The
    # reader, text reader and data window are built above, before `modules`,
    # which is the first route to need them.)
    # super_blocks: the one image-resident node of the superblock ring, reached
    # from init_fs.root.mnt->mnt_sb.
    _recover_super_blocks_step(init_fs_source, btf_table, reader, in_image, publication)
    # socket_file_ops / sockfs_dentry_operations, name-free from the sockfs
    # superblock, for whatever the fingerprint route above could not answer.
    _recover_sockfs_ops_step(symbols, static_inputs, in_image, _reshift, publication)
    # *_seq_afinfo and *_seq_ops: one walk of init_net's /proc/net entries,
    # cross-checked by code; module-resident objects the caller lacks are
    # published with their module handlers, as capture-specific addresses.
    capture_specific = _recover_proc_net_step(
        init_net_source,
        _proc_net_inputs(btf_table, reader, in_image, symbols, frame, read_function,
                         ksymtab_values=ksymtab_values),
        publication,
        present=None if symbols is None or force_proc_net else symbols.keys(),
        modules_head=modules_head,
    )
    report_capture_specific(capture_specific, warning_sink, metadata_sink)
    # log_buf/log_buf_len need the getters' text symbols; the mount hash pair
    # keeps its scan route on a symbol-less run.
    _recover_log_buf_step(read_function, reader, publication)
    # tk_core / timekeeper_data: getters, offsets[] and exact identities; only
    # when the table holds neither name, or the synthesis is forced.
    _recover_timekeeping_step(
        btf_table,
        _TimekeepingReads(reader, _executable_predicate(translator), data_window),
        read_function, publication,
        present=None if symbols is None or force_timekeeping else symbols.keys(),
    )
    _recover_sysctl_root_step(btf_table, data_window, reader, publication)
    _recover_mount_hash_step(
        btf_table, data_window, reader, read_function,
        _table_pointer_predicate(translator), publication,
        membership=_mount_membership_for(
            btf_table, reader, text_extent, synthesized, _reshift,
            nsproxy=nsproxy_chain.nsproxy_va,
            page_size=None if vmcoreinfo is None else vmcoreinfo.page_size,
        ),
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
    # R242's optional static objects and the sys_call_table end. Last, so the
    # end step sees every address this synthesis published.
    _recover_static_objects_step(
        static_inputs, publication, present=present, metadata_sink=metadata_sink,
    )
    _recover_sys_call_table_end_step(
        static_inputs,
        _TableEndInputs(name_free, text_extent, frame),
        symbols, synthesized, metadata_sink, reporter,
    )

    not_sought = set() if mod_tree_sought else {MOD_TREE}
    for name in sorted(SYNTHESIZABLE_SYMBOLS - synthesized.keys() - not_sought):
        reporter.refuse_if_unexplained(name, UNEXPLAINED_ABSENCE_WARNING.format(name))

    return synthesized


def _measure_text_extent(
    walker: PageTableWalker | None,
    vmcoreinfo: VMCoreinfoFacts | None,
    symbols: Mapping[str, int] | None,
    arch: ArchDefinition,
    reshift: Callable[[int], int],
    *,
    ksymtab_values: Collection[int] | None = None,
    ksymtab_table_va: int | None = None,
) -> Callable[[], TextExtent | None]:
    """A memoised thunk for the page-table ``.text`` extent, when nothing better bounds text.

    Building it reads nothing; the walk happens on the first call, at most
    once. The extent is measured only when the table lacks ``_etext`` -- with
    it, every consumer already has the exact bound -- and only through a
    verified walker; otherwise the thunk answers None without walking. The
    start is VMCOREINFO's ``SYMBOL(_stext)``, which the note parser holds in
    the **link** frame; *reshift* moves it into the runtime frame the walk
    reads, and the extent comes back in that runtime frame. Logged, not
    recorded in metadata: it is a diagnostic, and the run payload is compared.

    *ksymtab_values* and *ksymtab_table_va* (runtime frame, like the walk) are
    handed through to `kernel_text_extent` as its ``__ksymtab`` sanity gate;
    None, the default, keeps the extent ungated.
    """
    if walker is None or (symbols is not None and "_etext" in symbols):
        return lambda: None
    verified_walker = walker

    @cache
    def measure() -> TextExtent | None:
        stext_link = None if vmcoreinfo is None else vmcoreinfo.symbols.get("_stext")
        if stext_link is None:
            logger.debug("kernel text extent not measured: no VMCOREINFO _stext")
            return None
        return _logged_text_extent(
            *kernel_text_extent(
                verified_walker, reshift(stext_link), arch,
                ksymtab_values=ksymtab_values, ksymtab_table_va=ksymtab_table_va,
            ),
            ksymtab_gated=bool(ksymtab_values) or ksymtab_table_va is not None,
        )

    return measure


def _logged_text_extent(
    extent: TextExtent | None, refusal: str | None, *, ksymtab_gated: bool = False,
) -> TextExtent | None:
    """*extent*, after logging it or the *refusal* that stands in for it."""
    if extent is None:
        logger.debug("%s", refusal)
    else:
        logger.debug(
            "kernel text extent [%#x, %#x) runtime, %#x bytes, via %s, "
            "__ksymtab gate %s",
            extent.start, extent.end, extent.size, extent.provenance,
            "applied" if ksymtab_gated else "not applied",
        )
    return extent


@dataclass(frozen=True)
class _KaslrFrame:
    """The link frame and the running kernel's frame, for one KASLR shift.

    The one place both directions live, shared by `synthesize_data_symbols`
    and `recover_proc_net_symbols`. Both mask, so a tagged AArch64 pointer
    survives either direction.
    """

    arch: ArchDefinition
    shift: int

    def reshift(self, deshifted_va: int) -> int:
        """Convert a de-shifted ISF address back into the runtime frame.

        The inverse of `deshift`, and needed for exactly one reason: the
        symbol table the recoveries are handed holds de-shifted addresses while
        every derivation walks live memory, so a cross-check between them
        has to happen in one frame. Comparing the two frames directly would
        make agreement impossible on a KASLR dump and vacuous without one.
        """
        return self.arch.mask_pointer(self.arch.reshift_va(deshifted_va, self.shift))

    def deshift(self, runtime_va: int) -> int:
        """Convert runtime VA to de-shifted ISF base VA.

        Delegates so the de-shift arithmetic exists once in the codebase. The
        outer `mask_pointer` is what makes the delegation behaviour-identical:
        at shift 0 `deshift_va` returns the value untouched, where this used to
        mask it, and masking is idempotent on every architecture that defines
        one. `deshift_va` additionally leaves a non-kernel-VA alone, which is a
        no-op on the pointer-derived call sites -- `_read_ptr` already gates on
        `is_kernel_va` -- and on the scanner-derived ones it can only avoid
        pushing an already-suspect value further out of range.
        """
        return self.arch.mask_pointer(self.arch.deshift_va(runtime_va, self.shift))


def _dump_translator(
    dump: MemoryDump,
    arch: ArchDefinition,
    image_delta: int,
    *,
    vmcoreinfo: VMCoreinfoFacts | None,
    inferred_va_bits: int | None,
    release: str | None,
    kaslr_shift: int | None = None,
) -> VirtualTranslator:
    """The kernel-VA translator every recovery here reads through (no walker yet).

    Shared by `synthesize_data_symbols` and `recover_proc_net_symbols`, so the
    post-merge /proc/net tier translates exactly as the synthesis does.
    PHYS_OFFSET (memstart_addr) is the physical address the linear map starts
    at -- the first LiME segment's base. vmcoreinfo publishes it outright where
    it is available; the lowest physical range is the inferred fallback.
    """
    phys_ranges = dump.format.physical_ranges()
    inferred_phys_offset = min(start for start, _ in phys_ranges) if phys_ranges else 0
    return VirtualTranslator.for_dump(
        arch,
        image_delta=image_delta,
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
        # Its image window is tested against runtime addresses (R233).
        kaslr_shift=kaslr_shift,
    ).with_image_delta(image_delta)


def _array_tables(
    symbols: Mapping[str, int],
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    name_free: NameFreeInputs,
    *,
    de_shift: Callable[[int], int],
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """Recover the ABI-indexed arrays (``sys_call_table``) and adopt the result.

    The name-free route only fills in a symbol the named one left unrecovered,
    and only where a page-table text extent exists (no `_etext`); everywhere
    else the pair passes through untouched. *va_to_phys* and
    ``name_free.va_to_phys`` are one translation: the synthesis's
    ``_va_to_phys`` closes over the walker-rebound ``translator`` and the
    reader holds that same ``translator.translate``.
    """
    array_symbols, array_refusals = recover_array_symbols(
        name_free.dump, name_free.arch,
        symbols=symbols,
        kaslr_shift=kaslr_shift,
        va_to_phys=va_to_phys,
    )
    _adopt_recovered(
        *with_name_free_tables(array_symbols, array_refusals, name_free),
        de_shift=de_shift,
        synthesized=synthesized,
        reporter=reporter,
    )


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
    """Run the struct-member fingerprints and hand their result to the adopter.

    Kept as a named step, rather than inlined at the one call site, because it
    is where the fingerprints' *inputs* are spelled out: `recover_table_symbols`
    needs the symbol table, the KASLR shift, BTF and a translator, and naming
    the assembly of those four keeps `synthesize_data_symbols`'s body reading as
    one line per recovery. What used to live here -- the de-shift loop and the
    refusal loop -- moved into `_adopt_recovered` when `recover_array_symbols`
    became a second caller of the same shape; this docstring described that
    moved code until 2026-09-08.
    """
    _adopt_recovered(
        *recover_table_symbols(
            dump, arch,
            symbols=symbols,
            kaslr_shift=kaslr_shift,
            btf_table=btf_table,
            va_to_phys=va_to_phys,
        ),
        de_shift=de_shift,
        synthesized=synthesized,
        reporter=reporter,
    )


def _adopt_recovered(
    recovered: Mapping[str, int],
    refusals: Mapping[str, str],
    *,
    de_shift: Callable[[int], int],
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """De-shift every recovered address and file every refusal, once.

    `recover_table_symbols` and `recover_array_symbols` return the identical
    ``(runtime VAs, refusals-by-symbol)`` pair, deliberately, so that one
    caller can de-shift both. Naming that consumption here is what makes the
    second recovery a four-line call rather than a second copy of this loop --
    which is exactly how the first copy would have drifted from it.
    """
    for name, runtime_va in recovered.items():
        synthesized[name] = de_shift(runtime_va)
        logger.debug(
            "%s=%#x (runtime VA %#x)", name, synthesized[name], runtime_va,
        )
    for name, refusal in refusals.items():
        reporter.refuse(name, refusal)


#: Bytes read from the start of a text symbol for the code-anchored decoders.
#: The getters and per-net init functions they read are tens of bytes long;
#: 512 covers an inlined `lookup_mountpoint` in `get_mountpoint` with room to
#: spare, and a decode that does not reach a return in it reports itself
#: incomplete rather than guessing.
_FUNCTION_READ_LIMIT = 512

#: Recorded for `sysctl_table_root` and folded into the mount-hash refusals
#: when no data window could be established for their scans.
DATA_WINDOW_UNAVAILABLE_WARNING = (
    "no linearly mapped data window could be established: neither "
    "[_etext, _etext + 32 MiB) nor the span around init_task translates as "
    "one contiguous block of the kernel image, so the scan was not run"
)

#: Recorded for each `*_seq_afinfo` when init_net, its walk's anchor, is unknown.
SEQ_AFINFO_NO_ANCHOR_WARNING = (
    "was not attempted: the /proc/net walk starts at init_net, which could "
    "not be recovered."
)

#: Recorded for `log_buf`/`log_buf_len` when there is no symbol table at all.
LOG_BUF_NO_SYMBOLS_WARNING = (
    "was not attempted: it is read out of its getter's code, and there is no "
    "symbol table to locate the getter in."
)

#: The mount-hash names this module publishes. `recover_mount_hashtables` also
#: names the four shift/mask ints; they are not in `SYNTHESIZABLE_SYMBOLS` and
#: no plugin requires them, so they are logged rather than published.
_MOUNT_HASH_PUBLISHED = frozenset({MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE})


#: The most bytes one `_PageMemo` keeps. Twice the 32 MiB data window the
#: CONFIG_KALLSYMS_ALL=n steps each read, so one synthesis caches the window
#: whole; past it pages are simply not remembered (reads stay correct, only
#: uncached).
_PAGE_MEMO_BYTE_BUDGET = 64 * 1024 * 1024


@dataclass
class _PageMemo:
    """Per-page translations and whole-page bytes for one `_VaReader`.

    Owned by the reader `synthesize_data_symbols` builds and dropped with it:
    ``idt_descr``, ``sysctl_root`` and the mount hashes each read the same data
    window, and without this each paid one page walk and one dump read per page
    again. Translations are memoised exactly as `_page_memo_translator` does
    (every regime ``translate`` answers maps whole pages); only *whole* pages
    that read in full inside one segment are remembered as bytes, so any later
    read on such a page is a slice of bytes the dump already returned.
    """

    page_size: int
    byte_budget: int = _PAGE_MEMO_BYTE_BUDGET
    bases: dict[int, int | None] = field(default_factory=dict)
    pages: dict[int, bytes] = field(default_factory=dict)

    def translate(self, va_to_phys: Callable[[int], int | None], va: int) -> int | None:
        """*va_to_phys* (*va*), settled once per page."""
        page, offset = divmod(va, self.page_size)
        if page not in self.bases:
            phys = va_to_phys(va)
            self.bases[page] = None if phys is None else phys - offset
        base = self.bases[page]
        return None if base is None else base + offset

    def cached(self, va: int, length: int) -> bytes | None:
        """The *length* bytes at *va* from a remembered page, or None."""
        page, offset = divmod(va, self.page_size)
        data = self.pages.get(page)
        return None if data is None else data[offset:offset + length]

    def remember(self, va: int, data: bytes) -> None:
        """Keep *data* if it is the whole page at *va* and the budget allows."""
        page, offset = divmod(va, self.page_size)
        if offset or len(data) != self.page_size or page in self.pages:
            return
        if self.byte_budget >= len(data):
            self.pages[page] = data
            self.byte_budget -= len(data)


@dataclass(frozen=True)
class _PageRead:
    """One page's share of a `_VaReader.raw` request, located but not yet read."""

    va: int
    phys: int
    length: int
    segment_end: int

    def continues_into(self, following: _PageRead) -> bool:
        """Whether *following* starts where this ends, in the same segment."""
        return (following.phys == self.phys + self.length
                and following.segment_end == self.segment_end)


#: `struct` codes for an unsigned word of each pointer size.
_WORD_CODES: Mapping[int, str] = MappingProxyType({4: "I", 8: "Q"})


@dataclass(frozen=True)
class _VaReader:
    """Reads by runtime VA through one translation; every failure is None.

    The new recoveries take their memory access as callables over virtual
    addresses. Binding the dump, the architecture and a translation here once
    keeps those adapters identical across the call sites instead of each one
    restating a translate-then-read ladder.

    *page_memo*, when given, remembers translations and whole pages for the
    reader's lifetime (`_PageMemo`); without it every read translates afresh.
    """

    dump: MemoryDump
    arch: ArchDefinition
    translate: Callable[[int], int | None]
    read_ptr_phys: Callable[[int], int | None]
    page_memo: _PageMemo | None = None

    @cached_property
    def _segments(self) -> SegmentIndex:
        """The dump's `physical_ranges`, read once per reader."""
        return SegmentIndex.of(self.dump)

    def raw(self, va: int, length: int) -> bytes | None:
        """Up to *length* bytes at *va*, translated page by page.

        Each page is translated on its own, so a read crossing into vmalloc
        memory (module text, symtabs) never runs off its page into an unrelated
        frame. Returns what was read before the first page that does not
        translate or read in full (callers check lengths), or None for nothing.
        Pages that land physically back to back in one segment are fetched with
        one dump read; the bytes are those the page-by-page reads would return.
        """
        if length <= 0:
            return None
        page = self.arch.page_size
        out = bytearray()
        run: list[_PageRead] = []
        cursor, end = va, va + length
        while cursor < end:
            want = min(page - cursor % page, end - cursor)
            cached = None if self.page_memo is None else self.page_memo.cached(cursor, want)
            piece = None if cached is not None else self._locate(cursor, want)
            if cached is None and piece is None:
                break
            if run and (piece is None or not run[-1].continues_into(piece)):
                if not self._flush(run, out):
                    run = []
                    break
                run = []
            if cached is not None:
                out += cached
                cursor += want
                continue
            assert piece is not None
            run.append(piece)
            cursor += piece.length
            if piece.length < want:
                break
        self._flush(run, out)
        return bytes(out) if out else None

    def _locate(self, va: int, length: int) -> _PageRead | None:
        """Where *length* bytes at *va* (one page at most) live, clipped at its segment."""
        memo = self.page_memo
        phys = self.translate(va) if memo is None else memo.translate(self.translate, va)
        segment = None if phys is None else self._segments.containing(phys)
        if phys is None or segment is None:
            return None
        return _PageRead(va, phys, min(length, segment[1] - phys), segment[1])

    def _flush(self, run: Sequence[_PageRead], out: bytearray) -> bool:
        """Append *run*'s bytes to *out*; False where a page-by-page read would stop.

        One read covers the run. Should it fail, the pages are read one by one
        exactly as before coalescing, so a span the dump refuses whole still
        yields every page that reads on its own.
        """
        if not run:
            return True
        total = sum(piece.length for piece in run)
        data = read_phys_or_none(self.dump, run[0].phys, total)
        if data is not None and len(data) == total:
            out += data
            self._remember(run, data)
            return True
        for piece in run:
            chunk = read_phys_or_none(self.dump, piece.phys, piece.length)
            if chunk:
                out += chunk
            if len(chunk or b"") < piece.length:
                return False
            self._remember((piece,), chunk or b"")
        return True

    def _remember(self, run: Sequence[_PageRead], data: bytes) -> None:
        """Offer each whole page of *run* (read as *data*) to the page memo."""
        if self.page_memo is None or not self._segments.sorted_disjoint:
            return
        offset = 0
        for piece in run:
            self.page_memo.remember(piece.va, data[offset:offset + piece.length])
            offset += piece.length

    def _read_within_page(self, va: int, length: int) -> bytes | None:
        """*length* bytes at *va* (one page at most), clipped at its segment's end."""
        piece = self._locate(va, length)
        if piece is None:
            return None
        return read_phys_or_none(self.dump, piece.phys, piece.length)

    def ptr(self, va: int) -> int | None:
        """The pointer stored at *va*: 0 for NULL, None if unreadable or not kernel.

        NULL is a value here, unlike in `_read_ptr`: the tree and hash-bucket
        walks these recoveries make read an empty child or bucket as 0 and
        reserve None for "could not read", so collapsing the two would end a
        walk at its first empty slot. `decode_pointer` tests NULL before masking.
        """
        return decode_pointer(self.raw(va, self.arch.pointer_size), self.arch)

    def u16(self, va: int) -> int | None:
        """The unsigned 16-bit value at *va*, in the architecture's byte order."""
        return self._unsigned(va, "H", 2)

    def u32(self, va: int) -> int | None:
        """The unsigned 32-bit value at *va*, in the architecture's byte order."""
        return self._unsigned(va, "I", 4)

    def word(self, va: int) -> int | None:
        """The unsigned pointer-sized word at *va*, any value, in the architecture's byte order."""
        size = self.arch.pointer_size
        return self._unsigned(va, _WORD_CODES[size], size)

    def exact(self, va: int, size: int) -> bytes | None:
        """Exactly *size* bytes at *va*, or None if fewer read."""
        data = self.raw(va, size)
        return data if data is not None and len(data) == size else None

    def _unsigned(self, va: int, code: str, width: int) -> int | None:
        raw = self.exact(va, width)
        if raw is None:
            return None
        return int(struct.unpack(f"{self.arch.endianness.value}{code}", raw)[0])


def _function_reader(
    symbols: Mapping[str, int],
    reshift: Callable[[int], int],
    reader: _VaReader,
) -> _KernelFunctions:
    """``name -> (code bytes, runtime VA)`` for a text symbol, or None if absent.

    A completion target is never looked up, whoever asks: the recipes name
    text symbols only, and refusing the rest structurally is what keeps this
    reader from ever consulting the kallsyms oracle for an answer it is meant
    to derive.
    """

    def read_function(name: str) -> tuple[bytes, int] | None:
        # The guard is by name, and only names can reach the oracle: a body
        # read by address (`_KernelFunctions.at`) has its address from code or
        # a pointer the dump holds, never from the symbol table, so it cannot.
        if name in COMPLETION_TARGETS:
            return None
        link_va = symbols.get(name)
        if link_va is None:
            return None
        return read_at(reshift(link_va))

    def read_at(runtime_va: int) -> tuple[bytes, int] | None:
        code = reader.raw(runtime_va, _FUNCTION_READ_LIMIT)
        return None if not code else (code, runtime_va)

    return _KernelFunctions(
        read_function, reader.arch.decode_data_references, read_at,
        sweep_code=reader.arch.sweep_data_references, read_span_at=reader.raw,
    )


class _KernelFunctions:
    """Text-symbol code by name, each body read and decoded at most once per run.

    Callable like the ``read_function`` the code-anchored recipes take, and
    carries the matching memoized `decode`: the afinfo and seq_ops recipes
    name the same per-net init functions, and the log_buf, modules and mount
    hash recipes share none of the cost of decoding them again.
    """

    def __init__(
        self,
        read_code: Callable[[str], tuple[bytes, int] | None],
        decode_code: Callable[[bytes, int], DecodedFunction],
        read_code_at: Callable[[int], tuple[bytes, int] | None] | None = None,
        sweep_code: Callable[[bytes, int], DecodedFunction] | None = None,
        read_span_at: Callable[[int, int], bytes | None] | None = None,
    ) -> None:
        self._read_code = read_code
        self._decode_code = decode_code
        self._read_code_at = read_code_at
        self._sweep_code = sweep_code
        self._read_span_at = read_span_at
        # Kept apart from `_decoded` so the default decode's cache is untouched.
        self._swept: dict[tuple[int, int], DecodedFunction | None] = {}
        # One body cache, keyed by runtime VA; names only map to a VA, so a
        # body reached by name and again by address is read once.
        self._va_of: dict[str, int | None] = {}
        self._code_at: dict[int, tuple[bytes, int] | None] = {}
        self._decoded: dict[tuple[int, int], DecodedFunction] = {}

    def __call__(self, name: str) -> tuple[bytes, int] | None:
        if name not in self._va_of:
            body = self._read_code(name)
            self._va_of[name] = None if body is None else body[1]
            if body is not None and self._code_at.get(body[1]) is None:
                self._code_at[body[1]] = body
        va = self._va_of[name]
        return None if va is None else self._code_at[va]

    def at(self, va: int) -> tuple[bytes, int] | None:
        """(code bytes, *va*) of the body at runtime VA *va*, read by address.

        For a function reached through a pointer or a decoded reference rather
        than a name. None when unreadable, or when this reader was built
        without an address reader and no name has read the body yet.
        """
        if va not in self._code_at:
            if self._read_code_at is None:
                return None
            self._code_at[va] = self._read_code_at(va)
        return self._code_at[va]

    def decode(self, code: bytes, va: int) -> DecodedFunction:
        """`ArchDefinition.decode_data_references`, memoized per ``(va, len(code))``."""
        key = (va, len(code))
        if key not in self._decoded:
            self._decoded[key] = self._decode_code(code, va)
        return self._decoded[key]

    def sweep_at(self, va: int, limit: int) -> DecodedFunction | None:
        """`ArchDefinition.sweep_data_references` over *limit* bytes at runtime VA *va*.

        Opt-in and memoized per ``(va, limit)``, apart from `decode`. *limit*
        is clamped to `MAX_SWEEP_BYTES`, the decoders' own sweep cap; a caller
        that knows the next text symbol passes the body's extent. None when this reader was built
        without a sweep or a span reader, or nothing at *va* reads.
        """
        key = (va, min(limit, MAX_SWEEP_BYTES))
        if key not in self._swept:
            self._swept[key] = self._sweep_uncached(*key)
        return self._swept[key]

    def _sweep_uncached(self, va: int, limit: int) -> DecodedFunction | None:
        if self._sweep_code is None or self._read_span_at is None or limit <= 0:
            return None
        code = self._read_span_at(va, limit)
        return None if not code else self._sweep_code(code, va)


class _KernelSweptBodies:
    """The real `SweptBodies`: whole-body sweeps over a `_KernelFunctions`.

    A body runs from its start to the next known text symbol strictly above
    it, capped at `MAX_SWEEP_BYTES`; with no symbol above, the cap alone
    bounds it and the decoder's own end detection decides. The table carries
    no symbol types, so "text symbol" is every table VA the kernel text
    predicate accepts, re-shifted into the runtime frame. Name lookups resolve
    through the table like `_function_reader` and refuse completion targets
    the same way, without reading the body twice.
    """

    def __init__(
        self, functions: _KernelFunctions, symbols: Mapping[str, int],
        reshift: Callable[[int], int], is_text: Callable[[int], bool],
        arch: ArchDefinition,
    ) -> None:
        self._functions = functions
        self._symbols = symbols
        self._reshift = reshift
        self._is_text = is_text
        self._arch = arch
        self._text_vas: tuple[int, ...] = ()
        self._sorted_at_size = -1

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """`ArchDefinition.arg_registers` of the reader's architecture."""
        return self._arch.arg_registers

    @property
    def text_vas(self) -> tuple[int, ...]:
        """Ascending runtime VAs of the table's text symbols, aliases collapsed.

        Sorted once, and again only after the table has grown: the post-merge
        tiers share one of these and gap-fill (never overwrite) the table.
        """
        if self._sorted_at_size != len(self._symbols):
            runtime = (self._reshift(va) for va in self._symbols.values())
            self._text_vas = tuple(sorted({va for va in runtime if self._is_text(va)}))
            self._sorted_at_size = len(self._symbols)
        return self._text_vas

    def body_limit(self, va: int) -> int:
        """Bytes to sweep at runtime *va*: up to the next text VA above it, capped."""
        text_vas = self.text_vas
        following = bisect_right(text_vas, va)
        if following == len(text_vas):
            return MAX_SWEEP_BYTES
        return min(text_vas[following] - va, MAX_SWEEP_BYTES)

    def by_name(self, name: str, /) -> DecodedFunction | None:
        """The swept body of text symbol *name*; None for a completion target."""
        link_va = None if name in COMPLETION_TARGETS else self._symbols.get(name)
        return None if link_va is None else self.at(self._reshift(link_va))

    def at(self, va: int, /) -> DecodedFunction | None:
        """The swept body of the function starting at runtime *va*."""
        return self._functions.sweep_at(va, self.body_limit(va))


def _swept_bodies(
    read_function: _KernelFunctions | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    is_text: Callable[[int], bool],
    arch: ArchDefinition,
) -> SweptBodies | None:
    """The `SweptBodies` the R242 recoveries read, or None without a function reader."""
    if read_function is None or symbols is None:
        return None
    return _KernelSweptBodies(read_function, symbols, reshift, is_text, arch)


def _table_pointer_predicate(translator: VirtualTranslator) -> Callable[[int], bool]:
    """Whether a value can be a hash-table base: a non-image kernel mapping.

    `alloc_large_system_hash` returns memblock memory (the linear map) or, with
    ``hashdist``, vmalloc. The translator's live windows decide both rather
    than an address prefix, which LA57 and arm64 move. Where vmalloc bounds are
    unpublished `regime` names every non-linear, non-image kernel VA VMALLOC by
    elimination, so the predicate degrades to "kernel VA outside the image" --
    still excluding every static object, which is the confusion that matters.
    """

    def is_table_pointer(va: int) -> bool:
        if translator.in_image_window(va):
            return False
        return translator.regime(va) in (MapRegime.LINEAR, MapRegime.VMALLOC)

    return is_table_pointer


#: ``(start, end)`` if both ends translate a fixed distance apart, else None.
#: Moved to `recovery._reads.linear_window` so `text_extent.window_after_text`
#: shares it; kept under its old name for the callers here.
_linear_window = linear_window


def _data_window(
    symbols: Mapping[str, int] | None,
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    init_task_va: int,
) -> tuple[int, int] | None:
    """The runtime-VA window the data scans read, end exclusive, or None.

    With ``_etext`` it is the fingerprints' own ``[_etext, _etext + 32 MiB)``,
    which on 6.1 x86_64 holds ``sysctl_table_root`` (+13.8 MiB) and the
    ``__read_mostly`` mount hash variables (+14.7 MiB). Without a symbol table
    it is ``[init_task - 8 MiB, init_task + 20 MiB)``: the init_mm scan's
    radius below -- reaching the ``__ro_after_init`` tail of ``.rodata`` the
    6.7+ mount hash variables moved into (-6.8 MiB on 6.1) -- and
    `recover_module_kset`'s default ``.bss`` span above, which covers all of
    ``.data``. Both reuse measured constants rather than inventing a third.
    """
    if symbols is not None and "_etext" in symbols:
        window = search_window_bounds(symbols, arch, kaslr_shift, va_to_phys)
        if window is not None:
            return window
    return _linear_window(
        init_task_va - _INIT_MM_SCAN_RADIUS, init_task_va + _BSS_SCAN_SPAN, va_to_phys,
    )


@dataclass(frozen=True)
class _Publication:
    """Where a recovery's answer goes: de-shifted into the result, or refused."""

    synthesized: dict[str, int]
    reporter: _RefusalReporter
    de_shift: Callable[[int], int]

    def one(self, name: str, runtime_va: int | None, refusal: str) -> None:
        """Publish *runtime_va* under *name*, or file *refusal* when it is None.

        A non-empty *refusal* beside a published address is a note, not a
        refusal: the value was accepted with a caveat (a smeared live-capture
        ring, say) that a reader should see. It is logged and never reaches
        the refusal channels, so it cannot be mistaken for an abstention.
        """
        if runtime_va is not None and refusal:
            logger.info(refusal)
        self.adopt({} if runtime_va is None else {name: runtime_va},
                   {name: refusal} if runtime_va is None else {})

    def adopt(self, recovered: Mapping[str, int], refusals: Mapping[str, str]) -> None:
        """The ``(found, refused)`` shape every new recovery returns."""
        _adopt_recovered(
            recovered, refusals, de_shift=self.de_shift,
            synthesized=self.synthesized, reporter=self.reporter,
        )


def _recover_sockfs_ops_step(
    symbols: Mapping[str, int] | None,
    inputs: _StaticObjectInputs,
    in_image: Callable[[int], bool],
    reshift: Callable[[int], int],
    out: _Publication,
) -> None:
    """Fill the sockfs ops the fingerprint route left open, from the sockfs superblock (R249).

    Gap-only: a name kallsyms or an earlier route answered is not sought. Under
    ``CONFIG_KALLSYMS=n`` every fingerprint member is a static function, so the
    fingerprint route can never answer there; this one needs only BTF, the
    published `super_blocks` and the task ring. Its answer supersedes the
    fingerprint's refusal; its own refusal never overwrites an earlier one.
    """
    known = symbols or {}
    # Built as ``SOCKFS_OPS_SYMBOLS - {**known, **synthesized}.keys()`` was --
    # a copy, then discards -- without merging the two tables.
    wanted = set(SOCKFS_OPS_SYMBOLS)
    wanted.difference_update(
        [name for name in SOCKFS_OPS_SYMBOLS if name in known or name in out.synthesized])
    if not wanted:
        return
    head = _layered_get("super_blocks", known, out.synthesized)
    found, refused = recover_sockfs_ops(
        btf_table=inputs.btf_table, reads=inputs.reader,
        super_blocks_head=None if head is None else reshift(head),
        init_task_va=inputs.init_task_va, in_image=in_image, is_text=inputs.is_text,
        wanted=wanted,
    )
    for name in wanted & found.keys():
        out.reporter.supersede(name)
    out.adopt({n: va for n, va in found.items() if n in wanted}, {})
    for name in wanted & refused.keys():
        out.reporter.refuse_if_unexplained(name, refused[name])


def _recover_super_blocks_step(
    init_fs: DerivationSource,
    btf_table: BTFTypeTable,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    out: _Publication,
) -> None:
    """Walk the superblock ring from init_fs, or say init_fs was not there."""
    if init_fs.va is None:
        out.one("super_blocks", None,
                f"{SUPER_BLOCKS_NO_ANCHOR_WARNING} init_fs itself was not "
                f"recovered ({init_fs.name}: {init_fs.silence})")
        return
    out.one("super_blocks", *recover_super_blocks(
        init_fs.va, btf_table=btf_table, read_ptr=reader.read_ptr_phys,
        va_to_phys=reader.translate, in_image=in_image,
    ))


@dataclass(frozen=True)
class _PhysReads:
    """The two physical-address readers the namespace derivations share."""

    ptr: Callable[[int], int | None]
    u32: Callable[[int], int | None]


def _raw_word_reader(dump: MemoryDump, arch: ArchDefinition) -> Callable[[int], int | None]:
    """A pointer-sized word at a physical address, unmasked and unvalidated, or None."""
    def read(phys: int) -> int | None:
        try:
            return int(struct.unpack(arch.pointer_format, dump.read(phys, arch.pointer_size))[0])
        except Exception:
            return None
    return read


def _recover_net_namespace_list_step(
    init_net: DerivationSource,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    translator: VirtualTranslator,
    out: _Publication,
) -> None:
    """Walk init_net's own ring to its one static node, or say why not.

    Vol3 sockstat reads `net_namespace_list` for every socket it finds, after
    socket_file_ops and sockfs_dentry_operations, so the cell stays at zero
    rows without it. No scan is needed: init_net is on the ring, so the
    sentinel is reached by walking rather than searched for. The other nodes
    are slab netns objects, which is why *translator* must be the walking one.

    The unentered branch states itself. It was silent until R24(b) made
    abstentions legible, and then immediately the largest single group in the
    corpus: 7 of the 20 dumps abstained with no recorded cause, because only
    the walk knew how to refuse.
    """
    name = "net_namespace_list"
    if init_net.va is None:
        out.one(name, None, f"{NET_NAMESPACE_LIST_NO_ANCHOR_WARNING} {init_net.silence}")
        return
    out.one(name, *recover_net_namespace_list(
        init_net.va, btf_table=btf_table, read_ptr=read_ptr,
        va_to_phys=translator.translate, in_image=translator.in_image_window,
    ))


def _recover_pid_and_user_ns_step(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    chain: NsproxyChain,
    init_cred: DerivationSource,
    reads: _PhysReads,
    translator: VirtualTranslator,
    *,
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    out: _Publication,
) -> None:
    """Corroborate init_pid_ns, then init_user_ns from it and init_cred.

    init_pid_ns is a hard requirement of Vol3 `linux.pidhashtable`, and the one
    symbol in this module where a wrong answer is worse than an absent one: the
    plugin walks whatever namespace it is handed and prints a container's
    processes as the host's. init_user_ns is only ever as good as its anchors,
    so both go in as sources: a refused init_pid_ns or init_cred propagates its
    own reason rather than reading as an unexplained silence.
    """
    pid_ns_va, pid_ns_refusal = _recover_init_pid_ns(
        btf_table, init_task_phys, chain,
        read_ptr=reads.ptr, read_u32=reads.u32,
        va_to_phys=translator.translate, regime=translator.regime,
        image_window=image_window, symbols=symbols, reshift=reshift,
    )
    out.one("init_pid_ns", pid_ns_va, pid_ns_refusal)
    out.one("init_user_ns", *_recover_init_user_ns(
        btf_table,
        pid_ns=DerivationSource("init_pid_ns", pid_ns_va, pid_ns_refusal),
        init_cred=init_cred,
        read_ptr=reads.ptr, va_to_phys=translator.translate,
        image_window=image_window, symbols=symbols, reshift=reshift,
    ))


#: Recorded for every module-resident object when the post-merge tier has no
#: ``modules`` head in the table to read loaded modules from.
PROC_NET_NO_MODULES_REFUSAL = "the symbol table holds no 'modules' list head"


def _proc_net_wanted(present: Collection[str] | None) -> frozenset[str]:
    """The /proc/net names a caller lacks -- the one predicate the route runs behind.

    The afinfo family is resolved whole when any afinfo name is returned here;
    the seq_ops family and every module-resident object only for the names
    returned. A family with nothing returned is not resolved at all.
    """
    return missing_names((*SEQ_AFINFO_SYMBOLS, *SEQ_OPS_SYMBOLS), present)


def _recover_proc_net_step(
    init_net: DerivationSource,
    inputs: ProcNetInputs,
    out: _Publication,
    *,
    present: Collection[str] | None,
    modules_head: int | str,
) -> Mapping[str, Mapping[str, str]]:
    """One /proc/net walk published through *out*; returns capture-specific provenance."""
    wanted = _proc_net_wanted(present)
    if init_net.va is None:
        names = (*SEQ_AFINFO_SYMBOLS, *sorted(wanted & PROC_NET_OPTIONAL))
        out.adopt({}, {name: f"'{name}' {SEQ_AFINFO_NO_ANCHOR_WARNING} {init_net.silence}"
                       for name in names})
        return {}
    outcome = resolve_proc_net(init_net.va, inputs, wanted=wanted, modules_head=modules_head)
    _adopt_proc_net(outcome, out)
    return outcome.module.provenance


def _adopt_proc_net(outcome: ProcNetOutcome, out: _Publication) -> None:
    """Publish every family of *outcome*; the module route's decisions last."""
    out.adopt(*outcome.afinfo)
    out.adopt(*outcome.seq_ops)
    out.adopt(outcome.module.publish, outcome.module.refused)


def report_capture_specific(
    provenance: Mapping[str, Mapping[str, str]],
    warning_sink: list[str] | None,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Record published module addresses and warn once that they are capture-specific."""
    warning = capture_specific_warning(provenance)
    if warning is None:
        return
    logger.warning(warning)
    if warning_sink is not None:
        warning_sink.append(warning)
    if metadata_sink is not None:
        record = metadata_sink.setdefault(CAPTURE_SPECIFIC_PROVENANCE_KEY, {})
        record.update({name: dict(entry) for name, entry in provenance.items()})



#: Filed for both timekeeping names when no symbol table names the getters.
TIMEKEEPING_NO_SYMBOLS_WARNING = (
    "'{symbol}' was not recovered: no symbol table names the timekeeping getters "
    "(ktime_get_real_seconds, getboottime64, ...) whose code locates it"
)
#: Filed for both timekeeping names when BTF cannot describe the container.
TIMEKEEPING_NO_LAYOUT_WARNING = (
    "'{symbol}' was not recovered: BTF gives no timekeeper layout ({reason})"
)
#: Filed when one route plus the identities answered, which is not a recovery.
#:
#: The timekeeping counterpart of `CORROBORATION_SINGLE_SOURCE_WARNING`, with
#: its own wording because its rule differs: publication needs two getters
#: *and* the ``offsets[]`` relocation to name one base, and every exact
#: identity to hold there (`recovery.timekeeping`). A base that passed the
#: identities is real evidence, so the name is withheld, not merely absent.
TIMEKEEPING_WITHHELD_WARNING = (
    "'{symbol}' was withheld, not merely absent: {reason}. Publication needs "
    "two getters and offsets[] to name one base and every identity to hold "
    "there; one route is not a recovery."
)
#: Filed when the routes disagree, an identity fails, or nothing answered.
TIMEKEEPING_REFUSED_WARNING = "'{symbol}' was not recovered: {reason}"


def timekeeping_group_missing(present: Collection[str] | None) -> bool:
    """Whether the timekeeper recovery should run: neither group name is present.

    None (no table, or a forced run) counts as missing. ``tk_core`` and
    ``timekeeper_data`` are alternatives -- a 6.17+ table never holds
    ``tk_core`` -- so either one closes the gate.
    """
    return present is None or not group_is_answered(TIMEKEEPING_ALTERNATIVE_GROUP, present)


def _executable_predicate(translator: VirtualTranslator) -> Callable[[int], bool]:
    """Kernel VAs outside the linear map: image text or module/vmalloc space.

    Permissive on purpose. Identity k only asks whether a clocksource's
    ``read`` callback could be code, and on a GKI kernel that clocksource is a
    module's; a non-kernel VA or a linear-map (slab) address never is.
    """

    def is_executable(va: int) -> bool:
        # The image window, not ``regime is IMAGE``: on x86-32 the image lies
        # inside the linear window, so `regime` names every image VA LINEAR
        # (`VirtualTranslator.in_image_window`). Module space is VMALLOC.
        return translator.in_image_window(va) or translator.regime(va) is MapRegime.VMALLOC

    return is_executable


@dataclass(frozen=True)
class _TimekeepingReads:
    """`recovery.timekeeping.TimekeepingMemory` over one synthesis reader.

    The data window is read only when the ``offsets[]`` needle fallback asks
    for it, so a run whose getters name ``offsets[]`` never touches it.
    """

    reader: _VaReader
    is_executable: Callable[[int], bool]
    window: tuple[int, int] | None

    def read_bytes(self, va: int, size: int, /) -> bytes | None:
        """Exactly *size* bytes at the runtime VA *va*, or None."""
        return self.reader.exact(va, size)

    def read_ptr(self, va: int, /) -> int | None:
        """The pointer at the runtime VA *va*."""
        return self.reader.ptr(va)

    def is_executable_va(self, va: int, /) -> bool:
        """Whether *va* can be kernel or module text."""
        return self.is_executable(va)

    def data_window(self) -> tuple[int, bytes] | None:
        """``(start VA, bytes)`` of the synthesis data window, or None."""
        if self.window is None:
            return None
        start, end = self.window
        data = self.reader.raw(start, end - start)
        return None if data is None else (start, data)


def _resolve_timekeeping(
    btf_table: BTFTypeTable,
    memory: _TimekeepingReads,
    read_function: _KernelFunctions | None,
) -> tuple[dict[str, int], dict[str, str]]:
    """``(runtime VAs, refusals)`` for the timekeeper group: one name at most.

    Shared by the synthesis step and `recover_timekeeping_symbols`, so both
    decide by the same three routes and file the same refusals.
    """
    if read_function is None:
        return {}, _refuse_timekeeping_group(TIMEKEEPING_NO_SYMBOLS_WARNING)
    arch = memory.reader.arch
    layout = TimekeeperLayout.from_btf(btf_table, pointer_size=arch.pointer_size)
    if isinstance(layout, str):
        return {}, _refuse_timekeeping_group(TIMEKEEPING_NO_LAYOUT_WARNING, reason=layout)
    outcome = recover_timekeeper(layout, memory, arch, read_function=read_function,
                                 decode=read_function.decode)
    return _timekeeping_outcome(outcome)


def _refuse_timekeeping_group(template: str, **fields: str) -> dict[str, str]:
    """*template* filed for every name of the timekeeper group, as its ``{symbol}``."""
    return {name: template.format(symbol=name, **fields) for name in sorted(TIMEKEEPING_SYMBOLS)}


def _timekeeping_outcome(outcome: TimekeepingResult) -> tuple[dict[str, int], dict[str, str]]:
    """The decision as ``(found, refused)``; the routes' notes go to the debug log."""
    for note in outcome.notes:
        logger.debug("timekeeping: %s", note)
    if outcome.verdict is Verdict.PUBLISHED and outcome.address is not None:
        logger.info("timekeeping: %s", outcome.reason)
        return {outcome.symbol: outcome.address}, {}
    template = (TIMEKEEPING_WITHHELD_WARNING if outcome.verdict is Verdict.WITHHELD
                else TIMEKEEPING_REFUSED_WARNING)
    return {}, {outcome.symbol: template.format(symbol=outcome.symbol, reason=outcome.reason)}


def _recover_timekeeping_step(
    btf_table: BTFTypeTable,
    memory: _TimekeepingReads,
    read_function: _KernelFunctions | None,
    out: _Publication,
    *,
    present: Collection[str] | None,
) -> None:
    """Recover ``tk_core``/``timekeeper_data`` when the table has neither (or forced)."""
    if not timekeeping_group_missing(present):
        return
    out.adopt(*_resolve_timekeeping(btf_table, memory, read_function))


# ---------------------------------------------------------------------------
# R242: mod_tree and the optional static objects (design note §5, §7.2)
# ---------------------------------------------------------------------------

#: The BTF fact each config-dependent R242 name needs, as ``(struct, member)``
#: or ``(struct, None)`` for the struct alone. A kernel whose BTF lacks the
#: witness was built without the object -- ``CONFIG_FUNCTION_TRACER=n`` has no
#: `struct ftrace_ops`, ``CONFIG_MODULES=n`` no `struct mod_tree_root` -- so
#: the name is not applicable: silently, never a refusal, which is what keeps
#: a kallsyms-complete dump that merely lacks the config byte-identical.
_CONFIG_WITNESSES: Mapping[str, tuple[str, str | None]] = MappingProxyType({
    MOD_TREE: ("mod_tree_root", None),
    PROG_IDR: ("bpf_prog_aux", None),
    KEYBOARD_NOTIFIER_LIST: ("keyboard_notifier_param", None),
    TTY_DRIVERS: ("tty_driver", None),
    FTRACE_MOD_MAPS: ("ftrace_mod_map", None),
    **dict.fromkeys(FTRACE_PAIR, ("ftrace_ops", None)),
    class_symbol("ext"): ("task_struct", "scx"),
})

#: `PipelineResult.metadata` key naming the route behind every R242 name a
#: synthesis or tier published, and marking `PAKUNODA_SYS_CALL_TABLE_END` as
#: a Pakunoda marker rather than a kernel symbol. Written only on a publication.
STATIC_OBJECT_PROVENANCE_KEY = "static_object_provenance"

#: What the provenance record says about the marker.
SYS_CALL_TABLE_END_MARKER_NOTE = (
    "Pakunoda marker, not a kernel symbol: it ends sys_call_table after its "
    "content-measured entry count so Volatility sizes the table correctly"
)

#: Why ``vdso_mapping`` stayed unnamed when a symbol already ends the table
#: (`_end_is_marked`), so the step never looked at the object after it.
VDSO_MAPPING_END_MARKED_REFUSAL = (
    "'vdso_mapping' was not sought: the end of the synthesized sys_call_table "
    "is already marked by '{marker}'"
)

#: Why ``vdso_mapping`` stayed unnamed when the step ran and published the
#: Pakunoda marker: the first non-zero word after the table is not a
#: ``vm_special_mapping`` named ``"[vdso]"`` (or no BTF names its ``name``).
VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL = (
    "'vdso_mapping' withheld: the object after the synthesized sys_call_table "
    "is not a vm_special_mapping named \"[vdso]\""
)


def config_inapplicable_symbols(btf_table: BTFTypeTable | None) -> frozenset[str]:
    """The R242 names whose BTF witness is absent: objects this build lacks.

    None (no BTF) excuses nothing, the safe direction for a demand gate.
    """
    if btf_table is None:
        return frozenset()
    return frozenset(name for name, (struct_name, member) in _CONFIG_WITNESSES.items()
                     if not _btf_witnessed(btf_table, struct_name, member))


def _btf_witnessed(btf_table: BTFTypeTable, struct_name: str, member: str | None) -> bool:
    """Whether BTF defines *struct_name* (with *member*, when one is named)."""
    if member is None:
        return btf_named_container(btf_table, struct_name) is not None
    return btf_member_offset(btf_table, struct_name, member) is not None


def static_objects_missing(
    btf_table: BTFTypeTable | None, present: Collection[str] | None,
) -> frozenset[str]:
    """The static objects this kernel has and *present* lacks; None lacks all.

    The gate both the synthesis step and `Pipeline._merge_static_objects` run
    behind: a set check, so a table that names every applicable object
    returns empty at once and nothing is read.
    """
    applicable = STATIC_OBJECT_TIER_SYMBOLS - config_inapplicable_symbols(btf_table)
    return frozenset(name for name in applicable if present is None or name not in present)


def _mod_tree_sought(btf_table: BTFTypeTable, present: Collection[str] | None) -> bool:
    """Whether the `mod_tree` step runs: BTF has the latch root and the table lacks it."""
    if MOD_TREE in config_inapplicable_symbols(btf_table):
        return False
    return present is None or MOD_TREE not in present


@dataclass(frozen=True)
class _StaticObjectInputs:
    """What every R242 recovery reads, all in the runtime frame."""

    btf_table: BTFTypeTable
    reader: _VaReader
    bodies: SweptBodies | None
    is_text: Callable[[int], bool]
    data_window: tuple[int, int] | None
    init_task_va: int


_Found = tuple[dict[str, int], dict[str, str]]
_Route = tuple[frozenset[str], str, "Callable[[_StaticObjectInputs], _Found]"]


def _single(name: str, runtime_va: int | None, reason: str) -> _Found:
    """One recovery's ``(va | None, reason)`` as the ``(found, refused)`` pair."""
    if runtime_va is None:
        return {}, {name: reason}
    if reason:
        logger.info(reason)
    return {name: runtime_va}, {}


def _prog_idr_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_prog_idr`: the data-window scan and, under ALL=n, its code."""
    return _single(PROG_IDR, *recover_prog_idr(
        btf_table=inputs.btf_table, reads=inputs.reader,
        data_window=inputs.data_window, bodies=inputs.bodies,
    ))


def _keyboard_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_keyboard_notifier_list` over the exported wrappers."""
    if inputs.bodies is None:
        return _single(KEYBOARD_NOTIFIER_LIST, None, KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING)
    return _single(KEYBOARD_NOTIFIER_LIST, *recover_keyboard_notifier_list(
        bodies=inputs.bodies, reads=inputs.reader, btf_table=inputs.btf_table,
        is_text=inputs.is_text,
    ))


def _tty_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_tty_drivers` over the exported ``tty_register_driver``."""
    if inputs.bodies is None:
        return _single(TTY_DRIVERS, None, TTY_DRIVERS_NO_BODY_WARNING)
    return _single(TTY_DRIVERS, *recover_tty_drivers(
        bodies=inputs.bodies, reads=inputs.reader, btf_table=inputs.btf_table,
    ))


def _ftrace_mod_maps_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_ftrace_mod_maps` over the two text walkers of the list."""
    if inputs.bodies is None:
        return _single(FTRACE_MOD_MAPS, None, FTRACE_MOD_MAPS_NO_BODY_WARNING)
    return _single(FTRACE_MOD_MAPS, *recover_ftrace_mod_maps(
        bodies=inputs.bodies, reads=inputs.reader, btf_table=inputs.btf_table,
    ))


def _ftrace_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_ftrace_pair`: both names or neither."""
    return recover_ftrace_pair(
        btf_table=inputs.btf_table, reads=inputs.reader, bodies=inputs.bodies,
        word_bytes=inputs.reader.arch.pointer_size,
    )


def _sched_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_sched_classes` from the task ring and the class layout."""
    return recover_sched_classes(
        btf_table=inputs.btf_table, reads=inputs.reader,
        init_task_va=inputs.init_task_va, is_text=inputs.is_text,
    )


#: ``(names, route label, recovery)``, run in this order. A family runs only
#: when one of its names is wanted, and only wanted names are kept from it.
_STATIC_OBJECT_ROUTES: tuple[_Route, ...] = (
    (frozenset({PROG_IDR}), "recovery.prog_idr", _prog_idr_route),
    (frozenset({KEYBOARD_NOTIFIER_LIST}), "recovery.notifier_heads", _keyboard_route),
    (frozenset({TTY_DRIVERS}), "recovery.tty_drivers", _tty_route),
    (frozenset({FTRACE_MOD_MAPS}), "recovery.ftrace_mod_maps", _ftrace_mod_maps_route),
    (frozenset(FTRACE_PAIR), "recovery.ftrace_ops", _ftrace_route),
    (SCHED_CLASS_SYMBOLS, "recovery.sched_classes", _sched_route),
)


@dataclass(frozen=True)
class StaticObjectOutcome:
    """R242's answer: runtime VAs, refusals, and the route behind each VA."""

    found: dict[str, int]
    refusals: dict[str, str]
    routes: dict[str, str]


def resolve_static_objects(
    inputs: _StaticObjectInputs, wanted: Collection[str],
) -> StaticObjectOutcome:
    """Run every route with a *wanted* name; keep *wanted* names only (gap-only)."""
    found: dict[str, int] = {}
    refusals: dict[str, str] = {}
    routes: dict[str, str] = {}
    for names, label, route in _STATIC_OBJECT_ROUTES:
        if not names & set(wanted):
            continue
        hits, misses = route(inputs)
        found.update({n: va for n, va in hits.items() if n in wanted})
        refusals.update({n: why for n, why in misses.items() if n in wanted})
        routes.update({n: label for n in hits if n in wanted})
    return StaticObjectOutcome(found, refusals, routes)


def _record_static_routes(
    routes: Mapping[str, Mapping[str, Any] | str], metadata_sink: dict[str, Any] | None,
) -> None:
    """Merge *routes* into `STATIC_OBJECT_PROVENANCE_KEY`; nothing when empty."""
    if not routes or metadata_sink is None:
        return
    record = metadata_sink.setdefault(STATIC_OBJECT_PROVENANCE_KEY, {})
    record.update({name: route if isinstance(route, str) else dict(route)
                   for name, route in routes.items()})


def _recover_static_objects_step(
    inputs: _StaticObjectInputs,
    out: _Publication,
    *,
    present: Collection[str] | None,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Publish the static objects the table lacks; nothing at all when it lacks none."""
    wanted = static_objects_missing(inputs.btf_table, present)
    if not wanted:
        return
    outcome = resolve_static_objects(inputs, wanted)
    out.adopt(outcome.found, outcome.refusals)
    _record_static_routes(outcome.routes, metadata_sink)


def _loaded_module_regions(
    head: int | None, btf_table: BTFTypeTable, reader: _VaReader,
) -> tuple[ModuleRegion, ...] | None:
    """The modules on the ring at runtime *head*, or None when it cannot be walked."""
    if head is None:
        return None
    regions = read_loaded_modules(
        head, btf_table=btf_table, read_ptr_at_va=reader.ptr,
        read_bytes_at_va=reader.raw, read_u32_at_va=reader.u32,
    )
    if isinstance(regions, str):
        logger.debug("mod_tree: no module seeds: %s", regions)
        return None
    return regions


def _modules_head_va(
    recovered: int | str, symbols: Mapping[str, int] | None, reshift: Callable[[int], int],
) -> int | None:
    """``modules``' runtime VA: the synthesis's own answer, else the table's."""
    if isinstance(recovered, int):
        return recovered
    listed = None if symbols is None else symbols.get("modules")
    return None if listed is None else reshift(listed)


def published_module_window(vmcoreinfo: VMCoreinfoFacts | None) -> tuple[int, int] | None:
    """``[MODULES_VADDR, VMALLOC_END)`` as vmcoreinfo states it, inclusive, or None."""
    if vmcoreinfo is None:
        return None
    modules, vmalloc = vmcoreinfo.modules_range, vmcoreinfo.vmalloc_range
    if modules is None or vmalloc is None:
        return None
    return (modules[0], vmalloc[1] - 1)


def _recover_mod_tree_step(
    inputs: _StaticObjectInputs,
    modules: Sequence[ModuleRegion] | None,
    module_range: tuple[int, int] | None,
    out: _Publication,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Publish `mod_tree` by its code and latch-tree routes, or file the refusal."""
    runtime_va, reason = recover_mod_tree(
        btf_table=inputs.btf_table, reads=inputs.reader, bodies=inputs.bodies,
        modules=modules, data_window=inputs.data_window, module_range=module_range,
    )
    out.one(MOD_TREE, runtime_va, reason)
    if runtime_va is not None:
        _record_static_routes({MOD_TREE: "recovery.mod_tree"}, metadata_sink)


@dataclass(frozen=True)
class _TableEndInputs:
    """What the sys_call_table-end step reads besides the static-object inputs."""

    name_free: NameFreeInputs
    text_extent: Callable[[], TextExtent | None]
    frame: _KaslrFrame


def _symbol_text_extent(
    symbols: Mapping[str, int], reshift: Callable[[int], int],
) -> TextExtent | None:
    """``[_stext, _etext)`` in the runtime frame when the table bounds text."""
    start = symbols.get("_stext") or symbols.get("_text")
    end = symbols.get("_etext")
    if start is None or end is None or start >= end:
        return None
    return TextExtent(reshift(start), reshift(end), provenance="symbol table")


def _end_is_marked(
    table: int, entries: int, word: int, emitted: Collection[int],
) -> bool:
    """Whether a link-frame symbol already lies in ``(table, table + (NR + pad) * word)``.

    The window is the one `recover_sys_call_table_end` itself would search:
    `_next_object` inspects the `MAX_PADDING_WORDS` words *starting* at the
    table's end, ``[end, end + pad * word)``, so a symbol counts as marking the
    end only when it lies strictly below ``end + pad * word``. The bound used
    to be inclusive, which let a symbol on the first word *past* that window
    stand in for the end: on ubuntu2204 6.5 ``vvar_mapping`` sits exactly at
    slot NR + 4, and the step stood down although the next object it would
    have found -- the withheld ``vdso_mapping`` -- was unnamed.
    """
    return any(map(_marks_table_end(table, entries, word), emitted))


def _marks_table_end(table: int, entries: int, word: int) -> Callable[[int], bool]:
    """The `_end_is_marked` window as a predicate over link-frame VAs."""
    limit = table + (entries + MAX_PADDING_WORDS) * word
    return lambda va: table < va < limit


def _end_marker(
    table: int, entries: int, word: int, emitted: Mapping[str, int],
    overrides: Mapping[str, int] | None = None,
) -> str | None:
    """The name of the lowest symbol `_end_is_marked` accepts in *emitted*, or None.

    *overrides* layers over *emitted* without a merged copy: a name in both
    is judged at its *overrides* address, as ``{**emitted, **overrides}`` would.
    """
    inside = _marks_table_end(table, entries, word)
    items = _layered_items(emitted, overrides or {})
    marks = sorted((va, name) for name, va in items if inside(va))
    return marks[0][1] if marks else None


def _layered_items(
    base: Mapping[str, int], overrides: Mapping[str, int],
) -> Iterator[tuple[str, int]]:
    """The items of ``{**base, **overrides}`` (overrides first), without building that dict."""
    yield from overrides.items()
    yield from ((name, va) for name, va in base.items() if name not in overrides)


def _layered_get(
    name: str, base: Mapping[str, int], overrides: Mapping[str, int],
) -> int | None:
    """``{**base, **overrides}.get(name)``, without building that dict."""
    return overrides[name] if name in overrides else base.get(name)


#: The never-assigned rows that bound a synthesized ``sys_call_table``'s length.
_SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS = tuple(
    r for r in NEVER_ASSIGNED_SIGNATURES if r.symbol == "sys_call_table"
)


def _recover_sys_call_table_end_step(
    inputs: _StaticObjectInputs,
    table_end: _TableEndInputs,
    symbols: Mapping[str, int] | None,
    synthesized: dict[str, int],
    metadata_sink: dict[str, Any] | None,
    reporter: _RefusalReporter | None = None,
) -> None:
    """End a *synthesized* sys_call_table whose end no symbol marks (gap-only).

    Runs only when the table came from this synthesis, not the symbol table: a
    kallsyms-named table is a complete dump's, and its ISF must not change.
    Once it runs, a ``vdso_mapping`` it does not name is refused through
    *reporter* (`_refuse_vdso_mapping`); the emitted symbols are unaffected.
    """
    table_link = synthesized.get("sys_call_table")
    if symbols is None or "sys_call_table" in symbols or table_link is None:
        return
    table_va = table_end.frame.reshift(table_link)
    entries = _measured_table_entries(table_end, symbols, table_va)
    arch = inputs.reader.arch
    word = arch.pointer_size
    marker = None if entries is None else _end_marker(
        table_link, entries, word, symbols, synthesized)
    if marker is not None:
        _refuse_vdso_mapping(reporter, symbols, synthesized,
                             VDSO_MAPPING_END_MARKED_REFUSAL.format(marker=marker))
        return
    end, reason = recover_sys_call_table_end(
        table_va=table_va, nr_content=entries, bodies=inputs.bodies,
        reads=inputs.reader, btf_table=inputs.btf_table, word_bytes=word,
        nr_bound_functions=arch.syscall_bound_functions,
    )
    _publish_table_end(end, reason, entries, table_end.frame, synthesized, metadata_sink)
    _refuse_vdso_mapping(reporter, symbols, synthesized,
                         reason or VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL)


def _measured_table_entries(
    table_end: _TableEndInputs, symbols: Mapping[str, int], table_va: int,
) -> int | None:
    """The synthesized sys_call_table's entry count, measured over the text extent."""
    extent = _symbol_text_extent(symbols, table_end.frame.reshift) or table_end.text_extent()
    return None if extent is None else measure_table_length(
        table_va, _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS, extent, table_end.name_free)


def _refuse_vdso_mapping(
    reporter: _RefusalReporter | None,
    symbols: Mapping[str, int],
    synthesized: Mapping[str, int],
    refusal: str,
) -> None:
    """File why the sys_call_table-end step left ``vdso_mapping`` unnamed.

    `vdso_mapping` is produced only by that step and sought by no tier
    (`STATIC_OBJECT_TIER_SYMBOLS`), so without this its absence went
    unexplained: the step's reason reached `STATIC_OBJECT_PROVENANCE_KEY`
    under the marker's name only. Nothing is filed when either table holds
    the name, so an emitted symbol is never contradicted.
    """
    if reporter is None or VDSO_MAPPING in symbols or VDSO_MAPPING in synthesized:
        return
    reporter.refuse(VDSO_MAPPING, refusal)


def _publish_table_end(
    end: tuple[str, int] | None,
    reason: str,
    entries: int | None,
    frame: _KaslrFrame,
    synthesized: dict[str, int],
    metadata_sink: dict[str, Any] | None,
) -> None:
    """De-shift and record the end symbol; a refusal is logged and recorded, never filed."""
    if end is None:
        logger.info("%s", reason)
        _record_static_routes({PAKUNODA_SYS_CALL_TABLE_END: {"refused": reason}}, metadata_sink)
        return
    name, runtime_va = end
    synthesized[name] = frame.deshift(runtime_va)
    route: dict[str, Any] = {"route": "recovery.sys_call_table_end", "entries": entries}
    if name == PAKUNODA_SYS_CALL_TABLE_END:
        route["note"] = SYS_CALL_TABLE_END_MARKER_NOTE
    _record_static_routes({name: route}, metadata_sink)


@dataclass(frozen=True)
class StaticObjectRecovery:
    """The post-merge tier's answer: de-shifted symbols, refusals and routes."""

    symbols: dict[str, int]
    refusals: dict[str, str]
    routes: dict[str, str]


def recover_static_objects(
    context: PostMergeContext,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    *,
    wanted: Collection[str],
) -> StaticObjectRecovery:
    """The static-object routes outside the synthesis, for an already-merged table.

    Reads through the run's shared *context* (`post_merge_context`) and decides
    exactly as the synthesis step does (`resolve_static_objects`). The caller
    gates on `static_objects_missing`.
    """
    arch, translator = context.reader.arch, context.translator
    inputs = _StaticObjectInputs(
        btf_table, context.reader, context.bodies, context.is_text,
        _data_window(symbols, arch, context.frame.shift, translator.translate,
                     context.init_task_va),
        context.init_task_va,
    )
    outcome = resolve_static_objects(inputs, wanted)
    return StaticObjectRecovery(
        arch.deshift_symbols(outcome.found, context.frame.shift), outcome.refusals,
        outcome.routes,
    )


class _TextSymbolStarts:
    """Runtime VAs of the table's text symbols, as a membership test.

    Asked of at most a few dozen callbacks, so a query is de-shifted into the
    table's own frame rather than the whole table re-shifted into the runtime
    one; the link-frame value set is built on first use.
    """

    def __init__(
        self, symbols: Mapping[str, int], deshift: Callable[[int], int],
        is_text: Callable[[int], bool],
    ) -> None:
        self._symbols = symbols
        self._deshift = deshift
        self._is_text = is_text
        self._links: frozenset[int] | None = None

    def __contains__(self, va: object) -> bool:
        if not isinstance(va, int) or not self._is_text(va):
            return False
        if self._links is None:
            self._links = frozenset(self._symbols.values())
        return self._deshift(va) in self._links


#: tunable -- kernel-text symbols outside the ``__ksymtab`` exports that prove
#: a complete text-symbol tier (kallsyms, a System.map, a donor) filled the
#: table. Any such tier names tens of thousands of static functions (28,531
#: symbols on the 2.6.26 i386 floor, most of them text); a ``CONFIG_KALLSYMS=n``
#: table holds only the exports plus the handful of bounds the name-free tiers
#: place (``_text``, ``_stext``, ``_etext``). 256 sits far from both.
_TEXT_TIER_MIN_UNEXPORTED = 256


def _text_symbol_starts(
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
    is_text: Callable[[int], bool],
    ksymtab_values: Collection[int] | None,
) -> _TextSymbolStarts | None:
    """The symbol-start test for /proc/net callbacks, or None when the table cannot answer it.

    The test asks "is this callback the start of a named text symbol", which
    only a table naming *every* text symbol can answer. Under
    ``CONFIG_KALLSYMS=n`` the table is not None -- the ``__ksymtab`` carve
    supplies the exported functions -- but every static callback
    (``tcp4_seq_show``, ``unix_seq_start``) is absent from it, so the test
    refused all nine correct ``*_seq_ops`` by construction. The condition is
    the text-symbol provenance, read off the data: a ``__ksymtab`` carve ran
    (*ksymtab_values* not None) and fewer than `_TEXT_TIER_MIN_UNEXPORTED`
    kernel-text values in the table are not among its exports, so no complete
    text tier ran. Then None, which leaves in-image, non-NULL and
    in-kernel-text, exactly what the /proc/modules check
    (`seq_operations_refusal`) does without a table. With a text tier the test
    is kept, so a kallsyms, KALLSYMS_ALL=n or System.map run is unchanged.
    Without a carve (*ksymtab_values* None, as on the post-merge tier) the
    provenance is unknown and the test is kept, as before. The same object
    gates module-resident handlers that land in vmlinux
    (`ProcNetInputs.text_symbol_starts`), for the same reason.
    """
    if symbols is None:
        return None
    if ksymtab_values is not None and not _names_text_tier(
        symbols, frame, is_text, ksymtab_values,
    ):
        logger.debug("/proc/net: the table names no text tier beyond the exports; "
                     "no symbol-start test")
        return None
    return _TextSymbolStarts(symbols, frame.deshift, is_text)


def _names_text_tier(
    symbols: Mapping[str, int],
    frame: _KaslrFrame,
    is_text: Callable[[int], bool],
    ksymtab_values: Collection[int],
) -> bool:
    """Whether *symbols* holds `_TEXT_TIER_MIN_UNEXPORTED` text values beyond the exports."""
    exports = frozenset(ksymtab_values)
    unexplained = (
        va for va in map(frame.reshift, symbols.values())
        if va not in exports and is_text(va)
    )
    return _has_at_least(unexplained, _TEXT_TIER_MIN_UNEXPORTED)


def _has_at_least(items: Iterable[object], count: int) -> bool:
    """Whether *items* yields at least *count* (>= 1) elements, consuming no more."""
    missing = object()
    return next(islice(items, count - 1, None), missing) is not missing


def _kernel_text_predicate(
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    in_image: Callable[[int], bool],
    arch: ArchDefinition,
) -> Callable[[int], bool]:
    """``[_stext, _etext)`` when the table bounds it, else the arch text window."""
    start = None if symbols is None else symbols.get("_stext") or symbols.get("_text")
    end = None if symbols is None else symbols.get("_etext")
    if start is not None and end is not None and start < end:
        low, high = reshift(start), reshift(end)
        return lambda va: low <= va < high
    text_low, text_high = arch.kernel_text_vaddr_range
    return lambda va: in_image(va) and text_low <= va <= text_high


def _proc_net_inputs(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
    read_function: _KernelFunctions | None,
    ksymtab_values: Collection[int] | None = None,
) -> ProcNetInputs:
    """Bind one reader, the text window and the table's names for the /proc/net route.

    *ksymtab_values* (runtime frame) are the carved ``__ksymtab``'s exports;
    they decide whether the table's text names may serve as a symbol-start
    test at all (`_text_symbol_starts`).
    """
    is_text = _kernel_text_predicate(symbols, frame.reshift, in_image, reader.arch)
    starts = _text_symbol_starts(symbols, frame, is_text, ksymtab_values)
    return ProcNetInputs(
        btf_table=btf_table, arch=reader.arch,
        reads=reader,
        in_image=in_image, is_kernel_text=is_text, text_symbol_starts=starts,
        vmlinux_names=frozenset() if symbols is None else symbols.keys(),
        read_function=read_function,
    )


@dataclass(frozen=True)
class ProcNetAnchors:
    """Link-frame addresses the post-merge /proc/net tier starts from."""

    init_net: int
    modules: int | None = None
    swapper_pg_dir: int | None = None


@dataclass(frozen=True)
class ProcNetRecovery:
    """The tier's answer: de-shifted symbols, refusals and capture-specific provenance."""

    symbols: dict[str, int]
    refusals: dict[str, str]
    capture_specific: Mapping[str, Mapping[str, str]]


@dataclass(frozen=True)
class TranslationFacts:
    """What the dump's translation is keyed on, as the pipeline already knows it."""

    vmcoreinfo: VMCoreinfoFacts | None = None
    inferred_va_bits: int | None = None
    kernel_version: str | None = None


def recover_proc_net_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    anchors: ProcNetAnchors,
    *,
    wanted: Collection[str],
    facts: TranslationFacts | None = None,
) -> ProcNetRecovery:
    """The /proc/net route outside the synthesis, for a table that is already merged.

    Translates exactly as `synthesize_data_symbols` does (`_dump_translator`
    plus a page-table walker verified against *init_task*, anchored at
    ``swapper_pg_dir``) and publishes only `*_seq_ops` in *wanted* and the
    module-resident objects in *wanted* -- never an afinfo, which no >= 4.18
    kernel's Volatility reads.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, anchors.swapper_pg_dir)
    inputs = _proc_net_inputs(btf_table, reader, translator.in_image_window, symbols,
                              frame, _function_reader(symbols, frame.reshift, reader))
    modules_head = (PROC_NET_NO_MODULES_REFUSAL if anchors.modules is None
                    else frame.reshift(anchors.modules))
    outcome = resolve_proc_net(frame.reshift(anchors.init_net), inputs, wanted=wanted,
                               modules_head=modules_head)
    found = {**outcome.seq_ops[0], **outcome.module.publish}
    return ProcNetRecovery(
        symbols=arch.deshift_symbols(found, kaslr_shift),
        refusals={**outcome.seq_ops[1], **outcome.module.refused},
        capture_specific=outcome.module.provenance,
    )


@dataclass(frozen=True)
class TimekeepingRecovery:
    """The timekeeping tier's answer: de-shifted symbols and refusals."""

    symbols: dict[str, int]
    refusals: dict[str, str]


def recover_timekeeping_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    *,
    swapper_pg_dir: int | None = None,
    facts: TranslationFacts | None = None,
) -> TimekeepingRecovery:
    """The timekeeper recovery outside the synthesis, for an already-merged table.

    Translates as `recover_proc_net_symbols` does and decides exactly as the
    synthesis step does (`_resolve_timekeeping`). The caller gates on
    `timekeeping_group_missing`; *swapper_pg_dir* (link frame) anchors the
    walker that reaches a module-resident clocksource.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, swapper_pg_dir)
    window = _data_window(symbols, arch, kaslr_shift, translator.translate,
                          init_task.phys + init_task.va_to_pa_delta)
    memory = _TimekeepingReads(reader, _executable_predicate(translator), window)
    found, refusals = _resolve_timekeeping(
        btf_table, memory, _function_reader(symbols, frame.reshift, reader))
    return TimekeepingRecovery(arch.deshift_symbols(found, kaslr_shift), refusals)


def text_bound_gap(symbols: Collection[str], bound: str) -> bool:
    """Whether the table lacks the text *bound* while naming the `_stext` it is sought from.

    *bound* is `_text` or `_etext`, Volatility's lower and upper kernel-text
    bounds. ``CONFIG_KALLSYMS_ALL=n`` keeps only symbols inside
    ``[_stext, _etext]``, so `_text` is dropped while `_stext` survives, and
    ``CONFIG_KALLSYMS=n`` leaves no `_etext` in any table. A kallsyms-complete
    table answers False, which is what keeps `recover_text_symbol` and
    `recover_etext_symbol` gap-only.
    """
    return bound not in symbols and "_stext" in symbols


def recover_text_symbol(
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    read_va: Callable[[int, int], bytes | None],
) -> int | None:
    """The de-shifted `_text` that `ArchDefinition.text_from_stext` implies, or None.

    *symbols* is the merged, de-shifted table and *read_va* reads runtime VAs
    (``(va, n)`` bytes or None). `_stext` and, when present, `_end` are
    reshifted before the hook sees them and its answer is de-shifted back, so
    the hook works in one frame -- the runtime one its reads live in. None
    when there is no gap to fill or the architecture declines.
    """
    if not text_bound_gap(symbols, "_text"):
        return None
    frame = _KaslrFrame(arch, kaslr_shift)
    end = symbols.get("_end")
    runtime = arch.text_from_stext(
        frame.reshift(symbols["_stext"]), read_va=read_va,
        end=None if end is None else frame.reshift(end),
    )
    return None if runtime is None else frame.deshift(runtime)


#: Recorded when the merged table names no function to read bodies through.
ETEXT_NO_READER_WARNING = "'_etext' was not recovered: no function reader could be built."


def recover_etext_symbol(
    context: PostMergeContext, symbols: Mapping[str, int],
) -> tuple[int | None, str]:
    """The de-shifted `_etext` that `recovery.etext.recover_etext` reads, or None and why.

    Reads through the run's shared *context*. The page-table text extent,
    measured from the reshifted `_stext` through the verified walker, is the
    hint that tells `_etext` from the init-text bounds. The caller gates on
    `text_bound_gap`.
    """
    if context.bodies is None:
        return None, ETEXT_NO_READER_WARNING
    frame, arch = context.frame, context.reader.arch
    stext = frame.reshift(symbols["_stext"])
    runtime, reason = recover_etext(
        bodies=context.bodies, stext=stext, word_bytes=arch.pointer_size,
        text_end_hint=_page_table_text_end(context.translator.walker, stext, arch),
    )
    return (None if runtime is None else frame.deshift(runtime)), reason


def _page_table_text_end(
    walker: PageTableWalker | None, stext: int, arch: ArchDefinition,
) -> int | None:
    """The end of the page-table text extent from runtime *stext*, or None."""
    if walker is None:
        return None
    extent = _logged_text_extent(*kernel_text_extent(walker, stext, arch))
    return None if extent is None else extent.end


@dataclass(frozen=True)
class PostMergeContext:
    """One post-merge translation and its readers, shared by the tiers after the merge.

    Built once per run (`post_merge_context`) for the static-object, `_text`
    and `_etext` tiers: the same anchor, walker root and facts would build the
    same translator, reader, text predicate and swept bodies three times. Its
    page memo and body caches then live for the run; the dump does not change
    under them, so every read answers as a freshly built reader would. The
    swept bodies' function reader reads the live table, which the tiers only
    gap-fill, never overwrite.
    """

    frame: _KaslrFrame
    translator: VirtualTranslator
    reader: _VaReader
    init_task_va: int
    is_text: Callable[[int], bool]
    bodies: SweptBodies | None


def post_merge_context(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    symbols: Mapping[str, int],
    *,
    swapper_pg_dir: int | None = None,
    facts: TranslationFacts | None = None,
) -> PostMergeContext:
    """The `PostMergeContext` for the merged, link-frame *symbols*.

    Translated as `recover_timekeeping_symbols` does; *swapper_pg_dir* (link
    frame) anchors the walker.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, swapper_pg_dir)
    is_text = _kernel_text_predicate(symbols, frame.reshift, translator.in_image_window, arch)
    bodies = _swept_bodies(_function_reader(symbols, frame.reshift, reader), symbols,
                           frame.reshift, is_text, arch)
    return PostMergeContext(frame, translator, reader,
                            init_task.phys + init_task.va_to_pa_delta, is_text, bodies)


def _post_merge_reader(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    facts: TranslationFacts | None,
    swapper_pg_dir: int | None,
) -> tuple[_KaslrFrame, VirtualTranslator, _VaReader]:
    """The frame, walking translator and page-memoised reader a post-merge tier uses.

    Built as the synthesis builds its own: `_walking_translator` anchored at
    the link-frame *swapper_pg_dir*, and a reader whose `_PageMemo` lives as
    long as this one tier -- every regime that translator answers maps whole
    pages, so the memo returns the bytes an unmemoised read would.
    """
    frame = _KaslrFrame(arch, kaslr_shift)
    translator = _walking_translator(dump, arch, init_task, facts or TranslationFacts(),
                                     swapper_pg_dir, frame.reshift, kaslr_shift=kaslr_shift)
    reader = _VaReader(dump, arch, translator.translate, _no_phys_pointer,
                       page_memo=_PageMemo(arch.page_size))
    return frame, translator, reader


def _walking_translator(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    facts: TranslationFacts,
    swapper_pg_dir: int | None,
    reshift: Callable[[int], int],
    *,
    kaslr_shift: int | None = None,
) -> VirtualTranslator:
    """`_dump_translator` with the verified walker attached when one can be built.

    *swapper_pg_dir* is the link-frame page-table root the walker is anchored
    at, or None to try without one. *kaslr_shift* is the slide *reshift*
    applies, handed to the translator for its runtime image window.
    """
    release = _settled_release(facts.kernel_version, facts.vmcoreinfo)
    translator = _dump_translator(dump, arch, init_task.va_to_pa_delta,
                                  vmcoreinfo=facts.vmcoreinfo,
                                  inferred_va_bits=facts.inferred_va_bits, release=release,
                                  kaslr_shift=kaslr_shift)
    pgd = None if swapper_pg_dir is None else reshift(swapper_pg_dir)
    return _attach_verified_walker(dump, translator, init_task, pgd, arch,
                                   vmcoreinfo=facts.vmcoreinfo)


def _settled_release(kernel_version: str | None, vmcoreinfo: VMCoreinfoFacts | None) -> str | None:
    """The release the translation is keyed on: the explicit one, else the note's.

    An empty ``osrelease`` is no release at all -- "" would key the generation
    table on a string that matches no version.
    """
    if kernel_version is None and vmcoreinfo is not None:
        return vmcoreinfo.osrelease or None
    return kernel_version


def _attach_verified_walker(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    swapper_pgd_va: int | None,
    arch: ArchDefinition,
    *,
    vmcoreinfo: VMCoreinfoFacts | None,
    fallback_anchors: Sequence[tuple[str, int]] = (),
) -> VirtualTranslator:
    """*translator* with `_build_verified_walker`'s walker attached, or unchanged.

    The one sequence `synthesize_data_symbols` and `_walking_translator` share;
    the walker, when there is one, is ``translator.walker`` afterwards. With a
    walker, the image end is measured from `init_task`'s runtime VA too (R245),
    so a vmalloc address above `_end` but inside the image window's reach is
    walked first rather than handed the image delta.
    """
    walker = _build_verified_walker(
        dump, translator, init_task, swapper_pgd_va, arch,
        page_size=None if vmcoreinfo is None else vmcoreinfo.page_size,
        fallback_anchors=fallback_anchors,
    )
    if walker is None:
        return translator
    walking = _with_measured_walker(translator, walker, init_task)
    if walking.image_end is not None:
        logger.debug("kernel image end measured at %#x (runtime)", walking.image_end)
    return walking


def _with_measured_walker(
    translator: VirtualTranslator, walker: PageTableWalker, init_task: InitTaskResult,
) -> VirtualTranslator:
    """*translator* walking with *walker*, its image end measured from `init_task` (R245)."""
    return translator.with_walker(walker).with_measured_image_end(
        init_task.phys + init_task.va_to_pa_delta,
    )


def _recover_log_buf_step(
    read_function: _KernelFunctions | None,
    reader: _VaReader,
    out: _Publication,
) -> None:
    """Decode the printk getters, or refuse both names for want of a table."""
    if read_function is None:
        out.adopt({}, {name: f"'{name}' {LOG_BUF_NO_SYMBOLS_WARNING}"
                       for name in ("log_buf", "log_buf_len")})
        return
    arch = reader.arch
    out.adopt(*recover_log_buf(
        read_function=read_function, decode=read_function.decode,
        read_ptr_at_va=reader.ptr, read_u32_at_va=reader.u32,
        is_kernel_va=arch.is_kernel_va, pointer_size=arch.pointer_size,
    ))


def _recover_sysctl_root_step(
    btf_table: BTFTypeTable,
    window: tuple[int, int] | None,
    reader: _VaReader,
    out: _Publication,
) -> None:
    """Scan the data window for the self-pointing `ctl_table_root`."""
    name = "sysctl_table_root"
    if window is None:
        out.one(name, None, f"'{name}' was not recovered: {DATA_WINDOW_UNAVAILABLE_WARNING}")
        return
    arch = reader.arch
    out.one(name, *recover_sysctl_table_root(
        btf_table=btf_table, window=window, read_window_bytes=reader.raw,
        is_kernel_va=arch.is_kernel_va, pointer_size=arch.pointer_size,
        byte_order=arch.endianness.value,
    ))


def _recover_mount_hash_step(
    btf_table: BTFTypeTable,
    window: tuple[int, int] | None,
    reader: _VaReader,
    read_function: _KernelFunctions | None,
    is_table_pointer: Callable[[int], bool],
    out: _Publication,
    membership: MembershipInputs | None = None,
) -> None:
    """Xref and/or cluster-scan the mount hash variables; publish the two tables."""
    arch = reader.arch
    found, notes = recover_mount_hashtables(
        btf_table=btf_table, read_function=read_function,
        decode=None if read_function is None else read_function.decode,
        read_ptr_at_va=reader.ptr, read_u32_at_va=reader.u32,
        is_table_pointer=is_table_pointer, scan_window=window,
        read_window_bytes=reader.raw, pointer_size=arch.pointer_size,
        byte_order=arch.endianness.value, membership=membership,
        sweep=arch.sweep_data_references,
    )
    logger.debug("mount hash recovery: found %s, notes %s",
                 {k: hex(v) for k, v in found.items()}, notes)
    published = {n: va for n, va in found.items() if n in _MOUNT_HASH_PUBLISHED}
    out.adopt(published, {
        name: _mount_hash_refusal(name, notes, window)
        for name in sorted(_MOUNT_HASH_PUBLISHED - published.keys())
    })


def _mount_membership_for(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    text_extent: Callable[[], TextExtent | None],
    synthesized: Mapping[str, int],
    reshift: Callable[[int], int],
    *,
    nsproxy: int | None,
    page_size: int | None,
) -> MembershipInputs:
    """`_mount_membership_inputs` fed from what the synthesis has published so far.

    The membership witness enumerates mounts from the `super_blocks` ring
    published just before it (back in the runtime frame), else from
    init_task.nsproxy; both are only walked once its gate lets it run.
    """
    super_blocks_link = synthesized.get("super_blocks")
    return _mount_membership_inputs(
        btf_table, reader, text_extent,
        super_blocks_head=None if super_blocks_link is None else reshift(super_blocks_link),
        nsproxy=nsproxy,
        page_size=page_size,
    )


def _mount_membership_inputs(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    text_extent: Callable[[], TextExtent | None],
    *,
    super_blocks_head: int | None,
    nsproxy: int | None,
    page_size: int | None = None,
) -> MembershipInputs:
    """The membership witness's lazy inputs: the mount walk and the past-text window.

    Runtime frame throughout. Nothing is read until `recover_mount_hashtables`
    gates the witness in, so a table that names ``__lookup_mnt`` measures no
    text extent and walks no mount on its account. *page_size* is the
    VMCOREINFO ``PAGESIZE`` when the note carried one (as `_build_verified_walker`
    takes it), else the architecture's default.
    """

    def text_window() -> tuple[int, int] | None:
        extent = text_extent()
        return None if extent is None else window_after_text(
            extent, TABLE_SEARCH_SPAN, reader.translate)

    return MembershipInputs(
        hashed_nodes=lambda: mount_hash_nodes(
            btf_table, reader.ptr, super_blocks_head=super_blocks_head, nsproxy=nsproxy),
        text_window=text_window,
        mask_pointer=reader.arch.mask_pointer,
        page_size=reader.arch.page_size if page_size is None else page_size,
    )


def _mount_hash_refusal(
    name: str, notes: Mapping[str, str], window: tuple[int, int] | None,
) -> str:
    """One refusal sentence from the xref note, the scan's report, or its absence."""
    scan = (f"scan: {notes[SCAN_NOTE]}" if SCAN_NOTE in notes
            else f"scan: {DATA_WINDOW_UNAVAILABLE_WARNING}" if window is None
            else "scan: no report")
    return f"'{name}' was not recovered: {notes.get(name, 'no xref note')}; {scan}"


def _recover_modules(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    walking_translator: VirtualTranslator,
    *,
    mod_list_off: int,
    mod_name_off: int,
    va_pa_delta: int,
    data_window: tuple[int, int] | None = None,
    read_function: _KernelFunctions | None = None,
    list_prev_off: int | None = None,
    extra_bodies: _ExtraModulesBodies | None = None,
    mod_state_off: int | None = None,
    in_image: Callable[[int], bool] | None = None,
) -> tuple[int | None, str]:
    """Return the ``modules`` sentinel VA, or None and the reason it was refused.

    Two routes, reconciled. The scan reads ±4 MiB around init_task plus
    *data_window* (runtime VAs, end exclusive). With *read_function* the code
    that takes ``&modules`` nominates too (`recover_modules_by_xref`), which is
    the only route that can prove an *empty* list -- no modules loaded, so
    ``next == prev == self`` -- and the two must agree when both answer.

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

    The scan's own refusal outranks that pair. A scan that proved two rings did
    not fail for want of reach or for want of a provable candidate, so naming
    either of those causes would misreport what the dump actually showed.

    An ambiguous scan is not the end of it when the code xref can be asked.
    The xref is independent evidence, so when its one confirmed head is one
    of the scan's rival heads, that head is published
    (`_settle_ambiguous_modules_scan`). A head outside the rival set -- an
    empty list the scan skips, or a ring the scan never reached -- is not
    adopted: before this the ambiguity refused unconditionally, and no route
    published past it, so the refusal stands, now carrying the xref's note.
    """
    # Collects the scan's own reason for returning None, so an ambiguous result
    # can name itself instead of being folded into the two generic causes below.
    scan_causes: list[str] = []
    scan_heads: list[int] = []
    # One page memo for both probes: the xref's ring walks revisit the pages
    # the scan's already translated.
    memo_translate = _page_memo_translator(walking_translator.translate, arch.page_size)
    # Image residency rejects a ring member; the caller may pass a stricter test
    # (`VirtualTranslator.in_image_by_walk`) than the window alone.
    resident = in_image if in_image is not None else walking_translator.in_image_window
    modules_va = _scan_for_modules_list(
        dump, arch, init_task.phys,
        mod_list_off, mod_name_off,
        va_to_phys=memo_translate,
        va_pa_delta=va_pa_delta,
        in_image=resident,
        refusal_sink=scan_causes,
        extra_ranges=_image_phys_ranges(data_window, va_pa_delta),
        list_prev_off=list_prev_off,
        has_regime=lambda va: walking_translator.regime(va) is not None,
        validated_sink=scan_heads,
        mod_state_off=mod_state_off,
    )
    refusal = scan_causes[0] if scan_causes else _modules_scan_refusal(walking_translator)
    if read_function is None:
        return modules_va, refusal
    probe = _ModuleRingProbe(
        dump, arch, memo_translate, mod_list_off=mod_list_off,
        mod_name_off=mod_name_off, in_image=resident,
        prev_off=_list_prev_off(arch, list_prev_off), state_off=mod_state_off,
    )
    xref_va, xref_note = _modules_by_xref(
        probe, read_function, scan_heads=frozenset(scan_heads), extra_bodies=extra_bodies,
    )
    if scan_causes:
        return _settle_ambiguous_modules_scan(scan_heads, xref_va, refusal, xref_note)
    return _reconcile_modules_routes(modules_va, xref_va, refusal, xref_note)


def _modules_scan_refusal(walking_translator: VirtualTranslator) -> str:
    """Why a scan that validated nothing found nothing: no reach, or no proof."""
    # Asked of the translator rather than tracked beside it: hoisting the walker
    # to the caller gave `_recover_modules` two ways to answer "was a walk
    # available", and the refusal text turns on exactly that fact.
    if walking_translator.walker is None:
        return MODULES_UNREACHABLE_WARNING
    return MODULES_WITHHELD_WARNING


def _modules_by_xref(
    probe: _ModuleRingProbe, read_function: _KernelFunctions, *, scan_heads: frozenset[int],
    extra_bodies: _ExtraModulesBodies | None = None,
) -> tuple[int | None, str]:
    """`recover_modules_by_xref` judged by *probe*, reusing the scan's verdicts.

    *extra_bodies* are nominators reached by address; when they were sought
    and their chain fell short, its note is appended to a refusal.
    """
    def ring_accepts(head_va: int) -> bool:
        # The scan already walked and accepted every one of its own heads' rings.
        return head_va in scan_heads or probe.accepts_head(head_va)

    extras = extra_bodies or _ExtraModulesBodies()
    found, note = recover_modules_by_xref(
        read_function=read_function, decode=read_function.decode,
        checks=ModulesHeadChecks(
            read_ptr_at_va=probe.read_ptr_at_va, in_image=probe.in_image,
            ring_accepts=ring_accepts, pointer_size=probe.arch.pointer_size,
            prev_offset=probe.prev_off,
        ),
        extra_bodies=extras.bodies,
    )
    if found is None and extras.note:
        note = f"{note}; {extras.note}"
    return found, note


@dataclass(frozen=True)
class _ExtraModulesBodies:
    """Nominating bodies reached by address, and why the chain fell short (if it did)."""

    bodies: tuple[LabelledBody, ...] = ()
    note: str = ""


def _proc_modules_bodies(
    init_net: DerivationSource,
    btf_table: BTFTypeTable,
    reader: _VaReader,
    read_function: _KernelFunctions,
    in_image: Callable[[int], bool],
    kernel_text: Callable[[], Callable[[int], bool]],
    text_extent: Callable[[], TextExtent | None] = lambda: None,
) -> _ExtraModulesBodies:
    """The /proc/modules iterator bodies; called only past `_gated_extra_bodies`' gate.

    Only here, so a gated-out table builds neither, *kernel_text* yields the
    coarse text predicate, and a measured page-table *text_extent* narrows
    it: a ``modules_op`` callback must lie in the mapped text itself as well
    as in the architecture-wide fallback.
    """
    if init_net.va is None:
        return _ExtraModulesBodies(note=MODULES_PROC_CHAIN_NOTE.format(
            f"no init_net ({init_net.silence})"))
    reads = ProcModulesReads(
        ptr=reader.ptr, raw=reader.raw, in_image=in_image,
        is_kernel_text=_within_text_extent(text_extent(), kernel_text()),
        code_at=read_function.at,
        decode=read_function.decode,
    )
    bodies, why = recover_proc_modules_bodies(
        init_net.va, btf_table=btf_table, reads=reads, arg_registers=reader.arch.arg_registers,
    )
    return _chain_result("/proc/modules", MODULES_PROC_CHAIN_NOTE, bodies, why)


def _symbol_get_bodies(read_function: _KernelFunctions) -> _ExtraModulesBodies:
    """The ``__symbol_get``/``__symbol_put`` callee bodies; called only past the gate."""
    bodies, why = recover_symbol_get_bodies(
        read_function=read_function, read_at=read_function.at, decode=read_function.decode,
    )
    return _chain_result("__symbol_get", MODULES_SYMBOL_GET_CHAIN_NOTE, bodies, why)


def _chain_result(
    label: str, note_fmt: str, bodies: tuple[LabelledBody, ...], why: str,
) -> _ExtraModulesBodies:
    """*bodies*, with *why* (if any) formatted into *note_fmt*; logged under *label*."""
    logger.debug("modules: %s chain gave %d bodies (%s)", label, len(bodies), why or "ok")
    return _ExtraModulesBodies(bodies, note_fmt.format(why) if why else "")


def _gated_extra_bodies(
    read_function: _KernelFunctions | None,
    *chains: Callable[[_KernelFunctions], _ExtraModulesBodies],
) -> _ExtraModulesBodies:
    """Every chain's bodies merged, sought only when no named modules function reads.

    The gate keeps every table that names even one `MODULES_FUNCTIONS` entry
    (CONFIG_KALLSYMS_ALL=n, or a full table) on exactly its old evidence, and
    a gated-out table runs none of *chains*.
    """
    if read_function is None or not named_modules_functions_absent(read_function):
        return _ExtraModulesBodies()
    return _merged_extra_bodies(*(chain(read_function) for chain in chains))


def _merged_extra_bodies(*parts: _ExtraModulesBodies) -> _ExtraModulesBodies:
    """Every part's bodies in order, and their non-empty notes joined."""
    bodies = tuple(body for part in parts for body in part.bodies)
    return _ExtraModulesBodies(bodies, "; ".join(part.note for part in parts if part.note))


def _within_text_extent(
    extent: TextExtent | None, fallback: Callable[[int], bool],
) -> Callable[[int], bool]:
    """*fallback*, narrowed to ``[extent.start, extent.end)`` when *extent* was measured.

    Narrowed, never replaced: the measured extent can only remove VAs the
    fallback accepts, so a mis-measured extent cannot admit what the coarse
    window already refuses.
    """
    if extent is None:
        return fallback
    return lambda va: extent.start <= va < extent.end and fallback(va)


def _settle_ambiguous_modules_scan(
    scan_heads: Sequence[int], xref_va: int | None, ambiguity: str, xref_note: str,
) -> tuple[int | None, str]:
    """The xref's head when it is one of the scan's rivals, else the refusal.

    `recover_modules_by_xref` confirms at most one head, so membership is an
    intersection of exactly one. Anything else keeps the scan's ambiguity.
    """
    if xref_va is not None and xref_va in scan_heads:
        logger.info(
            "modules: the code xref confirms %#x, one of %d rival heads the "
            ".data scan validated", xref_va, len(scan_heads),
        )
        return xref_va, ""
    if xref_va is not None:
        xref_note = MODULES_XREF_OUTSIDE_RIVALS_NOTE.format(xref_va)
    return None, f"{ambiguity} Code xref: {xref_note}."


def _list_prev_off(arch: ArchDefinition, list_prev_off: int | None) -> int:
    """``offsetof(struct list_head, prev)``: the BTF figure, else one pointer in."""
    return arch.pointer_size if list_prev_off is None else list_prev_off


def _image_phys_ranges(
    window: tuple[int, int] | None, va_pa_delta: int,
) -> tuple[tuple[int, int], ...]:
    """*window* (kernel-image runtime VAs) as one physical range, or none."""
    if window is None:
        return ()
    return ((window[0] - va_pa_delta, window[1] - va_pa_delta),)


def _reconcile_modules_routes(
    scan_va: int | None, xref_va: int | None, scan_refusal: str, xref_note: str,
) -> tuple[int | None, str]:
    """One answer from the scan and the code xref: agreement, either alone, or refusal."""
    if scan_va is not None and xref_va is not None and scan_va != xref_va:
        return None, MODULES_ROUTES_DISAGREE_WARNING.format(scan_va, xref_va)
    found = scan_va if scan_va is not None else xref_va
    if found is not None:
        return found, ""
    return None, f"{scan_refusal} Code xref: {xref_note}."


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
    *fallback_anchors* in order -- vmcoreinfo's own `swapper_pg_dir`, and
    the `.data` scan's unconfirmed candidate, for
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
) -> NsproxyChain:
    """Follow init_task.nsproxy -> nsproxy.net_ns, keeping both addresses.

    Returns a :class:`NsproxyChain`: the intermediate ``nsproxy`` pointer, the
    ``init_net`` pointer it leads to, and a refusal for each that is empty
    exactly when that address was found. Naming which of the four steps failed
    is the point of both refusals.

    The intermediate used to be discarded. It is `init_nsproxy` -- a global
    Volatility types and dwarf2json emits -- and it is also the cheapest of the
    three derivations of `init_pid_ns`, so throwing it away cost two symbols
    for no saving at all: the read had already happened.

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
        missing = "BTF does not describe 'task_struct.nsproxy'"
        return NsproxyChain(None, missing, None, (
            "BTF does not describe 'task_struct.nsproxy', so the chain to "
            "init_net has no first step."
        ))
    nsproxy_va: int | None = _read_ptr(init_task_phys + nsproxy_off)
    if nsproxy_va is None:
        unread = f"the field at +{nsproxy_off} did not read as a kernel pointer"
        return NsproxyChain(None, unread, None, (
            f"init_task.nsproxy (at +{nsproxy_off}) did not read as a kernel "
            f"pointer, so init_net could not be reached."
        ))
    nsproxy_phys = _va_to_phys(nsproxy_va)
    if nsproxy_phys is None:
        return NsproxyChain(nsproxy_va, "", None, (
            f"init_task.nsproxy={nsproxy_va:#x} could not be translated to a "
            f"physical address; the nsproxy lives in a mapping regime this "
            f"dump does not let us follow."
        ))
    net_ns_off = _btf_member_offset(btf_table, "nsproxy", "net_ns")
    if net_ns_off is None:
        return NsproxyChain(nsproxy_va, "", None, (
            "BTF does not describe 'nsproxy.net_ns', so the second step of "
            "the chain to init_net cannot be taken."
        ))
    result: int | None = _read_ptr(nsproxy_phys + net_ns_off)
    if result is None:
        return NsproxyChain(nsproxy_va, "", None, (
            f"nsproxy.net_ns (at +{net_ns_off}) did not read as a kernel "
            f"pointer, so init_net could not be identified."
        ))
    return NsproxyChain(nsproxy_va, "", result, "")


# ------------------------------------------------------------------
# One-hop static globals, and the corroboration rule for the rest
# ------------------------------------------------------------------


def _init_task_pointer(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    member: str,
    read_ptr: Callable[[int], int | None],
) -> DerivationSource:
    """Read one pointer member of ``init_task``, naming the step that failed.

    The shape every one-hop static global shares: ``init_task.fs`` reaches
    ``init_fs``, ``init_task.cred`` reaches ``init_cred``, ``init_task.nsproxy``
    reaches ``init_nsproxy``. Written once because the *reporting* is the half
    that gets copied wrong -- the read itself is three lines, while "BTF does
    not describe this member on this kernel" and "the member is there and held
    no kernel pointer" are the two findings a hand-written copy per symbol
    reliably collapses into one absent key.
    """
    name = f"init_task.{member}"
    offset = btf_member_offset(btf_table, "task_struct", member)
    if offset is None:
        return DerivationSource(
            name, None, f"BTF does not describe 'task_struct.{member}'",
        )
    va = read_ptr(init_task_phys + offset)
    if va is None:
        return DerivationSource(
            name, None, f"the field at +{offset} did not read as a kernel pointer",
        )
    return DerivationSource(name, va)


def _dereference(
    btf_table: BTFTypeTable,
    owner: DerivationSource,
    struct_name: str,
    member: str,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Follow ``<struct_name>.<member>`` from whatever *owner* named.

    Composes rather than restarts: the result's name is the owner's with one
    more arrow on it, so a refusal three hops down still prints the whole route
    instead of its last step. A silent owner stays silent carrying its own
    reason, because the first thing that went wrong is the thing worth
    reporting -- restating it as "the second step could not be taken" is how a
    chain loses the only sentence that identified the cause.
    """
    name = f"{owner.name} -> {struct_name}.{member}"
    if owner.va is None:
        return DerivationSource(name, None, owner.silence)
    offset = btf_member_offset(btf_table, struct_name, member)
    if offset is None:
        return DerivationSource(
            name, None, f"BTF does not describe '{struct_name}.{member}'",
        )
    owner_phys = va_to_phys(owner.va)
    if owner_phys is None:
        return DerivationSource(
            name, None,
            f"{struct_name} at {owner.va:#x} did not translate to a physical "
            f"address",
        )
    va = read_ptr(owner_phys + offset)
    if va is None:
        return DerivationSource(
            name, None,
            f"{struct_name}.{member} (at +{offset}) did not read as a kernel "
            f"pointer",
        )
    return DerivationSource(name, va)


def _upid_zero_namespace(
    btf_table: BTFTypeTable,
    owner: DerivationSource,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Read ``pid.numbers[0].ns`` out of the ``struct pid`` *owner* names.

    Deliberately not `_dereference`. ``numbers`` is a flexible array of
    ``struct upid`` embedded in the object, not a pointer to one, so the wanted
    address is ``pid + numbers_offset + ns_offset``; reading a pointer *at*
    ``numbers`` would return the first upid's ``nr`` field reinterpreted as an
    address. Index 0 is the outermost namespace -- the initial one on a host --
    so no element stride is needed and none is assumed, which is what keeps
    this correct across the several sizes ``struct upid`` has had.
    """
    name = f"{owner.name} -> pid.numbers[0].ns"
    if owner.va is None:
        return DerivationSource(name, None, owner.silence)
    numbers_off = btf_member_offset(btf_table, "pid", "numbers")
    ns_off = btf_member_offset(btf_table, "upid", "ns")
    if numbers_off is None or ns_off is None:
        return DerivationSource(
            name, None,
            "BTF does not describe both 'pid.numbers' and 'upid.ns'",
        )
    pid_phys = va_to_phys(owner.va)
    if pid_phys is None:
        return DerivationSource(
            name, None,
            f"struct pid at {owner.va:#x} did not translate to a physical address",
        )
    va = read_ptr(pid_phys + numbers_off + ns_off)
    if va is None:
        return DerivationSource(
            name, None,
            f"pid.numbers[0].ns (at +{numbers_off + ns_off}) did not read as "
            f"a kernel pointer",
        )
    return DerivationSource(name, va)


def _published_derivation(
    symbol: str,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> DerivationSource:
    """The value an earlier rung already resolved, back in the runtime frame.

    ``init_pid_ns`` and ``init_user_ns`` are both ``EXPORT_SYMBOL_GPL``ed and
    appear as ``__ksymtab_<name>`` on all 18 ground-truth profiles from 3.10 to
    6.14, so on most dumps kallsyms or the ``__ksymtab`` carve has already
    answered and this source speaks. That is a reason to *check against* it,
    never a reason to stand down: `pipeline.py`'s ``verify_data_symbol_recovery``
    mode exists precisely so the recoveries run where the answer is already
    known, and a recovery that skips itself there can never be tested.

    *symbols* holds de-shifted ISF addresses, while every other source here
    walks live memory, so the value is re-shifted on the way in. Comparing the
    two frames directly would make agreement impossible on any dump with KASLR
    and trivially true on any dump without it.
    """
    name = f"the symbol table's '{symbol}'"
    if symbols is None:
        return DerivationSource(
            name, None, "no symbol table was supplied to the synthesis",
        )
    published = symbols.get(symbol)
    if published is None:
        return DerivationSource(
            name, None, f"'{symbol}' is not among the symbols this dump yielded",
        )
    return DerivationSource(name, reshift(published))


def _only_if_image_resident(
    source: DerivationSource, image_window: tuple[int, int] | None,
) -> DerivationSource:
    """Silence *source* unless its answer lies inside the kernel image.

    A rejection gate, never a selector. It can only move a source from the
    answering population to the silent one, so it cannot promote a lone reading
    into an accepted symbol and cannot break a disagreement in favour of
    whichever address happens to be resident. A disqualified source keeps
    reporting, under :data:`OFF_IMAGE_SILENCE`, because an off-image pointer is
    positive evidence that this derivation found something other than the
    static global it was aiming at -- the most informative silence there is.
    """
    if source.va is None:
        return source
    if image_window is None:
        return DerivationSource(
            source.name, None,
            NO_IMAGE_WINDOW_SILENCE.format(value=source.va),
        )
    low, high = image_window
    if low <= source.va <= high:
        return source
    return DerivationSource(
        source.name, None,
        OFF_IMAGE_SILENCE.format(value=source.va, low=low, high=high),
    )


def _partition_sources(
    sources: Sequence[DerivationSource],
) -> tuple[list[tuple[str, int]], str]:
    """Split *sources* into the answers and one rendered line of silences."""
    answered: list[tuple[str, int]] = []
    silences: list[str] = []
    for source in sources:
        if source.va is None:
            silences.append(f"{source.name}: {source.silence}.")
        else:
            answered.append((source.name, source.va))
    return answered, " ".join(silences)


def _corroborate(
    symbol: str, sources: Sequence[DerivationSource],
) -> tuple[int | None, str]:
    """Return the address every answering derivation agrees on, or refuse.

    Two independent derivations that agree is the acceptance rule, and the
    three ways it fails are three different findings, so each gets its own
    refusal: nothing answered, exactly one answered, or several answered and
    disagreed. Collapsing them would make the one that reports a *defect* --
    the disagreement -- indistinguishable from the two that report a limit.

    Deliberately has no tie-break. Preferring the exported reading, or the
    first source in the list, is available and wrong: the sources are
    independent by construction, so a disagreement is evidence that one of them
    is misreading memory, and a silently chosen winner hides it.
    """
    answered, silences = _partition_sources(sources)
    if not answered:
        return None, CORROBORATION_NO_SOURCE_WARNING.format(
            symbol=symbol, total=len(sources), silences=silences,
        )
    if len({va for _, va in answered}) > 1:
        readings = "; ".join(f"{name} = {va:#x}" for name, va in answered)
        return None, CORROBORATION_DISAGREEMENT_WARNING.format(
            symbol=symbol, answered=len(answered), readings=readings,
        )
    if len(answered) == 1:
        return None, CORROBORATION_SINGLE_SOURCE_WARNING.format(
            symbol=symbol, total=len(sources), silences=silences,
            reading=f"{answered[0][0]} = {answered[0][1]:#x}",
        )
    return answered[0][1], ""


def _reject_on_level(
    symbol: str,
    va: int,
    phys: int,
    btf_table: BTFTypeTable,
    read_u32: Callable[[int], int | None],
) -> str:
    """Reject a candidate namespace that is not the root of the hierarchy.

    Returns the refusal, or ``""`` when the gate passes or cannot run. A member
    BTF does not describe leaves the gate unrun rather than failing it: this is
    evidence *against* a candidate, and absent evidence is not evidence
    against. That is the same version-tolerance rule the table fingerprints
    follow.
    """
    level_off = btf_member_offset(btf_table, "pid_namespace", "level")
    if level_off is None:
        return ""
    level = read_u32(phys + level_off)
    if level is None:
        return PID_NAMESPACE_UNREADABLE_WARNING.format(symbol=symbol, value=va)
    if level != 0:
        return PID_NAMESPACE_LEVEL_WARNING.format(
            symbol=symbol, value=va, level=level,
        )
    return ""


def _reject_on_child_reaper(
    symbol: str,
    va: int,
    phys: int,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
) -> str:
    """Reject a candidate namespace whose ``child_reaper`` is not a task.

    Returns the refusal, or ``""`` when the gate passes or cannot run. The
    plausibility asked for is deliberately weak -- a kernel pointer that
    resolves to readable physical memory -- because the reaper is PID 1's
    ``task_struct``, which the slab allocator placed wherever it liked; a
    stronger claim would need a second structural recovery to back it and would
    reject honest candidates on dumps whose linear map is partially captured.

    A reaper that does not translate is *no evidence*, not evidence against,
    whenever *regime* still places it in a kernel mapping -- the same rule
    `_reject_on_level` applies to a member BTF does not describe. The reaper
    is slab, reached through the linear map, and on an LA57 kernel without a
    verified walk that map's base is unknown, so every honest reaper fails to
    translate: measured, this refused a twice-corroborated ``init_pid_ns`` on
    all seven LA57 dumps in the corpus. Only a pointer that lies in no kernel
    mapping at all still refuses.
    """
    reaper_off = btf_member_offset(btf_table, "pid_namespace", "child_reaper")
    if reaper_off is None:
        return ""
    reaper_va = read_ptr(phys + reaper_off)
    if reaper_va is None:
        return PID_NAMESPACE_CHILD_REAPER_WARNING.format(
            symbol=symbol, value=va,
            detail=f"the field at +{reaper_off} is not a kernel pointer",
        )
    if va_to_phys(reaper_va) is not None:
        return ""
    if regime(reaper_va) is not None:
        logger.debug(
            "%s: child_reaper=%#x is in a kernel mapping this dump cannot "
            "translate; the gate has no evidence either way", symbol, reaper_va,
        )
        return ""
    return PID_NAMESPACE_CHILD_REAPER_WARNING.format(
        symbol=symbol, value=va,
        detail=f"child_reaper={reaper_va:#x} does not translate to "
               f"physical memory and lies in no kernel mapping",
    )


def _reject_implausible_pid_namespace(
    symbol: str,
    va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    read_u32: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
) -> str:
    """Return ``""`` when *va* reads as the initial pid_namespace, else why not.

    Structural cross-checks, applied only after `_corroborate` has already
    accepted the address, and only ever able to take that acceptance away. They
    are not selectors: running them over a population of candidates and keeping
    the survivor is what turns a weak filter into a fabricated identity, which
    is the mistake `_scan_for_init_mm`'s ``confirmed`` flag exists to prevent.
    """
    phys = va_to_phys(va)
    if phys is None:
        return PID_NAMESPACE_UNREADABLE_WARNING.format(symbol=symbol, value=va)
    return _reject_on_level(symbol, va, phys, btf_table, read_u32) or (
        _reject_on_child_reaper(
            symbol, va, phys, btf_table, read_ptr, va_to_phys, regime,
        )
    )


def _recover_init_pid_ns(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    chain: NsproxyChain,
    *,
    read_ptr: Callable[[int], int | None],
    read_u32: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``init_pid_ns``, or None and why it was refused.

    ``init_pid_ns`` is a *hard* requirement of ``linux.pidhashtable`` and had no
    recovery at all, while sitting one dereference from data this module was
    already reading. Three independent derivations, because a wrong answer here
    is worse than none: the plugin does not degrade, it walks whatever
    namespace it is handed and prints its processes as the host's.

    The three are independent in the kernel's own bookkeeping, not merely in
    code path. ``nsproxy.pid_ns_for_children`` is written at namespace
    assignment; ``pid.numbers[0].ns`` is written at PID allocation and reaches
    the same object through ``struct pid``; the symbol table's value comes from
    kallsyms or the ``__ksymtab`` carve and touches neither. On a kernel older
    than 4.19 the second drops out -- ``task_struct.thread_pid`` did not exist,
    a task's pids lived in ``task_struct.pids[]`` -- and BTF's silence about the
    member is what makes it drop out, so no version test is written here.
    """
    sources = [
        _only_if_image_resident(source, image_window)
        for source in (
            _dereference(
                btf_table, chain.as_source(), "nsproxy", "pid_ns_for_children",
                read_ptr=read_ptr, va_to_phys=va_to_phys,
            ),
            _upid_zero_namespace(
                btf_table,
                _init_task_pointer(btf_table, init_task_phys, "thread_pid", read_ptr),
                read_ptr=read_ptr, va_to_phys=va_to_phys,
            ),
            _published_derivation("init_pid_ns", symbols, reshift),
        )
    ]
    agreed, refusal = _corroborate("init_pid_ns", sources)
    if agreed is None:
        return None, refusal
    rejection = _reject_implausible_pid_namespace(
        "init_pid_ns", agreed, btf_table=btf_table,
        read_ptr=read_ptr, read_u32=read_u32, va_to_phys=va_to_phys,
        regime=regime,
    )
    return (None, rejection) if rejection else (agreed, "")


def _recover_init_user_ns(
    btf_table: BTFTypeTable,
    *,
    pid_ns: DerivationSource,
    init_cred: DerivationSource,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``init_user_ns``, or None and why it was refused.

    Same acceptance rule as ``init_pid_ns`` and for the same reason: it is also
    ``EXPORT_SYMBOL``ed on all 18 ground-truth profiles, so the symbol table
    usually answers, and a structural derivation that only ever runs where the
    answer is already known has to be checkable against it.

    The two structural routes are independent. ``init_pid_ns.user_ns`` is the
    namespace's owning user namespace; ``init_task.cred -> cred.user_ns`` is the
    initial credential's, reached through an object this module recovers
    separately. They coincide on a booted kernel because both are
    ``&init_user_ns``, and they are written by different subsystems, so their
    agreement is evidence rather than tautology.

    *pid_ns* is passed as a source rather than as an address so that a refused
    ``init_pid_ns`` propagates its own reason here instead of reading as a
    fourth kind of silence.
    """
    sources = [
        _only_if_image_resident(source, image_window)
        for source in (
            _dereference(
                btf_table, pid_ns, "pid_namespace", "user_ns",
                read_ptr=read_ptr, va_to_phys=va_to_phys,
            ),
            _dereference(
                btf_table, init_cred, "cred", "user_ns",
                read_ptr=read_ptr, va_to_phys=va_to_phys,
            ),
            _published_derivation("init_user_ns", symbols, reshift),
        )
    ]
    return _corroborate("init_user_ns", sources)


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
    #: Nothing weaker may publish a symbol, and in particular a survivor
    #: count of one may not: the filters admit 1132
    #: slots on ``debian-12_6.1.0-28-arm64``, so "only one passed" describes
    #: synthetic memory rather than a real image, and it would make the weak
    #: filter its own discriminator. `recovery/utsname.py` states the rule --
    #: a cap is a budget for work, never a licence to answer.
    confirmed: bool = False


#: The name Linux gives the root of the I/O memory tree, with its terminator.
#:
#: Measured, not assumed. ``kernel/resource.c`` has declared
#: ``iomem_resource = { .name = "PCI mem", ... }`` since 2.4, and the literal is
#: present in every dump in the validation corpus: CentOS 7 (3.10), Debian
#: lenny (2.6.26, i386), Ubuntu 22.04 (6.5.0-41), Ubuntu 24.04 arm64 (6.8) and
#: the 6.14 calibration image. The trailing NUL is part of the pattern so a
#: longer name beginning "PCI mem" cannot match, and because the neighbouring
#: ``ioport_resource`` -- which shares ``start == 0`` and a NULL parent -- is
#: named ``"PCI IO"`` and is laid out immediately after it in the same
#: ``.data``, eight bytes further along the same string pool.
_IOMEM_ROOT_NAME = b"PCI mem\x00"

#: tunable -- how far either side of ``init_task`` the ``iomem_resource`` scan
#: looks. Measured on ``memory.vmem`` (6.5.0-41, x86_64): ``iomem_resource``
#: sits 0x72a80 bytes -- 470 KiB -- above ``init_task``, well inside this
#: window. It no longer matches `_INIT_MM_SCAN_RADIUS`, which was widened for a
#: symbol measured five times further out; the two radii are separate
#: measurements of separate distances and a shared value would only hide that.
_IOMEM_SCAN_RADIUS = 4 * 1024 * 1024

#: tunable -- top-level children that must name the candidate as parent. Two,
#: not one: a single back-pointer could be coincidence, and every booted kernel
#: registers several ("System RAM", "Reserved", the PCI bus windows).
_IOMEM_MIN_CHILDREN = 2

#: tunable -- bound on the sibling walk; a real top-level list holds dozens to
#: a few hundred entries, so the bound only stops a corrupt or cyclic chain.
_IOMEM_MAX_CHILDREN = 4096

#: tunable -- bytes read for a child's name, NUL included. Both a read length
#: and a plausibility cap: `read_c_string` reads this many bytes and accepts
#: the name only when its NUL falls inside them, so a longer name reads as "not
#: a printable string" and silences the whole children derivation. It used to
#: be 64 on the theory that resource names are short literals; on device-tree
#: platforms they are ``dev_name + " " + res->name`` and run longer -- the
#: Pixel 7 images carry 8 of 304 top-level children with 65-byte names
#: (``1a4f1300.dcphy_m0s4s4s4s4s4_csi0 dcphy_m0s4s4s4s4s4_csi0@1A4F1300``),
#: which withheld ``iomem_resource`` there. Raising it changes nothing for a
#: name that already fit: the read stops at the first page that does not
#: translate (`_VaReader.raw`), and the name is the text before the first NUL.
#: The printable-text test is unchanged.
_IOMEM_CHILD_NAME_MAX = 256

#: The smallest all-ones ``end`` this scan will accept as a tree root.
#:
#: ``iomem_resource.end`` is the highest addressable physical byte: ``-1`` as
#: ``kernel/resource.c`` initialises it, narrowed on x86 to
#: ``(1 << boot_cpu_data.x86_phys_bits) - 1`` by ``setup_arch``. Measured
#: 0x1fffffffffff (45 physical address bits) on ``memory.vmem``. Requiring at
#: least 32 bits of ones is what separates it from ``ioport_resource``, whose
#: ``end`` is 0xffff and which passes every other test here.
_IOMEM_MIN_END_BITS = 32


def _is_all_ones(value: int) -> bool:
    """Whether *value* is a non-zero run of set bits from bit 0 upwards.

    ``2**n - 1`` for some ``n``, which is the shape of a maximum-address bound
    and not the shape of a length, an offset or an ordinary pointer. Written as
    a mask test rather than a power-of-two check on ``value + 1`` so that the
    all-ones 64-bit case -- the value ``kernel/resource.c`` starts with, and the
    one an architecture that never narrows it keeps -- is accepted rather than
    overflowing into a 65-bit ``1 << 64``.
    """
    return value != 0 and (value & (value + 1)) == 0


def _recover_hardware_anchor_table(
    symbol: str,
    anchor: AnchorResult | None,
    arch: ArchDefinition,
    *,
    image_delta: int,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Turn a carved CPU-mandated table into the address of the table itself.

    The strongest evidence class this tool has, and the only one that needs
    neither a symbol table nor BTF: `carve_hardware_anchors` finds the x86-64
    IDT by geometry the CPU mandates -- 256 sixteen-byte gates on one page,
    ``__KERNEL_CS`` in every selector, a present bit, one of four legal
    attributes, a zero reserved dword -- and none of that depends on
    ``CONFIG_KALLSYMS``, on ``CONFIG_DEBUG_INFO_BTF``, or on the kernel version.
    The carve already computed the page's physical address and kept only the
    text base derived from it; this is what stops it being thrown away.

    Deliberately *not* corroborated, unlike ``init_pid_ns`` and
    ``iomem_resource``. The acceptance rule there is two agreeing derivations,
    and applying it here would refuse the symbol in precisely the regime it
    exists to serve: a ``CONFIG_KALLSYMS=n`` kernel has no second source, so a
    corroboration gate would turn the one recovery that works there into the
    one that never fires. There is therefore no second reading, and the round
    trip below is **not** one -- claiming otherwise would overstate the
    evidence. What it is: a regime-membership test. `va_to_phys` here is the
    image-regime translator, whose arithmetic branch returns
    ``va - image_delta`` exactly, so the comparison can only fail when the
    candidate is *not* classified as a kernel-image address -- when it lands in
    the linear map, in vmalloc, or outside kernel space altogether. That is the
    check worth having, because it is the one that stops a physical offset
    reaching a profile dressed as a virtual address, and it asks the translator
    rather than this function's own arithmetic. `_adopt_static_global` then
    re-asks the same membership question against
    `ArchDefinition.kernel_image_va_range`, which is a different source for the
    same bound; the overlap is deliberate belt-and-braces, not a second
    derivation.

    ``anchor.kaslr_slide`` is not used and must not be: it is the lowest IDT
    handler rounded down to the KASLR alignment, and that handler is
    ``irq_entries_start``, not ``_stext``. Measured against ``KERNELOFFSET``
    it overstates the true slide by ``round_down(irq_entries_start - _stext,
    2 MiB)`` -- 0x1200000 on ``memory.vmem``, 0xE00000 on the three 6.1.128
    ablation builds, and 0x0 on the 6.14 ipsec dump, whose ``.text`` happens to
    open with the entry stubs. (An earlier note put the ``memory.vmem`` error at
    0x9a00000; that is the anchor's whole slide, measured against a true slide
    wrongly taken as zero. The true slide there is 0x8800000.) The image delta
    is exact where that is a bound.
    """
    name = "the CPU-mandated table carve"
    if anchor is None:
        return DerivationSource(name, None, HARDWARE_ANCHOR_NOT_CARVED_SILENCE)
    # `table_phys is None` is unreachable beside a matching `table_symbol`:
    # `AnchorResult.__post_init__` rejects a named table with no address, so
    # this second clause narrows the Optional for mypy and never renders. It
    # shares the message rather than earning its own, which would be a refusal
    # constant no dump can produce.
    if anchor.table_symbol != symbol or anchor.table_phys is None:
        return DerivationSource(name, None, HARDWARE_ANCHOR_OTHER_TABLE_SILENCE.format(
            provenance=anchor.provenance, symbol=symbol,
        ))
    phys = anchor.table_phys
    candidate, back = _image_round_trip(arch, va_to_phys, image_delta, phys)
    if back != phys:
        return DerivationSource(name, None, HARDWARE_ANCHOR_UNTRANSLATED_SILENCE.format(
            phys=phys, value=candidate,
            back="nothing" if back is None else f"{back:#x}",
        ))
    return DerivationSource(f"{name} ({anchor.provenance})", candidate)


@dataclass(frozen=True)
class _HardwareAnchorSupply:
    """The carved hardware anchor, or the means to carve it only when asked.

    The carve sweeps every page of the dump, so the pipeline may hand over a
    deferred carver instead of a result; `anchor` runs it only for a caller
    that has nothing cheaper, and only when no carve result is already held.
    """

    carved: AnchorResult | None
    carve_on_demand: Callable[[], AnchorResult | None] | None

    def anchor(self, *, allow_carve: bool) -> AnchorResult | None:
        """The held anchor, else a fresh carve when *allow_carve* and possible."""
        if self.carved is not None or not allow_carve or self.carve_on_demand is None:
            return self.carved
        return self.carve_on_demand()


def _recover_hardware_table(
    symbol: str,
    arch: ArchDefinition,
    supply: _HardwareAnchorSupply,
    descr: DerivationSource | None,
    *,
    image_delta: int,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Reconcile the descriptor route with the page carve for *symbol*.

    *descr* is None where the descriptor route does not apply (no IDT on this
    architecture); the carve then answers alone, exactly as before. Otherwise
    the carve is run on demand only when *descr* is silent, and a carve result
    the run already holds is compared rather than ignored.
    """
    descr_answered = descr is not None and descr.va is not None
    if descr is not None:
        logger.debug("%s: %s -> %s", symbol, descr.name,
                     "answered" if descr_answered else descr.silence)
    carve = _recover_hardware_anchor_table(
        symbol, supply.anchor(allow_carve=not descr_answered), arch,
        image_delta=image_delta, va_to_phys=va_to_phys,
    )
    if descr is None:
        return carve
    return _reconcile_table_routes(descr, carve)


def _reconcile_table_routes(
    descr: DerivationSource, carve: DerivationSource,
) -> DerivationSource:
    """One source from two: agreement or a lone answer wins, conflict refuses."""
    if descr.va is not None and carve.va is not None:
        if descr.va != carve.va:
            return DerivationSource(
                f"{descr.name} and {carve.name}", None,
                IDT_ROUTES_DISAGREE_SILENCE.format(descr=descr.va, carve=carve.va),
            )
        return DerivationSource(f"{descr.name}, agreeing with {carve.name}", descr.va)
    if descr.va is not None:
        return descr
    if carve.va is not None:
        return carve
    return DerivationSource(
        carve.name, None, f"{carve.silence}; {descr.name}: {descr.silence}",
    )


def _idt_descr_derivation(
    symbol: str,
    arch: ArchDefinition,
    dump: MemoryDump,
    *,
    window: tuple[int, int] | None,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    image_va_for_phys: Callable[[int], int | None],
    text_names: Mapping[str, int] | None,
) -> DerivationSource | None:
    """``idt_table`` through ``idt_descr``'s read-only alias, or None if inapplicable.

    The alias lives in the CPU entry area (fixmap before 4.15), a region no
    arithmetic regime maps; *reader*'s translator walks it when a verified
    walker is attached (`VirtualTranslator.translate`).
    """
    if symbol != idt_table_symbol(arch):
        return None
    name = "the idt_descr pointer route"
    if window is None:
        return DerivationSource(name, None, IDT_DESCR_NO_WINDOW_SILENCE)
    va, reason = recover_idt_table_via_descr(
        arch=arch,
        window=window,
        read_window_bytes=reader.raw,
        translate=reader.translate,
        read_phys=_phys_reader(dump),
        image_va_for_phys=image_va_for_phys,
        in_image=in_image,
        text_names=text_names,
    )
    if va is None:
        return DerivationSource(name, None, reason)
    return DerivationSource(f"{name} ({reason})", va)


def _phys_reader(dump: MemoryDump) -> Callable[[int, int], bytes | None]:
    """``read(pa, n)`` over *dump*, None instead of raising."""
    def read(phys: int, length: int) -> bytes | None:
        return read_phys_or_none(dump, phys, length)

    return read


def _image_va_for_phys(
    arch: ArchDefinition, translator: VirtualTranslator, image_delta: int,
) -> Callable[[int], int | None]:
    """PA -> kernel-image VA under *image_delta*, None outside the image regime.

    A candidate is accepted only when it lies in the image window and the
    translator maps it straight back to the same physical address, the round
    trip `_recover_hardware_anchor_table` applies to the carve.
    """
    def image_va(phys: int) -> int | None:
        va, back = _image_round_trip(arch, translator.translate, image_delta, phys)
        return va if back == phys and translator.in_image_window(va) else None

    return image_va


def _image_round_trip(
    arch: ArchDefinition, translate: Callable[[int], int | None], image_delta: int, phys: int,
) -> tuple[int, int | None]:
    """``(phys`` as an image VA under *image_delta*, what *translate* maps it back to``)``."""
    va = arch.mask_pointer(phys + image_delta)
    return va, translate(va)


def _idt_handler_names(
    arch: ArchDefinition,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> dict[str, int] | None:
    """Runtime VAs of the IDT handler-recipe names the symbol table holds.

    Reads only names the architecture's handler recipe lists -- exception
    entry points in ``.text``, never a completion target -- so the descriptor
    route's name check cannot consult an oracle for the table itself.
    """
    geometry = idt_geometry(arch)
    if symbols is None or geometry is None:
        return None
    wanted = {name for _, names in geometry.handler_recipe for name in names}
    return {name: reshift(symbols[name]) for name in sorted(wanted) if name in symbols}


def _iomem_field_offsets(
    btf_table: BTFTypeTable,
) -> tuple[dict[str, int] | None, str]:
    """Resolve the ``struct resource`` members the root test reads, or say why not.

    Four members and no more: ``start`` and ``end`` carry the bound that only a
    root holds, ``parent`` is what every child has and the root does not, and
    ``name`` carries the string that settles it. ``sibling``, ``child``,
    ``flags`` and ``desc`` are deliberately unread -- each would be one more
    member a version could rename or drop, buying no separation the four
    already give.
    """
    resolved, missing = _resource_offsets(btf_table, ("start", "end", "name", "parent"))
    if resolved is None:
        return None, IOMEM_NO_BTF_SILENCE.format(missing)
    return resolved, ""


def _recover_iomem_resource(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    *,
    image_delta: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``iomem_resource``, or None and why it was refused.

    Shaped like `_recover_init_pid_ns` and `_recover_init_user_ns` on purpose:
    every corroborated symbol in this module owns its residency comprehension
    and its `_corroborate` call in one named function, so that
    `synthesize_data_symbols` reads as one line per recovery rather than
    growing a fourth inline copy of the same four lines.

    The derivations are independent in the kernel's own bookkeeping, not
    merely in code path. The ``.data`` scan reads the object's own fields, as
    ``kernel/resource.c`` initialised them and ``setup_arch`` narrowed them;
    the children-up walk (`_iomem_children_derivation`) reads none of those,
    only the back-pointers every top-level child holds -- which is what keeps
    the symbol recoverable when the symbol table is blind (verify mode) or
    simply lacks the name; the symbol table's value comes from kallsyms or
    the ``__ksymtab`` carve and touches no ``struct resource`` at all. Both
    survive ``CONFIG_KALLSYMS=n`` --
    ``iomem_resource`` is ``EXPORT_SYMBOL``ed on all 18 ground-truth profiles,
    so the export table reaches it -- which is what makes the two-source rule
    affordable here and not for `_recover_hardware_anchor_table`.
    """
    root_scan = _scan_for_iomem_resource(
        dump, arch, init_task_phys,
        image_delta=image_delta,
        btf_table=btf_table,
        va_to_phys=va_to_phys,
    )
    return _corroborate("iomem_resource", [
        _only_if_image_resident(source, image_window)
        for source in (
            root_scan,
            _iomem_children_derivation(
                root_scan, btf_table,
                _VaReader(dump, arch, va_to_phys, _no_phys_pointer),
            ),
            _published_derivation("iomem_resource", symbols, reshift),
        )
    ])


def _no_phys_pointer(_phys: int) -> int | None:
    """The physical-pointer slot of a `_VaReader` that only ever reads by VA."""
    return None


def page_memoised_reader(
    dump: MemoryDump, arch: ArchDefinition, translate: Callable[[int], int | None],
) -> _VaReader:
    """A `_VaReader` over *translate* that remembers pages for its lifetime.

    The public seam for readers built outside this module -- `recovery.layout`
    reads through the verified page-table walker exactly as the post-merge
    tiers do -- so they share `_VaReader` and `_PageMemo` instead of copying
    the page-by-page translate-then-read ladder. The reader only ever reads by
    VA, so its physical-pointer slot is `_no_phys_pointer`, as in
    `_post_merge_reader`.
    """
    return _VaReader(dump, arch, translate, _no_phys_pointer,
                     page_memo=_PageMemo(arch.page_size))


def _iomem_children_derivation(
    root: DerivationSource, btf_table: BTFTypeTable, reader: _VaReader,
) -> DerivationSource:
    """Confirm the root scan's candidate from below: its children name it.

    Independent of the scan in evidence, not in hypothesis. The scan reads the
    candidate's own ``start``/``end``/``name``/``parent``; this reads only its
    ``child`` pointer and then, along the bounded sibling chain, each top-level
    child's ``parent`` and ``name``. Every child must name the candidate as its
    parent and carry a printable name ("System RAM", "Reserved", ...), and at
    least `_IOMEM_MIN_CHILDREN` must exist. It can confirm the scan's address
    or stay silent; it can never offer a different one.
    """
    name = "the walk down the root candidate's children"
    if root.va is None:
        return DerivationSource(name, None, IOMEM_CHILDREN_NO_CANDIDATE_SILENCE)
    offsets, missing = _resource_tree_offsets(btf_table)
    if offsets is None:
        return DerivationSource(name, None, IOMEM_CHILDREN_NO_BTF_SILENCE.format(missing))
    count, broken = _count_named_children(root.va, offsets, reader)
    if broken:
        return DerivationSource(name, None, broken)
    if count < _IOMEM_MIN_CHILDREN:
        return DerivationSource(name, None, IOMEM_CHILDREN_TOO_FEW_SILENCE.format(
            root=root.va, count=count, needed=_IOMEM_MIN_CHILDREN,
        ))
    return DerivationSource(f"{name} ({count} children name it as parent)", root.va)


def _resource_tree_offsets(btf_table: BTFTypeTable) -> tuple[dict[str, int] | None, str]:
    """``struct resource``'s tree members the children walk reads, or what is missing."""
    return _resource_offsets(btf_table, ("name", "parent", "sibling", "child"))


def _resource_offsets(
    btf_table: BTFTypeTable, members: Sequence[str],
) -> tuple[dict[str, int] | None, str]:
    """``struct resource``'s *members* by offset, or None and the missing ones.

    The missing members come back ``/``-joined in *members* order, bare: each
    caller words its own silence around them.
    """
    resolved = {m: btf_member_offset(btf_table, "resource", m) for m in members}
    missing = [m for m, offset in resolved.items() if offset is None]
    if missing:
        return None, "/".join(missing)
    return {m: offset for m, offset in resolved.items() if offset is not None}, ""


def _count_named_children(
    root_va: int, offsets: Mapping[str, int], reader: _VaReader,
) -> tuple[int, str]:
    """Walk *root_va*'s top-level children; ``(count, "")`` or ``(n, why_it_broke)``."""
    holder = root_va
    node = reader.ptr(root_va + offsets["child"])
    seen: set[int] = set()
    while node and len(seen) < _IOMEM_MAX_CHILDREN:
        why = _child_defect(node, root_va, offsets, reader, seen)
        if why:
            return len(seen), IOMEM_CHILDREN_BROKEN_SILENCE.format(
                root=root_va, node=node, why=why,
            )
        seen.add(node)
        holder, node = node, reader.ptr(node + offsets["sibling"])
    if node is None:
        return len(seen), IOMEM_CHILDREN_BROKEN_SILENCE.format(
            root=root_va, node=holder,
            why="its child or sibling pointer is unreadable",
        )
    return len(seen), ""


def _child_defect(
    node: int,
    root_va: int,
    offsets: Mapping[str, int],
    reader: _VaReader,
    seen: set[int],
) -> str:
    """Why *node* is not a genuine top-level child of *root_va*, or ``""``."""
    if node in seen:
        return "the sibling chain loops"
    parent = reader.ptr(node + offsets["parent"])
    if parent != root_va:
        shown = "unreadable" if parent is None else f"{parent:#x}"
        return f"its parent is {shown}, not the candidate"
    name_va = reader.ptr(node + offsets["name"])
    label = None if not name_va else read_c_string(
        reader.raw, name_va, _IOMEM_CHILD_NAME_MAX, is_printable_text,
    )
    if label is None:
        return "its name is not a printable string"
    return ""


def _scan_for_iomem_resource(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    *,
    image_delta: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Find ``iomem_resource`` by the properties only a tree root can hold.

    ``linux.iomem`` requires the symbol outright, and nothing in the kernel
    points at it: it is the root of the I/O memory tree, so every
    ``struct resource`` a pointer chain could reach from it is a *child*, and a
    child published under the root's name would make Volatility print one
    device's window as the whole address space. So it is identified by its own
    contents instead, on four tests that a child cannot pass together:

    * ``parent`` is NULL -- true of the two roots and of nothing below them;
    * ``start`` is 0 -- the tree covers physical memory from zero;
    * ``end`` is an unbroken run of at least 32 set bits -- the highest
      addressable physical byte, ``-1`` as ``kernel/resource.c`` writes it and
      ``(1 << x86_phys_bits) - 1`` after ``setup_arch`` narrows it on x86;
    * ``name`` points at :data:`_IOMEM_ROOT_NAME`.

    The last is what separates it from ``ioport_resource``, the only other root,
    which sits 64 bytes away in the same ``.data`` and passes the first two --
    its ``end`` is 0xffff, so the 32-bit floor rejects it as well, and the two
    tests are kept independent rather than collapsed because a port whose
    ``x86_phys_bits`` reading is unavailable is a plausible future and a decoy
    named ``"PCI IO"`` is not.

    Returns a `DerivationSource`, silent with a reason rather than raising, so
    that `_corroborate` can weigh it against the symbol table's own answer and
    report both silences when neither speaks.
    """
    name = "the .data scan for the root of the I/O memory tree"
    offsets, silence = _iomem_field_offsets(btf_table)
    if offsets is None:
        return DerivationSource(name, None, silence)
    width = offsets["end"] - offsets["start"]
    if width not in (4, 8):
        return DerivationSource(
            name, None, IOMEM_ODD_FIELD_WIDTH_SILENCE.format(width),
        )

    ptr_size = arch.pointer_size
    bound_fmt = arch.struct_format("I" if width == 4 else "Q")
    ptr_fmt = arch.pointer_format
    footprint = max(
        offsets["end"] + width,
        offsets["name"] + ptr_size,
        offsets["parent"] + ptr_size,
    )
    span = 2 * _IOMEM_SCAN_RADIUS
    need = span + footprint
    scan_start = max(0, init_task_phys - _IOMEM_SCAN_RADIUS)
    try:
        window = dump.read(scan_start, need)
    except Exception:
        return DerivationSource(
            name, None, IOMEM_SCAN_UNREADABLE_SILENCE.format(need, scan_start),
        )

    found = _iomem_root_candidates(
        window, dump, arch,
        offsets=offsets, footprint=footprint, ptr_size=ptr_size,
        bound_fmt=bound_fmt, ptr_fmt=ptr_fmt,
        scan_start=scan_start, va_to_phys=va_to_phys,
    )
    if not found:
        return DerivationSource(
            name, None,
            IOMEM_SCAN_NO_CANDIDATE_SILENCE.format(span, _IOMEM_ROOT_NAME),
        )
    if len(found) > 1:
        return DerivationSource(name, None, IOMEM_SCAN_AMBIGUOUS_SILENCE.format(
            count=len(found),
            addresses=", ".join(f"{phys:#x}" for phys in found),
        ))
    return DerivationSource(name, arch.mask_pointer(found[0] + image_delta))


def _iomem_root_candidates(
    window: bytes,
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    offsets: Mapping[str, int],
    footprint: int,
    ptr_size: int,
    bound_fmt: str,
    ptr_fmt: str,
    scan_start: int,
    va_to_phys: Callable[[int], int | None],
) -> list[int]:
    """Every physical slot in *window* that reads as the I/O memory tree's root.

    Split out of `_scan_for_iomem_resource` so the loop that judges bytes is
    separate from the code that decides what a failure means. The four tests
    run cheapest-and-most-selective first: ``end`` rejects essentially every
    slot in a window that is mostly zeroes and mostly ordinary data, and only
    what survives it costs a pointer read, let alone a second `MemoryDump.read`
    to check the name.
    """
    import struct as _struct

    found: list[int] = []
    for slot in range(0, len(window) - footprint + 1, ptr_size):
        end = _struct.unpack_from(bound_fmt, window, slot + offsets["end"])[0]
        if not _is_all_ones(end) or end.bit_length() < _IOMEM_MIN_END_BITS:
            continue
        if _struct.unpack_from(bound_fmt, window, slot + offsets["start"])[0]:
            continue
        if _struct.unpack_from(ptr_fmt, window, slot + offsets["parent"])[0]:
            continue
        name_va = _struct.unpack_from(ptr_fmt, window, slot + offsets["name"])[0]
        if not name_va:
            continue
        name_phys = va_to_phys(arch.mask_pointer(name_va))
        if name_phys is None:
            continue
        try:
            label = dump.read(name_phys, len(_IOMEM_ROOT_NAME))
        except Exception:
            continue
        if label == _IOMEM_ROOT_NAME:
            found.append(scan_start + slot)
    return found


#: tunable -- how far either side of ``init_task`` the ``init_mm`` scan looks.
#:
#: Measured, and widened from 4 MiB for a measurement rather than for comfort.
#: The distance from ``init_task`` to ``init_mm`` across the thirteen corpus
#: images that carry a paired ISF runs from 0.76 MiB
#: (``debian-12_6.1.0-28-arm64``) to **4.38 MiB** (``alma-9`` and ``rocky-9``,
#: both 5.14.0-427.el9), with ``alma-8`` at 4.29 MiB. The old 4 MiB radius put
#: those three outside the window -- and since ``tboot_mm`` sits 0.08-0.09 MiB
#: from ``init_task`` on the same images, the window contained the twin and not
#: the original, which is precisely how R23 published ``tboot_mm``. 8 MiB is
#: the next power of two above the measured maximum, 1.8x the largest distance
#: observed. It costs one 16 MiB read and twice the loop iterations; the scan
#: runs once per image inside a 25-second pipeline.
_INIT_MM_SCAN_RADIUS = 8 * 1024 * 1024

#: The radii the scan tries, widest first.
#:
#: `MemoryDump.read` is all-or-nothing: it raises rather than truncating when a
#: span leaves the physical range it starts in. So the wider radius, on its own,
#: could newly refuse a dump whose ``init_task`` sits within 8 MiB of the end of
#: its range -- a dump the previous 4 MiB window read without trouble. Retrying
#: at the old radius makes the widening purely additive: it can gain a window,
#: never lose one. A narrower window is a smaller search, never a wrong answer,
#: because every acceptance rule below is a property of the candidate rather
#: than of the population.
_INIT_MM_SCAN_RADII = (_INIT_MM_SCAN_RADIUS, 4 * 1024 * 1024)


def _heads_its_own_list(
    node_va: int,
    next_va: int,
    pointer_size: int,
    read_ptr_at_va: Callable[[int], int | None] | None,
) -> bool:
    """Whether the ``list_head`` at *node_va* is really on the list it names.

    The invariant is the one ``list_add`` maintains and a static initialiser
    cannot fake: for any node genuinely linked into a ring,
    ``node->next->prev == node``. An empty, well-formed head satisfies it
    trivially, because ``next`` is the node itself.

    This is what separates ``init_mm`` from ``tboot_mm``. Both are static
    ``mm_struct`` objects in ``.data``, both carry ``pgd == swapper_pg_dir``,
    both have ``mm_users == 2``, and their ``mm_count`` values (2 and 1 on the
    corpus) overlap the plausible range -- no filter over an ``mm_struct``'s own
    fields tells them apart. But ``tboot_mm`` is declared
    ``.mmlist = LIST_HEAD_INIT(init_mm.mmlist)``, so its ``next`` and ``prev``
    both point at *init_mm's* ``mmlist`` and nothing ever links it in.
    Following ``next`` and reading back ``prev`` therefore lands on
    ``&init_mm.mmlist``, not on ``&tboot_mm.mmlist``, and the twin is rejected.
    Measured on all thirteen corpus images with a paired ISF: ``init_mm``
    passes on 13 of 13, and ``tboot_mm`` fails on all 9 of the x86-64 ones
    (the other four are AArch64, which has no ``tboot_mm``). No threshold, no
    margin -- a structural invariant that either holds or does not. ``efi_mm``,
    the third static ``mm_struct``, does head its own ``mmlist`` and is
    rejected instead by the pgd test: its ``pgd`` is 0 on every x86-64 image
    measured and a linear-map address on every AArch64 one, never
    ``swapper_pg_dir``.

    *read_ptr_at_va* reads a pointer at a runtime virtual address, and is only
    consulted for a non-empty list. Without it -- or when it declines, which a
    ``mmlist`` neighbour in the slab can provoke on a dump with no usable
    translation -- a non-empty head cannot be verified and this returns False.
    Failing closed here costs an abstention; failing open costs a wrong
    ``init_mm`` published where, under ``CONFIG_KALLSYMS_ALL=n``, nothing
    downstream can contradict it.
    """
    if next_va == node_va:
        return True
    if read_ptr_at_va is None:
        return False
    return read_ptr_at_va(next_va + pointer_size) == node_va


#: What `_confirm_init_mm_by_walker`'s *walking* yields for a working root.
_Walked = TypeVar("_Walked")

#: At most this many distinct ``pgd`` values get a walker built to test them:
#: the walker route is for a window holding a handful of survivors (2 on Pixel 7
#: Android), not the thousand a filter alone can leave.
_MAX_WALKER_TESTED_PGDS = 16


def _confirm_init_mm_by_walker(
    candidates: Sequence[InitMmCandidate],
    walking: Callable[[int], _Walked | None],
    heads_own_list: Callable[[InitMmCandidate, _Walked], bool],
) -> InitMmCandidate | None:
    """The one candidate whose ``pgd`` is a working page-table root, or None (R249).

    For a dump with no independently-known `swapper_pg_dir` (a LEMON capture
    leaves no vmcoreinfo, and the masked regime withholds the symbol), the scan
    can only rank. *walking* returns a walker (or a translator walking with
    one) anchored at a ``pgd`` that passed `_build_verified_walker`'s
    self-test, or None; it is not asked again once a second ``pgd`` passes,
    since that alone leaves the answer ambiguous. Exactly one
    ``pgd`` may pass, and of the candidates carrying it exactly one may pass
    *heads_own_list* (the `tboot_mm` gate, walked); otherwise None -- a twin or
    a second working root leaves it ambiguous, as before.
    """
    pgds = sorted({c.pgd_va for c in candidates})
    if not pgds or len(pgds) > _MAX_WALKER_TESTED_PGDS:
        return None
    root = _sole_working_root(pgds, walking)
    if root is None:
        return None
    pgd, walked = root
    linked = [c for c in candidates if c.pgd_va == pgd and heads_own_list(c, walked)]
    return replace(linked[0], confirmed=True) if len(linked) == 1 else None


def _sole_working_root(
    pgds: Sequence[int], walking: Callable[[int], _Walked | None],
) -> tuple[int, _Walked] | None:
    """The one ``(pgd, walking(pgd))`` that is not None, or None; stops at a second."""
    found: tuple[int, _Walked] | None = None
    for pgd in pgds:
        walked = walking(pgd)
        if walked is None:
            continue
        if found is not None:
            return None
        found = (pgd, walked)
    return found


def _self_tested_translator(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    pgd_va: int,
    arch: ArchDefinition,
    vmcoreinfo: VMCoreinfoFacts | None,
) -> VirtualTranslator | None:
    """*translator* walking from *pgd_va*, or None when that walker fails its self-test."""
    walking = _attach_verified_walker(
        dump, translator, init_task, pgd_va, arch, vmcoreinfo=vmcoreinfo,
    )
    return walking if walking.walker is not None else None


def _mm_heads_own_list(
    candidate: InitMmCandidate,
    mmlist_off: int | None,
    dump: MemoryDump,
    arch: ArchDefinition,
    translate: Callable[[int], int | None],
) -> bool:
    """`_heads_its_own_list` for *candidate*'s ``mmlist``, every read through *translate*."""
    if mmlist_off is None:
        return True

    def read_ptr(va: int) -> int | None:
        phys = translate(va)
        if phys is None:
            return None
        try:
            raw = struct.unpack(arch.pointer_format, dump.read(phys, arch.pointer_size))[0]
        except Exception:
            return None
        return arch.mask_pointer(raw)

    node = arch.mask_pointer(candidate.mm_va + mmlist_off)
    head_next = read_ptr(node)
    return head_next is not None and _heads_its_own_list(
        node, head_next, arch.pointer_size, read_ptr,
    )


def _scan_for_init_mm(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    image_delta: int,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
    mmlist_off: int | None = None,
    expected_pgd_va: int | None = None,
    refusal_sink: list[str] | None = None,
    va_bits: int | None = None,
    kernel_version: str | None = None,
    read_ptr_at_va: Callable[[int], int | None] | None = None,
    kaslr_shift: int | None = None,
    candidate_sink: list[InitMmCandidate] | None = None,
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

    *expected_pgd_va* narrows it. ``swapper_pg_dir`` is known independently --
    vmcoreinfo publishes it, and the ``active_mm`` chain supplies it whenever
    that chain lands on the real ``init_mm`` -- and requiring a candidate to
    carry it removes all but a handful. It is not on its own a proof, which is
    the R23 defect: on x86-64 ``tboot_mm`` is statically declared with
    ``.pgd = swapper_pg_dir``, so it carries the expected value byte-for-byte,
    and it sits 0.08 MiB from ``init_task`` where ``init_mm`` can sit 4.4 MiB
    away. On ``alma-8``, ``alma-9`` and ``rocky-9`` the old 4 MiB window held
    the twin alone, called it unique and published it.

    *mmlist_off* supplies the discriminator, and it is a structural invariant
    rather than a preference: a candidate is accepted only if it heads its own
    ``mmlist`` (``node->next->prev == node``), which ``tboot_mm``'s
    ``LIST_HEAD_INIT(init_mm.mmlist)`` initialiser cannot satisfy. See
    `_heads_its_own_list` for the measurement. When it is None the gate cannot
    run -- no BTF in the corpus lacks ``mm_struct.mmlist``, so this is the
    defensive path -- and the pgd test stands alone, exactly as before.
    *read_ptr_at_va* is passed straight to that gate, and matters only for a
    non-empty ``mmlist``; every corpus image measured has an empty one.

    Requiring a unique surviving match is what makes the answer verifiable;
    more than one match, or none, means the window does not settle it and the
    caller is told so rather than handed a neighbour.

    Without *expected_pgd_va* the ``mmlist`` gate has nothing to run on -- it
    is applied to pgd matches only, so that a candidate pays for the extra read
    only once it has earned it -- and the closest candidate is returned with
    ``confirmed=False``. On x86-64 that nearest candidate may well be
    ``tboot_mm``, which sits an order of magnitude closer to ``init_task`` than
    ``init_mm`` does. It is not published, and as a walker anchor it is
    harmless for the same reason it is undetectable there: it carries
    ``init_mm``'s own ``pgd``. That flag decides what the
    caller may do with it: an unconfirmed candidate is never published as
    ``init_mm`` or ``swapper_pg_dir``, and is passed to the page-table walker
    as a hinted anchor, which accepts it only if it reproduces ``init_task``'s
    known mapping. Returning it rather than None hands evidence to the one
    consumer that can test it. See :data:`INIT_MM_UNCONFIRMED_WARNING`.

    Scans ±:data:`_INIT_MM_SCAN_RADIUS` around *init_task_phys* at pointer
    alignment. *image_delta* converts a physical slot back to its runtime VA;
    ``init_mm`` is a static ``.data`` symbol, so the kernel-image regime is the
    right one.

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

    *kaslr_shift* is the measured image slide, the third half of that key: the
    ``pgd`` slots hold runtime pointers, so the window is
    `ArchDefinition.runtime_kernel_image_va_range`. None leaves the link-frame
    window this scan always used (R233).

    *refusal_sink*, when given, receives the specific reason whenever this
    function declines to *identify* a candidate -- one of
    :data:`INIT_MM_SCAN_UNREADABLE_WARNING`,
    :data:`INIT_MM_SCAN_TRUNCATED_WARNING`,
    :data:`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`,
    :data:`INIT_MM_SCAN_NO_CANDIDATE_WARNING`,
    :data:`INIT_MM_SCAN_UNLINKED_TWIN_WARNING`, or
    :data:`INIT_MM_UNCONFIRMED_WARNING`. Note that is wider than "on every
    ``None`` return": the unconfirmed case files a cause *and* returns the
    candidate, because the caller must still hand it to the walker.

    Optional, and appending is the only thing it is used for: this function's
    own return value is unchanged by whether a sink was given, so the one
    existing caller that does not need the cause
    (:func:`_scan_for_kernel_pgd`) is untouched. R39.
    """
    import struct as _struct

    endian = arch.endianness.value
    ptr_size = arch.pointer_size
    # Pointer-aligned, not cache-line aligned: `mm_struct` is only guaranteed
    # to sit on a pointer boundary. Taken from the architecture rather than
    # fixed at 8, because on ILP32 a hardcoded 8 skips every odd 4-byte slot --
    # half the candidate positions -- and `init_mm` need not be in the half that
    # survives. It does not fail closed there, and nothing below makes it do
    # so: doubling the candidate positions also doubles what the nearest
    # candidate is chosen from, and that choice ranks on distance to
    # `init_task` alone. Where `expected_pgd_va` is None there is nothing to
    # confirm against, so a 4-mod-8 slot that passes the filters and lands
    # closer than the real `init_mm` is the one returned, and its pgd becomes
    # the caller's `unconfirmed_pgd_hint`. Read this as widening what can be
    # recovered *and* what can be got wrong, not as a guarantee of silence.
    STEP = ptr_size
    ptr_fmt = arch.pointer_format
    i32_fmt = f"{endian}i"

    # Determine the maximum field offset we need to read.
    max_field = pgd_byte_offset + ptr_size
    if mm_count_off is not None:
        max_field = max(max_field, mm_count_off + 4)
    if mm_users_off is not None:
        max_field = max(max_field, mm_users_off + 4)
    if mmlist_off is not None:
        max_field = max(max_field, mmlist_off + ptr_size)

    scan_start = max(0, init_task_phys - _INIT_MM_SCAN_RADIUS)
    scan_size = 2 * _INIT_MM_SCAN_RADIUS
    need = scan_size + max_field

    # Resolved before the read, because a window the architecture declines to
    # state is not something the scan can work around: every slot would fail the
    # filter below, at the cost of an 8 MB read on the way to the same answer.
    # The cause is filed as the no-candidate one rather than under a fifth
    # constant, because that is precisely what happened -- the window admitted
    # nothing -- and a caller composing a refusal needs the outcome, not the
    # internal reason the bound was unavailable. The slots hold runtime
    # pointers, so the window is moved by *kaslr_shift* when the architecture
    # admits it (`runtime_kernel_image_va_range`); None keeps the link window.
    image_window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=kernel_version
    )
    if image_window is None:
        if refusal_sink is not None:
            refusal_sink.append(
                INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size),
            )
        return None
    image_lo, image_hi = image_window

    # Widest first, narrowing only on a read that failed outright. The refusal,
    # if every radius fails, names the widest attempt: that is the window the
    # scan wanted, and reporting the fallback's smaller span would understate
    # what is missing from the dump.
    window = b""
    for radius in _INIT_MM_SCAN_RADII:
        attempt_start = max(0, init_task_phys - radius)
        try:
            window = dump.read(attempt_start, 2 * radius + max_field)
        except Exception:
            continue
        scan_start, scan_size = attempt_start, 2 * radius
        break
    else:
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
    #: Candidates that carry the expected pgd but do not head their own
    #: mmlist -- ``tboot_mm`` and anything else statically initialised from
    #: ``init_mm``. Kept so the refusal can name them rather than report a
    #: bare zero, which would read as "the window was empty".
    unlinked_twins: list[InitMmCandidate] = []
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
        if candidate_sink is not None:
            candidate_sink.append(candidate)
        if candidate.confirmed:
            # The pgd got it this far and cannot get it further: `tboot_mm`
            # carries the same one. Only the list-head invariant separates
            # them, and it runs here rather than in the filter above because
            # it may cost a second read and only a pgd match earns that.
            if mmlist_off is None or _heads_its_own_list(
                arch.mask_pointer(candidate.mm_va + mmlist_off),
                arch.mask_pointer(
                    _struct.unpack_from(ptr_fmt, window, off + mmlist_off)[0]
                ),
                ptr_size,
                read_ptr_at_va,
            ):
                confirmed.append(candidate)
            else:
                unlinked_twins.append(candidate)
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
        if not confirmed and unlinked_twins:
            # Every pgd match was a static twin. Saying "0 of N candidates
            # carry pgd X" here would be false -- they all carried it -- and
            # would send an operator looking for a missing candidate instead
            # of at the one the window actually holds. R23.
            cause = INIT_MM_SCAN_UNLINKED_TWIN_WARNING.format(
                count=len(unlinked_twins),
                passing=passing,
                pgd=expected_pgd_va,
                addresses=", ".join(
                    f"{c.mm_va:#x}" for c in unlinked_twins
                ),
            )
        else:
            cause = INIT_MM_SCAN_NOT_CONFIRMED_WARNING.format(
                len(confirmed), passing, expected_pgd_va,
            )
        # The log line carries the headline the refusals supply themselves.
        logger.warning("init_mm not confirmed: %s", cause)
        if refusal_sink is not None:
            refusal_sink.append(cause)
        return None

    if nearest is not None:
        # Same single-source-of-truth rule the confirmed path follows: the
        # sink and the log must not be able to drift apart on why this
        # declined, so both render one string. R39.
        cause = INIT_MM_UNCONFIRMED_WARNING.format(
            passing, nearest.mm_va, nearest.pgd_va, nearest.distance,
        )
        logger.info("init_mm not identified: %s", cause)
        if refusal_sink is not None:
            refusal_sink.append(cause)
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

    It therefore also passes no ``mmlist_off``, and R23's ``tboot_mm`` gate
    never runs here. That is not an oversight left open: the gate only ever
    filters candidates that already matched an ``expected_pgd_va``, and this
    entry point has none to give it. As of R23 it has no production caller at
    all -- ``synthesize_data_symbols`` reaches `_scan_for_init_mm` directly --
    so what it exercises is the nearest-candidate contract itself, and its
    tests are the only thing holding that contract in place.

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


def _has_module_state(
    dump: MemoryDump, arch: ArchDefinition, mod_list_phys: int, mod_list_off: int, state_off: int,
) -> bool:
    """Whether the `struct module` whose `list` is at *mod_list_phys* holds a valid ``state``.

    A ring check alone cannot tell a module from a structure that keeps a
    name at the same offset from its list entry: on Pixel 7 Android the USB
    FunctionFS ``ffs_devices`` ring ("ptp", "mtp", "adb") passed every other
    check and was published as `modules` (R249). Its slot at ``state`` holds
    a kernel pointer, never a small enum value. ``enum module_state`` (LIVE,
    COMING, GOING, UNFORMED, unchanged since 3.7) shares its bound with the
    carve in `recovery.module_list`.
    """
    try:
        raw = dump.read(mod_list_phys - mod_list_off + state_off, 4)
        state = struct.unpack(f"{arch.endianness.value}I", raw)[0]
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
    and is image-resident by definition.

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
    import struct as _struct

    name_len = _module_name_len(ptr_size)
    seen: set[int] = set()
    entry_va = first_entry_va
    for count in range(1, _MAX_MODULE_RING + 1):
        # Members only -- the loop returns on the sentinel before reaching
        # here, so the sentinel's own image residency never disqualifies it.
        if in_image(entry_va):
            return None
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
        if mod_state_off is not None and not _has_module_state(
            dump, arch, entry_phys, mod_list_off, mod_state_off,
        ):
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
        dump, arch, _page_memo_translator(va_to_phys, arch.page_size),
        mod_list_off=mod_list_off, mod_name_off=mod_name_off, in_image=in_image,
        prev_off=_list_prev_off(arch, list_prev_off), state_off=mod_state_off,
    )
    # `ring_length` rejects an image-resident first entry before anything else;
    # asked here once per distinct value instead of once per candidate.
    def first_entry_ok(word: int) -> bool:
        return not in_image(word) and (has_regime is None or has_regime(word))

    validating: list[int] = []
    for ranges in _modules_scan_stages(init_task_phys, extra_ranges, arch.pointer_size):
        validating = _validating_module_heads(
            dump, arch, probe, ranges, va_pa_delta=va_pa_delta, next_ok=first_entry_ok,
        )
        if validating:
            break
    if validated_sink is not None:
        validated_sink.extend(validating)
    return _single_validating_ring(validating, refusal_sink)


def _validating_module_heads(
    dump: MemoryDump, arch: ArchDefinition, probe: _ModuleRingProbe,
    ranges: Sequence[tuple[int, int]], *, va_pa_delta: int,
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
            candidate_phys, candidate_va, ring_len,
        )
    return validating


def _page_memo_translator(
    va_to_phys: Callable[[int], int | None], page_size: int,
) -> Callable[[int], int | None]:
    """*va_to_phys*, memoised per page for the lifetime of one scan.

    Keyed on ``va >> page_shift``; the value is the page's physical base, or
    None for a page that did not translate. Every regime ``translate`` answers
    maps whole pages, so the first VA asked on a page settles every other VA
    on it, and the ring probe stops re-walking page tables per candidate slot
    -- the walks were most of the window scan's cost. Built per invocation,
    never shared: a memo outliving the scan would outlive the translator's
    own state.
    """
    page_shift = page_size.bit_length() - 1
    offset_mask = page_size - 1
    page_bases: dict[int, int | None] = {}

    def translate(va: int) -> int | None:
        page = va >> page_shift
        if page not in page_bases:
            phys = va_to_phys(va)
            page_bases[page] = None if phys is None else phys - (va & offset_mask)
        base = page_bases[page]
        return None if base is None else base + (va & offset_mask)

    return translate


def _page_memo_in_image_by_walk(
    translator: VirtualTranslator, page_size: int,
) -> Callable[[int], bool]:
    """`VirtualTranslator.in_image_by_walk` with its walks memoised per page.

    The same answer for every *va*: a walk maps whole pages, so the walked
    address of any VA on a page is the page's walked base plus its offset
    (`_page_memo_translator`). The ``modules`` scan asks it of every
    in-window ring member, and without the memo each one re-walked the page
    tables. Build it per recovery; the memo must not outlive the walker.
    """
    walker, delta = translator.walker, translator.image_delta
    if walker is None or delta is None:
        return translator.in_image_by_walk
    walk = _page_memo_translator(walker.walk, page_size)
    mask = translator.arch.mask_pointer

    def in_image(va: int) -> bool:
        if not translator.in_image_window(va):
            return False
        masked = mask(va)
        walked = walk(masked)
        return walked is None or walked == masked - delta

    return in_image


def _single_validating_ring(
    validating: list[int], refusal_sink: list[str] | None,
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
    init_task_phys: int, extra_ranges: Sequence[tuple[int, int]], pointer_size: int,
) -> list[tuple[int, int]]:
    """Merged, pointer-aligned physical ``[start, end)`` ranges the scan reads."""
    legacy = (init_task_phys - _MODULES_LEGACY_RADIUS,
              init_task_phys + _MODULES_LEGACY_RADIUS)
    return merge_spans([
        (max(0, start - start % pointer_size), end)
        for start, end in (legacy, *extra_ranges) if end > start
    ])


def _modules_scan_stages(
    init_task_phys: int, extra_ranges: Sequence[tuple[int, int]], pointer_size: int,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """The legacy radius, then whatever *extra_ranges* add beyond it."""
    legacy = _modules_scan_ranges(init_task_phys, (), pointer_size)
    widened = _modules_scan_ranges(init_task_phys, extra_ranges, pointer_size)
    return legacy, _spans_outside(widened, legacy)


def _spans_outside(
    spans: Sequence[tuple[int, int]], excluded: Sequence[tuple[int, int]],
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
    dump: MemoryDump, arch: ArchDefinition, ranges: Sequence[tuple[int, int]],
    *, next_ok: Callable[[int], bool] | None = None,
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
                yield (chunk_start + index * arch.pointer_size,
                       arch.mask_pointer(words[index]),
                       arch.mask_pointer(words[index + 1]))


def _read_words(
    dump: MemoryDump, arch: ArchDefinition, start: int, span: int,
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
    words: Sequence[int], arch: ArchDefinition,
    *, next_ok: Callable[[int], bool] | None = None,
) -> list[int]:
    """Indices ``i`` where ``words[i]`` and ``words[i + 1]`` are both kernel VAs.

    *next_ok*, when given, must also accept ``words[i]``; it is asked once per
    distinct value, so it costs set-building time rather than a call per slot.
    """
    kernel_values = {
        word for word in set(words) if word and arch.is_kernel_va(word)
    }
    next_values = (kernel_values if next_ok is None
                   else {word for word in kernel_values if next_ok(word)})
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
        ``list_head`` in ``.data``.
        """
        if self.in_image(first_va):
            return None
        first_phys = self.va_to_phys(first_va)
        if first_phys is None or first_phys < 0:
            return None
        if self._read_ptr(first_phys + self.prev_off) != head_va:
            return None
        name = _read_module_name(
            self.dump, first_phys, self.mod_list_off, self.mod_name_off,
            _module_name_len(self.arch.pointer_size),
        )
        if name is None or not _is_plausible_module_name(name):
            return None
        return _walk_module_ring(
            self.dump, self.arch, head_va, first_va,
            ptr_fmt=self.arch.pointer_format, ptr_size=self.arch.pointer_size,
            va_to_phys=self.va_to_phys, mod_list_off=self.mod_list_off,
            mod_name_off=self.mod_name_off, in_image=self.in_image,
            mod_state_off=self.state_off,
        )

    def accepts_head(self, head_va: int) -> bool:
        """Whether the ring headed at *head_va* reads as loaded modules."""
        first = self.read_ptr_at_va(head_va)
        return first is not None and self.ring_length(head_va, first) is not None

    def read_ptr_at_va(self, va: int) -> int | None:
        """The pointer stored at *va* (`decode_pointer`: 0 for NULL), or None."""
        phys = self.va_to_phys(va)
        return None if phys is None or phys < 0 else self._read_ptr(phys)

    def _read_ptr(self, phys: int) -> int | None:
        return decode_pointer(read_phys_or_none(self.dump, phys, self.arch.pointer_size),
                              self.arch)
