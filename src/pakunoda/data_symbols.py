"""Synthesize data symbols by following pointers from init_task.

Reads pointer fields in init_task (using BTF field offsets) from
physical memory, follows pointer chains to discover related kernel
globals (init_files, init_mm, swapper_pg_dir, init_net, modules, and
the namespace and credential family around init_pid_ns), and
de-shifts the runtime VAs to produce ISF symbol addresses.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.recovery.fingerprints import (
    NEVER_ASSIGNED_SIGNATURES as NEVER_ASSIGNED_SIGNATURES,
)
from pakunoda.recovery.ftrace_mod_maps import (
    FTRACE_MOD_MAPS_NO_BODY_WARNING as FTRACE_MOD_MAPS_NO_BODY_WARNING,
)
from pakunoda.recovery.idt_descr import (
    recover_idt_table_via_descr as recover_idt_table_via_descr,
)
from pakunoda.recovery.kobject import (
    recover_module_kset as recover_module_kset,
)
from pakunoda.recovery.notifier_heads import (
    KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING as KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING,
)
from pakunoda.recovery.tty_drivers import (
    TTY_DRIVERS_NO_BODY_WARNING as TTY_DRIVERS_NO_BODY_WARNING,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.hardware_anchors import AnchorResult


# One block per module, kept in isort's order by hand: with `combine-as-imports`
# off (the default), isort would split every `X as X` re-export into a statement
# of its own.
# isort: off
from pakunoda.symbol_synthesis.code_reads import (
    _TEXT_TIER_MIN_UNEXPORTED as _TEXT_TIER_MIN_UNEXPORTED,
    _executable_predicate as _executable_predicate,
    _function_reader as _function_reader,
    _has_at_least as _has_at_least,
    _KernelFunctions as _KernelFunctions,
    _KernelSweptBodies as _KernelSweptBodies,
    _swept_bodies as _swept_bodies,
    _text_symbol_starts as _text_symbol_starts,
    _TextSymbolStarts as _TextSymbolStarts,
)
from pakunoda.symbol_synthesis.config_gate import (
    config_inapplicable_symbols as config_inapplicable_symbols,
    static_objects_missing as static_objects_missing,
)
from pakunoda.symbol_synthesis.frames import (
    TranslationFacts,
    _KaslrFrame as _KaslrFrame,
)
from pakunoda.symbol_synthesis.function_tables import (
    FINGERPRINTS_NO_SYMBOLS_WARNING as FINGERPRINTS_NO_SYMBOLS_WARNING,
)
from pakunoda.symbol_synthesis.hardware import (
    HARDWARE_ANCHOR_NOT_CARVED_SILENCE as HARDWARE_ANCHOR_NOT_CARVED_SILENCE,
    HARDWARE_ANCHOR_OTHER_TABLE_SILENCE as HARDWARE_ANCHOR_OTHER_TABLE_SILENCE,
    HARDWARE_ANCHOR_UNTRANSLATED_SILENCE as HARDWARE_ANCHOR_UNTRANSLATED_SILENCE,
    HARDWARE_TABLE_WITHHELD_WARNING as HARDWARE_TABLE_WITHHELD_WARNING,
    IDT_DESCR_NO_WINDOW_SILENCE as IDT_DESCR_NO_WINDOW_SILENCE,
    IDT_ROUTES_DISAGREE_SILENCE as IDT_ROUTES_DISAGREE_SILENCE,
    IDT_TABLE_SYMBOL as IDT_TABLE_SYMBOL,
    _HardwareAnchorSupply as _HardwareAnchorSupply,
    _idt_descr_derivation as _idt_descr_derivation,
    _idt_handler_names as _idt_handler_names,
    _image_va_for_phys as _image_va_for_phys,
    _reconcile_table_routes as _reconcile_table_routes,
    _recover_hardware_anchor_table as _recover_hardware_anchor_table,
    _recover_hardware_table as _recover_hardware_table,
)
from pakunoda.symbol_synthesis.init_mm import (
    _MAX_WALKER_TESTED_PGDS as _MAX_WALKER_TESTED_PGDS,
    INIT_MM_NOT_IDENTIFIED_WARNING as INIT_MM_NOT_IDENTIFIED_WARNING,
    INIT_MM_WITHDRAWN_WARNING as INIT_MM_WITHDRAWN_WARNING,
    SWAPPER_PG_DIR_DECLINED_WARNING as SWAPPER_PG_DIR_DECLINED_WARNING,
    _confirm_init_mm_by_walker as _confirm_init_mm_by_walker,
    _mm_heads_own_list as _mm_heads_own_list,
    _sole_working_root as _sole_working_root,
)
from pakunoda.symbol_synthesis.init_mm_scan import (
    _INIT_MM_SCAN_RADII as _INIT_MM_SCAN_RADII,
    _INIT_MM_SCAN_RADIUS as _INIT_MM_SCAN_RADIUS,
    INIT_MM_SCAN_NO_CANDIDATE_WARNING as INIT_MM_SCAN_NO_CANDIDATE_WARNING,
    INIT_MM_SCAN_NOT_CONFIRMED_WARNING as INIT_MM_SCAN_NOT_CONFIRMED_WARNING,
    INIT_MM_SCAN_TRUNCATED_WARNING as INIT_MM_SCAN_TRUNCATED_WARNING,
    INIT_MM_SCAN_UNLINKED_TWIN_WARNING as INIT_MM_SCAN_UNLINKED_TWIN_WARNING,
    INIT_MM_SCAN_UNREADABLE_WARNING as INIT_MM_SCAN_UNREADABLE_WARNING,
    INIT_MM_UNCONFIRMED_WARNING as INIT_MM_UNCONFIRMED_WARNING,
    InitMmCandidate as InitMmCandidate,
    _heads_its_own_list as _heads_its_own_list,
    _scan_for_init_mm as _scan_for_init_mm,
    _scan_for_kernel_pgd as _scan_for_kernel_pgd,
)
from pakunoda.symbol_synthesis.iomem import (
    _IOMEM_CHILD_NAME_MAX as _IOMEM_CHILD_NAME_MAX,
    _IOMEM_SCAN_RADIUS as _IOMEM_SCAN_RADIUS,
    IOMEM_CHILDREN_BROKEN_SILENCE as IOMEM_CHILDREN_BROKEN_SILENCE,
    IOMEM_CHILDREN_NO_BTF_SILENCE as IOMEM_CHILDREN_NO_BTF_SILENCE,
    IOMEM_CHILDREN_NO_CANDIDATE_SILENCE as IOMEM_CHILDREN_NO_CANDIDATE_SILENCE,
    IOMEM_CHILDREN_TOO_FEW_SILENCE as IOMEM_CHILDREN_TOO_FEW_SILENCE,
    IOMEM_NO_BTF_SILENCE as IOMEM_NO_BTF_SILENCE,
    IOMEM_ODD_FIELD_WIDTH_SILENCE as IOMEM_ODD_FIELD_WIDTH_SILENCE,
    IOMEM_SCAN_AMBIGUOUS_SILENCE as IOMEM_SCAN_AMBIGUOUS_SILENCE,
    IOMEM_SCAN_NO_CANDIDATE_SILENCE as IOMEM_SCAN_NO_CANDIDATE_SILENCE,
    IOMEM_SCAN_UNREADABLE_SILENCE as IOMEM_SCAN_UNREADABLE_SILENCE,
    IomemStep as IomemStep,
    _iomem_children_derivation as _iomem_children_derivation,
    _iomem_field_offsets as _iomem_field_offsets,
    _iomem_step as _iomem_step,
    _is_all_ones as _is_all_ones,
    _recover_iomem_resource as _recover_iomem_resource,
    _resource_tree_offsets as _resource_tree_offsets,
    _scan_for_iomem_resource as _scan_for_iomem_resource,
)
from pakunoda.symbol_synthesis.log_buf import (
    LOG_BUF_NO_SYMBOLS_WARNING as LOG_BUF_NO_SYMBOLS_WARNING,
)
from pakunoda.symbol_synthesis.mod_tree import (
    MOD_TREE_NOT_APPLICABLE_WARNING as MOD_TREE_NOT_APPLICABLE_WARNING,
    published_module_window as published_module_window,
)
from pakunoda.symbol_synthesis.module_ring import (
    _MAX_MODULE_RING as _MAX_MODULE_RING,
    MODULES_AMBIGUOUS_WARNING as MODULES_AMBIGUOUS_WARNING,
    _has_module_state as _has_module_state,
    _is_plausible_module_name as _is_plausible_module_name,
    _kernel_pointer_pairs as _kernel_pointer_pairs,
    _module_name_len as _module_name_len,
    _ModuleRingProbe as _ModuleRingProbe,
    _modules_scan_ranges as _modules_scan_ranges,
    _modules_scan_stages as _modules_scan_stages,
    _read_module_name as _read_module_name,
    _scan_for_modules_list as _scan_for_modules_list,
    _spans_outside as _spans_outside,
    _walk_module_ring as _walk_module_ring,
)
from pakunoda.symbol_synthesis.modules import (
    MODULES_NO_BTF_WARNING as MODULES_NO_BTF_WARNING,
    MODULES_PROC_CHAIN_NOTE as MODULES_PROC_CHAIN_NOTE,
    MODULES_ROUTES_DISAGREE_WARNING as MODULES_ROUTES_DISAGREE_WARNING,
    MODULES_SYMBOL_GET_CHAIN_NOTE as MODULES_SYMBOL_GET_CHAIN_NOTE,
    MODULES_UNREACHABLE_WARNING as MODULES_UNREACHABLE_WARNING,
    MODULES_WITHHELD_WARNING as MODULES_WITHHELD_WARNING,
    MODULES_XREF_OUTSIDE_RIVALS_NOTE as MODULES_XREF_OUTSIDE_RIVALS_NOTE,
    _ExtraModulesBodies as _ExtraModulesBodies,
    _gated_extra_bodies as _gated_extra_bodies,
    _merged_extra_bodies as _merged_extra_bodies,
    _modules_by_xref as _modules_by_xref,
    _proc_modules_bodies as _proc_modules_bodies,
    _recover_modules as _recover_modules,
    _symbol_get_bodies as _symbol_get_bodies,
)
from pakunoda.symbol_synthesis.mount_hash import (
    _mount_membership_for as _mount_membership_for,
    _mount_membership_inputs as _mount_membership_inputs,
)
from pakunoda.symbol_synthesis.namespaces import (
    PID_NAMESPACE_CHILD_REAPER_WARNING as PID_NAMESPACE_CHILD_REAPER_WARNING,
    PID_NAMESPACE_LEVEL_WARNING as PID_NAMESPACE_LEVEL_WARNING,
    PID_NAMESPACE_UNREADABLE_WARNING as PID_NAMESPACE_UNREADABLE_WARNING,
    PidUserNsStep as PidUserNsStep,
    _init_pid_ns_sources as _init_pid_ns_sources,
    _namespace_steps as _namespace_steps,
    _published_derivation as _published_derivation,
    _recover_init_pid_ns as _recover_init_pid_ns,
    _recover_init_user_ns as _recover_init_user_ns,
    _recover_pid_and_user_ns_step as _recover_pid_and_user_ns_step,
    _reject_implausible_pid_namespace as _reject_implausible_pid_namespace,
    _upid_zero_namespace as _upid_zero_namespace,
)
from pakunoda.symbol_synthesis.phases import (
    _Gaps,
    _TableEvidence,
)
from pakunoda.symbol_synthesis.pointer_chains import (
    NsproxyChain as NsproxyChain,
    _dereference as _dereference,
    _follow_nsproxy_to_init_net as _follow_nsproxy_to_init_net,
    _init_task_pointer as _init_task_pointer,
)
from pakunoda.symbol_synthesis.post_merge import (
    PostMergeContext as PostMergeContext,
    post_merge_context as post_merge_context,
)
from pakunoda.symbol_synthesis.proc_net import (
    PROC_NET_NO_MODULES_REFUSAL as PROC_NET_NO_MODULES_REFUSAL,
    SEQ_AFINFO_NO_ANCHOR_WARNING as SEQ_AFINFO_NO_ANCHOR_WARNING,
    ProcNetAnchors as ProcNetAnchors,
    ProcNetRecovery as ProcNetRecovery,
    _proc_net_inputs as _proc_net_inputs,
    _proc_net_wanted as _proc_net_wanted,
    recover_proc_net_symbols as recover_proc_net_symbols,
    report_capture_specific as report_capture_specific,
)
from pakunoda.symbol_synthesis.readers import (
    _page_memo_in_image_by_walk as _page_memo_in_image_by_walk,
    _page_memo_translator as _page_memo_translator,
    _PageMemo as _PageMemo,
    _phys_reader as _phys_reader,
    _VaReader as _VaReader,
    page_memoised_reader as page_memoised_reader,
)
from pakunoda.symbol_synthesis.reporting import (
    UNEXPLAINED_ABSENCE_WARNING as UNEXPLAINED_ABSENCE_WARNING,
    _adopt_recovered as _adopt_recovered,
    _Publication as _Publication,
    _RefusalReporter as _RefusalReporter,
)
from pakunoda.symbol_synthesis.sources import (
    CORROBORATION_DISAGREEMENT_WARNING as CORROBORATION_DISAGREEMENT_WARNING,
    CORROBORATION_NO_SOURCE_WARNING as CORROBORATION_NO_SOURCE_WARNING,
    CORROBORATION_SINGLE_SOURCE_WARNING as CORROBORATION_SINGLE_SOURCE_WARNING,
    NO_IMAGE_WINDOW_SILENCE as NO_IMAGE_WINDOW_SILENCE,
    OFF_IMAGE_SILENCE as OFF_IMAGE_SILENCE,
    STATIC_GLOBAL_WITHHELD_WARNING as STATIC_GLOBAL_WITHHELD_WARNING,
    DerivationSource as DerivationSource,
    _corroborate as _corroborate,
    _only_if_image_resident as _only_if_image_resident,
)
from pakunoda.symbol_synthesis.static_objects import (
    STATIC_OBJECT_PROVENANCE_KEY as STATIC_OBJECT_PROVENANCE_KEY,
    StaticObjectOutcome as StaticObjectOutcome,
    StaticObjectRecovery as StaticObjectRecovery,
    _ftrace_mod_maps_route as _ftrace_mod_maps_route,
    _keyboard_route as _keyboard_route,
    _StaticObjectInputs as _StaticObjectInputs,
    _tty_route as _tty_route,
    recover_static_objects as recover_static_objects,
    resolve_static_objects as resolve_static_objects,
)
from pakunoda.symbol_synthesis.superblocks import (
    _recover_sockfs_ops_step as _recover_sockfs_ops_step,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    COMPLETION_TARGETS as COMPLETION_TARGETS,
    FTRACE_MOD_MAPS as FTRACE_MOD_MAPS,
    KEYBOARD_NOTIFIER_LIST as KEYBOARD_NOTIFIER_LIST,
    MOD_TREE as MOD_TREE,
    OPTIONAL_SYNTHESIZABLE_SYMBOLS as OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    PROC_NET_OPTIONAL as PROC_NET_OPTIONAL,
    PROG_IDR as PROG_IDR,
    SCHED_CLASS_SYMBOLS as SCHED_CLASS_SYMBOLS,
    STATIC_OBJECT_OPTIONAL as STATIC_OBJECT_OPTIONAL,
    STATIC_OBJECT_TIER_SYMBOLS as STATIC_OBJECT_TIER_SYMBOLS,
    SYNTHESIZABLE_SYMBOLS as SYNTHESIZABLE_SYMBOLS,
    TIMEKEEPING_SYMBOLS as TIMEKEEPING_SYMBOLS,
    TTY_DRIVERS as TTY_DRIVERS,
)
from pakunoda.symbol_synthesis.synthesis import (
    SynthesisRequest,
    synthesize,
)
from pakunoda.symbol_synthesis.table_end import (
    _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS as _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS,
    SYS_CALL_TABLE_END_MARKER_NOTE as SYS_CALL_TABLE_END_MARKER_NOTE,
    VDSO_MAPPING_END_MARKED_REFUSAL as VDSO_MAPPING_END_MARKED_REFUSAL,
    VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL as VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL,
    _end_is_marked as _end_is_marked,
    _end_marker as _end_marker,
    _layered_get as _layered_get,
    _layered_items as _layered_items,
    _recover_sys_call_table_end_step as _recover_sys_call_table_end_step,
    _TableEndInputs as _TableEndInputs,
)
from pakunoda.symbol_synthesis.text_bounds import (
    ETEXT_NO_READER_WARNING as ETEXT_NO_READER_WARNING,
    recover_etext_symbol as recover_etext_symbol,
    recover_text_symbol as recover_text_symbol,
    text_bound_gap as text_bound_gap,
)
from pakunoda.symbol_synthesis.timekeeping import (
    TIMEKEEPING_NO_LAYOUT_WARNING as TIMEKEEPING_NO_LAYOUT_WARNING,
    TIMEKEEPING_NO_SYMBOLS_WARNING as TIMEKEEPING_NO_SYMBOLS_WARNING,
    TIMEKEEPING_REFUSED_WARNING as TIMEKEEPING_REFUSED_WARNING,
    TIMEKEEPING_WITHHELD_WARNING as TIMEKEEPING_WITHHELD_WARNING,
    TimekeepingRecovery as TimekeepingRecovery,
    _TimekeepingReads as _TimekeepingReads,
    recover_timekeeping_symbols as recover_timekeeping_symbols,
    timekeeping_group_missing as timekeeping_group_missing,
)
from pakunoda.symbol_synthesis.translation import (
    _build_verified_walker as _build_verified_walker,
    _measure_text_extent as _measure_text_extent,
    _page_table_text_end as _page_table_text_end,
    _self_tested_translator as _self_tested_translator,
)
from pakunoda.symbol_synthesis.windows import (
    DATA_WINDOW_UNAVAILABLE_WARNING as DATA_WINDOW_UNAVAILABLE_WARNING,
)
# isort: on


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
    frame = _KaslrFrame(arch, kaslr_shift)
    out = _Publication(
        {},
        _RefusalReporter(warning_sink, needed, refusal_sink),
        frame.deshift,
        metadata_sink,
    )
    request = SynthesisRequest(
        TranslationFacts(
            vmcoreinfo=vmcoreinfo,
            inferred_va_bits=inferred_va_bits,
            kernel_version=kernel_version,
        ),
        _TableEvidence(symbols, ksymtab_values, ksymtab_table_va),
        _Gaps(symbols, force_proc_net, force_timekeeping),
        _HardwareAnchorSupply(hardware_anchor, carve_hardware_anchor),
        seek_hardware_tables,
    )
    return synthesize(dump, arch, init_task, btf_table, frame, out, request)
