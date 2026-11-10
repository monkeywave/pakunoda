"""``PipelineResult.metadata`` keys, provenance labels and fixed warning prose.

`pakunoda.pipeline` re-exports every name. Each ``#:`` comment documents a
key's shape and the invariant a reader may rely on.
"""

from __future__ import annotations

#: ``PipelineResult.metadata`` key holding the architecture cascade's verdict:
#: ``{"arch", "support", "endianness", "pointer_size", "machine", "resolved",
#: "needs_escalation", "decline_reason", "window_error", "conflicts", "caveats",
#: "explicit_arch", "claims"}``. Every value is a JSON-native primitive, because
#: `cli._extract_payload` hands ``result.metadata`` to ``json.dumps(...,
#: default=str)`` unchanged. Written on every discovery wave, including one where
#: every rung abstains: each rung's reason is the finding, and an absent key
#: means the tier never ran.
ARCH_VERDICT_KEY = "arch_verdict"

#: ``PipelineResult.metadata`` key holding the capability gaps of the
#: architecture the run **bound**, as ``{"arch", "detail", "gaps", "caveats"}``.
#: Unlike `ARCH_VERDICT_KEY`'s ``caveats`` (the cascade's architecture, which is
#: bound only when nothing above it answered), this names the object that
#: translated addresses. Written on every discovery wave, so an absent key means
#: the wave never ran rather than "no gaps". A gap is a caveat on the profile,
#: never a verdict that the architecture is unusable; the main case is
#: ``X86_32Arch(pae=True)``, whose `X86_32Arch.paging_format` declines.
ARCH_CAVEATS_KEY = "arch_caveats"

#: ``PipelineResult.metadata`` key holding every data symbol recovered from
#: memory content, before the merge that lets kallsyms win. Where both answer,
#: the ISF shows only kallsyms' value, so this is the only place the recovered
#: value can be compared against kallsyms.
SYNTHESIZED_SYMBOLS_KEY = "synthesized_symbols"

#: ``PipelineResult.metadata`` key holding ``{symbol: reason}`` for every data
#: symbol the memory-content recovery deliberately declined to produce. A
#: refusal reaches ``result.warnings`` only when the symbol was missing, which
#: is never true of a run that re-derives symbols kallsyms already carries.
SYMBOL_REFUSALS_KEY = "symbol_refusals"

#: ``PipelineResult.metadata`` key holding the kallsyms addresses of the
#: synthesizable symbols *as they stood before the data-symbol merge*
#: (`pipeline_stages.synthesis.absorb_data_symbols`). Without it "the recovery
#: reproduced kallsyms' answer" and "the merge copied the recovery's answer into
#: an empty slot" produce the same emitted address.
KALLSYMS_PRE_MERGE_KEY = "kallsyms_symbols_pre_merge"

#: ``PipelineResult.metadata`` key holding the synthesizable names a tier
#: *below* kallsyms had already written into the shared table when
#: `KALLSYMS_PRE_MERGE_KEY` was stamped -- the names that snapshot excludes.
#: Published so contamination of the oracle is a reported number, not an
#: unchecked assumption.
PRE_MERGE_TIER_SUPPLIED_KEY = "pre_merge_tier_supplied"

#: ``PipelineResult.metadata`` key holding the sorted names withheld from the
#: symbol table handed to `synthesize_data_symbols` -- see
#: `_blind_to_completion_targets`. Written only under
#: `PakunodaConfig.verify_data_symbol_recovery`; its presence records that the
#: verification run's recoveries ran blind to the oracle.
COMPLETION_BLINDED_NAMES_KEY = "completion_blinded_names"

#: ``PipelineResult.metadata`` key holding what `synthesize_init_task_va`
#: produced: ``{"va", "phys", "va_to_pa_delta"}``. Present whenever the anchor
#: was computed, including under ``verify_data_symbol_recovery`` when kallsyms
#: already names ``init_task``. Every memory-content recovery is positioned by
#: this VA and delta, so comparing it against kallsyms is how a wrong anchor
#: (for example one on another copy of the kernel image) is noticed.
INIT_TASK_ANCHOR_KEY = "init_task_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a page-cache System.map, as opposed to
#: `SystemMapFacts.symbols`, which holds every name the map resolved. Both
#: tiers land at the same emitted address, so only this key attributes a
#: symbol to the System.map rather than to kallsyms.
SYSTEM_MAP_ADOPTED_KEY = "system_map_adopted"

#: ``PipelineResult.metadata`` key for the per-page-verified System.map residue
#: tier (`recovery.system_map_residue`): its ``symbols`` are the names adopted,
#: the rest is the carve's account (pages scanned / validated / rejected as
#: another build, refusals, seconds). Present only when the tier ran.
SYSTEM_MAP_RESIDUE_KEY = "system_map_residue_provenance"

#: The provenance label `_adopt_gap_symbols` logs and `VMCOREINFO_ADOPTED_KEY`
#: records for the vmcoreinfo tier, named once so the log line and the metadata
#: cannot drift apart (as `SYSTEM_MAP_PROVENANCE` does for the System.map tier).
VMCOREINFO_PROVENANCE = "vmcoreinfo"

#: Tier labels for the two synthesis tiers without a recovery module of their
#: own: the `--research` algorithms and the pointer-following data-symbol
#: synthesis. Both fill gaps through `_adopt_gap_symbols`.
RESEARCH_PROVENANCE = "research"
POINTER_FOLLOWING_PROVENANCE = "pointer-following"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: /proc/net tier (`PROC_NET_TIER`): ``{"provenance",
#: "missing_before", "symbols", "refusals"}``, present only when the tier ran.
#: Not in `ADOPTED_SYMBOL_KEYS`: it runs after the synthesis and its pre-merge
#: oracle snapshot, so it cannot contaminate either.
PROC_NET_PROVENANCE = "proc-net-walk"
PROC_NET_OBJECTS_KEY = "proc_net_objects_provenance"

#: Recorded under `PROC_NET_OBJECTS_KEY` when the tier was wanted but could
#: not start.
PROC_NET_NO_INIT_NET = "the merged table holds no 'init_net' to start the /proc/net walk from"
PROC_NET_NO_ANCHOR = "no init_task anchor could be computed to translate the walk"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: timekeeper tier (`TIMEKEEPING_TIER`): ``{"provenance",
#: "symbols", "refusals"}`` (plus ``"refusal"`` when it could not start),
#: present only when the tier ran. Like `PROC_NET_OBJECTS_KEY` it runs after
#: the synthesis and its oracle snapshot, so it contaminates neither.
TIMEKEEPING_PROVENANCE = "timekeeping-routes"
TIMEKEEPING_OBJECTS_KEY = "timekeeping_objects_provenance"
TIMEKEEPING_NO_ANCHOR = "no init_task anchor could be computed to read the timekeeper"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: static-object tier (`STATIC_OBJECTS_TIER`): ``{"provenance",
#: "missing_before", "symbols", "refusals", "routes"}`` (plus ``"refusal"``
#: when it could not start), present only when the tier ran. Like
#: `TIMEKEEPING_OBJECTS_KEY` it runs after the synthesis and its oracle
#: snapshot, so it contaminates neither.
STATIC_OBJECTS_PROVENANCE = "static-object-routes"
STATIC_OBJECTS_KEY = "static_objects_tier"
STATIC_OBJECTS_NO_ANCHOR = "no init_task anchor could be computed to read the static objects"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: `_text` tier (`merged_tiers._merge_text_symbol`): ``{"provenance", "symbols",
#: "refusal"?}``, present only when the table lacked `_text` but named `_stext`.
TEXT_FROM_STEXT_PROVENANCE = "text-from-stext"
TEXT_FROM_STEXT_KEY = "text_from_stext_tier"
TEXT_FROM_STEXT_DECLINED = "the architecture could not confirm '_text' from '_stext'"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: `_etext` tier (`merged_tiers._merge_etext_symbol`): ``{"provenance", "symbols",
#: "refusal"?}``, present only when the table lacked `_etext` but named `_stext`.
ETEXT_KEY = "etext_tier"
ETEXT_NO_ANCHOR = "no init_task anchor could be computed to read core_kernel_text"

#: The BTF section that names the per-CPU variables. Every vmlinux built with
#: `CONFIG_DEBUG_INFO_BTF=y` carries it as a `BTF_KIND_DATASEC` whose secinfo
#: triples give each variable's offset from the start of the section, which is
#: how a Volatility ISF addresses a per-CPU symbol.
PERCPU_DATASEC_NAME = ".data..percpu"

#: The tier label for symbols taken from that DATASEC, and the
#: ``PipelineResult.metadata`` key recording which names it actually
#: contributed. Its own tier because it is the only symbol source that
#: survives *both* `CONFIG_KALLSYMS=n` and a kernel that exports nothing:
#: `runqueues` is not `EXPORT_SYMBOL`'d and is in `VOL3_REQUIRED_SYMBOLS`, so
#: on a stripped kernel BTF is the only place it comes from.
BTF_PERCPU_PROVENANCE = "btf-percpu-datasec"
BTF_PERCPU_ADOPTED_KEY = "btf_percpu_adopted"

#: ``PipelineResult.metadata`` key recording, on an architecture whose profile
#: addresses per-CPU variables by link VA (`ArchDefinition.
#: percpu_symbols_zero_based` False), the ``__per_cpu_start`` the one per-CPU
#: frame step (`_resolve_percpu_frame`) rebased both per-CPU tiers' offsets
#: onto -- or why none could be established, in which case every one of them
#: was dropped. One record per run, whichever tiers ran. See
#: `core.percpu_frame`.
PERCPU_SYMBOL_FRAME_KEY = "percpu_symbol_frame"

#: The tier label for globals placed through a whole-image DATASEC (pahole's
#: non-default ``global_var`` feature), and the ``PipelineResult.metadata`` key
#: recording, per section, the anchored base or the refusal. Written only when
#: the BTF carries such a section -- no shipped kernel does -- so every existing
#: profile stays byte-identical. See `core.datasec_globals`.
BTF_DATASEC_GLOBALS_PROVENANCE = "btf-datasec-globals"
BTF_DATASEC_GLOBALS_PROVENANCE_KEY = "datasec_globals_provenance"

#: The tier label for the per-CPU *exports* the ``__ksymtab`` carve names, as
#: distinct from `KSYMTAB_PROVENANCE` for the ordinary ones. The two are
#: addresses in different spaces -- a kernel VA and a byte offset into
#: `.data..percpu` -- so the merge log must label them apart.
KSYMTAB_PERCPU_PROVENANCE = "__ksymtab carve (per-CPU)"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a vmcoreinfo note; the same shape and reason
#: as `SYSTEM_MAP_ADOPTED_KEY`. Recorded even when the adopted list is empty: a
#: note that was accepted but filled no gap is a different state from one that
#: was rejected.
VMCOREINFO_ADOPTED_KEY = "vmcoreinfo_adopted"

#: ``PipelineResult.metadata`` key marking a profile whose *types* were
#: synthesized from a vmcoreinfo note's ``OFFSET()``/``SIZE()`` lines rather
#: than borrowed from a donor. Distinct from `VMCOREINFO_ADOPTED_KEY`, which
#: records symbols the note filled into an otherwise donor- or BTF-built table.
#: Present only when the vmcoreinfo-type leg produced the emitted profile.
VMCOREINFO_TYPES_PROVENANCE_KEY = "vmcoreinfo_types"

#: ``PipelineResult.metadata`` key recording the layout-recovery leg
#: (`layout_stage._try_layout_types`): every claim with its tier, source,
#: witnesses and replayable evidence, every refusal, both read reports and
#: the per-stage timings. Written whether the leg accepted or declined --
#: on a decline it carries ``"declined": <reason>`` so a later rung (the
#: donor gate) and the ``--json`` report can see what was pinned anyway.
LAYOUT_TYPES_KEY = "layout_types"

#: The provenance name the layout leg stamps into ``metadata.linux`` and
#: records under `LAYOUT_TYPES_KEY`: the layout was recovered from the image's
#: own static instances and task ring, not read from a note or a donor.
LAYOUT_TYPES_PROVENANCE = "layout_recovery"

#: `core.layout_claims.RecoveredLayout.regime` for the leg's one regime today:
#: kallsyms present (naming ``init_task``), BTF and DWARF absent.
LAYOUT_LEG_REGIME = "kallsyms_no_btf"

#: ``PipelineResult.metadata`` key for the structural probe's verdict on the
#: layout leg's candidate profile, the counterpart of `VMCOREINFO_TYPES_PROBE_KEY`.
LAYOUT_TYPES_PROBE_KEY = "layout_types_probe"

#: ``PipelineResult.metadata`` key for the structural probe's verdict on the
#: vmcoreinfo-types leg's candidate profile (`vmcoreinfo_leg`).
VMCOREINFO_TYPES_PROBE_KEY = "vmcoreinfo_types_probe"

#: The plugins the layout leg's profile must be ready for before it is emitted:
#: a profile that loads but cannot list processes is not an answer in this
#: regime. Checked through `document_plugin_readiness`, so the gate is the
#: contract table rather than a second list of member names. ``pstree`` is not
#: included: its contract lists ``task_struct.ptrace``, which neither Volatility
#: checkout's pstree reads, so requiring it would decline images for a member
#: nothing consumes.
LAYOUT_STAGE1_PLUGINS: tuple[str, ...] = ("linux.pslist.PsList",)

#: ``PipelineResult.metadata`` key holding the agreement between the emitted
#: types and the ``OFFSET()``/``SIZE()`` lines of the accepted note -- the only
#: type witness that does not come from an external profile. Recorded only when
#: a note was accepted (a note with no layout line records ``checked: 0``);
#: unlike `VMCOREINFO_ADOPTED_KEY` it is not written when no note was accepted,
#: since a not-applicable block on every image would drown the signal.
VMCOREINFO_LAYOUT_KEY = "vmcoreinfo_layout"

#: ``PipelineResult.metadata`` key holding ``{target: source}`` for every name
#: `_apply_symbol_aliases` materialised from `ArchDefinition.required_symbol_aliases`.
#: On x86_64 ``#define swapper_pg_dir init_top_pgt`` emits no kallsyms entry,
#: so without this key an aliased ``swapper_pg_dir`` would look scanned.
#: Recorded even when empty: "this architecture aliased nothing" differs from
#: "aliasing never ran". The bare ``{target: source}`` shape (rather than
#: ``{"provenance", "symbols"}``) keeps the per-target source, which on x86_64
#: names a kernel version (``init_top_pgt`` from 4.13, ``init_level4_pgt`` before).
SYMBOL_ALIASES_KEY = "symbol_aliases"

#: ``PipelineResult.metadata`` key holding the numeric facts of the carved
#: hardware anchor (``text_base``, ``text_base_phys``, ``kaslr_slide``,
#: ``confidence``, ``provenance``), mirroring `AnchorResult` on
#: `result.hardware_anchor` for a ``--json`` reader. The ``kaslr_slide`` is an
#: **upper bound, not a measurement**, published for audit only and never read
#: back: it over-states the true slide by the distance from ``_stext`` to the
#: interrupt-entry stubs, a per-build fact. See `AnchorResult.kaslr_slide` and
#: `kaslr._established_kaslr_slide`.
HARDWARE_ANCHOR_KEY = "hardware_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "named_count", "symbols", ...}`` for the ``__ksymtab`` carve.
#: Present whenever the carve found the table, so a located-but-unnamed table
#: (a PREL32 table found without a delta) is distinguishable from a rejected
#: one. ``named_count`` is every export the carve named, adopted or not.
KSYMTAB_ADOPTED_KEY = "ksymtab_adopted"

#: ``PipelineResult.metadata`` key holding ``{"delta", "source", "checked",
#: "agreements", "outcome"}``: what the image delta handed to the ``__ksymtab``
#: carve read back before the carve was allowed to name under it
#: (`kernel_tables._vetted_carve_image_delta`). Written whenever a delta
#: existed to vet; absent when the carve ran delta-free from the start.
KSYMTAB_DELTA_VET_KEY = "ksymtab_delta_vet"
#: `KSYMTAB_DELTA_VET_KEY` ``source``: the vmcoreinfo note's published delta.
KSYMTAB_DELTA_SOURCE_NOTE = "vmcoreinfo"
#: `KSYMTAB_DELTA_VET_KEY` ``source``: the port's build-time delta (i386 ``PAGE_OFFSET``).
KSYMTAB_DELTA_SOURCE_FIXED = "fixed_image_delta"
#: `KSYMTAB_DELTA_VET_KEY` ``outcome``: some checked name read back; the delta is used.
KSYMTAB_DELTA_AGREED = "agreed"
#: `KSYMTAB_DELTA_VET_KEY` ``outcome``: names were checkable and none read back.
KSYMTAB_DELTA_WITHHELD = "withheld"
#: `KSYMTAB_DELTA_VET_KEY` ``outcome``: no name to check; the delta is used unvetted.
KSYMTAB_DELTA_UNCHECKED = "unchecked"
#: Warned when the vet withholds the delta; the carve then runs located-only.
KSYMTAB_DELTA_WITHHELD_WARNING = "__ksymtab: image delta {:#x} withheld: nothing reads back at {}"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "named_count", "symbols"}`` for the ``__tracepoints_ptrs``
#: carve, on the same terms as `KSYMTAB_ADOPTED_KEY`: present whenever the carve
#: found the table, including one located without a delta that names nothing.
TRACEPOINTS_ADOPTED_KEY = "tracepoints_adopted"

#: ``PipelineResult.metadata`` key holding the ``__ksymtab`` carve's answers
#: beside kallsyms' own, for the two populations the carve produces. Written
#: only under `PakunodaConfig.verify_data_symbol_recovery`. Not merged into
#: `SYNTHESIZED_SYMBOLS_KEY` and its siblings: those are written after this
#: rung, are scoped to `SYNTHESIZABLE_SYMBOLS` (which the experiment scripts
#: assume), and carry no frame label, where this record needs two -- `exports`
#: in the link frame and `percpu` as byte offsets into `.data..percpu`.
KSYMTAB_VERIFICATION_KEY = "ksymtab_verification"

#: The same, for the BTF `.data..percpu` DATASEC tier, kept separate so a
#: disagreement is attributable to one tier. Written on the
#: `_percpu_section_is_linked_at_zero` decline path too, so an absent key means
#: the tier never ran.
BTF_PERCPU_VERIFICATION_KEY = "btf_percpu_verification"

#: The frame label for a comparison in the de-shifted link frame, as opposed to
#: `AddressClass.PERCPU_OFFSET.value` for one in section-relative offsets.
#: Spelt out in the record because scoring one frame against the other is
#: silent on x86_64 below 6.14 and fabricates mismatches everywhere else.
VERIFICATION_FRAME_LINK = "link"

#: How many names a verification record samples in its `missed_sample` /
#: `frame_conflicts` style lists. The full `carved` and `oracle` dicts are
#: published whole -- the scorer needs a cell per name -- but a list of
#: absences can be unbounded without being informative, and
#: `ground_truth_harness._is_small` drops a detail block that grows past its cap.
_VERIFY_SAMPLE = 64

#: Every ``(metadata key, field)`` naming symbols a tier *below* kallsyms
#: supplied. What a tier "already had from kallsyms" is the assembled table
#: minus these; without the subtraction a tier reads a predecessor's answer back
#: out of the shared dict and scores itself `exact` (the `__ksymtab` rung runs
#: before the DATASEC tier and, under `CONFIG_KALLSYMS_ALL=n`, supplies the
#: per-CPU names that tier would grade itself against).
ADOPTED_SYMBOL_KEYS: tuple[tuple[str, str], ...] = (
    (VMCOREINFO_ADOPTED_KEY, "symbols"),
    (SYSTEM_MAP_ADOPTED_KEY, "symbols"),
    (SYSTEM_MAP_RESIDUE_KEY, "symbols"),
    (KSYMTAB_ADOPTED_KEY, "symbols"),
    (KSYMTAB_ADOPTED_KEY, "percpu_symbols"),
    (BTF_PERCPU_ADOPTED_KEY, "symbols"),
    (TRACEPOINTS_ADOPTED_KEY, "symbols"),
)

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "digest", "fingerprint_size"}`` for the ``__bug_table`` carve.
#: A non-verbose table without source paths is still recorded, with
#: ``fingerprint_size == 0``, as distinct from a rejected carve. Present only on
#: the donor path, where the fingerprint's consumer (donor ranking) lives.
BUG_TABLE_KEY = "bug_table"

#: The ``__kcrctab`` carve's record lives under `recovery.kcrctab.KCRCTAB_KEY`
#: (shared with the donor selector, which reads it) and is shaped by
#: `_kcrctab_record`; its ``anchors`` are `donor_crc_index.CRC_ANCHOR_NAMES`,
#: the one home for the eleven exports a CRC-certified donor rung matches on.

#: Recorded when the ``__tracepoints_ptrs`` carve was not attempted because no
#: image VA/PA delta existed to name anything it might find. Distinct from
#: `TRACEPOINTS_NO_DELTA_WARNING`, which the carve emits after locating a table
#: and declining to name it: this one means the multi-minute full-dump sweep
#: never ran. Reached only when the demand gate is open;
#: `TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING` is checked first.
TRACEPOINTS_SKIPPED_NO_DELTA_WARNING = "__tracepoints_ptrs skipped: requires va_pa_delta"

#: Recorded when the ``__tracepoints_ptrs`` carve was not attempted because no
#: unsatisfied required symbol is in `core.constants.TRACEPOINTS_SUPPLIABLE`
#: and the tier is not forced. Checked before the delta precondition, so it
#: wins over `TRACEPOINTS_SKIPPED_NO_DELTA_WARNING`. The cost of the sweep it
#: avoids is recorded on `TRACEPOINTS_SUPPLIABLE`.
TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING = (
    "__tracepoints_ptrs skipped: no unsatisfied Vol3-required symbol is one "
    "the carve supplies (--force-recovery tracepoints runs it)"
)


#: ``PipelineResult.metadata`` key recording the module-list recovery's outcome:
#: ``{"address", "provenance"}`` when the ``modules`` head was adopted, or
#: ``{"refused": reason}`` when it declined. A refusal is the common case on the
#: no-BTF branch -- ``struct module`` lives in vmalloc, untranslatable without a
#: page-table walker this branch lacks -- so it is recorded as a state distinct
#: from the recovery never having been attempted.
MODULES_SYMBOL_KEY = "modules_symbol"

#: Warning, and the ``{"skipped": ...}`` record under `MODULES_SYMBOL_KEY`, when the
#: ``struct module`` sweep is not run because kallsyms already named ``modules``.
#: ``--force-recovery ksymtab`` overrides it, the sweep being that rung's follow-up.
MODULES_SKIPPED_ALREADY_NAMED_WARNING = (
    "modules sweep skipped: the table already names modules (--force-recovery ksymtab runs it)"
)


#: Key inside the `PAKUNODA_PROVENANCE_KEY` block holding the donor's identity
#: and its original producer.
DONOR_PROVENANCE_KEY = "donor_profile"

#: Key inside the `PAKUNODA_PROVENANCE_KEY` block stating the KASLR slide the
#: run measured, as a hex string. On the donor leg the slide licenses every
#: derived address (`donor_data_symbols` proves the stacker's data symbols
#: against it). Written only when a slide was actually read: absence means no
#: source read one, which differs from a measured ``0x0``.
KASLR_PROVENANCE_KEY = "kaslr_shift"

#: Key -- in `PipelineResult.metadata` and, verbatim, inside the
#: `PAKUNODA_PROVENANCE_KEY` block -- holding every synthetic symbol *name* the
#: ISF emitter proved, each with the in-image evidence that licensed it: a name
#: the kernel dropped (`tk_core` became a CPP macro in 6.17) re-derived from
#: this image. Distinct from `SYNTHESIZED_SYMBOLS_KEY` (re-derived addresses of
#: names the kernel still carries) and `SYMBOL_ALIASES_KEY` (the architecture's
#: static alias table). Written only when an alias was proved; absence means
#: none was, unlike `SYMBOL_ALIASES_KEY`, which records an empty map.
SYNTHETIC_SYMBOL_ALIASES_KEY = "synthetic_symbol_aliases"

#: Key -- in `PipelineResult.metadata` and, verbatim, inside the
#: `PAKUNODA_PROVENANCE_KEY` block -- holding ``{name: reason}`` for every
#: size-0 type `ISFGenerator._emit_vol3_compat_tombstones` emitted because the
#: kernel lacks a type one supported Volatility build demands and another asks
#: for optionally (``module_sect_attr`` on a ``CONFIG_KALLSYMS=n`` kernel).
#: Kept apart from `SYNTHETIC_SYMBOL_ALIASES_KEY`: that one is an image-proved
#: address, this one a type definition the kernel never had. Written only when
#: something was tombstoned, on the same absence-means-none convention.
VOL3_COMPAT_TOMBSTONES_KEY = "vol3_compat_tombstones"


#: Set on `PipelineResult.metadata` when `_link_frame_slide` has judged a
#: truthy ``KERNELOFFSET`` and refused it. `kaslr._publish_kaslr_slide` reads it
#: later, when the kallsyms metadata `_link_frame_slide` judged against is out
#: of scope; without it a note refused for disagreeing with the kallsyms image
#: delta could still be published as ``kaslr_shift``. Absence means "not
#: judged", never "approved": a runtime-frame kallsyms decode never calls
#: `_link_frame_slide`.
LINK_FRAME_NOTE_DECLINED_KEY = "link_frame_note_declined"


RANDSTRUCT_DECLINE = (
    "CONFIG_RANDSTRUCT is enabled: struct layouts are randomised per build, so "
    "the anchor and population legs cannot pin them; a BTF-less RANDSTRUCT "
    "kernel needs its own build's debug info"
)


#: The ``hardware`` tier's refusal when its forced carve found no table.
FORCED_HARDWARE_CARVE_EMPTY = "forced hardware-anchor carve found no CPU-mandated table"

#: Why a carved table is not an answer where no synthesis follows the carve.
FORCED_HARDWARE_TABLE_UNNAMED = "the table was carved, but no synthesis ran to name it"

#: ``PipelineResult.metadata`` key holding the live kallsyms decode's census,
#: ``{"num_symbols": N, "data_type_letters": D}`` as `kallsyms_table_census`
#: builds it. The no-BTF path's live scan never publishes its `ScanResult`
#: into ``scan_results`` (see `profile_selector.KallsymsExtraction.metadata`),
#: so this record is the only downstream trace of the decode; the layout leg
#: reads it to tell a ``CONFIG_KALLSYMS_ALL=n`` table from one that merely
#: lacks ``init_task``. Two counts, never the mapping itself.
KALLSYMS_TABLE_CENSUS_KEY = "kallsyms_table_census"

#: ``PipelineResult.metadata`` key holding the selected donor's kernel release
#: string, as the selector read it off the cache or index entry. Written by
#: `profile_selector` when a donor is chosen and read back by provenance
#: stamping as the donor's ``kernel_version``; a reconstructed profile never
#: carries it.
DONOR_RELEASE_KEY = "profile_version"

#: ``PipelineResult.metadata`` flag, ``True`` once the WS8 structural-recovery
#: leg produced a type table. Set by `pipeline_stages.ws8.record_ws8_success`
#: and nowhere else; absent, not ``False``, on every other run.
WS8_RECOVERY_KEY = "ws8_recovery"

#: ``PipelineResult.metadata`` key holding which ``linux_banner`` copy the run
#: kept once a symbol table could vouch for one (`profile_selector.settle_banner_copy`;
#: schema on `profile_selector._banner_copy_record`). Every downstream delta --
#: the kallsyms anchors, the ``__ksymtab`` hint, the layout leg's placement --
#: is measured from this copy. Not published into the ISF.
BANNER_COPY_KEY = "banner_copy"

#: Warning when `profile_selector.settle_banner_copy` moves the run off the
#: rank-best copy: previous phys, chosen phys, and what the chosen copy's delta
#: read back. A page-cached never-booted image carries the running release
#: string, so rank alone can pick it.
BANNER_COPY_RESELECTED_WARNING = (
    "Banner copy re-selected from {:#x} to {:#x}: only its delta reads back {} (symbol agreement)"
)
