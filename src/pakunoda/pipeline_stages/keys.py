"""``PipelineResult.metadata`` keys, provenance labels and fixed warning prose.

Moved verbatim out of `pakunoda.pipeline`, which re-exports every name; the
``#:`` documentation travels with each constant.
"""

from __future__ import annotations

#: ``PipelineResult.metadata`` key holding the architecture cascade's verdict:
#: ``{"arch", "support", "endianness", "pointer_size", "machine", "resolved",
#: "needs_escalation", "decline_reason", "window_error", "conflicts", "caveats",
#: "explicit_arch", "claims"}``, every value a JSON-native primitive --
#: `cli._extract_payload` hands ``result.metadata`` to ``json.dumps(...,
#: default=str)`` unchanged, so an enum or a dataclass left in here would reach a
#: reader as an unparseable repr.
#:
#: Without it a run records only the architecture it *used*, and since S6 that
#: has three possible sources: `_resolve_explicit_arch`, `detect_arch_from_banner`,
#: and -- where neither answered -- this verdict's own ``arch``, with the x86_64
#: fall-through (`Pipeline._resolve_arch_evidence`) catching whatever is left.
#: None of them says what the evidence was, whether any rung contradicted it, or
#: whether the fall-through invented it -- and the byte order, the pointer width
#: and each rung's own prose for its silence appear in no other key and in no
#: part of the emitted ISF.
#:
#: Corrected at S6: this note previously named only two sources and said the run
#: records "only the architecture it *used*" as though that were never this
#: block's answer. On a banner-silent image it now is.
#:
#: Recorded on every discovery wave, the one where every rung abstains included:
#: "nothing could speak, and here is each rung's reason" is the finding, where an
#: absent key would read as "the tier never ran".
ARCH_VERDICT_KEY = "arch_verdict"

#: ``PipelineResult.metadata`` key holding the capability gaps of the
#: architecture the run **bound**, as ``{"arch", "detail", "gaps", "caveats"}``.
#:
#: `ARCH_VERDICT_KEY` already carries a ``caveats`` list, and this is not that
#: one. Those are the gaps of the *cascade's* architecture, which the wave binds
#: only where nothing above it answered -- so on every image whose banner spoke,
#: the recorded caveats describe an architecture the run did not use. This key
#: is the one an operator can act on: it names the object that translated
#: addresses, and it is written on every discovery wave so an absent key means
#: the wave never ran rather than "no gaps".
#:
#: ``gaps`` is empty for ``x86_64``, ``aarch64`` and ``x86_32`` at their default
#: widths and non-empty for ``mips32be`` (measured), so this is a record and not
#: a verdict: a gap here says a profile carries a caveat, never that the
#: architecture is unusable. The configuration the key exists for is
#: ``X86_32Arch(pae=True)``, reached through
#: `arch.detection.detect_configured_arch_from_banner`, whose declined
#: `X86_32Arch.paging_format` was previously unreachable from any run.
ARCH_CAVEATS_KEY = "arch_caveats"

#: ``PipelineResult.metadata`` key holding every data symbol recovered from
#: memory content, before the merge that lets kallsyms win.
#:
#: The merge is what makes this necessary. Where both halves answer, the emitted
#: profile shows only kallsyms', so the recovered value -- the one whose
#: correctness is in question -- is unobservable from the ISF alone. Keeping it
#: here is what lets the two be compared on the dumps where kallsyms already
#: knows the answer, which is the only way to earn trust in the dumps where it
#: does not.
SYNTHESIZED_SYMBOLS_KEY = "synthesized_symbols"

#: ``PipelineResult.metadata`` key holding ``{symbol: reason}`` for every data
#: symbol the memory-content recovery deliberately declined to produce.
#:
#: ``result.warnings`` cannot serve this purpose. A refusal only reaches the
#: warnings when the caller was missing the symbol, which is never true of a run
#: that deliberately re-derives symbols kallsyms already carries -- so on exactly
#: the dumps a reproduction gate uses, an abstention arrives with no recorded
#: cause. Roadmap R24(b).
SYMBOL_REFUSALS_KEY = "symbol_refusals"

#: ``PipelineResult.metadata`` key holding the kallsyms addresses of the
#: synthesizable symbols *as they stood before the data-symbol merge*
#: (`pipeline_stages.synthesis.absorb_data_symbols`).
#:
#: Without it, "the recovery reproduced kallsyms' answer" cannot be told apart
#: from "kallsyms had nothing and the merge copied the recovery's own answer
#: into the emitted table" -- the two produce an identical emitted address. On
#: a dump whose kallsyms carries none of these, every comparison against the
#: emitted profile is a comparison with itself. Roadmap R24(c).
KALLSYMS_PRE_MERGE_KEY = "kallsyms_symbols_pre_merge"

#: ``PipelineResult.metadata`` key holding the synthesizable names a tier
#: *below* kallsyms had already written into the shared table when
#: `KALLSYMS_PRE_MERGE_KEY` was stamped -- that is, precisely the names the
#: snapshot beside it deliberately excludes.
#:
#: Empty on every corpus image measured so far. Published anyway, because the
#: alternative is a comment asserting that contamination does not happen: with
#: this key a future contamination is a number the corpus reports, rather than
#: a claim someone has to re-derive by hand from two other metadata blocks.
PRE_MERGE_TIER_SUPPLIED_KEY = "pre_merge_tier_supplied"

#: ``PipelineResult.metadata`` key holding the sorted names withheld from the
#: symbol table handed to `synthesize_data_symbols` -- see
#: `_blind_to_completion_targets`. Written only under
#: `PakunodaConfig.verify_data_symbol_recovery`, so its presence is the record
#: that a verification run's recoveries ran blind; a result without it predates
#: the blinding and its corroborated symbols may have voted with the oracle.
COMPLETION_BLINDED_NAMES_KEY = "completion_blinded_names"

#: ``PipelineResult.metadata`` key holding what `synthesize_init_task_va`
#: produced: ``{"va", "phys", "va_to_pa_delta"}``.
#:
#: Present whenever the anchor was computed, including under
#: ``verify_data_symbol_recovery`` on a dump whose kallsyms already carries
#: ``init_task`` -- which is the case that needs it. Every memory-content
#: recovery is positioned by this VA and this delta, so a wrong anchor makes all
#: of them read the wrong bytes, and comparing it against kallsyms is the only
#: way to notice. R25 was found because five dumps abstained on a recovery whose
#: mechanism was fine; the anchor beneath it was pointing at a different copy of
#: the kernel image, and nothing in the result recorded that.
INIT_TASK_ANCHOR_KEY = "init_task_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a page-cache System.map -- as opposed to
#: `SystemMapFacts.symbols`, which holds every name the map resolved whether
#: or not the merge used it. Without this, Phase 2's mechanism column has no
#: way to attribute a symbol to the System.map tier rather than to kallsyms:
#: both end up at the same address in the emitted profile, and only this key
#: says which recovery actually supplied it.
SYSTEM_MAP_ADOPTED_KEY = "system_map_adopted"

#: ``PipelineResult.metadata`` key for the per-page-verified System.map residue
#: tier (`recovery.system_map_residue`): its ``symbols`` are the names adopted,
#: the rest is the carve's account (pages scanned / validated / rejected as
#: another build, refusals, seconds). Present only when the tier ran.
SYSTEM_MAP_RESIDUE_KEY = "system_map_residue_provenance"

#: The provenance label `_adopt_gap_symbols` logs and `VMCOREINFO_ADOPTED_KEY`
#: records for the vmcoreinfo tier. A named constant rather than a literal at
#: the call site so the label used in the log line and the one used in the
#: metadata cannot drift apart -- the failure mode `SYSTEM_MAP_PROVENANCE`
#: (imported from its recovery module) already avoids for the tier below this
#: one. vmcoreinfo has no separate recovery module of its own to host it, so
#: it lives here instead.
VMCOREINFO_PROVENANCE = "vmcoreinfo"

#: The same label for the two synthesis tiers that have no recovery module of
#: their own: the `--research` algorithms, and the pointer-following data-symbol
#: synthesis. Both fill gaps through `_adopt_gap_symbols` like every tier below
#: kallsyms, so both need a name for the tier log line.
RESEARCH_PROVENANCE = "research"
POINTER_FOLLOWING_PROVENANCE = "pointer-following"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: /proc/net tier (`Pipeline._merge_proc_net_objects`): ``{"provenance",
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
#: timekeeper tier (`Pipeline._merge_timekeeping_objects`): ``{"provenance",
#: "symbols", "refusals"}`` (plus ``"refusal"`` when it could not start),
#: present only when the tier ran. Like `PROC_NET_OBJECTS_KEY` it runs after
#: the synthesis and its oracle snapshot, so it contaminates neither.
TIMEKEEPING_PROVENANCE = "timekeeping-routes"
TIMEKEEPING_OBJECTS_KEY = "timekeeping_objects_provenance"
TIMEKEEPING_NO_ANCHOR = "no init_task anchor could be computed to read the timekeeper"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge R242
#: static-object tier (`Pipeline._merge_static_objects`): ``{"provenance",
#: "missing_before", "symbols", "refusals", "routes"}`` (plus ``"refusal"``
#: when it could not start), present only when the tier ran. Like
#: `TIMEKEEPING_OBJECTS_KEY` it runs after the synthesis and its oracle
#: snapshot, so it contaminates neither.
STATIC_OBJECTS_PROVENANCE = "static-object-routes"
STATIC_OBJECTS_KEY = "static_objects_tier"
STATIC_OBJECTS_NO_ANCHOR = "no init_task anchor could be computed to read the static objects"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge R243
#: `_text` tier (`Pipeline._merge_text_symbol`): ``{"provenance", "symbols",
#: "refusal"?}``, present only when the table lacked `_text` but named `_stext`.
TEXT_FROM_STEXT_PROVENANCE = "text-from-stext"
TEXT_FROM_STEXT_KEY = "text_from_stext_tier"
TEXT_FROM_STEXT_DECLINED = "the architecture could not confirm '_text' from '_stext'"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: `_etext` tier (`Pipeline._merge_etext_symbol`): ``{"provenance", "symbols",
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
#: distinct from `KSYMTAB_PROVENANCE` for the ordinary ones. Its own label
#: because the two are addresses in different spaces -- a kernel VA and a byte
#: offset into `.data..percpu` -- and a merge log that called both "__ksymtab
#: carve" would give a reader no way to tell which of the two a five-digit
#: value was meant to be.
KSYMTAB_PERCPU_PROVENANCE = "__ksymtab carve (per-CPU)"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a vmcoreinfo note -- the same shape
#: `SYSTEM_MAP_ADOPTED_KEY` records for the tier below this one, and for the
#: same reason: both tiers can land a symbol at the same address as kallsyms
#: in the emitted profile, and only this key says vmcoreinfo supplied it
#: rather than kallsyms. Recorded even when the adopted list is empty -- a
#: note that was accepted but contributed no symbol gaps is a distinct,
#: meaningful state from one that was rejected outright, and Phase 2's
#: mechanism column needs to tell them apart.
VMCOREINFO_ADOPTED_KEY = "vmcoreinfo_adopted"

#: ``PipelineResult.metadata`` key marking a profile whose *types* were
#: synthesized from a vmcoreinfo note's ``OFFSET()``/``SIZE()`` lines rather
#: than borrowed from a donor. Distinct from `VMCOREINFO_ADOPTED_KEY`, which
#: records symbols the note filled into an otherwise donor- or BTF-built table:
#: this key says the note supplied the struct layout itself. Present only when
#: the vmcoreinfo-type leg produced the emitted profile, so Phase 2's mechanism
#: column can attribute the whole profile to the note.
VMCOREINFO_TYPES_PROVENANCE_KEY = "vmcoreinfo_types"

#: ``PipelineResult.metadata`` key recording the layout-recovery leg
#: (`Pipeline._try_layout_types`): every claim with its tier, source,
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
#: layout leg's candidate profile, the counterpart of ``vmcoreinfo_types_probe``.
LAYOUT_TYPES_PROBE_KEY = "layout_types_probe"

#: The Stage 1 contract the layout leg must satisfy to emit: a profile that
#: loads but cannot list processes is not an answer in this regime. Measured
#: on the arm64 5.15 image: the leg's solvers refused ``parent`` and the
#: ``cred`` ids, loadability still passed, and both plugins raised on the
#: first task. Checked through `document_plugin_readiness`, so the gate is
#: the contract table and not a second list of member names. ``pstree`` is
#: deliberately not in the tuple: its contract lists ``task_struct.ptrace``,
#: which neither Volatility checkout's pstree reads (measured: 220/100/62/100
#: pstree rows on profiles without it), so requiring it would decline every
#: image for a member nothing consumes.
LAYOUT_STAGE1_PLUGINS: tuple[str, ...] = ("linux.pslist.PsList",)

#: ``PipelineResult.metadata`` key holding the agreement between the emitted
#: types and the ``OFFSET()``/``SIZE()`` lines of the accepted note -- the only
#: witness the type side has that does not come from an external profile.
#:
#: Recorded only when a note was accepted, which is a deliberate departure from
#: `VMCOREINFO_ADOPTED_KEY`'s "record even when empty". The emptiness that
#: precedent protects is "the tier ran and contributed nothing", and here that
#: state is `checked: 0` *with a note in hand* -- a note publishing no layout
#: line -- which is recorded. "No note was accepted" is a different tier's fact
#: and `vmcoreinfo_adopted`'s absence already states it; recording a
#: not-applicable block on every image would make the harness rung fire
#: everywhere and destroy the signal it exists to carry.
VMCOREINFO_LAYOUT_KEY = "vmcoreinfo_layout"

#: ``PipelineResult.metadata`` key holding ``{target: source}`` for every name
#: `_apply_symbol_aliases` materialised from `ArchDefinition.required_symbol_aliases`.
#:
#: Without it an x86_64 profile's ``swapper_pg_dir`` is indistinguishable from
#: one kallsyms genuinely supplied: both land at the same address, and on
#: x86_64 the first is the only case that can occur, because ``#define
#: swapper_pg_dir init_top_pgt`` emits no kallsyms entry at all. A reader
#: comparing the emitted profile against ground truth would otherwise credit
#: the scan for a name the scan can never see. Recorded even when empty, for
#: the reason `VMCOREINFO_ADOPTED_KEY` is: "this architecture aliased nothing"
#: is a distinct, meaningful state from "aliasing never ran".
#:
#: The *shape*, though, deliberately differs from those siblings. They store
#: ``{"provenance": ..., "symbols": sorted(...)}``; this stores a bare
#: ``{target: source}``, which carries strictly more -- one provenance for the
#: whole tier cannot say which symbol each target's value came from, and on
#: x86_64 the source names a kernel version (``init_top_pgt`` from 4.13,
#: ``init_level4_pgt`` before it) that the target's value alone cannot.
SYMBOL_ALIASES_KEY = "symbol_aliases"

#: ``PipelineResult.metadata`` key holding the numeric facts of the carved
#: hardware anchor (``text_base``, ``text_base_phys``, ``kaslr_slide``,
#: ``confidence``, ``provenance``). A named marker beside the richer
#: `AnchorResult` on `result.hardware_anchor`, so a ``--json`` reader that walks
#: `metadata` sees the anchor the way it sees the vmcoreinfo and System.map
#: tiers, without having to reach into a dataclass.
#:
#: The recorded ``kaslr_slide`` is an **upper bound, not a measurement**, and
#: nothing in the pipeline reads it back. It is published for audit only, and a
#: ``--json`` consumer must not de-shift with it: measured against
#: ``KERNELOFFSET`` on five x86-64 dumps it over-states the true slide by
#: 0--18 MiB, the error being the distance from ``_stext`` to the kernel's
#: interrupt-entry stubs, which is a per-build layout fact. See
#: `AnchorResult.kaslr_slide` for the table and
#: `Pipeline._established_kaslr_slide` for why it is not a rung.
HARDWARE_ANCHOR_KEY = "hardware_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "named_count", "symbols", ...}`` for the ``__ksymtab`` carve --
#: the same accepted-but-may-contribute-nothing record `SYSTEM_MAP_ADOPTED_KEY`
#: keeps for its tier, plus the layout and entry count, because a PREL32 table
#: located without a delta names no symbols yet still has a real extent worth
#: recording. ``named_count`` is every export the carve named, adopted or not.
#: Present whenever the carve found the table, so Phase 2's mechanism column can
#: tell a located-but-unnamed table apart from a rejected one.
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
#: carve -- the same accepted-but-may-contribute-nothing record
#: `KSYMTAB_ADOPTED_KEY` keeps for its rung, because a table located without a
#: delta names no anchors yet still has a real extent worth recording. Present
#: whenever the carve found the table, so Phase 2's mechanism column can tell a
#: located-but-unnamed table apart from a rejected one.
TRACEPOINTS_ADOPTED_KEY = "tracepoints_adopted"

#: ``PipelineResult.metadata`` key holding the ``__ksymtab`` carve's answers
#: beside kallsyms' own, for the two populations the carve produces. Written
#: only under `PakunodaConfig.verify_data_symbol_recovery`, so it is absent from
#: every production run.
#:
#: Its own key rather than a widening of `SYNTHESIZED_SYMBOLS_KEY` /
#: `KALLSYMS_PRE_MERGE_KEY` / `SYMBOL_REFUSALS_KEY`, for three reasons that each
#: suffice. Those three are written *after* this rung, so writing them here means
#: clobbering or being clobbered. They are scoped to `SYNTHESIZABLE_SYMBOLS` by
#: construction, and `experiments/socket_symbol_gate.py` and
#: `experiments/verify_symbol_recovery.py` both read them with that scope
#: assumed -- twelve thousand export names would break both. And they carry no
#: frame label, where this record needs two: `exports` is the link frame and
#: `percpu` is a byte offset into `.data..percpu`.
KSYMTAB_VERIFICATION_KEY = "ksymtab_verification"

#: The same, for the BTF `.data..percpu` DATASEC tier. Separate from
#: `KSYMTAB_VERIFICATION_KEY` because the two tiers answer independently and a
#: single record would hide which of them a disagreement belongs to. Written on
#: the `_percpu_section_is_linked_at_zero` decline path too: "the tier declined,
#: and here is why" is a measurement, where an absent key reads as "never ran".
BTF_PERCPU_VERIFICATION_KEY = "btf_percpu_verification"

#: The frame label for a comparison in the de-shifted link frame, as opposed to
#: `AddressClass.PERCPU_OFFSET.value` for one in section-relative offsets. Spelt
#: out in the record because the single most costly mistake available to this
#: comparison is scoring one frame against the other, which on x86_64 below 6.14
#: is a silent no-op and everywhere else is 36 fabricated mismatches.
VERIFICATION_FRAME_LINK = "link"

#: How many names a verification record samples in its `missed_sample` /
#: `frame_conflicts` style lists. The full `carved` and `oracle` dicts are
#: published whole -- the scorer needs a cell per name -- but an unbounded list
#: of *absences* is the one part that can run to five figures without carrying
#: five figures of information, and `ground_truth_harness._is_small` drops a
#: detail block that grows past its cap.
_VERIFY_SAMPLE = 64

#: Every ``(metadata key, field)`` naming symbols a tier *below* kallsyms
#: supplied. What a tier "already had from kallsyms" is the assembled table minus
#: these -- without the subtraction a tier reads its predecessor's answer back
#: out of the shared dict and scores itself `exact`. That is not a hypothetical:
#: the `__ksymtab` rung runs before the DATASEC tier, and under
#: `CONFIG_KALLSYMS_ALL=n` it supplies exactly the per-CPU names the DATASEC tier
#: would then grade itself against. It is `KALLSYMS_PRE_MERGE_KEY`'s R24(c)
#: argument, one tier over.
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
#: Records the build fingerprint's facts whether or not it was buildable: a
#: non-verbose table located without source paths still has a real layout and
#: entry count and is recorded with ``fingerprint_size == 0``, a distinct,
#: meaningful state from a rejected carve -- exactly as `SYSTEM_MAP_ADOPTED_KEY`
#: keeps a distinct record for its tier. Present only on the donor path, where
#: the fingerprint's future consumer (donor ranking) lives.
BUG_TABLE_KEY = "bug_table"

#: The ``__kcrctab`` carve's record lives under `recovery.kcrctab.KCRCTAB_KEY`
#: (shared with the donor selector, which reads it) and is shaped by
#: `_kcrctab_record`; its ``anchors`` are `donor_crc_index.CRC_ANCHOR_NAMES`,
#: the one home for the eleven exports a CRC-certified donor rung matches on.

#: Recorded when the ``__tracepoints_ptrs`` carve was not attempted at all
#: because no image VA/PA delta existed to name anything it might find.
#:
#: Deliberately distinct from `TRACEPOINTS_NO_DELTA_WARNING`, which the carve
#: itself emits after locating a table and then declining to name it. That one
#: means "we swept the dump and rejected what we found"; this one means "we
#: never swept". The sweep is a full-dump scan costing minutes on a multi-GB
#: image, and a delta-free run provably adopts no symbol from it, so the two
#: states must not read alike in a run's warnings.
#:
#: Reached only when the demand gate is open (a table bound is missing, or the
#: tier is forced): `TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING` is checked first.
#: Under the earlier gate this skip flipped the ground-truth harness's
#: "rung fired" reading on one image, ``debian-10_4.19.0-27-amd64`` (a real
#: 426-entry PREL32 extent, ``fired=True, answered=0``, 264.8 s); that
#: measurement predates the demand gate, which now skips that row first.
TRACEPOINTS_SKIPPED_NO_DELTA_WARNING = "__tracepoints_ptrs skipped: requires va_pa_delta"

#: Recorded when the ``__tracepoints_ptrs`` carve was not attempted because no
#: unsatisfied required symbol is in `core.constants.TRACEPOINTS_SUPPLIABLE`
#: and the tier is not forced. Checked before the delta precondition, so it
#: wins over `TRACEPOINTS_SKIPPED_NO_DELTA_WARNING`. The measured cost of the
#: sweep it avoids is recorded on `TRACEPOINTS_SUPPLIABLE`.
TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING = (
    "__tracepoints_ptrs skipped: no unsatisfied Vol3-required symbol is one "
    "the carve supplies (--force-recovery tracepoints runs it)"
)


#: ``PipelineResult.metadata`` key recording the module-list recovery's outcome:
#: ``{"address", "provenance"}`` when the ``modules`` head was adopted, or
#: ``{"refused": reason}`` when it declined. A refusal is the honest common case
#: on the no-BTF branch -- ``struct module`` lives in vmalloc, untranslatable
#: without a page-table walker this branch lacks -- so the refusal is a recorded
#: state, distinct from the recovery never having been attempted at all.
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
#: run measured, as a hex string.
#:
#: On the donor leg the slide is what licenses every derived address in the
#: profile -- `donor_data_symbols` proves the stacker's five data symbols
#: against it -- so a reader of the emitted ISF has to be able to see which
#: displacement they were proved at. Written only when a slide was actually
#: measured: the key's absence means no source read one, which is a different
#: statement from a measured ``0x0`` and must not be spelled the same way.
KASLR_PROVENANCE_KEY = "kaslr_shift"

#: Key -- in `PipelineResult.metadata` and, verbatim, inside the
#: `PAKUNODA_PROVENANCE_KEY` block -- holding every synthetic symbol *name* the
#: ISF emitter proved, each with the in-image evidence that licensed it.
#:
#: Distinct from two neighbours, and the distinctions are the point.
#: `SYNTHESIZED_SYMBOLS_KEY` records address *recovery*: a name the kernel
#: still carries whose address had to be re-derived from memory content.
#: `SYMBOL_ALIASES_KEY` records the *architecture's* aliases, a static
#: ``{target: source}`` table `ArchDefinition.required_symbol_aliases` declares
#: ahead of any dump. This key records neither: it is a name the kernel dropped
#: -- `tk_core` became a CPP macro in 6.17 -- re-derived from facts that only
#: this image can supply, so no table could have predicted it and nothing was
#: carved. Merging it into either would leave a reader unable to tell a
#: re-derived address from a re-spelled one, or an image-proved alias from a
#: declared one; those are three claims with three failure modes.
#:
#: Written only when the run proved an alias: the key's absence means none
#: were, exactly as `KASLR_PROVENANCE_KEY`'s absence means no source measured a
#: slide. That is the opposite of `SYMBOL_ALIASES_KEY`'s convention, which
#: records an empty map, and deliberately so -- "this architecture aliased
#: nothing" is a fact about a table that always exists, while an image that
#: proves no alias has produced no record to write.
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
#: truthy ``KERNELOFFSET`` and refused it.
#:
#: The verdict has to outlive the call because two consumers reach the same
#: note from different places. `_link_frame_slide` decides whether the note may
#: relocate a link-frame *symbol table*, and it holds the kallsyms scan's
#: metadata while it decides; `Pipeline._publish_kaslr_slide` decides whether
#: the same note may become the run's published ``kaslr_shift``, and by then
#: that metadata is long out of scope. Without this key the second consumer
#: could re-run only the gates that need no metadata, and a note the first
#: consumer had refused for disagreeing with the kallsyms table's own image
#: delta would sail through -- publishing a slide by which the run's symbols
#: were demonstrably *not* shifted.
#:
#: Absence means "not judged", never "approved": a run whose kallsyms decode
#: was in the runtime frame never calls `_link_frame_slide` at all.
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
#: so this record is the only trace downstream that a table was decoded and
#: what its type letters measured; the layout leg reads it to tell a
#: ``CONFIG_KALLSYMS_ALL=n`` table from one that merely lacks ``init_task``.
#: Two counts, never the mapping itself: that is tens of thousands of entries.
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
