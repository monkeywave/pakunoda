#!/usr/bin/env python3
"""Per-symbol precision/recall for data-symbol completion, over a whole corpus.

WHAT THIS ANSWERS
-----------------
Reviewer M3 asks for the symbol-completion contribution to be measured per
symbol across the corpus rather than reported as a single recall number on two
builds of one kernel. This script produces, for every symbol in
``SYNTHESIZABLE_SYMBOLS`` and every dump given to it, one of eight verdicts,
and reduces them to precision and recall per symbol.

TWO TABLES, NEVER MERGED
------------------------
1. Completion (``summary``, ``<prefix>.csv``/``.tex``): every
   ``SYNTHESIZABLE_SYMBOLS`` name (27 as of 2026-10-08, read from the module,
   so a new name flows in without an edit here) plus every
   ``OPTIONAL_SYNTHESIZABLE_SYMBOLS`` name (the nine ``*_seq_ops``
   ``check_afinfo`` reads on >= 4.18, plus the ``tk_core``/``timekeeper_data``
   alternative group; rows flagged ``optional``, double-daggered in the TeX
   table), *synthesized* blind by
   pakunoda and scored against an oracle. The four ``*_seq_afinfo`` names are
   scored on every release, but Volatility only reads them before 4.18; the
   per-row ``vol3_consumed_on_this_release`` flag (from
   ``SYMBOL_RELEASE_RANGES`` via ``names_outside_release_window``) says which
   rows matter to Volatility on that kernel, and the TeX table daggers them.
2. VMCOREINFO-adopted (``vmcoreinfo_adopted_summary``, per-dump
   ``vmcoreinfo``, ``<prefix>_vmcoreinfo.csv``/``.tex``): the printk names a
   vmcoreinfo note publishes (``VMCOREINFO_REPORT_NAMES``: prb,
   printk_rb_static, clear_seq, log_buf, log_buf_len, log_first_idx,
   log_next_idx, clear_idx). These are *adopted* from the kernel's own note,
   not synthesized, so they never enter table 1's rates. Provenance is the
   pipeline's ``metadata["vmcoreinfo_adopted"]["symbols"]``
   (``VMCOREINFO_ADOPTED_KEY``, written by ``_merge_vmcoreinfo`` even when
   empty, absent when no note was accepted); the adopted address is the
   accepted note's link-frame ``result.vmcoreinfo.symbols[name]`` (what
   ``_adopt_gap_symbols`` copied), cross-checked against the emitted ISF.
   Verdicts: ``true_positive``/``false_positive`` (adopted, vs ground truth),
   ``missed`` (the note had it, the emitted profile does not),
   ``not_present`` (the note does not publish it on this release),
   ``kallsyms_had`` (the table already held it, nothing adopted),
   ``answered_unverifiable`` (adopted, no ground truth), ``no_note``. Ground
   truth is the only oracle here; kallsyms is not, because adoption only
   fills names kallsyms lacked.

HOW THE "MASK" WORKS, AND WHY IT IS NOT A DELETION
--------------------------------------------------
The obvious reading of "mask the data symbols from the recovered kallsyms" is
to delete those names from the symbol table and re-run. That is the wrong
experiment here, for two reasons:

1. Deleting the names destroys the oracle. kallsyms' own addresses are what the
   recovery is scored against, so they have to survive the run.
2. Deleting them changes control flow, not just evidence. The names feed
   ``_symbols_absent_entirely`` (the demand gate), ``_apply_symbol_aliases``
   (x86_64 materialises ``swapper_pg_dir`` from ``init_top_pgt``) and the
   post-synthesis merge. A deletion run measures a different pipeline.

Pakunoda already has the right primitive. ``verify_data_symbol_recovery=True``
forces every recovery to execute even where kallsyms already carries the
answer, and the pipeline snapshots both views *before* they are merged:

* ``metadata["kallsyms_symbols_pre_merge"]`` -- kallsyms' own answer (oracle)
* ``metadata["synthesized_symbols"]``        -- the recovery's answer (scored)
* ``metadata["symbol_refusals"]``            -- why a recovery abstained

So the mask is a hold-back, not a deletion: the recovery runs blind and its
answer is compared against an address it never saw. ``--audit-leaks`` verifies
the "blind" half mechanically rather than asserting it -- see below.

THE ORACLE LEAKS
----------------
There are two, and this section said "one" until 2026-10-08.

1. ``vmcoreinfo.symbols["swapper_pg_dir"]`` (the suppressible one).
   ``symbol_synthesis`` reads it to *confirm* an ``init_mm`` candidate, and
   since the 2026-09-08 abstention fix, ``init_mm`` and ``swapper_pg_dir`` are
   published only when that confirmation succeeds. On a dump with vmcoreinfo
   those two symbols are therefore scored against evidence the recovery
   consumed, which overstates them. ``--suppress-vmcoreinfo-pgd`` removes that
   key before the synthesis sees it, which is the true hold-out for those two
   symbols. Expect abstentions to rise: that is the honest measurement of the
   no-oracle branch, the branch the default corpus never exercises.

2. ``_published_derivation`` (the one the static audit missed).
   ``symbol_synthesis.namespaces._published_derivation`` reads ``symbols.get(symbol)`` -- a
   *variable* key -- out of the synthesis's own ``symbols`` argument, which in
   ``verify_data_symbol_recovery`` mode is the very kallsyms table this script
   holds back as the oracle. That made the oracle one of the corroborating
   votes for ``init_pid_ns``, ``init_user_ns`` and ``iomem_resource``: a lone
   memory derivation passed on the oracle's agreement, and a wrong one was
   turned into a disagreement refusal (``missed``) instead of a scored
   ``false_positive``. The original audit only matched string-literal keys, so
   it reported "Nothing else leaks" while this was live.

   Fixed at the pipeline boundary, not here: in verify mode ``pipeline.py``
   hands `synthesize_data_symbols` a copy of the table without any
   ``SYNTHESIZABLE_SYMBOLS`` name (nor the x86_64 alias sources
   ``init_top_pgt``/``init_level4_pgt``, which restate ``swapper_pg_dir``),
   and stamps the withheld names as
   ``metadata["completion_blinded_names"]`` (``COMPLETION_BLINDED_NAMES_KEY``).

   **Results produced before that blinding are contaminated** -- among them
   ``experiments/symbol_completion_matrix.json`` as written on 2026-10-08 --
   for ``init_pid_ns``, ``init_user_ns`` (directly, and transitively through
   the ``init_pid_ns`` derivation it is read from) and ``iomem_resource``.
   Every other symbol's verdicts are unaffected: no other recovery reached the
   oracle through this path.

HOW THE BLINDNESS IS CHECKED
----------------------------
Three layers, because the first one alone was shown to be insufficient:

* ``--audit-leaks`` (static). Scans every module under ``src/pakunoda`` for a
  read of a target name, as a string literal, out of a symbols mapping
  (`audit_leaks`), and -- since 2026-10-08 -- for every *variable-key* read of
  a symbols table (`audit_variable_key_reads`: any Name or Attribute whose
  identifier, leading underscores stripped, ends in ``symbols``, plus local
  aliases bound to one), which no regex over literals can judge. Each such
  read must appear in ``REVIEWED_VARIABLE_KEY_READS`` with the reason it is
  benign; an unreviewed one fails the audit. Exit code 1 if anything
  unexpected appears. This static half only *prompts human review*: it cannot
  follow a table through calls, containers or renames it does not model, so a
  clean result is not a proof. The soundness check is the runtime tripwire
  below (`OracleReadRecorder` via `install_oracle_read_tripwire`).
* The pipeline blinding above, recorded per dump as ``blinded`` /
  ``blinded_names``. A dump that ran the recovery with a kallsyms oracle but
  carries no blinding record is flagged ``unblinded`` and is not scored.
* A runtime tripwire (`install_oracle_read_tripwire`). In every per-dump
  child, the ``symbols`` argument of `synthesize_data_symbols` is wrapped in an
  `OracleReadRecorder` that records every *successful* read of a target or
  alias-source name, however the key was spelled. The names are written per
  dump as ``oracle_reads``; any non-empty list is a leak, the dump is not
  scored, and the run exits 1.

Records written before the tripwire existed carry neither ``blinded`` nor
``oracle_reads``. ``--resume`` does not reuse them: a stale record whose
recovery ran is dropped from the resume set and its dump is run again (see
`partition_resume_records`).

VERDICTS
--------
``true_positive``         answered, matches the oracle
``false_positive``        answered, contradicts the oracle  <-- the dangerous one
``missed``                oracle exists, recovery abstained (with reason)
``answered_unverifiable`` answered, no oracle to check it against
``abstained_no_oracle``   no answer and no oracle: not scoreable
``not_applicable``        the architecture cannot have this symbol (``idt_table``
                          on AArch64), excused by ``_synthesizable_here``
``not_attempted``         the synthesis block never ran on this dump
``oracle_conflict``       kallsyms and the ground-truth ISF disagree; scored
                          against kallsyms, but flagged

precision = TP / (TP + FP)      recall = TP / (TP + missed)

Only ``true_positive``, ``false_positive`` and ``missed`` enter the rates.
Reporting ``answered_unverifiable`` as success is the mistake this script
exists to prevent.

USAGE
-----
    # soundness check, no dumps needed, seconds
    PYTHONPATH=src python3 experiments/symbol_completion_matrix.py --audit-leaks

    # smoke test on two dumps
    PYTHONPATH=src python3 experiments/symbol_completion_matrix.py \
        --dumps-dir /path/to/dumps --limit 2

    # full corpus, resumable
    PYTHONPATH=src python3 experiments/symbol_completion_matrix.py \
        --dumps-dir /path/to/dumps --resume

    # true hold-out for init_mm / swapper_pg_dir
    PYTHONPATH=src python3 experiments/symbol_completion_matrix.py \
        --dumps-dir /path/to/dumps --suppress-vmcoreinfo-pgd \
        --out-prefix experiments/symbol_completion_matrix_nopgd

Each dump is an independent full pipeline run over an 8 GiB image, so budget
minutes per dump. ``--resume`` re-reads the JSON and skips dumps already in it,
which makes the run interruptible -- except records that predate the blinding
and the tripwire, which are run again rather than reused.

GROUND TRUTH
------------
``<dump>.gt.isf.json`` beside the dump, or ``--gt-dir`` holding files named
after the dump stem. Ground truth is a second oracle: it is the only one
available for symbols kallsyms never carried, and where both exist a
disagreement is reported as ``oracle_conflict`` rather than silently resolved.
On a ``CONFIG_KALLSYMS_ALL=n`` dump (``ubuntu-22.04_6.1.128-pakunoda-kallsymsn``)
kallsyms lacks most data symbols, so ground truth is what scores them; a name
present in neither is ``answered_unverifiable``. A ground-truth address of 0
(a dwarf2json declaration it never placed) is treated as absent, not as an
oracle. Names a tier below kallsyms (vmcoreinfo, ``__ksymtab``) supplied are
excluded from the kallsyms snapshot by the pipeline, so they fall to ground
truth too.

OUTPUT
------
``<prefix>.json``  full per-dump, per-symbol record including refusal reasons
``<prefix>.csv``   one row per (dump, symbol), for a spreadsheet
``<prefix>.tex``   the per-symbol table, ready to \\input
``<prefix>_vmcoreinfo.csv`` / ``.tex``  the VMCOREINFO-adopted report

Exit code 1 if any symbol recorded a ``false_positive`` (in either table), if
any dump errored, if any dump is unsound (oracle read at runtime, or unblinded), or if
``--audit-leaks`` found an unexpected leak or an unreviewed variable-key read.
0 otherwise.
"""
from __future__ import annotations

import argparse
import ast
import csv
import inspect
import json
import re
import sys
import time
import traceback
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Collection, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from pakunoda.config import PakunodaConfig  # noqa: E402
from pakunoda.core.constants import (  # noqa: E402
    SYMBOL_RELEASE_RANGES,
    names_outside_release_window,
)
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline, PipelineResult  # noqa: E402
from pakunoda.pipeline_stages.keys import (  # noqa: E402
    COMPLETION_BLINDED_NAMES_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    SYMBOL_REFUSALS_KEY,
    VMCOREINFO_ADOPTED_KEY,
)
from pakunoda.pipeline_stages.synthesis import (  # noqa: E402
    _completion_alias_sources,
    _synthesizable_here,
)
from pakunoda.symbol_synthesis.symbol_sets import (  # noqa: E402
    COMPLETION_TARGETS,
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    TIMEKEEPING_SYMBOLS,
)

#: Scored rows: the demanded targets and the optional ones. The optional
#: ``*_seq_ops`` are scored because the synthesis derives them blind exactly like
#: the afinfo four (verify mode withholds them; the text reader refuses them),
#: and they stay out of `SYNTHESIZABLE_SYMBOLS` so they never open the demand gate.
ALL_SYMBOLS: tuple[str, ...] = tuple(sorted(COMPLETION_TARGETS))

#: The only *string-literal* read of a target name from outside the recovery,
#: documented in `core/constants.py` and asserted by `--audit-leaks`. Used to
#: confirm an `init_mm` candidate; `--suppress-vmcoreinfo-pgd` removes it.
#:
#: Not the only leak there was. `_published_derivation` read the oracle with a
#: variable key, which this literal-keyed set cannot express and the literal
#: regex could not see; it is tracked in `REVIEWED_VARIABLE_KEY_READS` below,
#: neutralised by the pipeline's verify-mode blinding, and checked at runtime by
#: `install_oracle_read_tripwire`. See the module docstring, "THE ORACLE LEAKS".
KNOWN_LEAKS: frozenset[tuple[str, str]] = frozenset(
    {("src/pakunoda/symbol_synthesis/init_mm.py", "swapper_pg_dir")}
)

#: Whole-module entries in `REVIEWED_VARIABLE_KEY_READS` use this as the
#: function name.
ANY_FUNCTION = "*"

#: Shared reason for `pipeline.py` and every stage helper the R251 refactor
#: moved out of it into `pipeline_stages/`: the reason travels with the code.
_PIPELINE_OWNS_THE_ORACLE = (
    "the pipeline owns the oracle: it builds, aliases and merges the table "
    "and is where the hold-back itself is implemented. What matters is "
    "what it passes to the synthesis, which the tripwire checks."
)

#: Shared reason for the `isf_validator` readers of a finished profile.
_FINISHED_ISF_READINESS = (
    "_Profile.symbols is the finished ISF's symbol table, interrogated by "
    "document_plugin_readiness after generation for plugin readiness; "
    "not reachable from the synthesis and recovers nothing."
)

#: Every variable-key read of a symbols table (see `_is_symbols_receiver`) in
#: ``src/pakunoda``,
#: reviewed by hand, keyed by ``(module, enclosing function)`` so the entry
#: survives line drift. A read that is not here fails `--audit-leaks` as
#: "needs review": a static scan cannot know what a variable will hold, so the
#: only sound default is to make a human say why it is benign.
#:
#: The synthesis's ``symbols`` argument reaches exactly `symbol_synthesis`,
#: `recovery/fingerprints`, `core/symbol_invariants.symbol_span` and nothing
#: else in this list; whole-module entries are modules it never reaches.
REVIEWED_VARIABLE_KEY_READS: dict[tuple[str, str], str] = {
    ("src/pakunoda/paging_root.py", "root_candidates"):
        "the library page-table-root report (`PipelineResult.paging`, "
        "`probes.find_page_table_root`): the keys are swapper_pg_dir and its "
        "arch aliases, read to place and self-test a root that is only "
        "reported. In the pipeline it runs after the synthesis and the merge "
        "(`_record_btf_leg_library_view`, the layout leg's tail) and writes "
        "nothing back into the table, so no completion target is recovered "
        "from it.",
    ("src/pakunoda/recovery/layout/accessors.py", "_named_addresses"):
        "the layout code leg's only keyed read of kallsyms: the keys are "
        "rules.INSTANCE_STRUCTS and the accessor model's function names; the "
        "addresses classify static-window references and give the evidence "
        "offsets, never a completion target's value.",
    ("src/pakunoda/recovery/layout/bodies.py", "_placement_refusal"):
        "the layout code leg's body reader: the keys are the accessor-function "
        "names the code leg asks for, all read from the bundled accessor model, "
        "never from the image, so no completion target is read back.",
    ("src/pakunoda/symbol_synthesis/namespaces.py", "_published_derivation"):
        "THE LEAK found 2026-10-08: reads the target itself (init_pid_ns, "
        "init_user_ns, iomem_resource) as a corroborating vote. Intended in "
        "production; in verify mode the pipeline blinds the argument "
        "(completion_blinded_names) and the runtime tripwire checks it.",
    ("src/pakunoda/symbol_synthesis/code_reads.py", "read_function"):
        "the code-anchored routes' text reader: recipes name getters and "
        "init functions only (log_buf_addr_get, __lookup_mnt, "
        "tcp4_proc_init_net, ...), and it returns None for every "
        "COMPLETION_TARGETS name (SYNTHESIZABLE_SYMBOLS plus the optional "
        "*_seq_ops) before the lookup, so it cannot read a "
        "completion target (pinned by test_data_symbols_static_recoveries).",
    ("src/pakunoda/symbol_synthesis/hardware.py", "_idt_handler_names"):
        "keys are IdtGeometry.handler_recipe names (asm_exc_divide_error, "
        "asm_exc_page_fault, xen_* variants, ...): exception entry points in "
        ".text used to confirm the idt_descr route's gate handlers by name, "
        "never the table itself or any completion target.",
    ("src/pakunoda/pipeline_stages/post_merge.py", "_proc_net_anchors"):
        "keys are the literal tuple _PROC_NET_ANCHOR_NAMES (init_net, modules, "
        "swapper_pg_dir) read from the MERGED table by the post-merge /proc/net "
        "tier, which runs after synthesize_data_symbols and only when the "
        "synthesis did not run; its output never enters SYNTHESIZED_SYMBOLS_KEY, "
        "so it is not a scored recovery.",
    ("src/pakunoda/init_task.py", "text_anchor"):
        "keys come from the literal tuple ('_stext', '_text'): text symbols, "
        "never completion targets.",
    ("src/pakunoda/recovery/fingerprints.py", "_expected_value"):
        "keys are the handler spellings of TABLE_SIGNATURES/ARRAY_SIGNATURES "
        "members (sock_*, __x64_sys_*, ...): text symbols, asserted disjoint "
        "from SYNTHESIZABLE_SYMBOLS by the unit tests.",
    ("src/pakunoda/recovery/fingerprints.py", "_resolve_sibling_test"):
        "keys are SiblingDiscriminator.stub_symbols (__x64_sys_ni_syscall, "
        "sys_ni_syscall): text stubs used to tell sys_call_table from "
        "x32_sys_call_table, never completion targets.",
    ("src/pakunoda/core/symbol_invariants.py", "symbol_span"):
        "called from the synthesis only as symbol_span(symbols, 'init_task', "
        "'__bss_stop'); neither is a completion target.",
    ("src/pakunoda/core/symbol_invariants.py", "classify_kallsyms_symbols"):
        "kallsyms decode/de-shift classification; runs before the synthesis "
        "and never receives its argument.",
    ("src/pakunoda/core/symbol_invariants.py", "gap_to_next_symbol"):
        "ISF/taint_flags sizing helper; not reachable from the synthesis.",
    ("src/pakunoda/core/symbol_invariants.py", "omit_anomalous_symbols"):
        "profile-level anomaly filter run by pipeline/profile_selector; not "
        "reachable from the synthesis.",
    ("src/pakunoda/core/symbol_invariants.py", "find_ksymtab_tables"):
        "kallsyms-table invariant check; not reachable from the synthesis.",
    ("src/pakunoda/core/symbol_invariants.py", "check_ksymtab_bound_pairs"):
        "kallsyms-table invariant check; not reachable from the synthesis.",
    ("src/pakunoda/core/symbol_invariants.py", "check_kernel_text_ordering"):
        "kallsyms-table invariant check; not reachable from the synthesis.",
    ("src/pakunoda/core/taint_flags.py", ANY_FUNCTION):
        "the key is the TAINT_FLAGS_SYMBOL constant, read from a generated "
        "ISF; not a completion target.",
    ("src/pakunoda/pipeline.py", ANY_FUNCTION):
        _PIPELINE_OWNS_THE_ORACLE,
    # R251: moved verbatim out of pipeline.py, reviewed under its whole-module
    # entry above; the reason travels with them unchanged.
    ("src/pakunoda/pipeline_stages/vmcoreinfo.py", "_warn_alias_disagreements"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/symbol_table.py", "_kallsyms_only"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/symbol_table.py", "_apply_symbol_aliases"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/percpu.py", "_decline_percpu_datasec"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/percpu.py", "_pending_percpu_offsets"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/percpu.py", "_record_link_frame_verification"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/discovery.py", "_symbol_banner_phys_candidates"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/research.py", "_adopt_research_symbols"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/synthesis.py", "_kallsyms_pre_merge"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/synthesis.py", "_adopt_synthesized_symbols"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/post_merge.py", "_walker_root"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/pipeline_stages/post_merge.py", "_module_resident_classes"):
        _PIPELINE_OWNS_THE_ORACLE,
    ("src/pakunoda/kallsyms_anchors.py", ANY_FUNCTION):
        "compares kallsyms against scanned anchors before the synthesis; "
        "never receives its argument.",
    ("src/pakunoda/scanners/kallsyms_scanner.py", ANY_FUNCTION):
        "the kallsyms decoder that produces the table; precedes the synthesis.",
    ("src/pakunoda/scanners/kallsyms_directed.py", "stext_disagreement"):
        "the key is the module constant _STEXT ('_stext'), a text symbol; "
        "called from the kallsyms scanner, which precedes the synthesis.",
    ("src/pakunoda/profile_selector.py", ANY_FUNCTION):
        "donor/profile merge; never receives the synthesis's argument.",
    ("src/pakunoda/donor_data_symbols.py", ANY_FUNCTION):
        "donor carry; never receives the synthesis's argument.",
    ("src/pakunoda/core/percpu_frame.py", "_placed_at_kernel_va"):
        "the keys are BTF .data..percpu variable names and __per_cpu_start, "
        "read by the per-CPU tiers (steps 5.4d/5.4e) to establish the link "
        "base; called only from the pipeline, never with the synthesis's "
        "argument.",
    ("src/pakunoda/recovery/kcrctab.py", "_runtime_bounds"):
        "keys are BOUND_NAMES, the eight __start/__stop___ksymtab/__kcrctab"
        "[_gpl] linker bounds, never completion targets; reached only through "
        "carve_kcrctab, which only the pipeline's no-BTF legs call, never with "
        "the synthesis's argument, and which emits CRC facts, not symbol "
        "addresses.",
    ("src/pakunoda/recovery/layout/anchors.py", "recover_static_anchors"):
        "keys are rules.INSTANCE_STRUCTS; four of them (init_mm, init_cred, "
        "init_files, init_nsproxy) are completion targets, but they are read "
        "as inputs to pin struct member offsets, not recovered. The layout "
        "leg runs only from the pipeline's _try_layout_types (no-BTF legs, "
        "which end the run before synthesize_data_symbols), never receives "
        "the synthesis's argument and never writes SYNTHESIZED_SYMBOLS_KEY.",
    ("src/pakunoda/arch/field_access.py", "current_task_addresses"):
        "keys are arch.current_task_symbols, a per-arch constant tuple "
        "(x86_64: current_task, pcpu_hot), read to seed the decoder's "
        "current-task base; the layout leg only, never the synthesis's argument.",
    ("src/pakunoda/recovery/layout/reads.py", "first_named_dtb"):
        "keys are dtb_symbols(arch) (swapper_pg_dir and its spellings, a "
        "completion target), read to hand the derive stage and the late "
        "pgd adoption the named page-table root; the layout leg only, never "
        "the synthesis's argument.",
    # Surfaced 2026-10-16 when the audit began counting `<obj>.symbols`
    # receivers (see `_variable_key_of`).
    ("src/pakunoda/generators/isf_generator.py", "_prove_tk_core_alias"):
        "the key is the module constant _TK_CORE_SOURCE (timekeeper_data, a "
        "completion target), read from the emitted TypeStore after the "
        "synthesis to derive the tk_core alias; the alias lives only in the "
        "ISF and never reaches SYNTHESIZED_SYMBOLS_KEY, so nothing scored "
        "depends on it.",
    ("src/pakunoda/generators/isf_validator.py", "symbol_state"):
        _FINISHED_ISF_READINESS,
    ("src/pakunoda/generators/isf_validator.py", "constant_data_state"):
        _FINISHED_ISF_READINESS,
    ("src/pakunoda/research/cross_discipline/compressed_sensing.py",
     "_entry_point_results"):
        "keys are _ENTRY_SYMBOLS (struct-typed KNOWN_SYMBOL_TYPES names, many "
        "of them completion targets) read as traversal entry points from the "
        "ResearchContext the pipeline's research tier builds from its own "
        "table, never the synthesis's argument; off unless --research names "
        "it (the matrix enables none) and it returns traversal statistics, "
        "no discovered_symbols.",
    ("src/pakunoda/research/structural/signatures/matcher.py", "_match_signature"):
        "keys are ALL_SIGNATURES names (init_net and mount_hashtable are "
        "completion targets) read from the ResearchContext the pipeline's "
        "research tier builds from its own table, never the synthesis's "
        "argument; off unless --research names it (the matrix enables none) "
        "and its matches go to metadata, not discovered_symbols.",
    # Surfaced 2026-10-16 when the receiver test widened from the exact name
    # ``symbols`` to any identifier ending in it (see `_is_symbols_receiver`).
    ("src/pakunoda/symbol_synthesis/code_reads.py", "by_name"):
        "_KernelSweptBodies._symbols IS the synthesis's table, but by_name "
        "returns None for every COMPLETION_TARGETS name before the lookup "
        "(the same guard as read_function above), and every caller passes a "
        "module-constant text function name (__register_ftrace_function, "
        "__module_address, symbol_put_addr, core_kernel_text, "
        "tty_register_driver, register_keyboard_notifier, the arch's "
        "syscall_bound_functions, ...), never a data alias source such as "
        "init_top_pgt.",
    ("src/pakunoda/core/vmcoreinfo.py", "_resolve_kernel_offset"):
        "note_symbols is the VMCOREINFO note's own SYMBOL() table, not the "
        "oracle; it is read for the names it shares with kallsyms to measure "
        "the note-to-link displacement. Runs in the vmcoreinfo stage, before "
        "the synthesis, never receives its argument and yields an offset or a "
        "rejection, not a symbol address.",
    ("src/pakunoda/core/vmcoreinfo.py", "_distinct_displacements_rejection"):
        "formats the rejection text for _resolve_kernel_offset from the same "
        "note_symbols (the note's own table) over the first four shared "
        "names; recovers nothing.",
    ("src/pakunoda/recovery/system_map.py", "_agreement_rate"):
        "kallsyms_symbols is the accumulated table, read for the names a "
        "page-cache System.map shares with it to compute one agreement "
        "fraction that accepts or refuses the map. It runs in the system_map "
        "tier, after synthesize_data_symbols, never receives the synthesis's "
        "argument, and the map's gap-fill is tagged with System.map "
        "provenance, not SYNTHESIZED_SYMBOLS_KEY.",
}


@dataclass(frozen=True)
class VariableKeyRead:
    """One ``symbols.get(<expr>)`` or ``symbols[<expr>]`` whose key is not a literal."""

    module: str
    lineno: int
    function: str
    key: str
    text: str

RATE_VERDICTS = ("true_positive", "false_positive", "missed")

#: The printk names a vmcoreinfo note publishes (``VMCOREINFO_SYMBOL``) across
#: both ring-buffer generations: ``prb``/``printk_rb_static``/``clear_seq`` from
#: 5.10, ``log_buf``/``log_buf_len``/``log_first_idx``/``log_next_idx``/
#: ``clear_idx`` before it. Scored by `classify_vmcoreinfo` in a report of its
#: own: these addresses are *adopted* from the kernel's note, not synthesized,
#: so folding them into the completion rates would credit the recovery with
#: answers it never produced.
VMCOREINFO_REPORT_NAMES: tuple[str, ...] = (
    "clear_idx", "clear_seq", "log_buf", "log_buf_len", "log_first_idx",
    "log_next_idx", "prb", "printk_rb_static",
)

#: Verdicts of the VMCOREINFO-adopted report. Only the first three are rates.
#: ``no_note``      no vmcoreinfo note was accepted on this dump
#: ``not_present``  a note was accepted but does not publish the name (this
#:                  release spells the printk buffer the other way)
#: ``kallsyms_had`` the note publishes it but the table already held it, so
#:                  nothing was adopted -- not an adoption, not scored
#: ``answered_unverifiable`` adopted, but ground truth lacks the name
VMCOREINFO_RATE_VERDICTS = ("true_positive", "false_positive", "missed")


# --------------------------------------------------------------------------
# soundness: does any recovery read the name it is supposed to be deriving?
# --------------------------------------------------------------------------
def _pakunoda_sources() -> Iterator[tuple[str, str]]:
    """``(repo-relative POSIX path, text)`` for every module under ``src/pakunoda``."""
    for path in sorted((REPO_ROOT / "src" / "pakunoda").rglob("*.py")):
        yield path.relative_to(REPO_ROOT).as_posix(), path.read_text(errors="replace")


def audit_leaks() -> list[tuple[str, int, str, str]]:
    """Scan for a read of a target symbol name out of a symbols mapping.

    The hold-back design is only sound if the recovery cannot see kallsyms'
    answer for the name it is producing. That is a property of the source, so
    it is checked against the source rather than assumed. Comments are stripped
    first: `constants.py` discusses `symbols["swapper_pg_dir"]` in prose to
    explain that it is never read, and a scanner that counts prose finds a leak
    that does not exist.
    """
    pattern = re.compile(r'symbols(?:_?\w*)?(?:\.get\(|\[)\s*["\']([a-z_0-9]+)["\']')
    found: list[tuple[str, int, str, str]] = []
    for rel, source in _pakunoda_sources():
        for lineno, line in enumerate(source.splitlines(), 1):
            code = line.split("#", 1)[0]
            for match in pattern.finditer(code):
                if match.group(1) in COMPLETION_TARGETS:
                    found.append((rel, lineno, match.group(1), line.strip()[:120]))
    return found


def _variable_key_of(node: ast.AST,
                     aliases: frozenset[str] = frozenset()) -> ast.expr | None:
    """The key expression if *node* reads a symbols table with a non-literal key.

    The receiver counts when `_is_symbols_receiver` says so, or when it is a
    bare name in *aliases* (a local bound to such a receiver earlier in the
    same function; see `variable_key_reads_in_source`). Writes and deletes
    (``symbols[k] = v``) are not reads and are skipped.
    """
    if (isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load)
            and _is_receiver(node.value, aliases)
            and not isinstance(node.slice, ast.Constant)):
        return node.slice
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get" and _is_receiver(node.func.value, aliases)
            and node.args and not isinstance(node.args[0], ast.Constant)):
        return node.args[0]
    return None


def _is_symbols_receiver(node: ast.expr) -> bool:
    """Whether *node* is a Name or Attribute whose identifier, with leading
    underscores stripped, ends in ``symbols``.

    That covers the parameter name the synthesis's argument travels under
    (``symbols``), a table carried on an object (``self.symbols``,
    ``self._symbols``, ``ctx.symbols`` -- the R251 refactor moved one read from
    the bare spelling to an attribute, where an earlier, exact-name version of
    this audit no longer saw it), and suffixed names such as ``note_symbols``
    or ``kallsyms_symbols``. The literal regex in `audit_leaks` is unanchored
    on the left, so it already treats every identifier ending in ``symbols``
    as a receiver; with this predicate the two audits agree.
    """
    if isinstance(node, ast.Name):
        identifier = node.id
    elif isinstance(node, ast.Attribute):
        identifier = node.attr
    else:
        return False
    return identifier.lstrip("_").endswith("symbols")


def _is_receiver(node: ast.expr, aliases: frozenset[str]) -> bool:
    """`_is_symbols_receiver`, or a bare name bound to one (in *aliases*)."""
    return _is_symbols_receiver(node) or (isinstance(node, ast.Name) and node.id in aliases)


def _rebind_alias(node: ast.AST, aliases: frozenset[str]) -> frozenset[str]:
    """*aliases* after *node*: ``table = symbols`` adds ``table``; rebinding
    ``table`` to anything that is not a receiver removes it again."""
    if not (isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)):
        return aliases
    target = node.targets[0].id
    if _is_receiver(node.value, aliases):
        return aliases | {target}
    return aliases - {target}


def _read_record(
    lines: list[str], module: str, node: ast.AST, function: str, key: ast.expr,
) -> VariableKeyRead:
    """The `VariableKeyRead` for *node*, with its source line clipped to 120 chars."""
    lineno = getattr(node, "lineno", 0)
    text = lines[lineno - 1].strip()[:120] if 0 < lineno <= len(lines) else ""
    return VariableKeyRead(module, lineno, function, ast.unparse(key), text)


def variable_key_reads_in_source(source: str, module: str) -> list[VariableKeyRead]:
    """Every variable-key read of a symbols table in *source*, with its function.

    AST rather than regex, so comments and docstrings cannot produce a hit and
    a key spelled across lines cannot hide one. Per function, a single-name
    ``Assign`` from a receiver (``table = symbols``) makes the target a
    receiver for the reads that follow it in source order; a nested function
    starts from its enclosing function's aliases, as a closure would.
    """
    lines = source.splitlines()
    found: list[VariableKeyRead] = []

    def visit(node: ast.AST, function: str, aliases: frozenset[str]) -> frozenset[str]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        key = _variable_key_of(node, aliases)
        if key is not None:
            found.append(_read_record(lines, module, node, function, key))
        inner = aliases
        for child in ast.iter_child_nodes(node):
            inner = visit(child, function, inner)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return aliases
        return _rebind_alias(node, inner)

    visit(ast.parse(source), "<module>", frozenset())
    return found


def audit_variable_key_reads() -> list[VariableKeyRead]:
    """Variable-key reads of a symbols table across ``src/pakunoda``.

    The gap `audit_leaks` had: ``symbols.get(symbol)`` names no target in the
    source, so a literal-keyed scan reports it clean whatever ``symbol`` holds
    at run time. This finds every such read so each one is reviewed by a
    human; it is a review prompt, not a soundness proof -- that is the runtime
    `OracleReadRecorder` installed by `install_oracle_read_tripwire`.
    """
    found: list[VariableKeyRead] = []
    for rel, source in _pakunoda_sources():
        found += variable_key_reads_in_source(source, rel)
    return found


def review_reason(read: VariableKeyRead,
                  reviewed: Mapping[tuple[str, str], str]) -> str | None:
    """Why *read* is benign, or None if nobody has reviewed it."""
    return reviewed.get((read.module, read.function)) or reviewed.get(
        (read.module, ANY_FUNCTION))


def unreviewed_reads(reads: list[VariableKeyRead],
                     reviewed: Mapping[tuple[str, str], str]) -> list[VariableKeyRead]:
    """The reads in *reads* that *reviewed* does not account for."""
    return [read for read in reads if review_reason(read, reviewed) is None]


def stale_reviews(reads: list[VariableKeyRead],
                  reviewed: Mapping[tuple[str, str], str]) -> list[tuple[str, str]]:
    """Allowlist entries that no longer match any read -- worth pruning, not failing."""
    live = {(r.module, r.function) for r in reads} | {(r.module, ANY_FUNCTION) for r in reads}
    return sorted(key for key in reviewed if key not in live)


# --------------------------------------------------------------------------
# runtime tripwire: does the synthesis actually read the oracle?
# --------------------------------------------------------------------------
class OracleReadRecorder(Mapping[str, int]):
    """A read-only view of a symbol table that records reads of watched names.

    Every value read routes through `__getitem__` -- ``[]`` directly, and
    `Mapping`'s ``get``, ``items()``, ``values()``, ``dict(...)`` and ``**``
    through it -- so a read is recorded however its key was spelled, which is
    exactly what the static audit cannot do. Only a *successful* read is
    recorded: a lookup of a name the table does not hold learns nothing.

    Membership (``in``) and ``keys()`` are deliberately not recorded. They
    reveal that a name is present, not its address, and `Mapping`'s default
    ``__contains__`` would otherwise count every ``if name in symbols`` probe
    as a read. In a blinded run the watched names are absent anyway.
    """

    def __init__(self, inner: Mapping[str, int], watched: Collection[str]) -> None:
        self._inner = inner
        self._watched = frozenset(watched)
        self.reads: set[str] = set()

    def __getitem__(self, key: str) -> int:
        value = self._inner[key]
        if key in self._watched:
            self.reads.add(key)
        return value

    def __contains__(self, key: object) -> bool:
        return key in self._inner

    def __iter__(self) -> Iterator[str]:
        return iter(self._inner)

    def __len__(self) -> int:
        return len(self._inner)


def tripwire_watched_names(arch: Any) -> frozenset[str]:
    """Every completion target, plus every alias source that restates one.

    All of `SYNTHESIZABLE_SYMBOLS` rather than only the ones applicable to
    *arch*: a read of an inapplicable target is still a read of the oracle.
    Alias sources come from the pipeline's own `_completion_alias_sources`
    (on x86_64 ``init_top_pgt``/``init_level4_pgt`` carry ``swapper_pg_dir``'s
    address), so the watched set and the withheld set cannot drift apart.
    """
    return COMPLETION_TARGETS | _completion_alias_sources(COMPLETION_TARGETS, arch)


def install_oracle_read_tripwire() -> set[str]:
    """Wrap the pipeline's `synthesize_data_symbols` with an `OracleReadRecorder`.

    Patches the name as the pipeline resolved it, like
    `install_vmcoreinfo_pgd_suppressor`, and composes with it in either order.
    Returns the set that accumulates watched names read across every call of
    the run, which the caller writes out as ``oracle_reads``. ``arch`` and
    ``symbols`` are found by binding the call to the wrapped signature, so
    neither depends on how the caller spelled it.
    """
    from pakunoda.pipeline_stages import synthesis_stage as _synthesis_stage

    original = _synthesis_stage.synthesize_data_symbols  # type: ignore[attr-defined]
    signature = inspect.signature(original)
    reads: set[str] = set()

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        bound = signature.bind(*args, **kwargs)
        symbols = bound.arguments.get("symbols")
        if symbols is None:
            return original(*args, **kwargs)
        recorder = OracleReadRecorder(symbols, tripwire_watched_names(bound.arguments.get("arch")))
        bound.arguments["symbols"] = recorder
        try:
            return original(*bound.args, **bound.kwargs)
        finally:
            reads.update(recorder.reads)

    _synthesis_stage.synthesize_data_symbols = wrapper  # type: ignore[attr-defined]
    return reads


# --------------------------------------------------------------------------
# the one suppressible oracle
# --------------------------------------------------------------------------
def install_vmcoreinfo_pgd_suppressor() -> list[str]:
    """Strip ``swapper_pg_dir`` from vmcoreinfo before the synthesis reads it.

    Patches the name as the pipeline resolved it -- the synthesis stage
    (``pipeline_stages/synthesis_stage.py``) does
    ``from pakunoda.symbol_synthesis.entry import synthesize_data_symbols``, so
    rebinding the attribute on `entry` would leave the pipeline calling the
    original. Records every dump where a key was actually removed, so a run
    that suppressed nothing cannot be mistaken for a run that suppressed
    something.
    """
    import copy
    import dataclasses as _dc

    from pakunoda.pipeline_stages import synthesis_stage as _synthesis_stage

    original = _synthesis_stage.synthesize_data_symbols  # type: ignore[attr-defined]
    touched: list[str] = []

    def _without_pgd(vmcoreinfo: Any) -> Any:
        if vmcoreinfo is None:
            return None
        symbols = getattr(vmcoreinfo, "symbols", None)
        if not isinstance(symbols, Mapping) or "swapper_pg_dir" not in symbols:
            return vmcoreinfo
        stripped = {k: v for k, v in symbols.items() if k != "swapper_pg_dir"}
        if _dc.is_dataclass(vmcoreinfo) and not isinstance(vmcoreinfo, type):
            try:
                return _dc.replace(vmcoreinfo, symbols=stripped)
            except (TypeError, ValueError):
                pass
        clone = copy.copy(vmcoreinfo)
        try:
            object.__setattr__(clone, "symbols", stripped)
        except AttributeError as exc:  # pragma: no cover - fail loudly, never silently
            raise RuntimeError(
                "cannot suppress vmcoreinfo swapper_pg_dir on "
                f"{type(vmcoreinfo).__name__}: {exc}. Without this the hold-out "
                "for init_mm/swapper_pg_dir is invalid, so the run is aborted "
                "rather than reported."
            ) from exc
        touched.append("suppressed")
        return clone

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if "vmcoreinfo" in kwargs:
            kwargs["vmcoreinfo"] = _without_pgd(kwargs["vmcoreinfo"])
        return original(*args, **kwargs)

    _synthesis_stage.synthesize_data_symbols = wrapper  # type: ignore[attr-defined]
    return touched


# --------------------------------------------------------------------------
# per-dump run
# --------------------------------------------------------------------------
@dataclass
class DumpRecord:
    dump_id: str
    path: str
    architecture: str | None = None
    kernel_version: str | None = None
    recovery_ran: bool = False
    seconds: float = 0.0
    error: str | None = None
    timed_out: bool = False
    symbols: dict[str, dict[str, Any]] = field(default_factory=dict)
    base_disagreement_warnings: list[str] = field(default_factory=list)
    #: Watched names the synthesis read out of its ``symbols`` argument, from
    #: `install_oracle_read_tripwire`. Non-empty is a leak. None: the tripwire
    #: never reported (timeout, crash, or a record from before it existed).
    oracle_reads: list[str] | None = None
    #: Whether the result carried ``COMPLETION_BLINDED_NAMES_KEY``. None: not
    #: known (no result, or a record from before the blinding existed).
    blinded: bool | None = None
    blinded_names: list[str] = field(default_factory=list)
    #: ``{name: detail}`` for `VMCOREINFO_REPORT_NAMES`, from
    #: `classify_vmcoreinfo`. Empty: no result (timeout, error, or a record
    #: from before the report existed).
    vmcoreinfo: dict[str, dict[str, Any]] = field(default_factory=dict)


def _run_in_child(dump_path_str: str, gt_dir_str: str | None, suppress_pgd: bool,
                  queue: Any) -> None:
    """Run one dump and put a JSON-safe record on *queue*. Child process only.

    The record is built here rather than in the parent because `PipelineResult`
    is not reliably picklable, while the record is plain data by construction.
    The oracle-read tripwire is installed unconditionally: it is the runtime
    proof that the run was blind, not an option.
    """
    try:
        if suppress_pgd:
            install_vmcoreinfo_pgd_suppressor()
        oracle_reads = install_oracle_read_tripwire()
        dump_path = Path(dump_path_str)
        gt_dir = Path(gt_dir_str) if gt_dir_str else None
        config = PakunodaConfig(verify_data_symbol_recovery=True)
        started = time.monotonic()
        result = Pipeline().run(dump_path, config)
        record = record_for(result, dump_path, gt_dir, time.monotonic() - started)
        record.oracle_reads = sorted(oracle_reads)
        queue.put(("ok", vars(record)))
    except BaseException as exc:  # noqa: BLE001 - must reach the parent as data
        queue.put(("error", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"))


def run_one(dump_path: Path, gt_dir: Path | None, *, suppress_pgd: bool,
            timeout_s: float | None) -> DumpRecord:
    """Run one dump under a wall-clock cap, in its own process.

    The cap is not defensive decoration. Measured on this corpus, one dump
    completes in 46 s and another had not finished after 29 min, so a run
    without a cap looks indistinguishable from a hang, and a colleague given
    this script would reasonably kill it and conclude nothing. A dump that
    exceeds the cap is recorded as ``timed_out`` and the run moves on, which
    turns an unbounded stall into one named data point.

    A separate process rather than ``signal.alarm`` because the pipeline
    catches broadly on its own internal failures, so an in-process alarm can
    be swallowed and never surface. Terminating the child is unambiguous, and
    it also contains a crash or a runaway allocation.
    """
    import multiprocessing as mp

    context = mp.get_context("spawn")
    queue = context.Queue()
    child = context.Process(
        target=_run_in_child,
        args=(str(dump_path), str(gt_dir) if gt_dir else None, suppress_pgd, queue),
        daemon=True,
    )
    started = time.monotonic()
    child.start()
    child.join(timeout_s)
    if child.is_alive():
        child.terminate()
        child.join(30)
        if child.is_alive():
            child.kill()
        return DumpRecord(
            dump_id=dump_path.stem, path=str(dump_path), timed_out=True,
            seconds=round(time.monotonic() - started, 2),
            error=f"exceeded --per-dump-timeout of {timeout_s:.0f}s",
            symbols={n: {"verdict": "timed_out"} for n in ALL_SYMBOLS},
        )
    try:
        status, payload = queue.get_nowait()
    except Exception:  # noqa: BLE001 - empty queue means the child died silently
        return DumpRecord(
            dump_id=dump_path.stem, path=str(dump_path),
            seconds=round(time.monotonic() - started, 2),
            error=f"child exited with code {child.exitcode} and produced no record",
            symbols={n: {"verdict": "not_attempted"} for n in ALL_SYMBOLS},
        )
    if status == "ok":
        return DumpRecord(**payload)
    return DumpRecord(
        dump_id=dump_path.stem, path=str(dump_path),
        seconds=round(time.monotonic() - started, 2), error=payload,
        symbols={n: {"verdict": "not_attempted"} for n in ALL_SYMBOLS},
    )


def load_ground_truth(dump_path: Path, gt_dir: Path | None,
                      names: Collection[str] = ALL_SYMBOLS) -> dict[str, int]:
    """``{name: address}`` for *names* from ``<dump>.gt.isf.json``, or {}.

    An address of 0 is not ground truth: dwarf2json writes 15-25 % of its
    symbols at 0 (declarations it never placed), and scoring against one turns
    every correct recovery into a ``false_positive``. Such names are dropped,
    which leaves them without a ground-truth oracle rather than with a wrong one.
    """
    candidates = [dump_path.with_suffix(".gt.isf.json"),
                  dump_path.parent / f"{dump_path.stem}.gt.isf.json"]
    if gt_dir is not None:
        candidates += [gt_dir / f"{dump_path.stem}.gt.isf.json",
                       gt_dir / f"{dump_path.name}.gt.isf.json"]
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            isf = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"  WARN: unreadable ground truth {candidate}: {exc}", file=sys.stderr)
            continue
        symbols = isf.get("symbols", {})
        return {
            name: symbols[name]["address"]
            for name in names
            if isinstance(symbols.get(name), Mapping) and symbols[name].get("address")
        }
    return {}


def vol3_consumed_on_this_release(name: str, kernel_version: str | None) -> bool:
    """Whether Volatility asks for *name* on *kernel_version* at all.

    False only for a name `SYMBOL_RELEASE_RANGES` places outside the release's
    window -- the four ``*_seq_afinfo`` from 4.18 on. Such rows are still
    scored (the recovery ran and its answer is right or wrong either way); this
    only says whether the row matters to Volatility on that kernel. Fails
    closed like `names_outside_release_window`: an unknown release says True.
    """
    return name not in names_outside_release_window((name,), kernel_version)


def classify(
    name: str,
    *,
    applicable: bool,
    recovery_ran: bool,
    synthesized: Mapping[str, int],
    kallsyms: Mapping[str, int],
    ground_truth: Mapping[str, int],
) -> tuple[str, dict[str, Any]]:
    """One verdict for one (dump, symbol), plus the evidence behind it."""
    answer = synthesized.get(name)
    oracle_kallsyms = kallsyms.get(name)
    oracle_gt = ground_truth.get(name)
    detail: dict[str, Any] = {
        "recovered": answer,
        "kallsyms": oracle_kallsyms,
        "ground_truth": oracle_gt,
    }
    if not applicable:
        return "not_applicable", detail
    if not recovery_ran:
        return "not_attempted", detail

    # kallsyms is the primary oracle; ground truth is the only one for symbols
    # kallsyms never carried. Where both exist and differ, neither is trusted
    # silently.
    oracle: int | None
    if oracle_kallsyms is not None and oracle_gt is not None and oracle_kallsyms != oracle_gt:
        detail["note"] = "kallsyms and ground truth disagree; scored against kallsyms"
        oracle = oracle_kallsyms
        conflict = True
    else:
        oracle = oracle_kallsyms if oracle_kallsyms is not None else oracle_gt
        conflict = False

    if answer is None:
        verdict = "missed" if oracle is not None else "abstained_no_oracle"
    elif oracle is None:
        verdict = "answered_unverifiable"
    elif answer == oracle:
        verdict = "true_positive"
    else:
        verdict = "false_positive"
    if conflict and verdict in ("true_positive", "false_positive"):
        detail["oracle_conflict"] = True
    return verdict, detail


def sibling_scores_the_group(
    name: str,
    synthesized: Mapping[str, int],
    oracles: tuple[Mapping[str, int], ...],
) -> bool:
    """Whether *name*'s row is left to its alternative-group sibling.

    ``tk_core`` and ``timekeeper_data`` name one object (from 6.17 ``tk_core``
    is a ``#define`` no table carries), so the group is scored once: on the
    row whose name an oracle holds. The other row is neutral -- unless the
    synthesis published that name anyway, which stays visible. The emitted
    ``tk_core`` alias lives only in the ISF and never reaches *synthesized*.
    """
    if name not in TIMEKEEPING_SYMBOLS or name in synthesized:
        return False
    if any(name in oracle for oracle in oracles):
        return False
    return any(sibling in oracle for oracle in oracles
               for sibling in TIMEKEEPING_SYMBOLS - {name})


def record_for(result: PipelineResult, dump_path: Path, gt_dir: Path | None,
               seconds: float) -> DumpRecord:
    metadata = result.metadata or {}
    synthesized = dict(metadata.get(SYNTHESIZED_SYMBOLS_KEY, {}))
    kallsyms = dict(metadata.get(KALLSYMS_PRE_MERGE_KEY, {}))
    refusals = dict(metadata.get(SYMBOL_REFUSALS_KEY, {}))
    recovery_ran = KALLSYMS_PRE_MERGE_KEY in metadata
    ground_truth = load_ground_truth(dump_path, gt_dir,
                                     (*ALL_SYMBOLS, *VMCOREINFO_REPORT_NAMES))
    kernel_version = str(result.kernel_version) if result.kernel_version else None
    applicable = _synthesizable_here(result.architecture) | OPTIONAL_SYNTHESIZABLE_SYMBOLS

    record = DumpRecord(
        dump_id=dump_path.stem,
        path=str(dump_path),
        architecture=getattr(result.architecture, "name", None) or str(result.architecture),
        kernel_version=kernel_version,
        recovery_ran=recovery_ran,
        seconds=round(seconds, 2),
        base_disagreement_warnings=[
            w for w in (result.warnings or []) if "base disagreement" in w.lower()
        ],
        blinded=COMPLETION_BLINDED_NAMES_KEY in metadata,
        blinded_names=list(metadata.get(COMPLETION_BLINDED_NAMES_KEY, [])),
    )
    for name in ALL_SYMBOLS:
        verdict, detail = classify(
            name,
            applicable=name in applicable and not sibling_scores_the_group(
                name, synthesized, (kallsyms, ground_truth)),
            recovery_ran=recovery_ran,
            synthesized=synthesized,
            kallsyms=kallsyms,
            ground_truth=ground_truth,
        )
        detail["verdict"] = verdict
        detail["optional"] = name in OPTIONAL_SYNTHESIZABLE_SYMBOLS
        detail["vol3_consumed_on_this_release"] = vol3_consumed_on_this_release(
            name, kernel_version)
        if verdict in ("missed", "abstained_no_oracle") and name in refusals:
            detail["refusal"] = refusals[name]
        record.symbols[name] = detail
    record.vmcoreinfo = vmcoreinfo_report_for(result, ground_truth)
    return record


# --------------------------------------------------------------------------
# the VMCOREINFO-adopted report: adopted, not synthesized
# --------------------------------------------------------------------------
def _isf_addresses(isf: Mapping[str, Any] | None) -> dict[str, int]:
    """``{name: address}`` from an emitted ISF's ``symbols`` block."""
    symbols = (isf or {}).get("symbols", {})
    return {name: entry["address"] for name, entry in symbols.items()
            if isinstance(entry, Mapping) and isinstance(entry.get("address"), int)}


def classify_vmcoreinfo(
    name: str,
    *,
    note_accepted: bool,
    note_symbols: Mapping[str, int],
    adopted: Collection[str],
    emitted: Mapping[str, int],
    ground_truth: Mapping[str, int],
) -> tuple[str, dict[str, Any]]:
    """One verdict for one (dump, printk name) the vmcoreinfo tier could adopt.

    *adopted* is the pipeline's own record of what the tier filled
    (``metadata["vmcoreinfo_adopted"]["symbols"]``); *note_symbols* the
    accepted note's link-frame ``SYMBOL()`` values, which is what
    `_adopt_gap_symbols` copied; *emitted* the final ISF. The adopted address
    is the note's value, falling back to the emitted one, and a disagreement
    between the two is flagged rather than resolved.
    """
    note_va = note_symbols.get(name)
    emitted_va = emitted.get(name)
    gt = ground_truth.get(name)
    detail: dict[str, Any] = {"note": note_va, "emitted": emitted_va, "ground_truth": gt}
    if not note_accepted:
        return "no_note", detail
    if name in adopted:
        address = note_va if note_va is not None else emitted_va
        detail["adopted"] = address
        if emitted_va is not None and address != emitted_va:
            detail["note_vs_emitted"] = "emitted address differs from the adopted one"
        if gt is None:
            return "answered_unverifiable", detail
        return ("true_positive" if address == gt else "false_positive"), detail
    if note_va is None:
        return "not_present", detail
    # The note had it and adoption only fills gaps, so the table held it already
    # -- unless the emitted profile ended up without it, which is the miss.
    return ("kallsyms_had" if emitted_va is not None else "missed"), detail


def vmcoreinfo_report_for(result: PipelineResult,
                          ground_truth: Mapping[str, int]) -> dict[str, dict[str, Any]]:
    """`classify_vmcoreinfo` for every `VMCOREINFO_REPORT_NAMES` entry."""
    metadata = result.metadata or {}
    block = metadata.get(VMCOREINFO_ADOPTED_KEY)
    facts = getattr(result, "vmcoreinfo", None)
    note_symbols = dict(getattr(facts, "symbols", None) or {})
    adopted = set(block.get("symbols", [])) if isinstance(block, Mapping) else set()
    emitted = _isf_addresses(result.isf_json)
    report: dict[str, dict[str, Any]] = {}
    for name in VMCOREINFO_REPORT_NAMES:
        verdict, detail = classify_vmcoreinfo(
            name, note_accepted=isinstance(block, Mapping), note_symbols=note_symbols,
            adopted=adopted, emitted=emitted, ground_truth=ground_truth)
        detail["verdict"] = verdict
        report[name] = detail
    return report


def summarise_vmcoreinfo(records: list[DumpRecord]) -> dict[str, Any]:
    """Per-name verdict counts and rates for the VMCOREINFO-adopted report.

    Kept apart from `summarise`: no blinding applies (the note is the kernel's
    own answer, not a recovery), so no record is excluded as unsound, and these
    counts never enter the completion precision/recall.
    """
    per_symbol: dict[str, Any] = {}
    totals: dict[str, int] = {}
    for name in VMCOREINFO_REPORT_NAMES:
        counts: dict[str, int] = {}
        for record in records:
            verdict = record.vmcoreinfo.get(name, {}).get("verdict")
            if verdict:
                counts[verdict] = counts.get(verdict, 0) + 1
                totals[verdict] = totals.get(verdict, 0) + 1
        per_symbol[name] = {"counts": counts, **_rates(counts)}
    return {
        "dumps_reported": sum(1 for r in records if r.vmcoreinfo),
        "verdict_totals": totals,
        **_rates(totals),
        "per_symbol": per_symbol,
    }


def _rates(counts: Mapping[str, int]) -> dict[str, Any]:
    """``scored``/``precision``/``recall`` from a verdict histogram."""
    tp, fp, missed = (counts.get(k, 0) for k in VMCOREINFO_RATE_VERDICTS)
    return {
        "scored": tp + fp + missed,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
        "recall": round(tp / (tp + missed), 4) if (tp + missed) else None,
    }


# --------------------------------------------------------------------------
# soundness of one record, and which resumed records can be trusted
# --------------------------------------------------------------------------
def _kallsyms_oracle_names(record: DumpRecord) -> set[str]:
    """Names for which this record holds a kallsyms oracle value."""
    return {name for name, entry in record.symbols.items()
            if entry.get("kallsyms") is not None}


def soundness_problems(record: DumpRecord) -> list[str]:
    """Why *record* cannot be scored, or [] if it can.

    Only a record whose recovery ran against a kallsyms oracle can be
    contaminated: without an oracle there is nothing to leak. Such a record must
    carry a blinding stamp covering every oracle name, and its tripwire must
    have seen no read of a watched name.
    """
    problems: list[str] = []
    if record.oracle_reads:
        problems.append("oracle read by the synthesis at run time: "
                        + ", ".join(record.oracle_reads))
    oracle_names = _kallsyms_oracle_names(record)
    if not record.recovery_ran or not oracle_names:
        return problems
    if record.blinded is not True:
        problems.append("unblinded: no completion_blinded_names stamp, so the result "
                        "predates the pipeline blinding or the blinding did not run")
    else:
        exposed = sorted(oracle_names - set(record.blinded_names))
        if exposed:
            problems.append("oracle names not withheld from the synthesis: "
                            + ", ".join(exposed))
    if record.oracle_reads is None:
        problems.append("no tripwire report: the run cannot show it was blind")
    return problems


def is_stale_resume_record(raw: Mapping[str, Any]) -> bool:
    """True for a stored record that predates the blinding and the tripwire.

    Stale means the recovery ran but the record has no ``blinded`` or no
    ``oracle_reads`` key. A record whose recovery never ran (timeout, error,
    not available, a donor dump) scored nothing, so it cannot be contaminated
    and is kept.
    """
    return bool(raw.get("recovery_ran")) and not ("blinded" in raw and "oracle_reads" in raw)


def partition_resume_records(
    stored: list[Mapping[str, Any]],
) -> tuple[dict[str, Mapping[str, Any]], list[str]]:
    """Split a previous run's records into ``(reusable by dump_id, stale ids)``.

    Stale records are not reused: their dumps are run again. Reusing them would
    fold contaminated init_pid_ns / init_user_ns / iomem_resource verdicts into
    a result that otherwise claims to be blind; marking them unscored instead
    would make ``--resume`` quietly shrink the denominator.
    """
    reusable: dict[str, Mapping[str, Any]] = {}
    stale: list[str] = []
    for raw in stored:
        if is_stale_resume_record(raw):
            stale.append(str(raw.get("dump_id")))
        else:
            reusable[raw["dump_id"]] = raw
    return reusable, stale


# --------------------------------------------------------------------------
# reduction
# --------------------------------------------------------------------------
def summarise(records: list[DumpRecord]) -> dict[str, Any]:
    """Per-symbol and micro rates over the *sound* records only.

    A record with a `soundness_problems` entry is excluded from every count and
    listed under ``unsound`` instead: its verdicts were produced with the
    oracle in reach, so scoring them is the contamination this guards against.
    """
    unsound = {r.dump_id: soundness_problems(r) for r in records}
    unsound = {dump_id: problems for dump_id, problems in unsound.items() if problems}
    scored_records = [r for r in records if r.dump_id not in unsound]
    per_symbol: dict[str, Any] = {}
    for name in ALL_SYMBOLS:
        counts: dict[str, int] = {}
        refusal_reasons: dict[str, int] = {}
        not_consumed = 0
        for record in scored_records:
            entry = record.symbols.get(name)
            if entry is None:
                continue
            if not vol3_consumed_on_this_release(name, record.kernel_version):
                not_consumed += 1
            counts[entry["verdict"]] = counts.get(entry["verdict"], 0) + 1
            reason = entry.get("refusal")
            if reason:
                key = reason.split(".")[0][:90]
                refusal_reasons[key] = refusal_reasons.get(key, 0) + 1
        tp = counts.get("true_positive", 0)
        fp = counts.get("false_positive", 0)
        missed = counts.get("missed", 0)
        per_symbol[name] = {
            "counts": counts,
            "scored": tp + fp + missed,
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
            "recall": round(tp / (tp + missed), 4) if (tp + missed) else None,
            "refusal_reasons": refusal_reasons,
            # Dumps whose release Volatility does not ask this name on; their
            # rows are in the counts above all the same.
            "dumps_not_vol3_consumed": not_consumed,
        }
    totals: dict[str, int] = {}
    for stats in per_symbol.values():
        for verdict, n in stats["counts"].items():
            totals[verdict] = totals.get(verdict, 0) + n
    tp, fp, missed = (totals.get(k, 0) for k in RATE_VERDICTS)
    return {
        "dumps": len(records),
        "dumps_errored": sum(1 for r in records if r.error),
        "dumps_unsound": len(unsound),
        "unsound": unsound,
        "symbols": len(ALL_SYMBOLS),
        "cells": len(scored_records) * len(ALL_SYMBOLS),
        "verdict_totals": totals,
        "micro_precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
        "micro_recall": round(tp / (tp + missed), 4) if (tp + missed) else None,
        "per_symbol": per_symbol,
    }


def write_csv(path: Path, records: list[DumpRecord]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["dump_id", "architecture", "kernel_version", "symbol",
                         "verdict", "recovered", "kallsyms", "ground_truth", "refusal",
                         "unsound", "vol3_consumed_on_this_release"])
        for record in records:
            unsound = "; ".join(soundness_problems(record))
            for name in ALL_SYMBOLS:
                entry = record.symbols.get(name, {})
                writer.writerow([
                    record.dump_id, record.architecture, record.kernel_version, name,
                    entry.get("verdict", "no_record"),
                    _hex(entry.get("recovered")), _hex(entry.get("kallsyms")),
                    _hex(entry.get("ground_truth")), entry.get("refusal", ""),
                    unsound, vol3_consumed_on_this_release(name, record.kernel_version),
                ])


def write_vmcoreinfo_csv(path: Path, records: list[DumpRecord]) -> None:
    """One row per (dump, printk name) of the VMCOREINFO-adopted report."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["dump_id", "architecture", "kernel_version", "symbol", "verdict",
                         "adopted", "note", "emitted", "ground_truth", "note_vs_emitted"])
        for record in records:
            for name in VMCOREINFO_REPORT_NAMES:
                entry = record.vmcoreinfo.get(name, {})
                writer.writerow([
                    record.dump_id, record.architecture, record.kernel_version, name,
                    entry.get("verdict", "no_record"), _hex(entry.get("adopted")),
                    _hex(entry.get("note")), _hex(entry.get("emitted")),
                    _hex(entry.get("ground_truth")), entry.get("note_vs_emitted", ""),
                ])


def _hex(value: Any) -> str:
    return f"0x{value:x}" if isinstance(value, int) else ""


def write_tex(path: Path, summary: dict[str, Any]) -> None:
    """The per-symbol table reviewer M3 asks for, ready to \\input."""
    lines = [
        "% Generated by experiments/symbol_completion_matrix.py -- do not edit by hand.",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Data-symbol completion per symbol. \\emph{Scored} counts the dumps where an",
        "oracle was available, so precision and recall are over those dumps only. A",
        "false positive is a recovered address that contradicts the oracle.",
        "$^\\dagger$~Volatility reads the symbol only on some releases. "
        "$^\\ddagger$~Optional: never opens the recovery's demand gate.}",
        "\\label{tab:completed-symbols}",
        "\\begin{tabular}{llrrr}",
        "\\toprule",
        "Symbol & Verdict spread & Scored & Prec. & Rec. \\\\",
        "\\midrule",
    ]
    for name in ALL_SYMBOLS:
        stats = summary["per_symbol"][name]
        spread = _tex_spread(stats["counts"])
        precision = "--" if stats["precision"] is None else f"{stats['precision']:.2f}"
        recall = "--" if stats["recall"] is None else f"{stats['recall']:.2f}"
        dagger = "$^\\dagger$" if name in SYMBOL_RELEASE_RANGES else ""
        dagger += "$^\\ddagger$" if name in OPTIONAL_SYNTHESIZABLE_SYMBOLS else ""
        lines.append(
            f"{_tex_name(name)}{dagger} & {spread} "
            f"& {stats['scored']} & {precision} & {recall} \\\\"
        )
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def _tex_name(name: str) -> str:
    return f"\\texttt{{{name.replace('_', chr(92) + '_')}}}"


def _tex_spread(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{v.replace('_', ' ')} {n}"
                     for v, n in sorted(counts.items(), key=lambda kv: -kv[1]) if n)


def write_vmcoreinfo_tex(path: Path, summary: dict[str, Any]) -> None:
    """The VMCOREINFO-adopted table: a separate table, never merged into M3's."""
    lines = [
        "% Generated by experiments/symbol_completion_matrix.py -- do not edit by hand.",
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Printk symbols adopted from the kernel's own vmcoreinfo note, scored",
        "against ground truth. These are adopted, not synthesized, and are excluded",
        "from the completion rates.}",
        "\\label{tab:vmcoreinfo-adopted}",
        "\\begin{tabular}{llrrr}",
        "\\toprule",
        "Symbol & Verdict spread & Scored & Prec. & Rec. \\\\",
        "\\midrule",
    ]
    for name in VMCOREINFO_REPORT_NAMES:
        stats = summary["per_symbol"][name]
        precision = "--" if stats["precision"] is None else f"{stats['precision']:.2f}"
        recall = "--" if stats["recall"] is None else f"{stats['recall']:.2f}"
        lines.append(f"{_tex_name(name)} & {_tex_spread(stats['counts'])} "
                     f"& {stats['scored']} & {precision} & {recall} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def vmcoreinfo_output_path(prefix: Path, suffix: str) -> Path:
    """``<prefix>_vmcoreinfo<suffix>``, beside the completion outputs."""
    return prefix.with_name(f"{prefix.name}_vmcoreinfo{suffix}")


# --------------------------------------------------------------------------
# which dumps constitute the corpus
# --------------------------------------------------------------------------
DEFAULT_MANIFEST = REPO_ROOT / "experiments" / "symbol_completion_corpus.txt"


def ground_truth_stems(gt_dir: Path) -> list[str]:
    """Dump stems that have a committed ground-truth ISF.

    These make the natural default corpus: the ``.gt.isf.json`` files are small
    enough to live in git while the images themselves ship via Zenodo, so every
    clone agrees on the corpus definition even where the dumps are absent.
    """
    return sorted(p.name[: -len(".gt.isf.json")] for p in gt_dir.glob("*.gt.isf.json"))


def load_manifest(path: Path) -> list[str]:
    """One dump stem per line. ``#`` comments and blank lines are ignored."""
    stems: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            stems.append(entry)
    return stems


def resolve_manifest(
    stems: list[str], dumps_dir: Path | None, min_size_bytes: int
) -> tuple[dict[str, Path | None], list[Path], dict[str, list[Path]]]:
    """Match manifest entries to files on disk.

    Returns ``(resolved, unlisted, ambiguous)``. A stem with no file maps to
    None -- recorded as ``not_available`` rather than dropped, because a dump
    that is merely absent must never be reportable as a recovery failure, and
    silently shrinking the denominator is how two people get incomparable
    numbers from the same script.

    *unlisted* is every image found under *dumps_dir* that the manifest does
    not name. Those are skipped, and named in the output, because a working
    dump directory accumulates captures that were never part of the
    evaluation and quietly folding them in changes what the result means.
    """
    found: dict[str, list[Path]] = {}
    if dumps_dir is not None:
        for candidate in sorted(dumps_dir.rglob("*.lime")):
            try:
                if candidate.stat().st_size < min_size_bytes:
                    continue
            except OSError:
                continue
            found.setdefault(candidate.stem, []).append(candidate)
    wanted = set(stems)
    resolved: dict[str, Path | None] = {}
    ambiguous: dict[str, list[Path]] = {}
    for stem in stems:
        matches = found.get(stem, [])
        if not matches:
            resolved[stem] = None
        else:
            # Deterministic: largest first, then lexicographic, so two machines
            # with the same duplicates pick the same file.
            ordered = sorted(matches, key=lambda q: (-q.stat().st_size, str(q)))
            resolved[stem] = ordered[0]
            if len(ordered) > 1:
                ambiguous[stem] = ordered
    unlisted = [paths[0] for stem, paths in sorted(found.items()) if stem not in wanted]
    return resolved, unlisted, ambiguous


def report_variable_key_audit() -> int:
    """Print the variable-key audit; return how many reads need review."""
    reads = audit_variable_key_reads()
    pending = unreviewed_reads(reads, REVIEWED_VARIABLE_KEY_READS)
    print(f"[leak audit] {len(reads)} variable-key read(s) of a symbols mapping; "
          f"{len(pending)} need review")
    for read in reads:
        tag = "NEEDS REVIEW" if read in pending else "reviewed"
        print(f"  {tag}: {read.module}:{read.lineno} {read.function}() "
              f"[{read.key}] {read.text}")
    for module, function in stale_reviews(reads, REVIEWED_VARIABLE_KEY_READS):
        print(f"  note: allowlist entry {module}:{function} matches no read any more")
    return len(pending)


def load_resume_records(out_json: Path) -> dict[str, Any]:
    """Reusable records from a previous run's JSON; stale ones are re-run."""
    try:
        stored = json.loads(out_json.read_text())["dumps"]
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"  WARN: cannot resume from {out_json}: {exc}", file=sys.stderr)
        return {}
    done, stale = partition_resume_records(stored)
    print(f"[resume] {len(done)} dump(s) already recorded")
    if stale:
        print(f"[resume] {len(stale)} record(s) predate the completion blinding / oracle "
              f"tripwire and will be RUN AGAIN, not reused: {', '.join(stale)}")
    return dict(done)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dumps-dir", type=Path, help="directory searched recursively for *.lime")
    parser.add_argument("--dump", type=Path, action="append", default=[],
                        help="a single dump; repeatable, overrides --dumps-dir")
    parser.add_argument("--gt-dir", type=Path, help="directory of <stem>.gt.isf.json files")
    parser.add_argument("--out-prefix", type=Path,
                        default=REPO_ROOT / "experiments" / "symbol_completion_matrix")
    parser.add_argument("--limit", type=int, help="stop after N dumps (smoke test)")
    parser.add_argument("--resume", action="store_true", help="skip dumps already in the JSON")
    parser.add_argument("--suppress-vmcoreinfo-pgd", action="store_true",
                        help="true hold-out for init_mm/swapper_pg_dir")
    parser.add_argument("--audit-leaks", action="store_true",
                        help="check the hold-back is sound, then exit")
    parser.add_argument("--min-size-bytes", type=int, default=1 << 20,
                        help="skip smaller files; the git corpus ships 0-byte placeholders")
    parser.add_argument("--manifest", type=Path,
                        help="file listing the dump stems that form the corpus "
                             f"(default: {DEFAULT_MANIFEST.name} if present, else the "
                             "stems with a committed ground-truth ISF)")
    parser.add_argument("--write-manifest", action="store_true",
                        help="write the default manifest from the ground-truth stems and exit")
    parser.add_argument("--allow-unlisted", action="store_true",
                        help="also run images the manifest does not name (off by default: a "
                             "dump folder usually holds captures outside the evaluation)")
    parser.add_argument("--per-dump-timeout", type=float, default=900.0,
                        help="seconds before a dump is recorded as timed_out and skipped "
                             "(default 900; 0 disables)")
    args = parser.parse_args()

    found = audit_leaks()
    leaks = [hit for hit in found if (hit[0], hit[2]) not in KNOWN_LEAKS]
    print(f"[leak audit] {len(found)} read(s) of a target name from a symbols mapping; "
          f"{len(leaks)} unexpected")
    for rel, lineno, name, text in found:
        tag = "known" if (rel, name) in KNOWN_LEAKS else "UNEXPECTED"
        print(f"  {tag}: {rel}:{lineno} [{name}] {text}")
    needs_review = report_variable_key_audit()
    if args.audit_leaks:
        if leaks:
            print("\nFAIL: an unexpected oracle leak makes the hold-back unsound.", file=sys.stderr)
            return 1
        if needs_review:
            print("\nFAIL: a variable-key read of a symbols mapping needs review; add it to "
                  "REVIEWED_VARIABLE_KEY_READS with the reason it cannot read the oracle.",
                  file=sys.stderr)
            return 1
        print("\nOK: no unexpected literal leak and every variable-key read is reviewed. "
              "The runtime tripwire checks the rest per dump.")
        return 0
    if leaks or needs_review:
        print("\nFAIL: refusing to measure through an unexpected or unreviewed oracle read.",
              file=sys.stderr)
        return 1

    gt_dir = args.gt_dir or (REPO_ROOT / "experiments" / "dumps" / "acquired")
    if args.write_manifest:
        stems = ground_truth_stems(gt_dir)
        DEFAULT_MANIFEST.write_text(
            "# Dumps forming the symbol-completion corpus, one stem per line.\n"
            f"# Generated from the ground-truth ISFs in {gt_dir}.\n"
            "# Edit freely: this file, not the contents of a dump folder,\n"
            "# defines what the published numbers are computed over.\n"
            + "\n".join(stems) + "\n", encoding="utf-8")
        print(f"wrote {DEFAULT_MANIFEST} with {len(stems)} dump(s)")
        return 0

    if args.dump:
        work: list[tuple[str, Path | None]] = [(q.stem, q) for q in args.dump]
        unlisted: list[Path] = []
        ambiguous: dict[str, list[Path]] = {}
        manifest_source = "--dump"
    else:
        if args.manifest:
            stems = load_manifest(args.manifest)
            manifest_source = str(args.manifest)
        elif DEFAULT_MANIFEST.is_file():
            stems = load_manifest(DEFAULT_MANIFEST)
            manifest_source = str(DEFAULT_MANIFEST)
        else:
            stems = ground_truth_stems(gt_dir)
            manifest_source = f"ground-truth ISFs in {gt_dir}"
        if not stems:
            parser.error("empty corpus manifest; pass --manifest or --dump")
        resolved, unlisted, ambiguous = resolve_manifest(
            stems, args.dumps_dir, args.min_size_bytes)
        work = [(stem, path) for stem, path in resolved.items()]
        if args.allow_unlisted:
            work += [(q.stem, q) for q in unlisted]
            unlisted = []

    present = sum(1 for _, path in work if path is not None)
    print(f"[corpus] manifest: {manifest_source}")
    print(f"[corpus] {len(work)} dump(s) named, {present} present, "
          f"{len(work) - present} not available on this machine")
    if unlisted:
        print(f"[corpus] {len(unlisted)} image(s) in the dump folder are NOT in the "
              f"manifest and will be skipped:")
        for path in unlisted:
            print(f"            {path.name}")
        print("          pass --allow-unlisted to include them, or add them to the manifest")
    for stem, paths in ambiguous.items():
        print(f"[corpus] WARN {stem}: {len(paths)} candidate files, using {paths[0]}")

    out_json = args.out_prefix.with_suffix(".json")
    done: dict[str, Any] = {}
    if args.resume and out_json.is_file():
        done = load_resume_records(out_json)

    if args.suppress_vmcoreinfo_pgd:
        print("[mode] vmcoreinfo swapper_pg_dir suppressed: true hold-out for "
              "init_mm and swapper_pg_dir")
    timeout_s = args.per_dump_timeout if args.per_dump_timeout > 0 else None
    print(f"[mode] per-dump timeout: "
          f"{'none' if timeout_s is None else f'{timeout_s:.0f}s'}")

    if args.limit:
        work = work[: args.limit]
    print(f"[corpus] {len(work)} dump(s) x {len(ALL_SYMBOLS)} symbols "
          f"-> {len(work) * len(ALL_SYMBOLS)} cells\n")

    coverage: dict[str, Any] = {
        "manifest_source": manifest_source,
        "named": len(work),
        "not_available": [stem for stem, path in work if path is None],
        "skipped_not_in_manifest": [q.name for q in unlisted],
        "ambiguous": {stem: [str(q) for q in paths] for stem, paths in ambiguous.items()},
    }

    records: list[DumpRecord] = []
    for index, (stem, dump_path) in enumerate(work, 1):
        if stem in done:
            print(f"[{index}/{len(work)}] {stem}: cached")
            cached = done[stem]
            records.append(DumpRecord(**{k: v for k, v in cached.items()
                                         if k in DumpRecord.__dataclass_fields__}))
            continue
        if dump_path is None:
            print(f"[{index}/{len(work)}] {stem}: NOT AVAILABLE on this machine")
            records.append(DumpRecord(
                dump_id=stem, path="",
                symbols={n: {"verdict": "not_available"} for n in ALL_SYMBOLS}))
        else:
            print(f"[{index}/{len(work)}] {stem} ...", flush=True)
            record = run_one(dump_path, gt_dir, suppress_pgd=args.suppress_vmcoreinfo_pgd,
                             timeout_s=timeout_s)
            if record.timed_out:
                print(f"    TIMED OUT after {record.seconds:.0f}s")
            elif record.error:
                print(f"    ERROR after {record.seconds:.1f}s: "
                      f"{record.error.splitlines()[0]}")
            else:
                spread: dict[str, int] = {}
                for entry in record.symbols.values():
                    spread[entry["verdict"]] = spread.get(entry["verdict"], 0) + 1
                print(f"    {record.seconds:.1f}s  recovery_ran={record.recovery_ran}  "
                      f"blinded={record.blinded}  oracle_reads={record.oracle_reads}  "
                      + "  ".join(f"{k}={v}" for k, v in sorted(spread.items())))
            for problem in soundness_problems(record):
                print(f"    UNSOUND (not scored): {problem}")
            records.append(record)

        summary = summarise(records)
        vmcoreinfo_summary = summarise_vmcoreinfo(records)
        payload = {
            "summary": summary,
            # Adopted from the kernel's note, not synthesized: never part of
            # "summary"'s rates. Per-dump detail is each record's "vmcoreinfo".
            "vmcoreinfo_adopted_summary": vmcoreinfo_summary,
            "vmcoreinfo_symbol_set": list(VMCOREINFO_REPORT_NAMES),
            "coverage": coverage,
            "mode": {"suppress_vmcoreinfo_pgd": bool(args.suppress_vmcoreinfo_pgd),
                     "per_dump_timeout_s": timeout_s},
            "symbol_set": list(ALL_SYMBOLS),
            "dumps": [vars(r) for r in records],
        }
        out_json.write_text(json.dumps(payload, indent=2, sort_keys=False), encoding="utf-8")
        write_csv(args.out_prefix.with_suffix(".csv"), records)
        write_tex(args.out_prefix.with_suffix(".tex"), summary)
        write_vmcoreinfo_csv(vmcoreinfo_output_path(args.out_prefix, ".csv"), records)
        write_vmcoreinfo_tex(vmcoreinfo_output_path(args.out_prefix, ".tex"),
                             vmcoreinfo_summary)

    summary = summarise(records)
    print("\n=== per symbol ===")
    print(f"{'symbol':<26} {'scored':>6} {'prec':>6} {'rec':>6}  spread")
    for name in ALL_SYMBOLS:
        stats = summary["per_symbol"][name]
        precision = "  --  " if stats["precision"] is None else f"{stats['precision']:>6.2f}"
        recall = "  --  " if stats["recall"] is None else f"{stats['recall']:>6.2f}"
        spread_text = " ".join(f"{v.replace('_', '-')}={n}"
                               for v, n in sorted(stats["counts"].items()) if n)
        print(f"{name:<26} {stats['scored']:>6} {precision} {recall}  {spread_text}")
    totals = summary["verdict_totals"]
    unavailable = len(coverage["not_available"])
    if unavailable:
        print(f"\n{unavailable} of {coverage['named']} manifest dump(s) were not available "
              f"here and are excluded from every rate:")
        for stem in coverage["not_available"]:
            print(f"    {stem}")
    print(f"\nmicro precision {summary['micro_precision']}  "
          f"micro recall {summary['micro_recall']}")
    print("totals: " + "  ".join(f"{k}={v}" for k, v in sorted(totals.items())))
    vmcoreinfo_summary = summarise_vmcoreinfo(records)
    print("\n=== VMCOREINFO-adopted (not synthesized; not in the rates above) ===")
    for name in VMCOREINFO_REPORT_NAMES:
        counts = vmcoreinfo_summary["per_symbol"][name]["counts"]
        print(f"{name:<26} " + " ".join(f"{v.replace('_', '-')}={n}"
                                         for v, n in sorted(counts.items())))
    print(f"\nwrote {args.out_prefix.with_suffix('.json')}, .csv, .tex and "
          f"{vmcoreinfo_output_path(args.out_prefix, '.csv').name}, .tex")

    false_positives = totals.get("false_positive", 0)
    errored = summary["dumps_errored"]
    if false_positives:
        print(f"\nFAIL: {false_positives} recovered address(es) contradict the oracle.",
              file=sys.stderr)
    if errored:
        print(f"FAIL: {errored} dump(s) errored.", file=sys.stderr)
    adopted_wrong = vmcoreinfo_summary["verdict_totals"].get("false_positive", 0)
    if adopted_wrong:
        print(f"FAIL: {adopted_wrong} vmcoreinfo-adopted address(es) contradict ground "
              "truth.", file=sys.stderr)
    unsound = summary["unsound"]
    if unsound:
        print(f"FAIL: {len(unsound)} dump(s) unsound and excluded from every rate:",
              file=sys.stderr)
        for dump_id, problems in unsound.items():
            print(f"    {dump_id}: {'; '.join(problems)}", file=sys.stderr)
    return 1 if (false_positives or errored or unsound or adopted_wrong) else 0


if __name__ == "__main__":
    raise SystemExit(main())
