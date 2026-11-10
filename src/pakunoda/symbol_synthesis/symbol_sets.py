"""The symbol sets the data-symbol synthesis produces, optionally produces, and completes.

Every set is derived from `families.FAMILIES`, so a recovery is declared once
there; the names here are the stable public view the pipeline and tests import.
"""

from __future__ import annotations

from pakunoda.symbol_synthesis.families import (
    FAMILIES,
    FTRACE_MOD_MAPS,
    KEYBOARD_NOTIFIER_LIST,
    MOD_TREE,
    PROG_IDR,
    TTY_DRIVERS,
    family,
    names_where,
)

__all__ = [
    "COMPLETION_TARGETS",
    "FTRACE_MOD_MAPS",
    "KEYBOARD_NOTIFIER_LIST",
    "MOD_TREE",
    "OPTIONAL_SYNTHESIZABLE_SYMBOLS",
    "PROC_NET_OPTIONAL",
    "PROG_IDR",
    "SCHED_CLASS_SYMBOLS",
    "STATIC_OBJECT_OPTIONAL",
    "STATIC_OBJECT_TIER_SYMBOLS",
    "SYNTHESIZABLE_SYMBOLS",
    "TIMEKEEPING_SYMBOLS",
    "TTY_DRIVERS",
]

#: Every demanded symbol `synthesize_data_symbols` is able to produce.
#:
#: The caller decides whether to run the synthesis at all, and which refusals
#: are worth reporting, from what it is missing out of this set, so the set
#: lives with the code that produces it rather than as a literal at the call site.
SYNTHESIZABLE_SYMBOLS: frozenset[str] = names_where(demanded=True)


#: The nine ``*_seq_ops`` Volatility 3's ``check_afinfo`` reads on >= 4.18,
#: walked to from init_net's /proc/net (``pde->seq_ops``). Optional because
#: with ipv6 or af_packet built as a module, ``tcp6_seq_ops``/``packet_seq_ops``
#: are module objects no vmlinux table carries, and demanded they would hold the
#: gate open for one optional plugin; `post_merge_tiers.PROC_NET_TIER` seeks
#: them instead. They stay completion targets: the text reader refuses them,
#: verify mode blinds them, and the completion matrix scores them as optional.
PROC_NET_OPTIONAL: frozenset[str] = names_where(optional_set="proc_net")


#: The core timekeeper, ``linux.boottime``'s anchor, as one *alternative group*:
#: ``tk_core`` up to 6.16; from 6.17 a ``#define`` for
#: ``timekeeper_data[TIMEKEEPER_CORE]``, so kallsyms holds ``timekeeper_data``.
#: The recovery runs only when *neither* is present (`timekeeping_group_missing`),
#: and verify mode blinds both, or the emitter's ``tk_core`` alias
#: (`ISFGenerator._prove_tk_core_alias`) would rebuild it from an oracle.
#: Optional, like the seq_ops. Derived from
#: `core.constants.TIMEKEEPING_ALTERNATIVE_GROUP`, so the two cannot disagree.
TIMEKEEPING_SYMBOLS: frozenset[str] = names_where(optional_set="timekeeping")


#: Every scheduling-class object a kernel can hold (`families.SCHED_CLASS_LABELS`).
SCHED_CLASS_SYMBOLS: frozenset[str] = family("sched_classes").names


#: Statics a ``CONFIG_KALLSYMS_ALL=n`` kernel leaves unnamed, each serving one
#: optional plugin (ebpf, keyboard_notifiers, tty_check, check_ftrace, psscan,
#: check_syscall, pscallstack), so optional like the seq_ops; the post-merge
#: tier is `post_merge_tiers.STATIC_OBJECTS_TIER`. ``vdso_mapping`` is here so
#: verify mode blinds it, but only the ``sys_call_table``-end step produces it
#: and the tier never seeks it (`STATIC_OBJECT_TIER_SYMBOLS`). The marker
#: `PAKUNODA_SYS_CALL_TABLE_END` is no kernel symbol and is in no set.
STATIC_OBJECT_OPTIONAL: frozenset[str] = names_where(optional_set="static_objects")


#: The names the static-object steps and tier look for when a table lacks them.
STATIC_OBJECT_TIER_SYMBOLS: frozenset[str] = STATIC_OBJECT_OPTIONAL - frozenset().union(
    *(row.tier_excludes for row in FAMILIES)
)


#: Symbols `synthesize_data_symbols` also produces, but which never open the
#: caller's demand gate and are never swept by the refusal backstop: the
#: /proc/net seq_ops (`PROC_NET_OPTIONAL`), the timekeeper group
#: (`TIMEKEEPING_SYMBOLS`) and the static objects (`STATIC_OBJECT_OPTIONAL`).
#: Each set has its own cheap post-merge tier (`post_merge_tiers.POST_MERGE_TIERS`,
#: run by `run_post_merge_tier`); code that means one set uses that set, never
#: this union.
OPTIONAL_SYNTHESIZABLE_SYMBOLS: frozenset[str] = names_where(demanded=False)


#: Every name the synthesis derives, demanded or optional: what no recovery may
#: read back out of the symbol table it is handed.
COMPLETION_TARGETS: frozenset[str] = names_where()
