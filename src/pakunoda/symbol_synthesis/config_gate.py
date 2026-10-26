"""Which synthesizable names the kernel's BTF says were configured out.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset, btf_named_container
from pakunoda.recovery.ftrace_ops import FTRACE_PAIR
from pakunoda.recovery.sched_classes import class_symbol

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping

    from pakunoda.parsers.btf.parser import BTFTypeTable


from pakunoda.symbol_synthesis.symbol_sets import (
    FTRACE_MOD_MAPS,
    KEYBOARD_NOTIFIER_LIST,
    MOD_TREE,
    PROG_IDR,
    STATIC_OBJECT_TIER_SYMBOLS,
    TTY_DRIVERS,
)

# ---------------------------------------------------------------------------
# R242: mod_tree and the optional static objects (design note §5, §7.2)
# ---------------------------------------------------------------------------

#: The BTF fact each config-dependent R242 name needs, as ``(struct, member)``
#: or ``(struct, None)`` for the struct alone. A kernel whose BTF lacks the
#: witness was built without the object -- ``CONFIG_FUNCTION_TRACER=n`` has no
#: `struct ftrace_ops`, ``CONFIG_MODULES=n`` no `struct mod_tree_root` -- so
#: the name is not applicable: silently, never a refusal, which is what keeps
#: a kallsyms-complete dump that merely lacks the config byte-identical.
_CONFIG_WITNESSES: Mapping[str, tuple[str, str | None]] = MappingProxyType(
    {
        MOD_TREE: ("mod_tree_root", None),
        PROG_IDR: ("bpf_prog_aux", None),
        KEYBOARD_NOTIFIER_LIST: ("keyboard_notifier_param", None),
        TTY_DRIVERS: ("tty_driver", None),
        FTRACE_MOD_MAPS: ("ftrace_mod_map", None),
        **dict.fromkeys(FTRACE_PAIR, ("ftrace_ops", None)),
        class_symbol("ext"): ("task_struct", "scx"),
    }
)


def config_inapplicable_symbols(btf_table: BTFTypeTable | None) -> frozenset[str]:
    """The R242 names whose BTF witness is absent: objects this build lacks.

    None (no BTF) excuses nothing, the safe direction for a demand gate.
    """
    if btf_table is None:
        return frozenset()
    return frozenset(
        name
        for name, (struct_name, member) in _CONFIG_WITNESSES.items()
        if not _btf_witnessed(btf_table, struct_name, member)
    )


def _btf_witnessed(btf_table: BTFTypeTable, struct_name: str, member: str | None) -> bool:
    """Whether BTF defines *struct_name* (with *member*, when one is named)."""
    if member is None:
        return btf_named_container(btf_table, struct_name) is not None
    return btf_member_offset(btf_table, struct_name, member) is not None


def static_objects_missing(
    btf_table: BTFTypeTable | None,
    present: Collection[str] | None,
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
