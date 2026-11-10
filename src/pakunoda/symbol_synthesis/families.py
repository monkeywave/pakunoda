"""Every symbol the data-symbol synthesis recovers, one row per family.

`FAMILIES` is the single declaration `symbol_sets` derives its public sets from and
`config_gate` its BTF witnesses. A leaf module: it imports only `core.constants` and the
recovery modules that name their own symbols. Release windows live in
`core.constants.SYMBOL_RELEASE_RANGES` and `core.vol3_contract`, not here.

How to add a recovery:

1. Write the recovery function in ``pakunoda/recovery/``, importing nothing from here.
2. Write its step class in a ``symbol_synthesis`` module: a frozen dataclass with
   ``name: ClassVar[str]``, a classmethod ``bind(ctx)`` and ``run(out)``, which calls the
   recovery by its module-global name (see `registry`).
3. Add one `SymbolFamily` row below. A row without ``optional_set`` is demanded: it opens the
   caller's demand gate and is swept by the refusal backstop; one with ``optional_set`` joins
   that existing post-merge tier set. A BTF witness makes a name inapplicable, not refused.
4. Add one `synthesis.StepSpec` row in the phase whose context ``bind`` takes; an
   anchor-phase step must also be called explicitly in `synthesis`.
5. Give each name a `core.vol3_contract.SYMBOL_REQUIREMENTS` row: the ISF generator types a
   symbol from it first, falling back to BTF and then ``void``.
6. Write ``docs/no-kallsyms/symbols/<name>.md`` with a ``technique:`` front-matter list (a
   page shared by several names is named by the row's ``docs_slug``), then run
   ``docs/_tools/gen_symbol_index.py``; ``tests/docs`` checks the page and the index.
7. Update the changed literals in ``tests/unit/test_catalog_snapshot.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from pakunoda.core.constants import TIMEKEEPING_ALTERNATIVE_GROUP
from pakunoda.recovery.fingerprints import ARRAY_SIGNATURE_SYMBOLS, TABLE_SIGNATURES
from pakunoda.recovery.ftrace_ops import FTRACE_PAIR
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.recovery.mount_hash import MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.recovery.sched_classes import class_symbol
from pakunoda.recovery.sys_call_table_end import VDSO_MAPPING

if TYPE_CHECKING:
    from collections.abc import Mapping

#: The optional post-merge tier sets `symbol_sets` publishes. A family in one
#: only feeds that set's cheap post-merge tier; a family in none is demanded.
OptionalSet = Literal["proc_net", "timekeeping", "static_objects"]

#: A BTF fact witnessing a config-dependent object: ``(struct, member)``, or
#: ``(struct, None)`` for the struct alone.
Witness = tuple[str, str | None]

#: Static objects named here, where their recoveries are declared; each
#: recovery module names its own symbol only inside its refusal sentences.
MOD_TREE = "mod_tree"
PROG_IDR = "prog_idr"
KEYBOARD_NOTIFIER_LIST = "keyboard_notifier_list"
TTY_DRIVERS = "tty_drivers"
FTRACE_MOD_MAPS = "ftrace_mod_maps"

#: Every scheduling-class label a kernel's class order can hold; ``ext`` only
#: with sched_ext. `recover_sched_classes` publishes the kernel's own subset.
SCHED_CLASS_LABELS = ("stop", "dl", "rt", "fair", "ext", "idle")


@dataclass(frozen=True)
class SymbolFamily:
    """Names one recovery publishes together, and how the pipeline treats them.

    *optional_set* is the post-merge tier set the family feeds; None means it
    is demanded (`demanded`). *witnesses* maps a config-dependent name to its
    BTF witness (merged, in `FAMILIES` order, into
    `config_gate._CONFIG_WITNESSES`). *tier_excludes* are names in the
    family's optional set that its post-merge tier never seeks. *docs_slug* is
    the shared docs page; None means one page per name.
    """

    key: str
    names: frozenset[str]
    optional_set: OptionalSet | None = None
    witnesses: Mapping[str, Witness] = field(default_factory=lambda: MappingProxyType({}))
    tier_excludes: frozenset[str] = frozenset()
    docs_slug: str | None = None

    @property
    def demanded(self) -> bool:
        """Whether the family opens the caller's demand gate and is swept by the backstop."""
        return self.optional_set is None


def _witnessed(*names: str, struct: str, member: str | None = None) -> Mapping[str, Witness]:
    """*names*, each witnessed by ``struct`` (and *member*, when one is named)."""
    return MappingProxyType(dict.fromkeys(names, (struct, member)))


#: Every recovered family. Order matters only for the witnesses, whose merge
#: order `config_gate._CONFIG_WITNESSES` keeps.
FAMILIES: tuple[SymbolFamily, ...] = (
    SymbolFamily("init_files", frozenset({"init_files"})),
    SymbolFamily("init_mm", frozenset({"init_mm"})),
    SymbolFamily("swapper_pg_dir", frozenset({"swapper_pg_dir"})),
    SymbolFamily("init_net", frozenset({"init_net"})),
    # The namespace and credential globals, all statically linked one or two
    # dereferences from `init_task`; `linux.pidhashtable` requires `init_pid_ns`.
    SymbolFamily(
        "one_hop_globals",
        frozenset({"init_nsproxy", "init_fs", "init_cred"}),
    ),
    SymbolFamily("net_namespace_list", frozenset({"net_namespace_list"})),
    SymbolFamily(
        "pid_user_ns",
        frozenset({"init_pid_ns", "init_user_ns"}),
    ),
    # The CPU-mandated tables that are themselves symbols (``idt_table``): the
    # only names here that need neither BTF nor a symbol table to reach.
    SymbolFamily("hardware_tables", HARDWARE_ANCHOR_SYMBOLS),
    # The root of the I/O memory tree. `linux.iomem` lists it as a hard
    # requirement and nothing points *at* it, so it is identified by the field
    # values only a tree root can hold.
    SymbolFamily("iomem_resource", frozenset({"iomem_resource"})),
    SymbolFamily("modules", frozenset({"modules"})),
    # The root of the module latch tree, which the module-scanning plugins
    # need. Demanded only where BTF defines `struct mod_tree_root`;
    # its 4.15 lower bound is the symbol's `since` in `core.vol3_contract`,
    # not a `SYMBOL_RELEASE_RANGES` entry.
    SymbolFamily(
        MOD_TREE,
        frozenset({MOD_TREE}),
        witnesses=_witnessed(MOD_TREE, struct="mod_tree_root"),
    ),
    SymbolFamily("module_kset", frozenset({"module_kset"})),
    # Derived from the signatures rather than restated, so the two cannot drift.
    SymbolFamily(
        "sockfs_ops",
        frozenset(signature.symbol for signature in TABLE_SIGNATURES),
        docs_slug="sockfs_ops",
    ),
    # The pointer arrays `recover_array_symbols` identifies by ABI index.
    SymbolFamily(
        "sys_call_table",
        ARRAY_SIGNATURE_SYMBOLS,
        docs_slug="sys_call_table",
    ),
    # Statics a CONFIG_KALLSYMS_ALL=n kernel leaves unnamed, each reached by
    # its own evidence: `super_blocks` by walking the superblock ring out of
    # `init_fs`, `sysctl_table_root` by its self-pointing initializer,
    # `log_buf`/`log_buf_len` by decoding their getters, the two mount hash
    # tables by xref or a value-cluster scan, and the four `*_seq_afinfo`
    # names by walking init_net's /proc/net.
    SymbolFamily("super_blocks", frozenset({"super_blocks"})),
    SymbolFamily(
        "seq_afinfo",
        frozenset(SEQ_AFINFO_SYMBOLS),
        docs_slug="proc_net_seq",
    ),
    SymbolFamily(
        "log_buf",
        frozenset({"log_buf", "log_buf_len"}),
        docs_slug="log_buf",
    ),
    SymbolFamily("sysctl_table_root", frozenset({"sysctl_table_root"})),
    SymbolFamily(
        "mount_hash",
        frozenset({MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE}),
        docs_slug="mount_hash",
    ),
    # The nine ``*_seq_ops`` Volatility 3's ``check_afinfo`` reads on >= 4.18.
    # Optional on purpose: the plugin is optional, and with ipv6 or af_packet
    # built as a module ``tcp6_seq_ops``/``packet_seq_ops`` are module objects
    # no vmlinux table carries -- demanded, they would hold the gate open on
    # every such dump and pay the whole synthesis for one optional plugin.
    SymbolFamily(
        "seq_ops",
        frozenset(SEQ_OPS_SYMBOLS),
        optional_set="proc_net",
        docs_slug="proc_net_seq",
    ),
    # The core timekeeper, ``linux.boottime``'s anchor, as one alternative
    # group: ``tk_core`` to 6.16, ``timekeeper_data`` from 6.17. Derived from
    # `TIMEKEEPING_ALTERNATIVE_GROUP` so the two cannot name different objects.
    SymbolFamily(
        "timekeeping",
        frozenset().union(*TIMEKEEPING_ALTERNATIVE_GROUP),
        optional_set="timekeeping",
        docs_slug="timekeeping",
    ),
    # Static objects that each serve one optional plugin (ebpf,
    # keyboard_notifiers, tty_check, check_ftrace, psscan, pscallstack's ftrace
    # module-map pass), so none may hold the demand gate open. A kernel whose
    # BTF lacks the witness was built without the object.
    SymbolFamily(
        PROG_IDR,
        frozenset({PROG_IDR}),
        optional_set="static_objects",
        witnesses=_witnessed(PROG_IDR, struct="bpf_prog_aux"),
    ),
    SymbolFamily(
        KEYBOARD_NOTIFIER_LIST,
        frozenset({KEYBOARD_NOTIFIER_LIST}),
        optional_set="static_objects",
        witnesses=_witnessed(KEYBOARD_NOTIFIER_LIST, struct="keyboard_notifier_param"),
    ),
    SymbolFamily(
        TTY_DRIVERS,
        frozenset({TTY_DRIVERS}),
        optional_set="static_objects",
        witnesses=_witnessed(TTY_DRIVERS, struct="tty_driver"),
    ),
    SymbolFamily(
        FTRACE_MOD_MAPS,
        frozenset({FTRACE_MOD_MAPS}),
        optional_set="static_objects",
        witnesses=_witnessed(FTRACE_MOD_MAPS, struct="ftrace_mod_map"),
    ),
    SymbolFamily(
        "ftrace_ops",
        frozenset(FTRACE_PAIR),
        optional_set="static_objects",
        witnesses=_witnessed(*FTRACE_PAIR, struct="ftrace_ops"),
        docs_slug="ftrace_ops",
    ),
    SymbolFamily(
        "sched_classes",
        frozenset(map(class_symbol, SCHED_CLASS_LABELS)),
        optional_set="static_objects",
        witnesses=_witnessed(class_symbol("ext"), struct="task_struct", member="scx"),
        docs_slug="sched_classes",
    ),
    # In the static-object set so verify mode blinds it, but only the
    # ``sys_call_table``-end step produces it and the tier never seeks it. The
    # marker `PAKUNODA_SYS_CALL_TABLE_END` is no kernel symbol and is in no family.
    SymbolFamily(
        VDSO_MAPPING,
        frozenset({VDSO_MAPPING}),
        optional_set="static_objects",
        tier_excludes=frozenset({VDSO_MAPPING}),
    ),
)


def family(key: str) -> SymbolFamily:
    """The `FAMILIES` row keyed *key*; KeyError when there is none."""
    for row in FAMILIES:
        if row.key == key:
            return row
    raise KeyError(key)


def names_where(
    *, demanded: bool | None = None, optional_set: OptionalSet | None = None
) -> frozenset[str]:
    """Every name of the families matching *demanded* and *optional_set* (None matches any)."""
    return frozenset().union(
        *(
            row.names
            for row in FAMILIES
            if (demanded is None or row.demanded == demanded)
            and (optional_set is None or row.optional_set == optional_set)
        )
    )


def merged_witnesses() -> dict[str, Witness]:
    """Every family's witnesses, merged in `FAMILIES` order."""
    return {name: witness for row in FAMILIES for name, witness in row.witnesses.items()}
