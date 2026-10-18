"""The symbol sets the data-symbol synthesis produces, optionally produces, and completes.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from pakunoda.core.constants import TIMEKEEPING_ALTERNATIVE_GROUP
from pakunoda.recovery.fingerprints import (
    ARRAY_SIGNATURE_SYMBOLS,
    TABLE_SIGNATURES,
)
from pakunoda.recovery.ftrace_ops import FTRACE_PAIR
from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
)
from pakunoda.recovery.mount_hash import (
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
)
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.recovery.sched_classes import class_symbol
from pakunoda.recovery.sys_call_table_end import (
    VDSO_MAPPING,
)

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
