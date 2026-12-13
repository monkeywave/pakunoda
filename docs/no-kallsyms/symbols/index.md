# Recovered symbols

Each page describes a symbol or a family of symbols that Pakunoda recovers when
[kallsyms](../../reference/glossary.md#kallsyms) omits the corresponding names.

The inventory comes from the code. In
[`symbol_synthesis/symbol_sets.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py),
`COMPLETION_TARGETS` lists all names declared by the synthesis families. Other names come from
the name-free system call table search or the location of the
[banner](../../reference/glossary.md#banner-linux-banner). Pakunoda also recovers symbols after
the merge, when locating [`init_task`](../../reference/glossary.md#init-task), during layout
recovery or by carving a table.

Symbols recovered together share a page. The documentation tests verify that each recovered name
has a page and that each page refers to a recovered symbol.

Each page describes the kernel object, how Pakunoda locates it, why the result is unique and
when recovery stops without a result. See [Symbols without kallsyms](../index.md) for the
sources of symbol names, the order of the steps and the
[gap-fill](../../reference/glossary.md#gap-only) and
[refusal](../../reference/glossary.md#decline-refusal) rules.
[Kernel regimes](../../how-it-works/regimes.md) explains which kernels require these techniques.

## Technique families

| Technique | Idea |
|---|---|
| anchor | Identify the object by its signature in memory. |
| pointer chain | Follow pointers from `init_task` or another recovered object to the global variable. |
| data scan | Search the image's [data window](../../reference/glossary.md#data-window) for the only object that meets the criteria. |
| list walk | Follow a ring from a known member to its static [sentinel](../../reference/glossary.md#sentinel), or collect entries while traversing the [task ring](../../reference/glossary.md#task-ring). |
| [fingerprint](../../reference/glossary.md#fingerprint) | Identify a table by the function addresses it contains. |
| [code-anchored](../../reference/glossary.md#code-anchored) | Decode a function that accesses the object and read its address operand. |
| table carve | Carve a kernel section with a known layout from the image. |
| post-merge | Run an inexpensive recovery step on the merged table after synthesis. |

Code-anchored recovery requires an instruction decoder. Pakunoda provides one for x86_64 and
aarch64 only. Where several techniques can recover the same symbol, its page specifies which
ones apply to each architecture.

### From the code's groups to the techniques

`FAMILIES` contains 28
[`SymbolFamily`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L67)
entries, one per recovery. The code groups them by `optional_set`. If this field is unset, the
family is *demanded* and can open the [demand gate](../../reference/glossary.md#demand-gate).
Otherwise, it belongs to one of three optional sets (`proc_net`, `timekeeping` or
`static_objects`).

Nine additional names have pages but no family entry. Pakunoda recovers seven of them outside
synthesis. The `function_tables` step can recover the other two, `ia32_sys_call_table` and
`x32_sys_call_table`, without relying on symbol names. Both arrays existed through v6.8. The
stable branches also incorporated
[the 6.9 change](sys_call_table.md#the-compat-tables-and-the-69-change), removing the arrays in
5.15.154, 6.1.85, 6.6.26 and 6.8.5.

The table combines the `technique:` lists from the pages in each group. Only the pointer chain
applies to `seq_afinfo` because the
[post-merge tier](../../reference/glossary.md#post-merge-tier) on the shared page searches
exclusively for `*_seq_ops`.

| Code group | Families, names | Runs in | Techniques |
|---|---|---|---|
| demanded (`optional_set` is None) | 19, 28 | the synthesis | pointer chain, data scan, list walk, fingerprint, code-anchored |
| `proc_net` | 1, 9 | the synthesis, else the `/proc/net` post-merge tier | pointer chain, post-merge |
| `timekeeping` | 1, 2 | the synthesis, else the timekeeping post-merge tier | code-anchored, data scan, post-merge |
| `static_objects` | 7, 13 | the synthesis, else the static-object post-merge tier (never for `vdso_mapping`) | data scan, code-anchored, list walk |
| no family | –, 9 | the `init_task` finder, the banner placement, the layout leg, the table carves, the text-bound tiers, the synthesis' name-free route | anchor (`init_task`, `linux_banner`), list walk (`kthreadd`), table carve (the two `__tracepoints_ptrs` bounds), post-merge and code-anchored (`_text`, `_etext`), fingerprint (`ia32_sys_call_table`, `x32_sys_call_table`, on kernels that still have these arrays) |

Of the eight techniques, two recover no completion target. These are the anchor and the table
carve. For example, an anchor supplies `init_task`, which must be known before synthesis can
start.

If synthesis runs, it already searches for optional names. By default, the post-merge tiers for
`/proc/net`, timekeeping and static objects therefore run only if synthesis did not run
([`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L263)).
The `_text` and `_etext` tiers run in either case.

## All symbols

<!-- symbol-table:start -->
<!-- GENERATED by docs/_tools/gen_symbol_index.py. Run the script to update this content. Do not edit it by hand. -->

| Page | Symbols covered | Technique | Architectures |
|---|---|---|---|
| [`_etext`](_etext.md) | `_etext` | code-anchored, post-merge | x86_64, aarch64 |
| [`_text`](_text.md) | `_text` | post-merge | x86_64, aarch64 |
| [`ftrace_mod_maps`](ftrace_mod_maps.md) | `ftrace_mod_maps` | code-anchored | x86_64, aarch64 |
| [`ftrace_ops`](ftrace_ops.md) | `ftrace_list_end`, `ftrace_ops_list` | code-anchored | x86_64, aarch64 |
| [`idt_table`](idt_table.md) | `idt_table` | pointer chain, fingerprint | x86_64 |
| [`init_cred`](init_cred.md) | `init_cred` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_files`](init_files.md) | `init_files` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_fs`](init_fs.md) | `init_fs` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_mm`](init_mm.md) | `init_mm` | pointer chain, data scan | x86_64, aarch64, x86_32 |
| [`init_net`](init_net.md) | `init_net` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_nsproxy`](init_nsproxy.md) | `init_nsproxy` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_pid_ns`](init_pid_ns.md) | `init_pid_ns` | pointer chain | x86_64, aarch64, x86_32 |
| [`init_task`](init_task.md) | `init_task` | anchor | x86_64, aarch64, x86_32 |
| [`init_user_ns`](init_user_ns.md) | `init_user_ns` | pointer chain | x86_64, aarch64, x86_32 |
| [`iomem_resource`](iomem_resource.md) | `iomem_resource` | data scan | x86_64, aarch64 |
| [`keyboard_notifier_list`](keyboard_notifier_list.md) | `keyboard_notifier_list` | code-anchored | x86_64, aarch64 |
| [`kthreadd`](kthreadd.md) | `kthreadd` | list walk | x86_64, aarch64, x86_32 |
| [`linux_banner`](linux_banner.md) | `linux_banner` | anchor | x86_64, aarch64, x86_32 |
| [`log_buf`](log_buf.md) | `log_buf`, `log_buf_len` | code-anchored | x86_64, aarch64 |
| [`mod_tree`](mod_tree.md) | `mod_tree` | code-anchored, list walk | x86_64, aarch64 |
| [`module_kset`](module_kset.md) | `module_kset` | data scan | x86_64, aarch64 |
| [`modules`](modules.md) | `modules` | data scan, list walk | x86_64, aarch64, x86_32 |
| [`mount_hash`](mount_hash.md) | `mount_hashtable`, `mountpoint_hashtable` | code-anchored, data scan | x86_64, aarch64 |
| [`net_namespace_list`](net_namespace_list.md) | `net_namespace_list` | list walk | x86_64, aarch64, x86_32 |
| [`proc_net_seq`](proc_net_seq.md) | `arp_seq_ops`, `packet_seq_ops`, `raw6_seq_ops`, `raw_seq_ops`, `tcp4_seq_afinfo`, `tcp4_seq_ops`, `tcp6_seq_afinfo`, `tcp6_seq_ops`, `udp4_seq_afinfo`, `udp6_seq_afinfo`, `udp6_seq_ops`, `udp_seq_ops`, `unix_seq_ops` | pointer chain, post-merge | x86_64, aarch64 |
| [`prog_idr`](prog_idr.md) | `prog_idr` | data scan, code-anchored | x86_64, aarch64 |
| [`sched_classes`](sched_classes.md) | `dl_sched_class`, `ext_sched_class`, `fair_sched_class`, `idle_sched_class`, `rt_sched_class`, `stop_sched_class` | list walk | x86_64, aarch64 |
| [`sockfs_ops`](sockfs_ops.md) | `socket_file_ops`, `sockfs_dentry_operations` | fingerprint, pointer chain | x86_64, aarch64 |
| [`super_blocks`](super_blocks.md) | `super_blocks` | list walk | x86_64, aarch64 |
| [`swapper_pg_dir`](swapper_pg_dir.md) | `swapper_pg_dir` | pointer chain | x86_64, aarch64, x86_32 |
| [`sys_call_table`](sys_call_table.md) | `ia32_sys_call_table`, `sys_call_table`, `x32_sys_call_table` | fingerprint | x86_64, aarch64 |
| [`sysctl_table_root`](sysctl_table_root.md) | `sysctl_table_root` | data scan | x86_64, aarch64 |
| [`timekeeping`](timekeeping.md) | `timekeeper_data`, `tk_core` | code-anchored, data scan, post-merge | x86_64, aarch64 |
| [`tracepoints_ptrs`](tracepoints_ptrs.md) | `__start___tracepoints_ptrs`, `__stop___tracepoints_ptrs` | table carve | x86_64, aarch64, x86_32 |
| [`tty_drivers`](tty_drivers.md) | `tty_drivers` | code-anchored | x86_64, aarch64 |
| [`vdso_mapping`](vdso_mapping.md) | `vdso_mapping` | code-anchored | x86_64 |
<!-- symbol-table:end -->

`docs/_tools/gen_symbol_index.py` generates this table from the documentation inventory. It
reads the Architectures column from each page's front matter.

## Completion targets

[`COMPLETION_TARGETS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L97)
contains 52 names from 28 synthesis families. Of these, 28 are demanded
([`SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L41)).
As long as one of them is missing, the demand gate remains open. If no step accounts for its
absence, the refusal backstop reports it.

The remaining 24 names are optional
([`OPTIONAL_SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L92)).
Each serves a single optional plugin. Missing optional names neither open the gate nor trigger
the backstop.

[`names_where`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L249)
derives both sets from `FAMILIES`. The test in `tests/unit/test_catalog_snapshot.py` checks
their exact contents and fails if either set changes. No test reads the table below. Update it
manually whenever you change either set.

Pakunoda determines demand independently of Volatility's list. Seven demanded names are absent
from
[`VOL3_REQUIRED_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L121)
(`init_cred`, `init_fs`, `init_nsproxy`, `init_user_ns`, `iomem_resource`, `mod_tree` and
`sys_call_table`). The list contains no optional names.

Before evaluating the gate, Pakunoda removes a demanded name only if it can establish that the
condition in the table is false. If Pakunoda cannot evaluate the condition because the release
is unknown or BTF is missing, the name remains in demand. See
[The demand gate](../index.md#demand-gate).

| Family | Names | Status | Condition |
|---|---|---|---|
| `init_files` | [`init_files`](init_files.md) | demanded | – |
| `init_mm` | [`init_mm`](init_mm.md) | demanded | – |
| `swapper_pg_dir` | [`swapper_pg_dir`](swapper_pg_dir.md) | demanded | – |
| `init_net` | [`init_net`](init_net.md) | demanded | – |
| `one_hop_globals` | [`init_cred`](init_cred.md), [`init_fs`](init_fs.md), [`init_nsproxy`](init_nsproxy.md) | demanded | – |
| `net_namespace_list` | [`net_namespace_list`](net_namespace_list.md) | demanded | – |
| `pid_user_ns` | [`init_pid_ns`](init_pid_ns.md), [`init_user_ns`](init_user_ns.md) | demanded | – |
| `hardware_tables` | [`idt_table`](idt_table.md) | demanded | not on arm64 |
| `iomem_resource` | [`iomem_resource`](iomem_resource.md) | demanded | – |
| `modules` | [`modules`](modules.md) | demanded | – |
| `mod_tree` | [`mod_tree`](mod_tree.md) | demanded | [BTF](../../reference/glossary.md#btf) has `struct mod_tree_root` |
| `module_kset` | [`module_kset`](module_kset.md) | demanded | – |
| `sockfs_ops` | [`socket_file_ops`](sockfs_ops.md), [`sockfs_dentry_operations`](sockfs_ops.md) | demanded | – |
| `sys_call_table` | [`sys_call_table`](sys_call_table.md) | demanded | – |
| `super_blocks` | [`super_blocks`](super_blocks.md) | demanded | – |
| `seq_afinfo` | [`tcp4_seq_afinfo`](proc_net_seq.md), [`tcp6_seq_afinfo`](proc_net_seq.md), [`udp4_seq_afinfo`](proc_net_seq.md), [`udp6_seq_afinfo`](proc_net_seq.md) | demanded | kernels before 4.18 |
| `log_buf` | [`log_buf`](log_buf.md), [`log_buf_len`](log_buf.md) | demanded | – |
| `sysctl_table_root` | [`sysctl_table_root`](sysctl_table_root.md) | demanded | – |
| `mount_hash` | [`mount_hashtable`](mount_hash.md), [`mountpoint_hashtable`](mount_hash.md) | demanded | – |
| `seq_ops` | [`arp_seq_ops`](proc_net_seq.md), [`packet_seq_ops`](proc_net_seq.md), [`raw6_seq_ops`](proc_net_seq.md), [`raw_seq_ops`](proc_net_seq.md), [`tcp4_seq_ops`](proc_net_seq.md), [`tcp6_seq_ops`](proc_net_seq.md), [`udp6_seq_ops`](proc_net_seq.md), [`udp_seq_ops`](proc_net_seq.md), [`unix_seq_ops`](proc_net_seq.md) | optional, `proc_net` | – |
| `timekeeping` | [`timekeeper_data`](timekeeping.md), [`tk_core`](timekeeping.md) | optional, `timekeeping` | `tk_core` through 6.16 and `timekeeper_data` from 6.17 onwards. Either name suffices. |
| `prog_idr` | [`prog_idr`](prog_idr.md) | optional, `static_objects` | BTF has `struct bpf_prog_aux` |
| `keyboard_notifier_list` | [`keyboard_notifier_list`](keyboard_notifier_list.md) | optional, `static_objects` | BTF has `struct keyboard_notifier_param` |
| `tty_drivers` | [`tty_drivers`](tty_drivers.md) | optional, `static_objects` | BTF has `struct tty_driver` |
| `ftrace_mod_maps` | [`ftrace_mod_maps`](ftrace_mod_maps.md) | optional, `static_objects` | BTF has `struct ftrace_mod_map` |
| `ftrace_ops` | [`ftrace_list_end`](ftrace_ops.md), [`ftrace_ops_list`](ftrace_ops.md) | optional, `static_objects` | BTF has `struct ftrace_ops` |
| `sched_classes` | [`dl_sched_class`](sched_classes.md), [`ext_sched_class`](sched_classes.md), [`fair_sched_class`](sched_classes.md), [`idle_sched_class`](sched_classes.md), [`rt_sched_class`](sched_classes.md), [`stop_sched_class`](sched_classes.md) | optional, `static_objects` | `ext_sched_class` only where BTF has `task_struct.scx` |
| `vdso_mapping` | [`vdso_mapping`](vdso_mapping.md) | optional, `static_objects` | only the `sys_call_table` end step produces it |
