---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [pointer chain, post-merge]
source:
  - src/pakunoda/symbol_synthesis/proc_net.py
  - src/pakunoda/recovery/proc_net.py
  - src/pakunoda/recovery/proc_net_completion.py
  - src/pakunoda/recovery/module_symbols.py
  - src/pakunoda/recovery/code_anchored.py
tests:
  - tests/unit/recovery/test_proc_net.py
  - tests/unit/recovery/test_proc_net_children.py
  - tests/unit/recovery/test_proc_net_completion.py
  - tests/unit/recovery/test_module_symbols.py
  - tests/unit/test_data_symbols_proc_net.py
  - tests/unit/test_pipeline_proc_net_tier.py
---

# The `/proc/net` seq tables

The `*_seq_afinfo` and `*_seq_ops` objects are the per-protocol tables behind `/proc/net/tcp`,
`/proc/net/udp` and their siblings. Volatility's `linux.check_afinfo.Check_afinfo` reads the
`*_seq_afinfo` family on kernels before 4.18 and the `*_seq_ops` family from 4.18
(`core/vol3_contract.py`). This page covers all thirteen names:

| Family | Names |
|---|---|
| `*_seq_afinfo` | `tcp4_seq_afinfo`, `tcp6_seq_afinfo`, `udp4_seq_afinfo`, `udp6_seq_afinfo` |
| `*_seq_ops` | `tcp4_seq_ops`, `tcp6_seq_ops`, `udp_seq_ops`, `udp6_seq_ops`, `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` |

## At a glance

| | |
|---|---|
| Kernel object | `struct seq_operations` tables such as [`tcp4_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3289), and `struct tcp_seq_afinfo` / `struct udp_seq_afinfo` objects such as [`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296) |
| Used when | The symbol table does not name them. They are data objects, so `KALLSYMS_ALL=n` hides them; only `udp_seq_ops` and `udp6_seq_ops` are exported, so the `__ksymtab` carve can name those two. The `*_seq_ops` are optional: the synthesis resolves them, and a cheap post-merge tier fills them again on a merged table. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific step but needs BTF; the code cross-check needs an instruction decoder. |
| Kernel versions | The walk needs a `proc_dir_entry.subdir` rb-tree. The `*_seq_ops` need `proc_dir_entry.seq_ops`, which exists from 4.18. |
| Pakunoda function | `recovery.proc_net_completion.resolve_proc_net`, run by `symbol_synthesis.proc_net.ProcNetStep` and by `recover_proc_net_symbols` in the post-merge tier |

## What it is in the kernel

Each `/proc/net` file is a [`struct proc_dir_entry`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L31) in
the directory [`proc_net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L98) of a network
namespace. Since 4.18 the per-net init functions register them with
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L114). For TCP over IPv4,
[`tcp4_proc_init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3300) passes `&tcp4_seq_ops` and
`&tcp4_seq_afinfo` in one [`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3302) call. The entry then holds
the seq table in [`seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L49) and the afinfo in
[`data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L53). Children hang off the parent's
[`subdir`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L61) rb-tree through
[`subdir_node`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L62), and each has a
[`name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L63).

The nine seq tables at v6.12:
[`tcp4_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3289),
[`tcp6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2291),
[`udp_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/udp.c#L3369),
[`udp6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1733),
[`raw_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/raw.c#L1062),
[`raw6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/raw.c#L1243),
[`arp_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/arp.c#L1483),
[`unix_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/unix/af_unix.c#L3448) and
[`packet_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/packet/af_packet.c#L4796). Each is a
[`struct seq_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L31) with
[`start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L32),
[`stop`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L33),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L34) and
[`show`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L35). `fs/seq_file.c` calls them without a
NULL check (for example [`start`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L106)).

The four afinfo objects at v6.12 are
[`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296),
[`tcp6_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2298),
[`udp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/udp.c#L3377) and
[`udp6_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1741). By then
[`struct tcp_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2180) and
[`struct udp_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/net/udp.h#L426) hold little more than the address
[`family`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2181). Before 4.18 the afinfo carried the seq
plumbing itself: at v4.17, [`struct tcp_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1752) has
[`seq_fops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1755) and an embedded
[`seq_ops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1756), and
[`tcp_proc_register`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2224) passes the afinfo as the
entry's data through [`proc_create_data`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2233)
([`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2387),
[`udp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udp.c#L2753)). Either way `pde->data` is the afinfo.

## How Pakunoda finds it

The objects are walked to, not searched for.

1. Start at the recovered [`init_net`](init_net.md). Without it every afinfo (and every wanted
   seq table) is refused at once.
2. Resolve from BTF `net.proc_net`, `proc_dir_entry.{subdir,subdir_node,name,data}` and the
   `rb_node` links. `subdir` must be a `struct rb_root`.
3. Walk `init_net.proc_net`'s `subdir` rb-tree, up to 1024 children, and map each readable name
   to its entries. An entry name must appear exactly once.
4. **Afinfo.** For "tcp", "tcp6", "udp" and "udp6", read `data`. It must be non-NULL, lie in the
   kernel image, and its `family` must read `AF_INET` (2) or `AF_INET6` (10) as the name
   promises.
5. **Seq tables.** For the nine entry names, read `seq_ops`. It must lie in the kernel image, and
   all four callbacks must be kernel text and, when the table names text symbols, text symbol
   starts.
6. **Code cross-check.** When text symbols exist, decode the per-net init functions
   (`tcp4_proc_init_net`, `tcp6_proc_init_net` or `tcp6_proc_init`, `udp4_proc_init_net`,
   `raw_init_net`, `arp_net_init`, `unix_net_init`, `packet_net_init` and the rest). Every
   address each one builds is a nomination. The walk's answer stands if no function nominated or
   if it is among the nominations; otherwise it is refused.
7. **Module-resident objects.** When ipv6 or af_packet is a module, the walked pointer lies in
   module space. If the caller lacks that name, it is published only inside a known module, under a
   name vmlinux does not carry. A seq table is published only together with every module callback,
   each named from that module's own kallsyms. Such addresses are recorded as capture-specific.

The post-merge tier repeats steps 1 to 7 on the merged table for the missing `*_seq_ops` only,
module-resident ones included. It never publishes an afinfo.

```mermaid
flowchart TD
    A[init_net known?] -->|no| R[refused]
    A -->|yes| B{BTF has the proc_dir_entry rb-tree layout?}
    B -->|no| R
    B -->|yes| C[walk init_net.proc_net subdir]
    C --> D{entry name appears once?}
    D -->|no| R
    D -->|yes| E{pointer in the kernel image?}
    E -->|no| M{module, handlers named by module kallsyms?}
    M -->|yes| P2[published, capture-specific]
    M -->|no| R
    E -->|yes| F{afinfo family or seq_ops callbacks check out?}
    F -->|no| R
    F -->|yes| G{code nominations absent or agree?}
    G -->|yes| P[published]
    G -->|no| R
```

## Why the answer is unique

The kernel records each object in exactly one place a profile can reach: the `/proc/net` entry it
registered. The walk follows that pointer, so there is no candidate set to choose from, and a name
that appears twice under `init_net` is refused as ambiguous. The checks then confirm the type. An
afinfo must carry the address family its name promises, and a seq table must have four kernel-text
callbacks, the property `check_afinfo` itself tests. The code nominations come from an
independent source, the init function that registered the entry, and a disagreement is a refusal,
never a tie-break. A module seq table is withheld unless its handlers can be named, because
`check_afinfo` would otherwise report an unnamed module handler as a hook.

### When it declines

Whole-walk refusals, filed for every name of the family:

- `SEQ_AFINFO_NO_ANCHOR_WARNING`: `init_net` could not be recovered.
- `LAYOUT_UNAVAILABLE_REFUSAL`: BTF does not describe `net.proc_net`, the `proc_dir_entry`
  members or `rb_node`.
- `SUBDIR_NOT_RBTREE_REFUSAL`: `subdir` is not a `struct rb_root` (a pre-rbtree kernel).
- `WALK_FAILED_REFUSAL`: the rb-tree could not be walked (unreadable node, cycle, or more than
  1024 children).
- `PDE_SEQ_OPS_MISSING_REFUSAL` (seq tables only): BTF has no `proc_dir_entry.seq_ops`, as on a
  pre-4.18 kernel.
- `SEQ_OPERATIONS_TYPE_MISSING_REFUSAL` (seq tables only): BTF lacks the four callbacks.

Per-name refusals:

- `MISSING_CHILD_REFUSAL` or `DUPLICATE_CHILD_REFUSAL`: the entry is missing or appears more
  than once.
- `NULL_DATA_REFUSAL`, `OUTSIDE_IMAGE_REFUSAL`, `AFINFO_TYPE_MISSING_REFUSAL` or
  `FAMILY_MISMATCH_REFUSAL` for an afinfo.
- `UNREADABLE_SEQ_OPS_REFUSAL`, `NULL_SEQ_OPS_REFUSAL`, `SEQ_OPS_OUTSIDE_IMAGE_REFUSAL` or
  `SEQ_OPS_CALLBACK_REFUSAL` (a callback that is unreadable, NULL, not kernel text, or not a text
  symbol start) for a seq table.
- "walk ... disagrees with code nominations": the walk and the init function disagree.
- Module-resident objects: `MODULES_HEAD_UNKNOWN_REFUSAL` (no `modules` head),
  `CALLBACKS_UNREADABLE_REFUSAL`, and the `recovery/module_symbols.py` refusals, such as
  `NO_OWNER_REFUSAL`, `VMLINUX_COLLISION_REFUSAL` and `UNNAMED_HANDLER_REFUSAL`.

A run that publishes module-resident addresses emits one `CAPTURE_SPECIFIC_WARNING` and records
them under `capture_specific_symbols_provenance` in the run metadata.

See [regimes](../../how-it-works/regimes.md) for when each route runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/proc_net.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/proc_net.py)
- [`recovery/proc_net.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py)
- [`recovery/proc_net_completion.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net_completion.py)
- [`recovery/module_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_symbols.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- Tests: [`recovery/test_proc_net.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py),
  [`recovery/test_proc_net_children.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_children.py),
  [`recovery/test_proc_net_completion.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_completion.py),
  [`recovery/test_module_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_symbols.py),
  [`test_data_symbols_proc_net.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_proc_net.py),
  [`test_pipeline_proc_net_tier.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py)
