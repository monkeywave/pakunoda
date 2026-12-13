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

The files `/proc/net/tcp`, `/proc/net/udp` and the other protocol files in `/proc/net` refer to
protocol-specific objects. On kernels before v4.18, Volatility's
`linux.check_afinfo.Check_afinfo` reads the `*_seq_afinfo` objects. From v4.18 onwards, it reads
the `*_seq_ops` tables (see `core/vol3_contract.py`). Pakunoda searches for the following
thirteen symbols.

| Family | Names |
|---|---|
| `*_seq_afinfo` | `tcp4_seq_afinfo`, `tcp6_seq_afinfo`, `udp4_seq_afinfo`, `udp6_seq_afinfo` |
| `*_seq_ops` | `tcp4_seq_ops`, `tcp6_seq_ops`, `udp_seq_ops`, `udp6_seq_ops`, `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` |

## At a glance

| | |
|---|---|
| Kernel object | `struct seq_operations` tables such as [`tcp4_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3289), and `struct tcp_seq_afinfo` / `struct udp_seq_afinfo` objects such as [`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296) |
| Used when | The symbol table lacks one or more of these names. With `KALLSYMS_ALL=n`, kallsyms omits the data objects. Of the thirteen symbols, the kernel exports only `udp_seq_ops` and `udp6_seq_ops`, so the `__ksymtab` carve can supply these two. Symbol synthesis can also recover the optional `*_seq_ops` tables. If synthesis did not run, a [post-merge tier](../../reference/glossary.md#post-merge-tier) can add them to the merged table. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific steps. It needs BTF or the research table that `--research` provides. The comparison with the code also requires an instruction decoder. |
| Kernel versions | From v3.19 onwards, `proc_dir_entry.subdir` contains the red-black tree that the walk requires. For `*_seq_ops`, the walk also needs `proc_dir_entry.seq_ops`, which first appeared in v4.18. |
| Pakunoda function | Both `symbol_synthesis.proc_net.ProcNetStep` and the post-merge function `recover_proc_net_symbols` call `recovery.proc_net_completion.resolve_proc_net`. |

## What it is in the kernel

Each file in `/proc/net` has a
[`struct proc_dir_entry`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L31)
in the
[`proc_net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L98)
directory of its network namespace. Since v4.18, the initialisation functions for the individual
network namespaces have used
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L114)
to register the entries examined here.

For TCP over IPv4, for example,
[`tcp4_proc_init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3300)
passes both `&tcp4_seq_ops` and `&tcp4_seq_afinfo` to
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3302).
The entry stores the pointer to the seq table in
[`seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L49) and the
pointer to the afinfo object in
[`data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L53). Each child
belongs to its parent's
[`subdir`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L61) red-black tree
through [`subdir_node`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L62)
and has a [`name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L63).

In v6.12, the nine seq tables are
[`tcp4_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3289),
[`tcp6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2291),
[`udp_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/udp.c#L3369),
[`udp6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1733),
[`raw_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/raw.c#L1062),
[`raw6_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/raw.c#L1243),
[`arp_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/arp.c#L1483),
[`unix_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/unix/af_unix.c#L3448) and
[`packet_seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/packet/af_packet.c#L4796).
Each
[`struct seq_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L31)
contains four function pointers, i.e.
[`start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L32),
[`stop`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L33),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L34) and
[`show`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L35). The code
in `fs/seq_file.c` calls these functions without checking for NULL (see, e.g.,
[`start`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L106)).

In v6.12, the four afinfo objects are
[`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296),
[`tcp6_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2298),
[`udp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/udp.c#L3377) and
[`udp6_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1741). The
only member of
[`struct tcp_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2180)
is [`family`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2181), which
specifies the address family. In addition to this field,
[`struct udp_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/net/udp.h#L426)
contains a pointer to the UDP table.

Before v4.18, the afinfo object itself supplied the operations. In v4.17, for example,
[`struct tcp_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1752)
contains [`seq_fops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1755) and
an embedded [`seq_ops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1756).
The function
[`tcp_proc_register`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2224)
passes the afinfo object as the data argument to
[`proc_create_data`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2233)
(see
[`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2387)).
UDP uses
[`proc_create_data`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udp.c#L2693) in the
same way (see
[`udp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udp.c#L2753)). In
both layouts, `pde->data` points to the afinfo object.

## How Pakunoda finds it

Pakunoda follows the references in the directory entries. One walk suffices for both families.

1. **Locate [`init_net`](init_net.md).** If the address is missing, symbol synthesis cannot
   recover any of the four afinfo objects or the requested seq tables.
2. **Read the layout.** Use BTF to locate `net.proc_net`,
   `proc_dir_entry.{subdir,subdir_node,name,data}`, `rb_root.rb_node` and both `rb_node` links.
   The type of `subdir` must be `struct rb_root`.
3. **Walk the directory.** Visit up to 1024 children in the `subdir` tree of
   `init_net.proc_net`. Group the entries by their readable names. Each lookup must yield
   exactly one match.
4. **Check the afinfo objects.** For `tcp`, `tcp6`, `udp` and `udp6`, read `data`. Reject a NULL
   pointer. For an object in the image, `family` must be `AF_INET` (2) for `tcp` and `udp` or
   `AF_INET6` (10) for `tcp6` and `udp6`.
5. **Check the seq tables.** Read `seq_ops` for each requested entry in the set of nine. For a
   table in the kernel image, all four callbacks must point into kernel text. If the symbol
   table permits a check of the function starts, each callback must also point to the start of a
   text symbol.
6. **Compare the addresses with the code.** If text symbols are available, decode the functions
   that initialise the entries, e.g. `tcp4_proc_init_net`, `tcp6_proc_init_net` or
   `tcp6_proc_init`, `udp4_proc_init_net`, `raw_init_net`, `arp_net_init`, `unix_net_init` and
   `packet_net_init`. Each address that a complete decode derives without a memory read is a
   [nomination](../../reference/glossary.md#nomination). For an object in the kernel image, any
   non-empty set of nominations must include the address from the walk.
7. **Check objects in modules.** When `ipv6` or `af_packet` is a module, an entry can point
   outside the kernel image. For each requested name, locate the object in a known module and
   check that vmlinux does not already use the name. Publish a seq table only together with all
   its module callbacks. The kallsyms table of the module that contains each callback must
   supply its name. Record the addresses as specific to this capture.

The post-merge tier applies the same checks to the missing `*_seq_ops` symbols, including those
in modules. It never publishes an afinfo object. Normally, it runs only if synthesis did not
run, the kernel is v4.18 or later and the merged table lacks at least one of `tcp4_seq_ops`,
`tcp6_seq_ops`, `udp_seq_ops` and `udp6_seq_ops`. The option `--force-recovery proc-net`
bypasses these conditions.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(walk init_net /proc/net) -->|one non-NULL result| C{in kernel image?}
    C -->|yes| D(check family or callbacks)
    D -->|pass| E(code nominations)
    E -->|agree or none| P[published]
    C -->|no| M{module checks OK?}
    M -->|yes| Q[published, capture-specific]
    B -->|failed walk, NULL, 0 or 2+ hits| X[refused]
    D -->|fail| X
    E -->|disagree| X
    M -->|no| X
```

![The walk from init_net.proc_net through the /proc/net entry's subdir rb-tree to the child named tcp, whose seq_ops points at tcp4_seq_ops and whose data points at tcp4_seq_afinfo](../../assets/diagrams/proc-net-walk.svg)

## Details

Both symbol synthesis and the post-merge tier call
[`resolve_proc_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net_completion.py#L126).
BTF supplies the member offsets for the walk. The addresses below are runtime addresses. Before
publication, the caller [de-shifts](../../reference/glossary.md#de-shift) each address. The
constants link to their entries in [Thresholds](../../reference/thresholds.md).

### The walk from `init_net`

**What is read.** Starting at `init_net`, Pakunoda follows
[`net.proc_net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L98)
to the `proc_dir_entry` of the namespace's `/proc/net` directory. The field
[`proc_dir_entry.subdir`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L61)
has type
[`struct rb_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L12).
Its only member,
[`rb_root.rb_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L13),
points to the root node.

Each child has its own
[`proc_dir_entry.subdir_node`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L62).
The walk follows
[`rb_node.rb_left`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L8)
and
[`rb_node.rb_right`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L7)
and ignores the colour bits in `__rb_parent_color`. To obtain the address of the child entry,
Pakunoda subtracts `offsetof(struct proc_dir_entry, subdir_node)` from the node address.

Up to v3.18, `subdir` pointed to the first child and
[`proc_dir_entry.next`](https://elixir.bootlin.com/linux/v3.18/source/fs/proc/internal.h#L41)
linked the children. In v3.19, the kernel replaced this list with a red-black tree and
introduced the current layout of
[`proc_dir_entry.subdir`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L41)
and
[`proc_dir_entry.subdir_node`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L42).

**The check.** The function
[`_resolve_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L396)
requires six offsets from BTF, i.e. `net.proc_net`,
`proc_dir_entry.{subdir,subdir_node,name,data}` and `rb_root.rb_node`. It also needs
`rb_node.{rb_left,rb_right}`. The member `name` must be a pointer or an array. A missing offset
or an unsupported type for `name` gives `LAYOUT_UNAVAILABLE_REFUSAL` for the entire family.

If `subdir` exists but its type differs from `struct rb_root`,
[`_subdir_is_rb_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L382)
fails and the reason is `SUBDIR_NOT_RBTREE_REFUSAL`. Pakunoda does not follow the older list.

The function
[`walk_rbtree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/rbtree.py#L45)
visits the nodes in order. A NULL or unreadable `proc_net`, an unreadable root or child pointer,
a repeated node or more than 1024 nodes
([`_MAX_PROC_NET_CHILDREN`](../../reference/thresholds.md#proc-net-children)) gives
`WALK_FAILED_REFUSAL`. An empty tree is valid.

**Why this value.** The cycle check already stops a loop. The limit of 1024 restricts the number
of reads when an incorrect `proc_net` pointer leads to data that resembles a tree. We have no
empirical calibration for this limit. A lower value could exclude all names in a large
directory. A higher one could prolong the walk of a corrupt tree.

**Worked example.** Assume an x86_64 v6.12 layout with `CONFIG_KEYS=y` and no debug options. For
illustration, let `init_net` be at `0xffffffff83f1c2c0` and `net.proc_net` at offset `+0x98`.
The word at this offset contains `0xffff888100a3c000`. The page-table walk translates this slab
address.

The `subdir.rb_node` member of the directory entry contains `0xffff888100b2e0a8`. Subtracting
the `subdir_node` offset of `0x88` gives `0xffff888100b2e020` for the child entry at the root of
the tree.

**Pinned by.** The cases in
[`TestWholeRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L345)
cover a cycle, too many nodes, an unreadable `proc_net`, a linked list in `subdir` and a missing
layout. See also
[`test_proc_net_children.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_children.py).

### Matching an entry name to a symbol

**What is read.** Pakunoda reads
[`proc_dir_entry.name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L63)
from each child. In v6.12, this field is a pointer, usually to the entry's own
[`inline_name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L67). In v3.19,
[`name`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L51) is a flexible
array within the entry. The function
[`_read_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L479)
uses the type from BTF to decide whether to follow a pointer or read the string in place.

**The check.** A read of at most 64 bytes
([`_MAX_NAME_LEN`](../../reference/thresholds.md#proc-net-name-len)) must include the
terminating NUL. The preceding bytes must form a non-empty string of printable ASCII characters
without spaces, i.e. bytes `0x21` to `0x7e` (see
[`is_printable_token`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_reads.py#L109)).
Pakunoda skips entries with invalid names.

The function
[`children_of_pde`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L450)
groups the remaining entries by name. The comparison is exact. For example, `tcp` does not match
`tcp6`. The function
[`_single_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L494)
requires one match. For a seq table, it counts directory entries. For an afinfo object, it
counts only entries with a readable `data` field. Zero matches give `MISSING_CHILD_REFUSAL` and
two or more give `DUPLICATE_CHILD_REFUSAL`.

Two fixed tables associate the entry names with the thirteen symbols. The table `_TARGETS`
([`proc_net.py#L75`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L75))
identifies the afinfo object from `data`. The table `SEQ_OPS_BY_PROC_NAME`
([`proc_net.py#L89`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L89))
identifies the seq table from `seq_ops`.

| Entry | `data` names | `seq_ops` names |
|---|---|---|
| `tcp` | `tcp4_seq_afinfo` (`AF_INET`) | `tcp4_seq_ops` |
| `tcp6` | `tcp6_seq_afinfo` (`AF_INET6`) | `tcp6_seq_ops` |
| `udp` | `udp4_seq_afinfo` (`AF_INET`) | `udp_seq_ops` |
| `udp6` | `udp6_seq_afinfo` (`AF_INET6`) | `udp6_seq_ops` |
| `raw`, `raw6`, `arp`, `unix`, `packet` | – | `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` |

The entries `udplite` and `udplite6` use `udp_seq_ops` and `udp6_seq_ops`, respectively. Neither
mapping includes these entries. Consequently, Pakunoda cannot recover
[`udplite4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udplite.c#L84) or
[`udplite6_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv6/udplite.c#L103)
by this walk, although `core/vol3_contract.py` lists both for kernels before v4.18.

Volatility also lists `tcp_seq_ops`. As no mainline `/proc/net` entry registers an object with
this name, the walk cannot locate it.

**Why exactly once.** The kernel allows only one entry of a given name in a directory. To order
the children,
[`pde_subdir_insert`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L90) calls
[`proc_match`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L46), which
compares the lengths first and then the bytes. If the names match, `pde_subdir_insert` returns
false. When `proc_register` receives
[`false`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L374), it issues the
warning “already registered” and discards the new entry. Two matches therefore indicate a
possible error in the walk.

**Why 64 bytes.** Names such as `tcp6` and `ip_tables_matches` are short. The limit bounds the
read at an invalid address and has no empirical calibration. If the terminating NUL falls
outside the first 64 bytes, the walk skips the entry and cannot recover its symbol.

**Pinned by.** See
[`TestPerNameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L294)
for a missing child, a duplicate name and a non-ASCII name. The tests in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L272)
cover names stored in an array or reached through a pointer.

### The afinfo check: `data` and `family`

**What is read.** For `tcp`, `tcp6`, `udp` and `udp6`, Pakunoda reads
[`proc_dir_entry.data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L53).
The function
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L114)
passes its `data` argument to
[`proc_create_reg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L540), which
stores the pointer in
[`data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L555). BTF supplies the
offset of `tcp_seq_afinfo.family` or `udp_seq_afinfo.family`. At this offset in the object,
Pakunoda reads the 16-bit
[`family`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2181).

**The check.** The function
[`_validate_afinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L517)
first rejects a NULL `data` pointer (`NULL_DATA_REFUSAL`). If the pointer lies outside the
[kernel-image window](../../reference/glossary.md#kernel-image-window), the walk records
`OUTSIDE_IMAGE_REFUSAL` and passes the address to the module check.

For an object in the image, BTF must describe `family`. A missing offset gives
`AFINFO_TYPE_MISSING_REFUSAL`. The value must be 2 for `tcp` and `udp` and 10 for `tcp6` and
`udp6`. An unreadable or different value gives `FAMILY_MISMATCH_REFUSAL`. A failure affects only
the entry under examination.

**Why these values.** The user-space ABI fixes
[`AF_INET`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/socket.h#L193) at 2 and
[`AF_INET6`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/socket.h#L201) at 10 on
all architectures. As the address layout varies with LA57 and on arm64, Pakunoda checks the
[kernel-image window](../../reference/glossary.md#kernel-image-window) for the current run. A
fixed address prefix would be unreliable.

**Worked example.** Suppose `data` in the `tcp` entry points to `0xffffffff83f4a520` within the
kernel image. At offset `+0`, the 16-bit `tcp_seq_afinfo.family` member contains `2`. The walk
therefore gives `0xffffffff83f4a520` for `tcp4_seq_afinfo`.

**Pinned by.** The cases in
[`TestPerNameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L294)
cover a different or unreadable family, a pointer outside the image and a NULL `data` pointer.

### The seq-table check: `seq_ops` and its four callbacks

**What is read.** For each of the nine entries, Pakunoda looks for
[`proc_dir_entry.seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L49)
in an anonymous union. The function `proc_create_net_data` stores its `ops` argument in
[`seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L125). The kernel
introduced this member in v4.18 (see
[`seq_ops`](https://elixir.bootlin.com/linux/v4.18/source/fs/proc/internal.h#L48)). From the
resulting
[`struct seq_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L31),
Pakunoda reads `start`, `stop`, `next` and `show` at their BTF offsets.

**The check.** The function
[`_resolve_seq_ops_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L599)
first looks up `proc_dir_entry.seq_ops` in BTF. If the member is missing, as on kernels before
v4.18, all nine tables fail with `PDE_SEQ_OPS_MISSING_REFUSAL`. A missing callback offset gives
`SEQ_OPERATIONS_TYPE_MISSING_REFUSAL` for all nine.

For a given entry, `seq_ops` must be readable (`UNREADABLE_SEQ_OPS_REFUSAL`) and non-NULL
(`NULL_SEQ_OPS_REFUSAL`). An address outside the image gives `SEQ_OPS_OUTSIDE_IMAGE_REFUSAL` and
goes to the module check.

For a table in the image,
[`_callback_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L725)
checks that each callback is readable, non-NULL and points into kernel text. Where the
symbol-start test applies, the address must also be the start of a text symbol. On failure,
`SEQ_OPS_CALLBACK_REFUSAL` identifies the member and the reason.

The function
[`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)
uses `[_stext, _etext)` when the symbol table supplies valid bounds. If `_stext` is missing,
`_text` takes its place. Without valid bounds, the address must lie within both the kernel-image
window and the architecture's text window.

The symbol-start test assumes that the table contains the full set of text symbols (see
[`_text_symbol_starts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L288)).
A `__ksymtab` carve supplies only exports. If a carve ran, Pakunoda therefore requires at least
256 text values outside the set of exports
([`_TEXT_TIER_MIN_UNEXPORTED`](../../reference/thresholds.md#text-tier-min-unexported)) before
it applies the test. Below this limit, the image and text checks still apply. The post-merge
tier supplies no list of exports and always retains the symbol-start test.

**Why these tests.** In `fs/seq_file.c`, for example,
[`traverse`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L90) calls
[`start`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L106),
[`show`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L111),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L120) and
[`stop`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L131) without first
checking for NULL. All four members must therefore refer to functions. Volatility's
`check_afinfo` compares each callback address with the symbol starts in the profile.

**Pinned by.** The tests in
[`TestSeqOps`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L412)
cover recovery of all nine tables, a table in a module and a missing `seq_ops` member in BTF.
They also cover callbacks that are unreadable, NULL, outside kernel text or at an address that
does not match a text symbol start.

### Code nominations

**What is read.** The following functions register the entries for each network namespace.
Pakunoda looks up each function by name, reads up to 512 bytes
([`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)) and passes the
bytes to the instruction decoder for the current architecture.

| Symbols | Functions decoded |
|---|---|
| `tcp4_seq_afinfo`, `tcp4_seq_ops` | `tcp4_proc_init_net` |
| `tcp6_seq_afinfo`, `tcp6_seq_ops` | `tcp6_proc_init_net` or `tcp6_proc_init` |
| `udp4_seq_afinfo`, `udp_seq_ops` | `udp4_proc_init_net` |
| `udp6_seq_afinfo`, `udp6_seq_ops` | `udp6_proc_init_net` or `udp6_proc_init` |
| `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` | `raw_init_net`, `raw6_init_net`, `arp_net_init`, `unix_net_init`, `packet_net_init` |

The mappings `AFINFO_FUNCTIONS` and `SEQ_OPS_FUNCTIONS` are in
[`code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L62).
For TCP and UDP over IPv6, v6.12 defines
[`tcp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2302) and
[`udp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1746). Pakunoda
also checks for `tcp6_proc_init_net` and `udp6_proc_init_net`.

**The check.** Each address that the function constructs without reading memory is a nomination.
Examples include an x86 `lea`, an arm64 `adrp` followed by `add` and addresses assembled from
immediate values
([`address_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L251)).
If the decoder cannot complete the function,
[`decode_whole`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L188)
supplies no nominations.

For each symbol, Pakunoda takes the union of the nominations from all listed functions. This set
deliberately includes other addresses. The initialisation function also needs the address of the
entry name and, for TCP and UDP, that of the other object.

The function
[`_corroborate_one`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L499)
retains the address from the walk if the set is empty or contains that address. Otherwise, it
reports `walk 0x… disagrees with code nominations […]`. This check runs only when a function
reader is available. As the caller supplies no validator, a nomination alone cannot recover a
symbol that the walk failed to identify.

**Why this works.** In v6.12,
[`tcp4_proc_init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3300)
passes both `&tcp4_seq_ops` and `&tcp4_seq_afinfo` to
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3302).
The instructions that construct the two addresses thus give us a second source of information,
independent of the directory entries.

Without `CONFIG_NET_NS`,
[`__net_init`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L412)
expands to `__init` and the kernel releases this memory after boot. Pakunoda makes no check for
this configuration. It still reads the bytes at the function address.

**Why 512 bytes.** The [code-anchored](../../reference/glossary.md#code-anchored) decoders that
read a fixed number of bytes from the start of a function share this limit. According to the
source comment, 512 bytes cover an inlined `lookup_mountpoint` in `get_mountpoint`. A shorter
read could end before a late call to `proc_create_net_data`. An incomplete decode gives no
nominations, so the result then depends on the walk alone. A larger limit increases the amount
of data read.

**Pinned by.** See
[`test_corroborate_agree`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L214),
[`test_corroborate_disagree_lists_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L218),
[`test_x86_tcp4_afinfo_nominated_from_real_init`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L193)
and
[`TestCodeCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_completion.py#L185).

### Module-resident objects

**What is read.** The tristate option
[`IPV6`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/Kconfig#L7) permits a modular
IPv6 implementation. In the `ipv6` module,
[`inet6_net_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/af_inet6.c#L955) calls
[`tcp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/af_inet6.c#L996). Both
`data` and `seq_ops` of the `tcp6` entry then point into module memory, outside the kernel-image
window. If the lookup gives one non-NULL pointer outside the image, the walk records it for the
module check.

During synthesis, the [`modules`](modules.md) step supplies the list head. Pakunoda walks the
loaded modules and reads their memory ranges. Where a callback requires a name, it reads the
owning module's kallsyms table through `struct module`. BTF supplies the offsets (see
[`recovery/module_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_symbols.py)).

Even with `CONFIG_KALLSYMS_ALL=n`, a module's kallsyms table retains text symbols outside the
initialisation sections. In this configuration,
[`is_core_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L78)
excludes symbols in non-executable sections.

**The check.** The function
[`_wanted_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net_completion.py#L218)
selects only the requested objects. For a seq table, Pakunoda first reads all four callbacks. If
BTF lacks an offset or a pointer is unreadable or NULL, the reason is
`CALLBACKS_UNREADABLE_REFUSAL`. The function
[`resolve_module_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_symbols.py#L627)
then applies the following checks.

1. The object must lie in the memory of a loaded module (`NO_OWNER_REFUSAL`).
2. Its name must be absent from vmlinux (`VMLINUX_COLLISION_REFUSAL`).
3. For each callback in a module, that module's text symbols must supply the name. An unreadable
   symbol table gives `MODULE_KALLSYMS_REFUSAL` and a missing name gives
   `UNNAMED_HANDLER_REFUSAL`. A name already present in vmlinux gives
   `HANDLER_COLLISION_REFUSAL`.
4. A callback outside all modules belongs to vmlinux for this check. If the symbol-start test
   applies, the callback must point to a vmlinux text symbol start (`VMLINUX_CALLBACK_REFUSAL`).
5. A handler name must not identify a different address in the current table or in the results
   already accepted (`HANDLER_CONFLICT_REFUSAL`).

Pakunoda publishes a seq table together with its named module handlers, e.g. `tcp6_seq_show`.
For an afinfo object, the module check has no callbacks to resolve and omits steps 3 to 5. If
the `modules` head is missing or Pakunoda cannot read the loaded modules, all requested module
objects fail with `MODULES_HEAD_UNKNOWN_REFUSAL`.

For each published module symbol, the run metadata records the module and runtime address under
`capture_specific_symbols_provenance`. The run emits a single `CAPTURE_SPECIFIC_WARNING`.

**Why.** The load address of a module can change between captures of the same kernel build. An
address obtained in this way is therefore valid only for the current capture.

Volatility's `check_afinfo` compares each callback with the symbol starts in the profile.
Without a name for a module handler, it would report the handler as a hook. Pakunoda therefore
withholds the table unless it can name every module handler.

**Pinned by.** See
[`TestModuleResident`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_completion.py#L196)
and
[`TestResolveModuleResident`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_symbols.py#L529).

### The post-merge tier

**What is read.** The function
[`recover_proc_net_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/proc_net.py#L157)
starts the same walk at `init_net` in the merged table. It also takes the `modules` head from
this table. If `swapper_pg_dir` is available, Pakunoda tries it as the page-table root and uses
the walker only if verification succeeds.

**The check.** The function
[`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L263)
requires a type table, either the kernel's `.BTF` or the research table under `--research`. A
[`synthesized_symbols`](../../reference/glossary.md#synthesized-symbols) record in the run
metadata indicates that synthesis already ran. In this case, Pakunoda normally skips the tier.

Otherwise,
[`_proc_net_tier_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L69)
checks the merged table and the kernel release. At least one of the four symbols `tcp4_seq_ops`,
`tcp6_seq_ops`, `udp_seq_ops` and `udp6_seq_ops` must be missing. The release must be v4.18 or
later, i.e. outside the range in which Volatility uses the afinfo objects. An unknown release
therefore prevents the tier from running.

The option `--force-recovery proc-net` bypasses the checks for prior synthesis, missing names
and kernel release. The type table is still necessary.

The function
[`_proc_net_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L234)
selects all missing names from the nine seq tables. With forced recovery, it selects all nine.
The tier converts the addresses of the seq tables and the results of the module check to
link-time addresses. It publishes no afinfo objects. Without `init_net`, it stops with the
message `the merged table holds no 'init_net' to start the /proc/net walk from`.

**Why.** The seq tables serve one optional plugin. If the kernel uses `ipv6` or `af_packet` as a
module, vmlinux lacks the corresponding module objects. Requiring these symbols would trigger
synthesis on every such image. The post-merge tier can check the missing symbols at little cost
once the merged table is available.

**Pinned by.** See
[`TestTierPredicate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L108),
[`TestTierIsANoOp`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L131)
(in particular `test_after_the_synthesis_already_walked`) and
[`TestTierRuns`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L151).

## Why the answer is unique

Each directory entry contains a pointer to the object that the kernel registered. We can
therefore follow this pointer directly. The walk rejects multiple matches for the same name
under `init_net`. For an object in the image, the address family must agree with the entry name
or, for a seq table, all four callbacks must point into kernel text.

For an object in the kernel image, the function that registered the entry provides an
independent check. If it supplies any nominations, they must include the address from the walk.
For a table in a module, Pakunoda instead requires a name for each module handler. Otherwise,
`check_afinfo` would report an unnamed handler as a hook.

### When it declines

The following failures affect an entire family.

- `SEQ_AFINFO_NO_ANCHOR_WARNING` indicates that synthesis could not locate `init_net`.
- `LAYOUT_UNAVAILABLE_REFUSAL` indicates that BTF lacks the required layout of `net.proc_net`,
  `proc_dir_entry`, `rb_root` or `rb_node`.
- `SUBDIR_NOT_RBTREE_REFUSAL` means that `subdir` has a type other than `struct rb_root`, as on
  kernels with the older list.
- `WALK_FAILED_REFUSAL` reports a failed tree walk. Possible causes include an unreadable
  pointer, a cycle and more than 1024 children.
- `PDE_SEQ_OPS_MISSING_REFUSAL` affects only seq tables. BTF lacks `proc_dir_entry.seq_ops`, as
  on kernels before v4.18.
- `SEQ_OPERATIONS_TYPE_MISSING_REFUSAL` also affects only seq tables. At least one callback
  offset is missing.

Other checks apply to individual symbols.

- `MISSING_CHILD_REFUSAL` and `DUPLICATE_CHILD_REFUSAL` indicate zero matches and multiple
  matches, respectively.
- For an afinfo object, the possible reasons are `NULL_DATA_REFUSAL`, `OUTSIDE_IMAGE_REFUSAL`,
  `AFINFO_TYPE_MISSING_REFUSAL` and `FAMILY_MISMATCH_REFUSAL`.
- For a seq table, the walk can give `UNREADABLE_SEQ_OPS_REFUSAL`, `NULL_SEQ_OPS_REFUSAL`,
  `SEQ_OPS_OUTSIDE_IMAGE_REFUSAL` or `SEQ_OPS_CALLBACK_REFUSAL`. The last applies when a
  callback is unreadable, NULL, outside kernel text or fails the symbol-start test.
- The message `walk ... disagrees with code nominations` indicates a disagreement between the
  walk and the initialisation function.
- For an object in a module, `MODULES_HEAD_UNKNOWN_REFUSAL` means that the list head is missing
  or the loaded modules could not be read. Other reasons include `CALLBACKS_UNREADABLE_REFUSAL`
  and the results from `recovery/module_symbols.py`, e.g. `NO_OWNER_REFUSAL`,
  `VMLINUX_COLLISION_REFUSAL` and `UNNAMED_HANDLER_REFUSAL`.

If Pakunoda publishes any module addresses, it emits one `CAPTURE_SPECIFIC_WARNING` and records
the addresses under `capture_specific_symbols_provenance` in the run metadata.

See [regimes](../../how-it-works/regimes.md) for the conditions under which each method runs.
The [symbol index](index.md) lists the other symbols.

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
