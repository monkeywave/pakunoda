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
| Used when | The symbol table does not name them. They are data objects, so `KALLSYMS_ALL=n` hides them; only `udp_seq_ops` and `udp6_seq_ops` are exported, so the `__ksymtab` carve can name those two. The `*_seq_ops` are optional: the synthesis resolves them. When the synthesis did not run, a cheap [post-merge tier](../../reference/glossary.md#post-merge-tier) fills them on the merged table. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific step but needs BTF, or the research table under `--research`; the code cross-check needs an instruction decoder. |
| Kernel versions | The walk needs a `proc_dir_entry.subdir` rb-tree, which exists from 3.19. The `*_seq_ops` need `proc_dir_entry.seq_ops`, which exists from 4.18. |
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
plumbing itself. At v4.17, [`struct tcp_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1752) has
[`seq_fops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1755) and an embedded
[`seq_ops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1756).
[`tcp_proc_register`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2224) passes the afinfo as the
entry's data through [`proc_create_data`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2233)
([`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/tcp_ipv4.c#L2387)), and the UDP code does the
same through [`proc_create_data`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udp.c#L2693)
([`udp4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udp.c#L2753)). Either way `pde->data` is the afinfo.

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
   all four callbacks must be kernel text. When the table names every text symbol, they must also
   be text symbol starts.
6. **Code cross-check.** When text symbols exist, decode the per-net init functions
   (`tcp4_proc_init_net`, `tcp6_proc_init_net` or `tcp6_proc_init`, `udp4_proc_init_net`,
   `raw_init_net`, `arp_net_init`, `unix_net_init`, `packet_net_init` and the rest). Every
   address each one builds is a [nomination](../../reference/glossary.md#nomination). The walk's
   answer stands if no function nominated or if it is among the nominations; otherwise it is
   refused.
7. **Module-resident objects.** When ipv6 or af_packet is a module, the walked pointer lies in
   module space. If the caller lacks that name, it is published only inside a known module, under a
   name vmlinux does not carry. A seq table is published only together with every module callback,
   each named from that module's own kallsyms. Such addresses are recorded as capture-specific.

The post-merge tier repeats steps 1 to 7 on the merged table for the missing `*_seq_ops` only,
module-resident ones included. It runs only when the symbol synthesis did not run. It opens only
on a kernel of 4.18 or later whose table lacks one of `tcp4_seq_ops`, `tcp6_seq_ops`,
`udp_seq_ops` and `udp6_seq_ops`. `--force-recovery proc-net` lifts both gates. The tier never
publishes an afinfo.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(walk init_net /proc/net) -->|name found once| C{in kernel image?}
    C -->|yes| D(check family or callbacks)
    D -->|pass| E(code nominations)
    E -->|agree or none| P[published]
    C -->|no| M{handlers named?}
    M -->|yes| Q[published, capture-specific]
    B -->|walk fails, 0 or 2+ hits| X[refused]
    D -->|fail| X
    E -->|disagree| X
    M -->|no| X
```

![The walk from init_net.proc_net through the /proc/net entry's subdir rb-tree to the child named tcp, whose seq_ops points at tcp4_seq_ops and whose data points at tcp4_seq_afinfo](../../assets/diagrams/proc-net-walk.svg)

## Details

The steps below follow the chart. The walk is shared by both families and by both callers, the
synthesis step and the post-merge tier
([`resolve_proc_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net_completion.py#L126)).
Every offset comes from BTF; no offset is a constant. Every address here is a runtime address,
and the caller [de-shifts](../../reference/glossary.md#de-shift) what it publishes. The
constants link to their rows in [Thresholds](../../reference/thresholds.md).

### The walk from `init_net`

**What is read.** The walk starts at the recovered `init_net` and reads one pointer,
[`net.proc_net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L98): the
`proc_dir_entry` of the namespace's `/proc/net` directory. From that entry it reads
[`proc_dir_entry.subdir`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L61), a
[`struct rb_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L12)
whose only member
[`rb_root.rb_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L13)
is the tree's root. Each child entry sits in the tree through its own
[`proc_dir_entry.subdir_node`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L62),
and the walk follows
[`rb_node.rb_left`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L8) and
[`rb_node.rb_right`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L7).
The colour bits in `__rb_parent_color` are never read. A tree node is the address of
`subdir_node`, so the child entry is that address minus `offsetof(struct proc_dir_entry,
subdir_node)`.

The directory has been an rb-tree since v3.19. Up to v3.18 `subdir` was a plain pointer to the
first child, and the children formed a list through
[`proc_dir_entry.next`](https://elixir.bootlin.com/linux/v3.18/source/fs/proc/internal.h#L41). The
v3.19 layout replaced both with
[`proc_dir_entry.subdir`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L41) and
[`proc_dir_entry.subdir_node`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L42).

**The check.**
[`_resolve_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L396)
needs six offsets from BTF (`net.proc_net`, `proc_dir_entry.{subdir,subdir_node,name,data}` and
`rb_root.rb_node`) plus `rb_node.{rb_left,rb_right}`, and a `name` member that is a pointer or an
array. Any gap refuses the whole family with `LAYOUT_UNAVAILABLE_REFUSAL`. A `subdir` whose type
is not `struct rb_root`
([`_subdir_is_rb_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L382))
refuses with `SUBDIR_NOT_RBTREE_REFUSAL`: the list layout is not walked. Then
[`walk_rbtree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/rbtree.py#L45)
visits the tree in order. The route refuses the walk with `WALK_FAILED_REFUSAL` when `proc_net` is
NULL or unreadable, or when the tree's root or a child pointer cannot be read. It also refuses the
walk when a node is visited twice or when more than
[`_MAX_PROC_NET_CHILDREN`](../../reference/thresholds.md#proc-net-children) (1024) nodes are seen.
An empty tree is a valid walk with no children.

**Why this value.** 1024 is a bound against a corrupt tree, not a calibrated figure. The cycle
test already stops a loop, so the bound only limits how long a wrong `proc_net` pointer can be
followed through pointer-shaped bytes. If it were too small, a namespace with more `/proc/net`
entries than the bound would refuse every name. If it were too large, a corrupt tree would cost
more reads before it failed.

**Worked example** (illustrative addresses; the offsets are those of v6.12 on x86_64 with
`CONFIG_KEYS=y` and no debug options). `init_net` is at `0xffffffff83f1c2c0` and
`net.proc_net` sits at `+0x98`. The word there reads `0xffff888100a3c000`, a slab address
reached by the page-table walk. That entry's `subdir.rb_node` reads `0xffff888100b2e0a8`. With
`subdir_node` at `+0x88`, the root child is the entry at `0xffff888100b2e020`.

**Pinned by.**
[`TestWholeRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L345)
(a cyclic tree, too many nodes, an unreadable `proc_net`, the linked-list `subdir`, a missing
layout) and
[`test_proc_net_children.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_children.py).

### Matching an entry name to a symbol

**What is read.** Each child's
[`proc_dir_entry.name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L63). At
v6.12 it is a pointer, usually to the entry's own
[`inline_name`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L67). At v3.19 the
name is the flexible array
[`name`](https://elixir.bootlin.com/linux/v3.19/source/fs/proc/internal.h#L51) inside the entry.
BTF says which, and
[`_read_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L479)
reads the string inline or through the pointer.

**The check.** At most [`_MAX_NAME_LEN`](../../reference/thresholds.md#proc-net-name-len) (64)
bytes are read. The name is the text before the first NUL, and it must be non-empty, ASCII and
printable without spaces (bytes `0x21` to `0x7e`,
[`is_printable_token`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_reads.py#L109)).
An entry whose name fails this is skipped. The children are then grouped by name
([`children_of_pde`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L450)),
and each wanted name must occur exactly once
([`_single_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L494)).
No entry refuses that name with `MISSING_CHILD_REFUSAL`; two or more refuse it with
`DUPLICATE_CHILD_REFUSAL`. The comparison is exact, so "tcp" never matches "tcp6".

The thirteen symbol names come from two fixed tables, not from the walk. `_TARGETS`
([`proc_net.py#L75`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L75))
maps an entry to the afinfo its `data` holds, and `SEQ_OPS_BY_PROC_NAME`
([`proc_net.py#L89`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L89))
maps an entry to the seq table its `seq_ops` holds:

| Entry | `data` names | `seq_ops` names |
|---|---|---|
| `tcp` | `tcp4_seq_afinfo` (`AF_INET`) | `tcp4_seq_ops` |
| `tcp6` | `tcp6_seq_afinfo` (`AF_INET6`) | `tcp6_seq_ops` |
| `udp` | `udp4_seq_afinfo` (`AF_INET`) | `udp_seq_ops` |
| `udp6` | `udp6_seq_afinfo` (`AF_INET6`) | `udp6_seq_ops` |
| `raw`, `raw6`, `arp`, `unix`, `packet` | – | `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` |

`udplite` and `udplite6` share `udp_seq_ops` and `udp6_seq_ops`, but neither fixed table maps
those two entries. So Pakunoda never recovers their afinfo objects,
[`udplite4_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv4/udplite.c#L84) and
[`udplite6_seq_afinfo`](https://elixir.bootlin.com/linux/v4.17/source/net/ipv6/udplite.c#L103), although
`core/vol3_contract.py` lists both for kernels before 4.18. Volatility also lists a `tcp_seq_ops`. No mainline `/proc/net`
entry registers an object of that name, so the walk cannot reach it and Pakunoda leaves it out.

**Why exactly once.** The kernel cannot hold two entries with one name in one directory.
[`pde_subdir_insert`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L90) orders
children with [`proc_match`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L46)
(name length first, then the bytes) and returns false on an equal name. When
`proc_register` sees that [`false`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L374),
it warns "already registered" and drops the new entry. Two hits therefore mean a misread tree, and the name
is refused rather than guessed.

**Why 64 bytes.** The bound is not calibrated. Names such as "tcp6" or "ip_tables_matches" are
short; the bound only keeps a bad name pointer from reading a page. If it were shorter than a real
name, that entry would read as unnamed and its symbol would be missing.

**Pinned by.**
[`TestPerNameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L294)
(a missing child, a duplicate name, a non-ASCII name skipped) and the inline-array and pointer
name cases in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L272).

### The afinfo check: `data` and `family`

**What is read.** For "tcp", "tcp6", "udp" and "udp6", the entry's
[`proc_dir_entry.data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L53).
[`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L114)
hands its `data` argument to
[`proc_create_reg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L540), which
stores it in [`data`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/generic.c#L555). Then
the 16-bit [`family`](https://elixir.bootlin.com/linux/v6.12/source/include/net/tcp.h#L2181) of the
object `data` points at, at the offset BTF gives for `tcp_seq_afinfo.family` or
`udp_seq_afinfo.family`.

**The check**
([`_validate_afinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L517)).
In order, `data` must not be 0 (`NULL_DATA_REFUSAL`). It must lie in the
[kernel-image window](../../reference/glossary.md#kernel-image-window) (`OUTSIDE_IMAGE_REFUSAL`),
and a pointer outside it goes to the module route. BTF must describe the afinfo's `family`
(`AFINFO_TYPE_MISSING_REFUSAL`). `family` must read exactly 2 for "tcp" and "udp", or 10 for
"tcp6" and "udp6" (`FAMILY_MISMATCH_REFUSAL`). The check decides each name on its own: one bad
entry never takes the other three with it.

**Why these values.**
[`AF_INET`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/socket.h#L193) is 2 and
[`AF_INET6`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/socket.h#L201) is 10. Both
are fixed by the userspace ABI on every architecture. The image test uses the run's
[kernel-image window](../../reference/glossary.md#kernel-image-window), never an address prefix,
because LA57 and arm64 move the image.

**Worked example** (illustrative values). The "tcp" entry's `data` reads `0xffffffff83f4a520`,
inside the image window. `tcp_seq_afinfo.family` is at `+0`, and the u16 there reads `2`. The
answer for `tcp4_seq_afinfo` is `0xffffffff83f4a520`.

**Pinned by.**
[`TestPerNameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L294)
(family mismatch, unreadable family, data outside the image, NULL data).

### The seq-table check: `seq_ops` and its four callbacks

**What is read.** For all nine entries, the entry's
[`proc_dir_entry.seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L49),
which sits in an anonymous union. `proc_create_net_data` stores its `ops` argument there
([`seq_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_net.c#L125)). The member
first appears in v4.18
([`seq_ops`](https://elixir.bootlin.com/linux/v4.18/source/fs/proc/internal.h#L48)). Then the four
pointers of the
[`struct seq_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seq_file.h#L31)
it points at: `start`, `stop`, `next` and `show`, at their BTF offsets.

**The check.** BTF must give `proc_dir_entry.seq_ops`, or all nine are refused with
`PDE_SEQ_OPS_MISSING_REFUSAL`, as on a pre-4.18 kernel. BTF must also give the four callbacks, or
all nine are refused with `SEQ_OPERATIONS_TYPE_MISSING_REFUSAL`
([`_resolve_seq_ops_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L599)).
For each entry the `seq_ops` word must read (`UNREADABLE_SEQ_OPS_REFUSAL`) and must not be 0
(`NULL_SEQ_OPS_REFUSAL`). A pointer outside the image window is refused with
`SEQ_OPS_OUTSIDE_IMAGE_REFUSAL` and handed to the module route. An in-image pointer passes only if
each callback reads, is not NULL, is kernel text and, with a symbol-start test, starts a text
symbol
([`_callback_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net.py#L725)).
Otherwise `SEQ_OPS_CALLBACK_REFUSAL` names the member and the reason.

Kernel text is `[_stext, _etext)` when the table names both bounds; `_text` takes the place of a
missing `_stext`. Otherwise it is an address in
the image window that also lies in the architecture's text window
([`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)).
The symbol-start test exists only when the table names every text symbol
([`_text_symbol_starts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L288)).
A table filled by a `__ksymtab` carve names only exports. So when a carve ran, at least
[`_TEXT_TIER_MIN_UNEXPORTED`](../../reference/thresholds.md#text-tier-min-unexported) (256) text
values must lie outside the carve's exports. Below that the test is dropped and the in-image and
in-text tests remain. The post-merge tier passes no carve exports, so it always keeps the test.

**Why these tests.** `fs/seq_file.c` calls the four callbacks without a NULL check, for example
in [`traverse`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L90):
[`start`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L106),
[`show`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L111),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L120) and
[`stop`](https://elixir.bootlin.com/linux/v6.12/source/fs/seq_file.c#L131). A genuine table has all
four set, and each is a function. That is also the property Volatility's `check_afinfo` tests: it
compares each callback with the profile's symbol starts.

**Pinned by.**
[`TestSeqOps`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net.py#L412)
(all nine found, a callback that is not text, not a symbol start, NULL or unreadable, a
module-resident table, a missing `seq_ops` member in BTF).

### Code nominations

**What is read.** The per-net init functions that register each entry. Pakunoda reads each by name
from the symbol table, up to [`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)
(512) bytes, and decodes it with the architecture's instruction decoder:

| Symbols | Functions decoded |
|---|---|
| `tcp4_seq_afinfo`, `tcp4_seq_ops` | `tcp4_proc_init_net` |
| `tcp6_seq_afinfo`, `tcp6_seq_ops` | `tcp6_proc_init_net` or `tcp6_proc_init` |
| `udp4_seq_afinfo`, `udp_seq_ops` | `udp4_proc_init_net` |
| `udp6_seq_afinfo`, `udp6_seq_ops` | `udp6_proc_init_net` or `udp6_proc_init` |
| `raw_seq_ops`, `raw6_seq_ops`, `arp_seq_ops`, `unix_seq_ops`, `packet_seq_ops` | `raw_init_net`, `raw6_init_net`, `arp_net_init`, `unix_net_init`, `packet_net_init` |

(`AFINFO_FUNCTIONS` and `SEQ_OPS_FUNCTIONS` in
[`code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L62)).
At v6.12 the kernel defines only
[`tcp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/tcp_ipv6.c#L2302) and
[`udp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/udp.c#L1746); the code
also tries `tcp6_proc_init_net` and `udp6_proc_init_net`.

**The check.** Every address that a decoded body builds without reading memory is a nomination.
That is an x86 `lea`, an arm64 `adrp`+`add`, or an address assembled from immediates
([`address_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L251)).
A body the decoder does not see to its end nominates nothing
([`decode_whole`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L188)).
The nominations of a symbol are the union over its listed functions. This is a deliberate
superset: the function also builds the entry name and the other family's object.

Then [`_corroborate_one`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L499)
decides. A walked answer with no nominations stands. A walked answer among the nominations stands.
A walked answer outside a non-empty nomination set is refused with *"walk 0x… disagrees with code
nominations […]"*. A nomination is never promoted without a walked answer: this route passes no
validator, so a name the walk refused stays refused. The cross-check runs only when the run has a
function reader, that is, when the table names text symbols.

**Why this works.** The init function passes both objects in the call that creates the entry. At
v6.12, [`tcp4_proc_init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3300)
calls [`proc_create_net_data`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3302)
with `&tcp4_seq_ops` and `&tcp4_seq_afinfo`, so both addresses are built in its body. The code is
independent of the walk: it is read from the image, not from the `/proc/net` entries. Without
`CONFIG_NET_NS`,
[`__net_init`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L412)
means `__init`, so the kernel frees these bodies after boot. Pakunoda does not test for this: it
reads the freed address like any other body.

**Why 512 bytes.** Every [code-anchored](../../reference/glossary.md#code-anchored) decoder that
reads a fixed span from a function's start shares this read limit. The code's comment states that
it covers an inlined `lookup_mountpoint` in `get_mountpoint`. If it were too small, the read would end before a late `proc_create_net_data`
call. That decode is incomplete and nominates nothing, so the walk stands alone. Too large costs
only reads.

**Pinned by.**
[`test_corroborate_agree`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L214),
[`test_corroborate_disagree_lists_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L218),
[`test_x86_tcp4_afinfo_nominated_from_real_init`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L193)
and
[`TestCodeCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_completion.py#L185).

### Module-resident objects

**What is read.** IPv6 can be built as a module: [`IPV6`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/Kconfig#L7)
is a tristate option, and the ipv6 module's
[`inet6_net_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/af_inet6.c#L955) calls
[`tcp6_proc_init`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv6/af_inet6.c#L996). The
"tcp6" entry's `data` and `seq_ops` then point into that module's memory, outside the image
window. The walk does not discard such a pointer. It records it as module-resident, provided the
name was found exactly once and the pointer is not NULL.

The module route then reads the loaded modules from the `modules` list head, which is the
[`modules`](modules.md) step's answer. For each module it reads the memory regions and its own
symbol table through `struct module`'s kallsyms, all with BTF offsets
([`recovery/module_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_symbols.py)).
A module's own table keeps the text symbols outside its init sections, even with
`CONFIG_KALLSYMS_ALL=n`. In that configuration,
[`is_core_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L78)
also drops every symbol outside an executable section.

**The check.** Only names the caller lacks are considered
([`_wanted_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_net_completion.py#L218)).
For a seq table, the route reads the four callbacks first. If BTF lacks their offsets, or any
callback is unreadable or NULL, the route refuses the name with `CALLBACKS_UNREADABLE_REFUSAL`. Then
[`resolve_module_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_symbols.py#L627)
requires, in order:

1. the object lies in a loaded module's memory (`NO_OWNER_REFUSAL` otherwise);
2. its name is not already a vmlinux symbol (`VMLINUX_COLLISION_REFUSAL`);
3. for a seq table, every callback inside a module is named by that module's text symbols
   (`UNNAMED_HANDLER_REFUSAL`, or `MODULE_KALLSYMS_REFUSAL` when the module's table cannot be
   read), and the handler name is not a vmlinux symbol (`HANDLER_COLLISION_REFUSAL`);
4. a callback outside every module is left to vmlinux, but must be a vmlinux text symbol start when
   that test exists (`VMLINUX_CALLBACK_REFUSAL`);
5. no handler name is already published at a different address (`HANDLER_CONFLICT_REFUSAL`).

A passing seq table is published together with its named handlers (for example
`tcp6_seq_show`). A module-resident afinfo has no callbacks, so steps 3 to 5 do not apply to it.
Without a `modules` head, or when the loaded modules cannot be read, every module-resident
object is refused with `MODULES_HEAD_UNKNOWN_REFUSAL`. Each published module address is recorded under
`capture_specific_symbols_provenance` in the run metadata, with its module and runtime address,
and the run emits one `CAPTURE_SPECIFIC_WARNING`.

**Why.** A module's load address belongs to the capture, not to the kernel build, so the address
is valid for this image only. A seq table published without its handlers would do harm.
`check_afinfo` compares each callback with the profile's symbol starts, and it would report an
unnamed module handler as a hook. The table is therefore withheld unless every module handler can be
named.

**Pinned by.**
[`TestModuleResident`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_net_completion.py#L196)
and
[`TestResolveModuleResident`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_symbols.py#L529).

### The post-merge tier

**What is read.** The tier runs the same walk from the merged table's `init_net`, with that
table's `modules` head
([`recover_proc_net_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/proc_net.py#L157)).
Its reader translates addresses through the merged table's `swapper_pg_dir`.

**The check.** The tier needs a type table: the real `.BTF` one, or the research table under
`--research`
([`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L263)).
It is skipped when the symbol synthesis already ran, that is, when the run metadata holds a
[`synthesized_symbols`](../../reference/glossary.md#synthesized-symbols) record.
It then opens
([`_proc_net_tier_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L69))
only when two tests hold. The merged table lacks one of the four seq tables Volatility's
`check_afinfo` reads (`tcp4_seq_ops`, `tcp6_seq_ops`, `udp_seq_ops`, `udp6_seq_ops`). The kernel
release lies past the window of the four afinfo symbols, that is, 4.18 or later, so an unknown
release opens nothing. `--force-recovery proc-net` lifts the synthesis skip and these two tests.

Once open, it wants every one of the nine seq tables the table lacks, or all nine when forced
([`_proc_net_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L234)).
It publishes the walked seq tables and the module route's answers, de-shifted, and never an
afinfo. A table with no `init_net` stops the tier with *"the merged table holds no 'init_net' to
start the /proc/net walk from"*.

**Why.** The seq tables are optional: they serve one optional plugin. With ipv6 or af_packet
built as modules, some of them are module objects that no vmlinux table carries. Demanding them
would hold the synthesis open on every such image. The tier instead fills them cheaply once the
table is merged.

**Pinned by.**
[`TestTierPredicate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L108),
[`TestTierIsANoOp`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L131)
(`test_after_the_synthesis_already_walked`) and
[`TestTierRuns`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_proc_net_tier.py#L151).

## Why the answer is unique

The kernel records a pointer to each object in the `/proc/net` entry that registered it. The walk
follows that pointer, so there is no candidate set, and it refuses a name that appears twice under
`init_net` as ambiguous. The checks then confirm the type. An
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
- Module-resident objects: `MODULES_HEAD_UNKNOWN_REFUSAL` (no `modules` head, or the loaded
  modules cannot be read),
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
