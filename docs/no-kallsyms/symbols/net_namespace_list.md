---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [list walk]
source:
  - src/pakunoda/symbol_synthesis/namespaces.py
  - src/pakunoda/recovery/list_sentinels.py
tests:
  - tests/unit/recovery/test_list_sentinels.py
  - tests/unit/recovery/test_list_sentinels_poison_reader.py
  - tests/unit/recovery/test_list_sentinels_r249.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `net_namespace_list`

The static list head `net_namespace_list` links all network namespaces. Volatility 3 needs its
address for `linux.sockstat`, `linux.ip.Addr` and `linux.netfilter` (see
`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head net_namespace_list` defined by [`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37) |
| Used when | With [`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all), [kallsyms](../../reference/glossary.md#kallsyms) retains text symbols and, from v6.10 onwards, the `__start_` and `__stop_` section markers. With `KALLSYMS=n`, there is no table. In either case, `EXPORT_SYMBOL_GPL` usually makes the name available through the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve. The walk can supply the address if the carve misses it. |
| Architectures | Any architecture with [BTF](../../reference/glossary.md#btf). The check in `VirtualTranslator.in_image_window` also works on x86_32, where the image lies in the [direct map](../../reference/glossary.md#direct-map). |
| Kernel versions | The walk has no version check. It recognises a poisoned `prev` only in the form used from v5.3 onwards, `0x122 + POISON_POINTER_DELTA`. |
| Pakunoda function | `namespaces.NetNamespaceListStep` calls `list_sentinels.recover_net_namespace_list`. |

## What it is in the kernel

The kernel defines
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37)
with `LIST_HEAD` and exports
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L38)
with `EXPORT_SYMBOL_GPL`. Each `struct net` has an embedded
[`list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76) member.
During initialisation,
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L343) calls
`list_add_tail_rcu` to add `&net->list` to
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L361).
During teardown,
[`list_del_rcu`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L585)
removes the node.

The initial network namespace [`init_net`](init_net.md) is a static object on this ring. For
each additional namespace,
[`copy_net_ns`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L466)
allocates a slab object in the [direct map](../../reference/glossary.md#direct-map).

When `list_del_rcu` unlinks a node, it updates both neighbours, preserves the node's `next`
pointer and writes
[`LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L24) to
`prev`. A memory acquisition can span this operation. In this case, both neighbours can still
point to a node whose `prev` field already contains the poison value.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

The figure illustrates the same [`list_head`](../../reference/glossary.md#list-head) structure
for tasks. In the network namespace list, the embedded nodes are `struct net.list` members and
the head is `net_namespace_list`.

## How Pakunoda finds it

Since `init_net` is a member of the ring, Pakunoda can follow its links to the list head.

1. **Locate the first node.** Add the BTF offset of `struct net.list` to the recovered address
   of [`init_net`](init_net.md).
2. **Follow `next`.** Use the translator to reach the slab objects. At each step, read the next
   node's `prev` at the BTF offset of `list_head.prev`. Record any value that fails to point
   back.
3. **Check that the ring closes.** The walk must return to the start within 64 nodes
   (`_MAX_RING_NODES`). It must visit each other node only once.
4. **Check the back-pointers.** The function `_poison_verdict` permits a single mismatch if the
   value is `LIST_POISON2`.
5. **Identify the head.** Exclude the node in `init_net`. Exactly one other node must lie in the
   kernel image. Its address gives `net_namespace_list`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    I(init_net + net.list) --> W(walk next, check prev)
    W --> B{valid ring?}
    B -->|"yes, at most one poisoned prev"| F{1 other in image?}
    F -->|yes| P[net_namespace_list, de-shifted]
    B -->|no| X[unreachable or withheld]
    F -->|"0 or 2+"| X
```

## Details

BTF supplies the two offsets that Pakunoda needs for the walk. Symbol synthesis requires BTF or
the research table that `--research` provides. Without either table, the name must come from
another source, e.g. kallsyms, the `__ksymtab` carve or a
[donor](../../reference/glossary.md#donor). The constants link to their entries in
[Thresholds](../../reference/thresholds.md).

![The ring links init_net.list, two struct net objects allocated from the slab and the static list head. Only the head and the starting node lie in the kernel image.](../../assets/diagrams/net-namespace-ring.svg)

### The start node: `init_net.list`

**What is read.** Pakunoda follows `init_task.nsproxy -> nsproxy.net_ns` to obtain the runtime
address of `init_net` (see [`init_net`](init_net.md) and [`init_nsproxy`](init_nsproxy.md)). BTF
supplies the offsets of
[`net.list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76) and
the `prev` member of
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193).

**The check.** Without `init_net`,
[`_recover_net_namespace_list_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L74)
reports `NET_NAMESPACE_LIST_NO_ANCHOR_WARNING` and appends the reason why recovery of `init_net`
failed. Otherwise,
[`recover_net_namespace_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L259)
checks both BTF offsets. A missing offset gives `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`. The
walk starts at `init_net + offsetof(net, list)`.

**Why.** Each [`list_head`](../../reference/glossary.md#list-head) links the embedded list
members. Thus, the walk starts at the address of the member within `init_net`. Pakunoda also
reads the offset of `prev` from BTF, so the walk never assumes that `prev` immediately follows
`next`.

**Pinned by.** See
[`test_list_offset_is_read_from_btf`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L127)
and the tests `test_missing_btf_net_offset_declines` and
`test_missing_btf_list_head_offset_declines` in
[`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L134).

### Walking `next`, checking `prev`

**What is read.** At node `n`, Pakunoda reads the word at `n` (`next`) and then the word at
`next + offsetof(list_head, prev)`. The step
[`NetNamespaceListStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L105)
uses the translator because the namespaces other than `init_net` are slab objects in the
[direct map](../../reference/glossary.md#direct-map).

The translator can use a verified page-table walker when one is available. Otherwise, it relies
on address arithmetic. On a kernel with [LA57](../../reference/glossary.md#la57) or
`CONFIG_RANDOMIZE_MEMORY`, the default mapping can be missing or incorrect. A verified walk is
then necessary to reach these objects (see [page tables](../../how-it-works/page-tables.md)).

**The check.** The function
[`_ring_nodes_tolerant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L366)
calls
[`_walk_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L401).
The walk repeats these operations for at most 64 nodes.

1. Record `n` as a visited node.
2. Read `next` and `next.prev`. If either read fails, stop the walk and report failure.
3. If `next.prev != n`, record the unexpected value of `next.prev` and continue the check.
4. If `next` points to the start, the ring is closed. A link to any other visited node indicates
   a separate cycle and the walk fails. Otherwise, continue at `next`.

A walk that fails to close after 64 nodes ends with `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`.
The same warning applies to failed reads and separate cycles.

**Why 64.** The limit [`_MAX_RING_NODES`](../../reference/thresholds.md#net-namespace-ring) is a
heuristic without empirical calibration. One node is the list head, so a ring of 64 nodes can
contain 63 network namespaces, including `init_net`. A lower limit could exclude a host with
many containers. A higher one would increase the number of reads for an open chain. In either
case, Pakunoda requires a closed ring before it can publish an address.

**Why the back-link.** In an intact list, `next(n).prev == n`. A sequence of pointers can lead
back to its starting address by chance. Checking the reverse links gives additional evidence
that the nodes belong to the same ring.

**Pinned by.** See
[`test_open_chain_is_not_a_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L135),
[`test_broken_back_pointer_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L142),
[`test_unreadable_node_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L150)
and
[`test_walk_is_bounded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L183).
The boundary test
[`test_default_cap_admits_exactly_its_length`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L443)
accepts a ring of 64 nodes and rejects one of 65.

### A poisoned `prev`

**What is read.** The walk returns the values of any `prev` fields that failed to point back.

**The check.** The function
[`_poison_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L312)
accepts at most one mismatch. Its value must be `LIST_POISON2`. To recognise it,
[`_is_list_poison2`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L331)
subtracts `0x122` and checks for zero or a word with `0xdead` in the upper 16 bits and zeros in
the lower 48 bits.

The ordinary pointer reader rejects such a word as "not a kernel address". If the pointer read
fails,
[`tolerating_list_poison2`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L345)
reads the raw word and returns it only for `LIST_POISON2`. Other invalid values remain
unreadable.

**Why these values.** During teardown,
[`list_del_rcu`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L585)
removes the namespace from the list. It
[keeps `next` and sets `prev` to `LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rculist.h#L158)
so that RCU readers can continue the walk. If the capture spans this update, the links of both
neighbours can still refer to the removed `struct net` even though its `prev` has changed.

The kernel defines
[`LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L24) as
`0x122 +`
[`POISON_POINTER_DELTA`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L13).
The delta comes from `CONFIG_ILLEGAL_POINTER_VALUE`. Its default is `0xdead000000000000` on
x86_64
([`ILLEGAL_POINTER_VALUE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1646))
and arm64
([`ILLEGAL_POINTER_VALUE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L346)),
and 0 on x86_32. Neither resulting poison value can be the address of a real `list_head`.

Upstream kernels have used `0x122` since v5.3 (see
[`LIST_POISON2`](https://elixir.bootlin.com/linux/v5.3/source/include/linux/poison.h#L24)). From
v4.3 to v5.2, the offset was `0x200`
([`LIST_POISON2`](https://elixir.bootlin.com/linux/v5.2/source/include/linux/poison.h#L24)).
Pakunoda recognises only `0x122`. With the earlier offset, a poisoned `prev` fails the pointer
check and the walk gives `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`.

A single teardown can explain one poisoned `prev`. It cannot explain a second mismatch or an
unexpected pointer to a real address. Both the
[`0x122` offset](../../reference/thresholds.md#list-poison2-offset) and the
[`0xdead` tag](../../reference/thresholds.md#poison-delta-tag) at bit 48 come from the kernel.

**Pinned by.** [`TestIsListPoison2`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L53), [`TestPoisonVerdict`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L73),
[`TestNetNamespacePoisonedPrev`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L87) and
[`TestThroughTheProductionReaderRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_poison_reader.py#L97).

### The one image-placed node

**What is read.** For each node,
[`VirtualTranslator.in_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L459)
masks the tag bits and checks whether the result is a kernel address in the image window. Both
bounds are inclusive.

When [vmcoreinfo](../../reference/glossary.md#vmcoreinfo) supplies the module range, the
translator passes its end, `MODULES_END`, to the architecture as the image base. On arm64, this
is `KIMAGE_VADDR`. Where the architecture permits relocation, it applies the
[slide](../../reference/glossary.md#slide) to the window. If VMCOREINFO supplies no module
range, Pakunoda uses the derived window (see
[the image window](../../how-it-works/address-frames.md#the-image-window-tested-second)).

The [map-regime](../../reference/glossary.md#map-regime) classification alone cannot identify
the head. On x86_32, the kernel image lies in the direct map. Thus, every static node has the
classification `LINEAR`.

**The check.** The function
[`_sole_static_net_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L292)
excludes the starting node and counts the remaining
[image-placed](../../reference/glossary.md#image-placed) nodes. Exactly one must qualify.
Pakunoda publishes its [de-shifted](../../reference/glossary.md#de-shift) address.

With zero or several matches, the name is [withheld](../../reference/glossary.md#withheld). The
message `NET_NAMESPACE_LIST_AMBIGUOUS_WARNING` reads *"… walked cleanly over N nodes, but M of
them are kernel-image resident rather than the expected one"*.

**Why exactly one.** Only two objects on the ring have static storage. The list head
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37)
is a [`LIST_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L25) in
the data section of the image. During initialisation, `net_ns_init` adds the other object,
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48), to the
ring through
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1191).

To create another namespace,
[`copy_net_ns`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L466)
calls
[`net_alloc`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L480),
which allocates a slab object with
[`kmem_cache_zalloc`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L421).
Removing the starting node from consideration therefore leaves the head as the only static node.
This count follows from the allocation of the namespaces.

**One namespace.** With only `init_net`, the ring contains two nodes. Both `next` and `prev` of
`init_net.list` point to the head, and both links of the head point back. The walk closes after
two nodes. If `init_net.list` points only to itself, there is no separate head and Pakunoda
withholds the symbol.

**Worked example.** The figure uses illustrative addresses and the x86_64 layout of v6.12 with a
4-byte `spinlock_t` and no [RANDSTRUCT](../../reference/glossary.md#randstruct). Suppose
`init_net` is at `0xffffffff83c4a2c0`. BTF gives an offset of `+0x18` for `net.list`, so the
walk starts at `0xffffffff83c4a2d8`.

The next two nodes, `0xffff88810a3c0098` and `0xffff88811b5e0098`, lie in the slab outside the
window. The fourth node, `0xffffffff834a9e30`, points back to the start. Only this last node
lies in the image besides the starting node.

Why is the head below `init_net`? In v6.12, `init_net` has no initialiser and lies in
[`.bss`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L390),
which the linker places after
[`.data`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L163).
Pakunoda subtracts the slide from `0xffffffff834a9e30` to obtain `net_namespace_list`.

**Pinned by.** In
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L113),
see `test_two_node_ring_yields_the_sentinel` and `test_slab_namespaces_do_not_confuse_the_walk`.
The cases `test_two_static_nodes_are_ambiguous` and `test_ring_of_only_init_net_has_no_sentinel`
are in
[`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L134).
See also
[`test_non_image_sentinel_is_never_selected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L192).

## Why the answer is unique

Whether a host has one namespace or fifty, the kernel image contains only `init_net` and the
list head on this ring. All other `struct net` objects come from the slab. Once we exclude
`init_net.list`, the [sentinel](../../reference/glossary.md#sentinel) is the only node left in
the image.

This distinction follows from the kernel's allocation of the objects. The walk must also verify
the reverse links, subject to the single exception for `LIST_POISON2`. Following `next` back to
the starting address alone is insufficient.

### When it declines

- If `init_net` is missing, `NET_NAMESPACE_LIST_NO_ANCHOR_WARNING` reads "'net_namespace_list'
  was not attempted: … init_net itself could not be recovered from init_task.nsproxy->net_ns, so
  there was no ring to walk." Pakunoda appends the reason for the missing `init_net`.
- `NET_NAMESPACE_LIST_UNREACHABLE_WARNING` indicates that BTF lacks `struct net.list` or
  `list_head.prev`, a link is unreadable or the walk fails to close within 64 nodes. The same
  warning applies to multiple back-pointer mismatches or to a single mismatch other than
  `LIST_POISON2`.
- `NET_NAMESPACE_LIST_AMBIGUOUS_WARNING` indicates that the walk succeeded but the number of
  nodes in the image besides `init_net.list` was zero or greater than one. Selecting the first
  match could cause Volatility to start its walk one node out of phase.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_list_sentinels_poison_reader.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_poison_reader.py),
  [`recovery/test_list_sentinels_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
