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

`net_namespace_list` is the static list head that links every network namespace; Volatility 3's
`linux.sockstat`, `linux.ip.Addr` and `linux.netfilter` require it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head net_namespace_list` defined by [`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers ([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) or there is no table (`KALLSYMS=n`). In addition, the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve did not name it. It is `EXPORT_SYMBOL_GPL`ed, so the carve usually does. |
| Architectures | Any architecture with [BTF](../../reference/glossary.md#btf). The image test uses `VirtualTranslator.in_image_window`, which also works on x86_32, where the image lies inside the [direct map](../../reference/glossary.md#direct-map). |
| Kernel versions | No release range: the code tests no version. The walk tolerates a poisoned `prev` only in the 5.3 and later form, `0x122 + POISON_POINTER_DELTA`. |
| Pakunoda function | `namespaces.NetNamespaceListStep`, which calls `list_sentinels.recover_net_namespace_list` |

## What it is in the kernel

[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37)
is defined with `LIST_HEAD` and exported by
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L38).
Every `struct net` joins it through its
[`list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76) member:
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L343) adds it
with `list_add_tail_rcu(&net->list,`
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L361)`)`,
and teardown removes it with
[`list_del_rcu`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L585).

[`init_net`](init_net.md) is static, and it is on the ring. Every other
namespace comes from [`copy_net_ns`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L466),
which allocates it from the slab, so it lives in the [direct map](../../reference/glossary.md#direct-map)
rather than the image.
`list_del_rcu` unlinks the node from both neighbours, keeps its own `next` and sets its `prev` to
[`LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L24). In a
capture that is not atomic, both neighbours can still point at a node whose `prev` is already
poisoned.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

The diagram shows the same [`list_head`](../../reference/glossary.md#list-head) ring shape for tasks. Here the nodes are `struct net.list`
members and the head is `net_namespace_list`.

## How Pakunoda finds it

The static list head is walked to, not searched for:

1. Start from the recovered [`init_net`](init_net.md) and add the BTF offset of `struct net.list`.
2. Follow `next` around the ring through the walking translator, because the other nodes are slab
   objects. At every hop, read the next node's `prev` (offset from BTF `list_head.prev`) and
   record any that does not point back.
3. The ring must close on the start within 64 nodes (`_MAX_RING_NODES`) without revisiting any
   other node.
4. At most one back-pointer can disagree, and only when it is `LIST_POISON2` (`_poison_verdict`).
5. Of the nodes, drop `init_net`'s own and keep those inside the kernel image. Exactly one must
   remain: that node is `net_namespace_list`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    I(init_net + net.list) --> W(walk next, check prev)
    W --> B{ring closes?}
    B -->|"yes, at most one poisoned prev"| F{one image node?}
    F -->|yes| P[net_namespace_list, de-shifted]
    B -->|no| X[unreachable or withheld]
    F -->|"0 or 2+"| X
```

## Details

The four subsections follow the chart. Both member offsets come from BTF. Without BTF, or the
research table under `--research`, the symbol synthesis does not run. A no-BTF image then gets the
name from another source, such as kallsyms,
the `__ksymtab` carve or a [donor](../../reference/glossary.md#donor). Constants link to their rows in [Thresholds](../../reference/thresholds.md).

![The ring through init_net.list, two slab struct nets and the static list head; one node besides the start is inside the kernel image](../../assets/diagrams/net-namespace-ring.svg)

### The start node: `init_net.list`

**What is read.** The runtime address of `init_net`, reached by the
`init_task.nsproxy -> nsproxy.net_ns` chain (see [`init_net`](init_net.md) and
[`init_nsproxy`](init_nsproxy.md)). Then two BTF offsets:
[`net.list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76) and the `prev` member of
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193).

**The check.** [`recover_net_namespace_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L259) refuses with
`NET_NAMESPACE_LIST_UNREACHABLE_WARNING` when BTF does not describe one of the two members. The start node is
`init_net + offsetof(net, list)`. Without an `init_net` the step is not attempted
([`_recover_net_namespace_list_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L74)): it files
`NET_NAMESPACE_LIST_NO_ANCHOR_WARNING` with `init_net`'s own refusal appended.

**Why.** A [`list_head`](../../reference/glossary.md#list-head) links the embedded nodes, not the
structs, so the walk must start at the embedded member. `prev` is taken from BTF too, not assumed
to be one pointer after `next`.

**Pinned by.** [`test_list_offset_is_read_from_btf`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L127),
`test_missing_btf_net_offset_declines` and `test_missing_btf_list_head_offset_declines` in
[`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L134).

### Walking `next`, checking `prev`

**What is read.** For each node `n`: the word at `n` (`next`), then the word at
`next + offsetof(list_head, prev)`. Reads go through the walking translator
([`NetNamespaceListStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L105)), because every
`struct net` but `init_net` is a slab object in the [direct map](../../reference/glossary.md#direct-map).
The walking translator is the verified page-table walk when the run built one, and the arithmetic
translator otherwise. On an [LA57](../../reference/glossary.md#la57) or `CONFIG_RANDOMIZE_MEMORY` kernel only a verified
walk reaches them ([page tables](../../how-it-works/page-tables.md)).

**The check** ([`_walk_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L401), via [`_ring_nodes_tolerant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L366)). At each of at
most 64 steps:

1. record `n` as a node;
2. read `next` and `next.prev`; if either does not read, the walk fails;
3. if `next.prev != n`, collect `next.prev` as a stray instead of failing;
4. if `next` is the start, the ring is closed. If `next` is any other node already seen, the walk
   re-entered a foreign cycle and fails. Otherwise the walk moves on.

A walk that reaches 64 nodes without closing fails. Every failure files
`NET_NAMESPACE_LIST_UNREACHABLE_WARNING`.

**Why 64.** [`_MAX_RING_NODES`](../../reference/thresholds.md#net-namespace-ring) is a heuristic
bound, not calibrated. The ring holds the list head plus every namespace, so 64 nodes admit up to
63 network namespaces, `init_net` included. Too small, and a host with more namespaces, such as a
busy container host, is refused as unreachable. Too large, and a ring that never closes costs more
reads before it is refused; nothing wrong is published either way.

**Why the back-link.** `next(n).prev == n` is the kernel's own redundancy. A chain that merely
leads back to the start by `next`, through words that happen to be pointers, is not accepted.

**Pinned by.** [`test_open_chain_is_not_a_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L135),
[`test_broken_back_pointer_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L142),
[`test_unreadable_node_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L150) and
[`test_walk_is_bounded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L183).
[`test_default_cap_admits_exactly_its_length`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L443)
pins the exact bound: a 64-node ring closes, and a 65-node ring is refused.

### A poisoned `prev`

**What is read.** The strays the walk collected.

**The check.** [`_poison_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L312) accepts at most one stray, and only one that is
`LIST_POISON2`. [`_is_list_poison2`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L331) tests that the value minus `0x122` is either 0, or holds
`0xdead` in its top 16 bits over zeros. The walk's pointer reader drops such a word as "not a
kernel address". [`tolerating_list_poison2`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L345) therefore returns it raw; every other non-pointer
still reads as unreadable.

**Why these values.** When a namespace is torn down,
[`list_del_rcu`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L585) unlinks it. It
[keeps `next` and sets `prev` to `LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rculist.h#L158), so
RCU readers can still pass through. A capture that is not atomic can still show both neighbours
pointing at the dead `struct net`, and the walk then meets its poisoned `prev`.

[`LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L24) is
`0x122 +` [`POISON_POINTER_DELTA`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L13), which is
`CONFIG_ILLEGAL_POINTER_VALUE`: `0xdead000000000000` on x86_64
([`ILLEGAL_POINTER_VALUE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1646)) and arm64
([`ILLEGAL_POINTER_VALUE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L346)), and 0 on x86_32. The offset is
`0x122` from 5.3 ([`LIST_POISON2`](https://elixir.bootlin.com/linux/v5.3/source/include/linux/poison.h#L24)); from 4.3 to 5.2, upstream kernels use `0x200`
([`LIST_POISON2`](https://elixir.bootlin.com/linux/v5.2/source/include/linux/poison.h#L24)). The code tests only `0x122`, so on a kernel that uses `0x200` a
poisoned `prev` does not read, and the walk fails with `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`. One
teardown in flight explains one poisoned `prev`; a second stray, or a stray that names a real
address, is not that state. Neither form can be a real `list_head` address. The
[`0x122` offset](../../reference/thresholds.md#list-poison2-offset) and the
[`0xdead` tag](../../reference/thresholds.md#poison-delta-tag) at bit 48 are kernel constants, not
tuned values.

**Pinned by.** [`TestIsListPoison2`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L53), [`TestPoisonVerdict`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L73),
[`TestNetNamespacePoisonedPrev`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L87) and
[`TestThroughTheProductionReaderRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_poison_reader.py#L97).

### The one image-placed node

**What is read.** The ring's nodes, each tested with
[`VirtualTranslator.in_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L459). The address, with its tag
bits masked, must be a kernel address inside the translator's image window, bounds included. When
[vmcoreinfo](../../reference/glossary.md#vmcoreinfo) publishes the module region, the architecture anchors that window on the region's end,
`MODULES_END` (`KIMAGE_VADDR` on arm64), and applies the [slide](../../reference/glossary.md#slide). Otherwise the architecture derives
the window ([the image window](../../how-it-works/address-frames.md#the-image-window-tested-second)). It is not
the [map-regime](../../reference/glossary.md#map-regime) test. On x86_32 the image lies inside the direct map, so that
test calls every static node `LINEAR`.

**The check** ([`_sole_static_net_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L292)). Drop the start node, keep the
[image-placed](../../reference/glossary.md#image-placed) nodes, and require exactly one. Zero or
several file `NET_NAMESPACE_LIST_AMBIGUOUS_WARNING`, so the name is
[withheld](../../reference/glossary.md#withheld). The warning reads *"… walked cleanly over N nodes, but M of them
are kernel-image resident rather than the expected one"*. The one survivor is
[de-shifted](../../reference/glossary.md#de-shift) and published.

**Why exactly one.** Only two objects on the ring are statically allocated. One is
[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37), a
[`LIST_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L25) in the image's data. The other is
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48), which `net_ns_init` links in through
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1191). Every other namespace comes from
[`copy_net_ns`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L466), whose
[`net_alloc`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L480) takes it from the slab
([`kmem_cache_zalloc`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L421)). Removing the start leaves
the list head as the only static node, whatever the number of namespaces. No count is tuned.

**One namespace.** With only `init_net`, the ring has two nodes: `init_net.list` and the list
head, each naming the other as `next` and `prev`. The walk closes after two nodes and the one
image-placed node besides the start is the list head. A ring of `init_net.list` alone (a
self-pointing node) has zero and is withheld.

**Worked example** (illustrative values; x86_64 offsets of v6.12 with a 4-byte `spinlock_t` and no
[RANDSTRUCT](../../reference/glossary.md#randstruct)). `init_net` is `0xffffffff83c4a2c0` and BTF puts
`net.list` at `+0x18`, so the walk starts at `0xffffffff83c4a2d8`. It passes
`0xffff88810a3c0098` and `0xffff88811b5e0098` (slab, outside the window), then
`0xffffffff834a9e30`, whose `next` is the start. That list head lies below `init_net`. On v6.12
`init_net` has no initialiser, so it is in
[`.bss`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L390), which the linker script
places after [`.data`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L163). Four nodes,
one image-placed besides the start: `net_namespace_list` is `0xffffffff834a9e30` minus the slide.

**Pinned by.** [`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L113) (`test_two_node_ring_yields_the_sentinel`,
`test_slab_namespaces_do_not_confuse_the_walk`), `test_two_static_nodes_are_ambiguous` and
`test_ring_of_only_init_net_has_no_sentinel` in [`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L134), and
[`test_non_image_sentinel_is_never_selected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L192).

## Why the answer is unique

Only two objects on this ring are part of the kernel image: `init_net`, which is statically
allocated, and the list head itself. Every other `struct net` came from the slab. So the
[sentinel](../../reference/glossary.md#sentinel) is the single image-placed node that is not `init_net`'s, whether the machine has one namespace
or fifty. This is a statement about how the kernel allocates, not a threshold on addresses. The
two-way link check makes every hop prove itself: a chain that merely leads back by `next` is not
accepted.

### When it declines

- `NET_NAMESPACE_LIST_NO_ANCHOR_WARNING`: "'net_namespace_list' was not attempted: … init_net itself
  could not be recovered from init_task.nsproxy->net_ns, so there was no ring to walk." The
  `init_net` refusal is appended.
- `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`: the walk failed. BTF lacks `struct net.list` or
  `list_head.prev`, a node or back-pointer does not read, or the ring does not close within 64
  nodes. It also fires when more than one back-pointer disagrees, or when the one that disagrees
  is not `LIST_POISON2`.
- `NET_NAMESPACE_LIST_AMBIGUOUS_WARNING`: the ring walked cleanly but zero or several nodes besides
  `init_net`'s are image-placed. Publishing the first one would make Volatility walk the list one
  node out of phase.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_list_sentinels_poison_reader.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_poison_reader.py),
  [`recovery/test_list_sentinels_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
