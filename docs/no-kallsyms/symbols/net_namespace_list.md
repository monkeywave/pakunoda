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
  - tests/unit/test_symbol_synthesis_binding.py
---

# `net_namespace_list`

`net_namespace_list` is the static list head that links every network namespace; Volatility 3's
`linux.sockstat`, `linux.ip.Addr` and `linux.netfilter` require it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head net_namespace_list` defined by [`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37) |
| Used when | kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table (`KALLSYMS=n`), and the `__ksymtab` carve did not name it. It is `EXPORT_SYMBOL_GPL`ed, so the carve usually does. |
| Architectures | Any architecture with BTF. The image test uses `VirtualTranslator.in_image_window`, which also works on x86_32, where the image lies inside the linear window. |
| Kernel versions | No release range. |
| Pakunoda function | `namespaces.NetNamespaceListStep`, which calls `list_sentinels.recover_net_namespace_list` |

## What it is in the kernel

[`net_namespace_list`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L37)
is declared with `LIST_HEAD` and exported by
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
which allocates it from the slab, so it lives in the linear map rather than the image.
`list_del_rcu` leaves `next` intact and sets `prev` to
[`LIST_POISON2`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/poison.h#L24), so a
namespace caught mid-teardown is still on the `next` ring.

![The circular list the namespaces form](../../assets/diagrams/task-ring.svg)

The diagram shows the same `list_head` ring shape for tasks. Here the nodes are `struct net.list`
members and the head is `net_namespace_list`.

## How Pakunoda finds it

The sentinel is walked to, not searched for:

1. Start from the recovered `init_net` and add the BTF offset of `struct net.list`.
2. Follow `next` around the ring, through the verified page-table walker (the other nodes are slab
   objects). At every hop, read the next node's `prev` (offset from BTF `list_head.prev`) and
   record any that does not point back.
3. The ring must close on the start within 64 nodes (`_MAX_RING_NODES`) without revisiting any
   other node.
4. At most one back-pointer may disagree, and only if it is `LIST_POISON2` (`_poison_verdict`).
5. Of the nodes, drop `init_net`'s own and keep those inside the kernel image. Exactly one must
   remain: that node is `net_namespace_list`.

```mermaid
flowchart TD
    A{init_net known?} -->|no| N[not attempted]
    A -->|yes| B{BTF has net.list and list_head.prev?}
    B -->|no| U[unreachable]
    B -->|yes| C[walk next from init_net.list]
    C --> D{ring closes, links readable?}
    D -->|no| U
    D -->|yes| E{stray prev only one LIST_POISON2?}
    E -->|no| U
    E -->|yes| F{exactly one other node in the image?}
    F -->|yes| P[net_namespace_list published]
    F -->|no| W[withheld as ambiguous]
```

## Why the answer is unique

Only two objects on this ring are part of the kernel image: `init_net`, which is statically
allocated, and the list head itself. Every other `struct net` came from the slab. So the sentinel
is the single image-resident node that is not `init_net`'s, whether the machine has one namespace
or fifty. This is a statement about how the kernel allocates, not a threshold on addresses. The
two-way link check makes every hop prove itself: a chain that merely leads back by `next` is not
accepted.

### When it declines

- `NET_NAMESPACE_LIST_NO_ANCHOR_WARNING`: "'net_namespace_list' was not attempted: … init_net itself
  could not be recovered from init_task.nsproxy->net_ns, so there was no ring to walk." The
  `init_net` refusal is appended.
- `NET_NAMESPACE_LIST_UNREACHABLE_WARNING`: BTF does not describe `struct net.list`, or the
  pointers do not close a doubly linked ring, or the back-pointer mismatches are more than one
  poisoned `prev`.
- `NET_NAMESPACE_LIST_AMBIGUOUS_WARNING`: the ring walked cleanly but zero or several nodes besides
  `init_net`'s are image-resident. Publishing the first one would make Volatility walk the list one
  node out of phase.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_list_sentinels_poison_reader.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_poison_reader.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
