---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `nsproxy.net_ns`

A pointer to the network namespace (`struct net`): interfaces, routing tables, sockets and
`/proc/net`. Pakunoda pins its offset from the one word of `init_nsproxy` that holds the address
of `init_net`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, and kallsyms names both `init_nsproxy` and `init_net` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until`. The kernel fills the member only with `CONFIG_NET` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38) is declared
unconditionally, right after `pid_ns_for_children`. Its initialiser in
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32),
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) `= &init_net`, sits
under [`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L40), and the
target [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) is
compiled only when the networking tree is
([`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/Kbuild#L97)). `CONFIG_NET_NS` does
not matter here: without it no further network namespaces can be created, but `init_nsproxy` still
points at `init_net`. A task that unshares its network namespace gets the copy through
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L110) in
`create_new_namespaces`.

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",))`: kind
`symbol`, expect 1, no version window ([anchor rules](../reference/anchor-rules.md),
[leg A](../leg-a-anchors.md)).

1. Read `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB) as masked pointer-sized
   words.
2. Resolve `init_net` to its kallsyms address; refuse the rule as unnamed if the table lacks it.
3. Count the words equal to `&init_net`. Exactly one becomes an `EXACT` claim, evidence
   `init_nsproxy+0x… == &init_net`.

```mermaid
flowchart TD
    A{init_nsproxy in kallsyms?} -->|no| R1[refused: init_nsproxy not in kallsyms]
    A -->|yes| B{kallsyms names init_net?}
    B -->|no| R2[refused: target not in kallsyms]
    B -->|yes| C[count words of init_nsproxy equal to init_net]
    C --> D{exactly 1?}
    D -->|no| R3[refused: expected 1, found n]
    D -->|yes| E[net_ns at that offset, EXACT]
```

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.net_ns` ([accessor members](../reference/accessor-members.md)), so this anchor is the
only source.

## Why the answer is unique

The rule matches the start of `init_net`, not any address inside it. `init_nsproxy` holds that
address in one member, so the window has one equal word. A kernel without networking has no
`init_net` symbol at all; the rule then refuses as unnamed rather than counting zero hits. Two
equal words would also refuse the rule; there is no tie-break.

### When it declines

- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`); the layout leg does not derive `init_nsproxy`.
- *"nsproxy.net_ns: target(s) init_net not in kallsyms"*: the table does not name `init_net`. On a
  full table that means a kernel built without `CONFIG_NET`.
- *"nsproxy.net_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
