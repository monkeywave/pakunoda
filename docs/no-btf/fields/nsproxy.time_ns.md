---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/leg.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_leg.py
---

# `nsproxy.time_ns`

A pointer to the time namespace the task itself runs in, which shifts what `CLOCK_MONOTONIC` and
`CLOCK_BOOTTIME` read. Pakunoda pins it from 5.6 on as the first of the two words of
`init_nsproxy` that hold the address of `init_time_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_time_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 5.6 (rule `since=(5, 6)`); the kernel fills the member only with `CONFIG_TIME_NS` |
| Tier | ORDINAL, shared with [`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

5.6 added a pair of time-namespace pointers to `struct nsproxy`,
[`time_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L38) followed by
`time_ns_for_children`; 5.5's [`init_nsproxy`](https://elixir.bootlin.com/linux/v5.5/source/kernel/nsproxy.c#L29)
has neither. At v6.12 the declaration order is unchanged:
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39), then
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40).
Under [`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L46),
`init_nsproxy` sets both to the same object:
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) are
each `&init_time_ns` ([`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479),
built only with [`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/Makefile#L26)).
`unshare(CLONE_NEWTIME)` changes only `time_ns_for_children`; a child forked afterwards takes it
as its own `time_ns`, in [`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
([`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L337)).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

One rule covers both members: `AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol",
("init_time_ns",), since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)). Its refusals name it
`nsproxy.{time_ns,time_ns_for_children}`.

1. **Check the version.** The rule applies at release 5.6 or later and is skipped on older ones.
2. **Read the window.** `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_time_ns`; exactly two are required.
4. **Assign by declaration order.** `_resolve_counted` sorts the two hits by offset and gives the
   lower one to `time_ns`, the higher to `time_ns_for_children`, each an `ORDINAL` claim one
   pointer wide.
5. **Order witness.** If the `EXACT` `task_struct` pins contradict declaration order, the leg
   withholds every `ORDINAL` claim, this pair included.

```mermaid
flowchart TD
    A[kernel release] --> B{5.6 or later?}
    B -->|unknown| V[refused: kernel version unknown]
    B -->|no| S[rule not run]
    B -->|yes| C{init_nsproxy and init_time_ns named?}
    C -->|no| U[refused: not in kallsyms]
    C -->|yes| D[count words equal to init_time_ns]
    D --> E{exactly 2?}
    E -->|no| X[refused: expected 2, found n]
    E -->|yes| F[lower offset is time_ns, ORDINAL]
    F --> W{order witness holds?}
    W -->|no| H[withheld]
    W -->|yes| K[claim kept]
```

`test_anchors.py` (`test_ordinal_pairs_follow_declaration_order`) checks that `time_ns` lands
below `time_ns_for_children`. The accessor model of [leg B](../leg-b-code-offsets.md) names no
function that reads `nsproxy.time_ns`.

## Why the answer is unique

Two words of `init_nsproxy` hold `&init_time_ns`, so value matching alone cannot say which is
which. The count is still exact: the rule needs two hits, no more and no fewer. The name then
comes from the kernel's declaration order, where `time_ns` precedes `time_ns_for_children` on every
release since 5.6. That is an assumption about the layout, not a measurement of it, which is why
the claim is `ORDINAL` and why the [order witness](../index.md#the-randstruct-check) can withhold it
on a build whose `task_struct` pins look shuffled.

### When it declines

- *"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"*: no release could be parsed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns not in kallsyms"*: on a full
  table, a 5.6 or later kernel built without `CONFIG_TIME_NS`, where both slots read NULL.
- *"nsproxy.{time_ns,time_ns_for_children}: expected 2 symbol hit(s) in init_nsproxy, found N
  (…)"*: one hit, or three, is not split; both members are refused together.
- *"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*: the order
  witness fired.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
