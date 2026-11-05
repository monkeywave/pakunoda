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

# `nsproxy.time_ns_for_children`

A pointer to the time namespace that the task's next children will start in. Pakunoda pins it
from 5.6 on as the second of the two words of `init_nsproxy` that hold the address of
`init_time_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_time_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 5.6 (rule `since=(5, 6)`); the kernel fills the member only with `CONFIG_TIME_NS` |
| Tier | ORDINAL, shared with [`nsproxy.time_ns`](nsproxy.time_ns.md) |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The member was added in 5.6 directly after `time_ns`
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39))
and still follows it at v6.12
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40)).
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets it, like
`time_ns`, to `&init_time_ns`
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48)),
under `CONFIG_TIME_NS`. It is the member `unshare(CLONE_NEWTIME)` writes:
`create_new_namespaces` stores the new namespace in
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L116) and
only copies `time_ns`. [`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
later moves `time_ns` over when the two differ. In `init_nsproxy` they never differ, so both words
read [`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

This member has no rule of its own. It is the second name in the ordinal pair of the `time_ns`
rule: `AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",),
since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. At release 5.6 or later, read `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB)
   as masked pointer-sized words.
2. Count the words equal to `&init_time_ns`; the rule needs exactly two.
3. Sort the two hits by offset. The higher one is `time_ns_for_children`, an `ORDINAL` claim one
   pointer wide, with the evidence `init_nsproxy+0x… == &init_time_ns`.
4. If the order witness fires, the leg withholds the claim with every other `ORDINAL` one.

```mermaid
flowchart TD
    A{release 5.6 or later?} -->|unknown| V[refused: kernel version unknown]
    A -->|no| S[rule not run]
    A -->|yes| C{init_time_ns named?}
    C -->|no| U[refused: target not in kallsyms]
    C -->|yes| D[two words equal to init_time_ns?]
    D -->|no| X[refused: expected 2, found n]
    D -->|yes| F[higher offset is time_ns_for_children]
    F --> W{order witness holds?}
    W -->|no| H[withheld]
    W -->|yes| K[ORDINAL claim kept]
```

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads this member.

## Why the answer is unique

`init_nsproxy` holds `&init_time_ns` in exactly two words, and nowhere else. The two cannot be told
apart by value; the rule tells them apart by position, giving the later word to the member declared
later. That holds on every release since 5.6, where `time_ns_for_children` directly follows
`time_ns`, but it is a declaration-order assumption. A build that shuffles `struct nsproxy` would
swap the two names without changing the count, so the claim stays `ORDINAL` and the
[order witness](../index.md#the-randstruct-check) can withhold it.

### When it declines

The member shares every refusal with `time_ns`, under the rule name
`nsproxy.{time_ns,time_ns_for_children}`:

- *"…: kernel version unknown"*: no release could be parsed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs; the usual outcome on a text-only
  kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"…: target(s) init_time_ns not in kallsyms"*: on a full table, a kernel without `CONFIG_TIME_NS`.
- *"…: expected 2 symbol hit(s) in init_nsproxy, found N (…)"*: the pair is refused together.
- *"…: withheld -- declaration order contradicted"*: the order witness fired.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
