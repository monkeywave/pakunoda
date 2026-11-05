---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `pid.numbers`

The array at the end of `struct pid` that holds the PID number once per namespace level, each
entry a `struct upid` of a number and a namespace pointer. Pakunoda pins its start one word before
the word of `init_struct_pid` that equals the address of `init_pid_ns`.

The `linux.pidhashtable.PIDHashTable` contract in `core/vol3_contract.py` lists
`pid.numbers` among its optional `pid` members.

## At a glance

| | |
|---|---|
| Kernel object | [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) in [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55), an array of [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) |
| Used when | no BTF; leg A anchors on `init_struct_pid`, and kallsyms names `init_pid_ns` |
| Architectures | x86_64, aarch64 and x86_32. `upid.nr` is an `int` and `upid.ns` a pointer aligned after it, so `ns` is one pointer-sized word in on every port (after 4 bytes of padding on 64-bit). The claim carries no width: the array's length is not known. |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `inner_words=1`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `pid` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) is the static `struct pid` of the idle
task. Its initialiser fills the first entry of [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L57)
with `nr = 0` and [`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) `= &init_pid_ns`. In
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50),
[`nr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L51) comes first and
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) second, so the namespace pointer sits one word
into the array. The task points at this object through
[`task_struct.thread_pid`](task_struct.thread_pid.md) (from 4.19) or
[`task_struct.pids`](task_struct.pids.md) (before). The
[`init_pid_ns` symbol page](../../no-kallsyms/symbols/init_pid_ns.md) covers the namespace.

![init_task's words matched against named symbol addresses, each match pinning one member; init_struct_pid is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1)`:
kind `symbol`, expect 1, one inner word, no version window
([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md#hit-counts-and-tiers) explains `inner_words`.

1. `_scan_window` reads `init_struct_pid` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `_symbol_hits` collects every word equal to the address of `init_pid_ns`.
3. Exactly one hit is required. `_claim` moves it back by `inner_words` pointer-sized words, so
   the `EXACT` claim lands on the start of `numbers`, not on `numbers[0].ns`. The evidence
   keeps the matched word, `init_struct_pid+0x… == &init_pid_ns`, which is one word past the
   claimed offset.

```mermaid
flowchart TD
    A{init_struct_pid has an address?} -->|no| R1[refused: init_struct_pid not in kallsyms]
    A -->|yes| B[read init_struct_pid up to the next symbol, at most 16 KiB]
    B --> D{kallsyms names init_pid_ns?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_pid_ns]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[claim = hit minus 1 word, EXACT]
```

[Leg B](../leg-b-code-offsets.md) cannot claim `pid.numbers` on its own: the accessor model names
it in 1 x86_64 function and no aarch64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

## Why the answer is unique

`init_struct_pid` holds one namespace pointer, in its single `numbers` entry. Its initialiser sets
only the reference count, the empty `tasks` hlist heads, the level and that entry; none of the
other members points at `init_pid_ns`. So exactly one word matches, and the fixed layout of
`struct upid` turns it into one offset. The rule demands one hit and has no tie-break.

### When it declines

- *"init_struct_pid: not in kallsyms"*: the instance has no address, so no `init_struct_pid`
  rule runs.
- *"pid.numbers: target(s) init_pid_ns not in kallsyms"*: the table does not name
  `init_pid_ns`. A text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols.
- *"pid.numbers: expected 1 symbol hit(s) in init_struct_pid, found N (…)"*: no word, or more
  than one, equals `&init_pid_ns`. The candidate offsets are listed.
- *"pid.numbers: offset disagreement, …; both dropped"*: the merge found another leg placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py) (`_claim`, `inner_words`)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py) (`test_pid_numbers_is_one_word_before_its_namespace_pointer`)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
