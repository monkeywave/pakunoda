---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
  - src/pakunoda/core/layout_claims.py
  - src/pakunoda/recovery/layout/population.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `task_struct.comm`

The task's 16-byte name. `core/vol3_contract.py` lists it for every process plugin, among them
`linux.pslist.PsList`, `linux.pstree.PsTree` and `linux.psscan.PsScan`, and for the
`LinuxStacker` automagic. It is
load-bearing for the layout leg: the emitter declines without it, and the population leg needs it
to walk the task ring.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32; the width is `TASK_COMM_LEN` (16) everywhere |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes, as a 16-byte char array |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38), the string `"swapper"`. On an SMP kernel
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) renames the boot CPU's idle task at boot: [`sprintf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742) writes `"swapper/0"`. A
uniprocessor kernel keeps `"swapper"`, and so did 2.6.26, whose static initialiser wrote
[`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L157) and never renamed it. `core.layout_claims.IDLE_TASK_COMMS` holds both spellings.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS,
width=TASK_COMM_LEN)`: kind `string`, expect 1, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains
the solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB). The `string` kind searches these raw bytes, not the masked words, so
   `arch.mask_pointer` plays no part.
2. `_string_hits` searches for `"swapper/0\0"` and `"swapper\0"`. Each needle carries its own
   NUL, so `"swapper"` never matches as the prefix of `"swapper/0"`.
3. `_resolve_counted` turns exactly one hit into an `EXACT` claim 16 bytes wide, with the evidence
   `init_task+0x… == "swapper/0"`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task bytes up to the next symbol, at most 16 KiB]
    B --> C[search swapper/0 + NUL and swapper + NUL]
    C --> D{exactly 1 hit?}
    D -->|no| R2[refused: expected 1, found n]
    D -->|yes| E[EXACT claim, width 16]
    E --> F[order witness and merge]
    F --> G[population leg samples the ring with it]
```

The rule needs no kallsyms name besides `init_task`, so it also runs on a text-only table.

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.comm`: the accessor model names 7 x86_64 and 5 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Why the answer is unique

The idle task's name occurs once in `init_task`. The two spellings are mutually exclusive
needles, so one offset can match at most one of them, and a window that holds both at different
offsets counts two hits and is refused. The `EXACT` pin joins the
[order witness](../index.md#the-randstruct-check); on a contradiction the `ORDINAL` claims are
withheld, but this pin stays.

### When it declines

- *"task_struct.comm: expected 1 string hit(s) in init_task, found N (…)"*: neither spelling, or
  more than one occurrence, is in the window. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, so no `init_task` rule runs.
- *"task_struct.comm: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Without a `comm` claim the population leg refuses with *"population rules were not run: the
anchor leg pinned no task_struct.comm, without which the ring cannot be walked."*, and the emitter
declines with *"load-bearing layout not pinned: …"*. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py)
- [`population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
