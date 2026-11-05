---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `task_struct.sched_task_group`

A pointer to the task's CPU-controller group (`struct task_group`). It exists only with `CONFIG_CGROUP_SCHED`. Pakunoda pins its offset from the one word of `init_task` that holds the address of `root_task_group`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L847) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `root_task_group` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | kernels built with `CONFIG_CGROUP_SCHED`; the rule itself has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but the emitter's `_TASK_MEMBER_TYPES` does not list `sched_task_group`, so the ISF `task_struct` carries no such member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

The member sits inside [`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L846). [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets [`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L101) to `&root_task_group`, defined at [`root_task_group`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8359).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "sched_task_group", "init_task", "symbol", ("root_task_group",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips PAC and MTE tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `root_task_group` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &root_task_group`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task up to the next symbol, at most 16 KiB]
    B --> C[mask every word with arch.mask_pointer]
    C --> D{kallsyms names root_task_group?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to root_task_group]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[order witness and merge]
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.sched_task_group`: the accessor model names 3 x86_64 functions that read it ([accessor members](../reference/accessor-members.md)). It names only 1 on aarch64, and leg B claims a member only when two functions agree, so on aarch64 the anchor claim is the only source. The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Why the answer is unique

`sched_task_group` is the only `task_struct` member that refers to a CPU-controller
group. `root_task_group` is a separate static in `kernel/sched/core.c`, so no list head inside
`init_task` reads its address. Exactly one word of the window should equal `&root_task_group`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.sched_task_group: target(s) root_task_group not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the usual outcome
  there.
- Without `CONFIG_CGROUP_SCHED` the kernel has neither the member nor `root_task_group`, so the rule is refused as unnamed.
- *"task_struct.sched_task_group: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.sched_task_group: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
