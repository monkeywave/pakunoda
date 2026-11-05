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

# `task_struct.cgroups`

A pointer to the task's cgroup membership set (`struct css_set`). It exists only with `CONFIG_CGROUPS`. Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_css_set`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.cgroups`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1274) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_css_set` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | kernels built with `CONFIG_CGROUPS`; the rule itself has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but the emitter's `_TASK_MEMBER_TYPES` does not list `cgroups`, so the ISF `task_struct` carries no such member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

The member sits inside [`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1272). At v6.12 `init/init_task.c` does not set it; [`cgroup_init_early`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6120) does, with [`cgroups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6130) becoming `&init_css_set` ([`init_css_set`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L728)). The idle task is never migrated, so the word still holds that address at capture.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips PAC and MTE tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_css_set` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_css_set`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task up to the next symbol, at most 16 KiB]
    B --> C[mask every word with arch.mask_pointer]
    C --> D{kallsyms names init_css_set?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_css_set]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[order witness and merge]
```

Leg B cannot claim this member: the bundled accessor model names no function that reads it ([accessor members](../reference/accessor-members.md)). The anchor claim is the only source.

## Why the answer is unique

`cgroups` is the only member that stores `&init_css_set` itself. `cg_list` is a list head
that points either at itself or at the `tasks` list inside `init_css_set`, never at its start. Exactly one word of the window should equal `&init_css_set`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.cgroups: target(s) init_css_set not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the usual outcome
  there.
- Without `CONFIG_CGROUPS` the kernel has neither the member nor `init_css_set`, so the rule is refused as unnamed.
- *"task_struct.cgroups: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
