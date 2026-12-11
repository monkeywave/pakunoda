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
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `root_task_group` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &root_task_group`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read init_task window, mask words) --> B{target named?}
    B -->|no| X[declined]
    B -->|yes| C(count words equal to &root_task_group)
    C --> D{exactly 1 hit?}
    D -->|no| X
    D -->|yes| E[EXACT claim at that offset]
    E --> F(order witness and merge)
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.sched_task_group`: the accessor model names 3 x86_64 functions that read it ([accessor members](../reference/accessor-members.md)). It names only 1 on aarch64, and leg B claims a member only when two functions agree, so on aarch64 the anchor claim is the only source. The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The machinery they share with every `symbol` rule is
explained once on the leg A page: [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). This section covers what is specific to
`sched_task_group`: its declaration, its rule line, and the words that could be mistaken for it.

### Reading `init_task` and naming the target

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65): every
pointer-sized word from its base to the next kallsyms symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes, each passed through the
architecture's pointer mask
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is the pointer
[`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L847),
present only under
[`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L846).
It first appears in 3.6
([`sched_task_group`](https://elixir.bootlin.com/linux/v3.6/source/include/linux/sched.h#L1253)).

**The check.** The rule line is
[`AnchorRule("task_struct", "sched_task_group", "init_task", "symbol", ("root_task_group",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L168):
one target, `expect` 1, no inner words, no `since` or `until`. The rule carries no version bound
even though the member is younger than the oldest kernels the leg reads; the code relies on the
name instead. When kallsyms has no `root_task_group`, the rule is refused as unnamed before any
word is counted ([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).
On a kernel older than 3.6 that does name `root_task_group`, no word holds it, so the count is
zero and the rule is refused as a count mismatch. The unnamed refusal covers a kernel built
without `CONFIG_CGROUP_SCHED`, where the kernel defines `root_task_group` only under
[`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8354),
and a text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)); no derived name supplies
`root_task_group`.

**Why this value.** The static initialiser writes it:
[`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L101) is
`&root_task_group`, the default group defined at
[`root_task_group`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8359).
Before 4.16 the same store came from the `INIT_TASK` macro
([`sched_task_group`](https://elixir.bootlin.com/linux/v4.15/source/include/linux/init_task.h#L151),
inside `INIT_CGROUP_SCHED`). The count of 1 is that one initialiser; no threshold is involved.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The window's words, compared with the address of `root_task_group`
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).

**The check.** Exactly one word must equal it
([`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)).
That word becomes an `EXACT` claim, one pointer wide, with evidence
`init_task+0x… == &root_task_group`.

**The discriminator.** The word points at the base of the group object itself. `root_task_group`
is a separate static in `kernel/sched/core.c`, not part of `init_task`, so no list head inside
`init_task` can hold its address.

**Decoys.** None in the static initialiser: it writes `&root_task_group` once. If the idle task
were ever moved to another group, the word would hold that group's address instead; the count
would then be zero and the rule refuses rather than picking a word.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
writes `&root_task_group` into word 6 of `init_task`. With 8-byte pointers that is +0x30, and the
solver claims `task_struct.sched_task_group` at +0x30, width 8, `EXACT`. With 4-byte pointers on
the x86_32 frame the same word sits at +0x18 and the claim is 4 bytes wide.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
and [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The pin joins the [order witness](../../reference/glossary.md#order-witness):
`sched_task_group` is the third entry of
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34), after `sched_class` and before `tasks`.
A contradiction withholds the `ORDINAL` claims and skips population and leg B, but keeps this pin
([the RANDSTRUCT check](../index.md#the-randstruct-check)).
Otherwise leg B can claim the member on x86_64; the [merge](../leg-b-code-offsets.md#merge-with-leg-a)
keeps one `EXACT` claim with source `anchor+code` when the offsets agree and drops both when they
differ.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

`sched_task_group` is the only `task_struct` member that refers to a CPU-controller
group. `root_task_group` is a separate static in `kernel/sched/core.c`, so no list head inside
`init_task` reads its address. Exactly one word of the window should equal `&root_task_group`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.sched_task_group: target(s) root_task_group not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `root_task_group`, so this is the usual outcome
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
