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

The pointer `sched_task_group` refers to the task's CPU controller group (`struct task_group`).
The kernel includes it only with `CONFIG_CGROUP_SCHED`. Pakunoda recovers its offset from the
one word in `init_task` that points to `root_task_group`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L847) |
| Used when | Without BTF, leg A uses `init_task` and the kallsyms address of `root_task_group`. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | The member requires `CONFIG_CGROUP_SCHED`. The rule has no `since` or `until` limit. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

Pakunoda records the claim under `layout_types` in the run metadata. Since `_TASK_MEMBER_TYPES`
omits `sched_task_group`, the emitter does not include this member in the ISF definition of
`task_struct` (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The declaration of this pointer requires
[`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L846).
In [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65), the
initialiser sets
[`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L101) to
`&root_task_group`, the address of the default group
[`root_task_group`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8359).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "sched_task_group", "init_task", "symbol", ("root_task_group",))`.
This `symbol` rule requires one match, uses the matching word itself (`inner_words = 0`) and has
no release limits (see [anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md) describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain the target name, `root_task_group`, and any aliases in
   `required_symbol_aliases` for this port. Look up their addresses in the symbol table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `sched_task_group`.
   This `EXACT` claim spans one pointer and carries the evidence
   `init_task+0x… == &root_task_group`.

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

For `task_struct.sched_task_group`, the model for [Leg B](../leg-b-code-offsets.md) lists three
x86_64 functions and one aarch64 function (see
[accessor members](../reference/accessor-members.md)). Two independent functions must agree. On
aarch64, only the anchor can supply this offset. The [merge](../index.md#the-merge-rule)
combines agreeing claims as `anchor+code` and retains tier `EXACT`. If the offsets differ, it
drops both claims.

## Details

The leg A page covers [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). Here we examine when the kernel
includes `sched_task_group` and how the solver recognises the default group.

### Reading `init_task` and naming the target

**What is read.** Starting at
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65),
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) in pointer-sized words.
The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each non-NULL value, the reader applies the architecture's pointer mask. An unreadable word
ends this sequence of reads.

The kernel declares
[`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L847)
only under
[`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L846).
The pointer first appeared in v3.6 (see
[`sched_task_group`](https://elixir.bootlin.com/linux/v3.6/source/include/linux/sched.h#L1253)).

**The check.** The rule
[`AnchorRule("task_struct", "sched_task_group", "init_task", "symbol", ("root_task_group",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L168)
specifies one target, `expect = 1` and `inner_words = 0`. Although the layout leg also reads
kernels from before v3.6, the rule has no `since` or `until` limit. It relies on the target
name.

If kallsyms lacks `root_task_group`,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports the missing target before counting matches. The kernel defines this symbol only with
[`CONFIG_CGROUP_SCHED`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8354).
A text-only table ([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) also
omits it, and the layout leg cannot derive the address.

On a kernel before v3.6 that names `root_task_group`, the solver can look up the address. Since
`init_task` has no corresponding member, we expect zero matches and a count refusal.

**Why this value.** The initialiser sets
[`sched_task_group`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L101) to
`&root_task_group`, the address of the default group
[`root_task_group`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8359).
From v3.6 to v4.15, the `INIT_TASK` macro made the same assignment through `INIT_CGROUP_SCHED`
(see
[`sched_task_group`](https://elixir.bootlin.com/linux/v4.15/source/include/linux/init_task.h#L151)).
The rule expects one match because the initialiser writes this address once. No threshold
applies.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares each word in the window with the address of `root_task_group`.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It assigns the matching offset to `sched_task_group`. The `EXACT`
claim spans one pointer and carries the evidence `init_task+0x… == &root_task_group`.

**The discriminator.** The pointer refers to the base of `root_task_group`. The kernel defines
this group as a separate static object in `kernel/sched/core.c`. A list head that points back
into `init_task` cannot contain the group's address.

**Decoys.** The static initialiser writes `&root_task_group` only once. If the idle task moved
to another group, the pointer would contain that group's address. With no remaining match, the
solver would refuse the assignment.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
writes `&root_task_group` to word 6 of `init_task`. With 8-byte pointers, this gives
`task_struct.sched_task_group` an offset of `+0x30`, a width of 8 bytes and tier `EXACT`. On
x86_32, the same word lies at `+0x18` and the width is 4 bytes.

**Pinned by.** The tests
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
check the offsets for the two pointer widths. For the `EXACT` tier, see
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The `EXACT` offset contributes to the
[order witness](../../reference/glossary.md#order-witness). In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`sched_task_group` comes third, between `sched_class` and `tasks`. If the listed `EXACT` offsets
contradict the declaration order, the solver withholds the `ORDINAL` claims and skips the
population stage and leg B. It keeps the offset of `sched_task_group` (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)).

If the order check passes, leg B can also supply this offset on x86_64. The
[merge](../leg-b-code-offsets.md#merge-with-leg-a) combines agreeing claims into one `EXACT`
claim with source `anchor+code`. If the offsets differ, it drops both claims.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

Only `sched_task_group` in `task_struct` refers to a CPU controller group. The object
`root_task_group` resides separately in `kernel/sched/core.c`. Thus, the list heads within
`init_task` do not supply its address. If a second word contains `&root_task_group`, the solver
rejects both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of
`sched_task_group`.

### When it declines

- *"task_struct.sched_task_group: target(s) root_task_group not in kallsyms"* The table lacks
  the target address. This is the usual result with a text-only table (`CONFIG_KALLSYMS_ALL=n`),
  which omits `root_task_group`.
- Without `CONFIG_CGROUP_SCHED`, the kernel lacks both the member and `root_task_group`. The
  solver reports the missing target.
- *"task_struct.sched_task_group: expected 1 symbol hit(s) in init_task, found N (…)"* Either no
  word or several words contain `&root_task_group`. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.
- *"task_struct.sched_task_group: offset disagreement, …; both dropped"* The two legs reported
  different offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
