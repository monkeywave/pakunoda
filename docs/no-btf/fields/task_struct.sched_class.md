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

# `task_struct.sched_class`

The pointer `sched_class` identifies the scheduling class that runs a task. Pakunoda searches
`init_task` for the one word that points to `idle_sched_class` and uses its offset for this
member.

The contract for `linux.psscan.PsScan` in `core/vol3_contract.py` lists
`task_struct.sched_class`. The layout emitter omits this member, so a profile from leg A cannot
supply it to PsScan.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838) |
| Used when | Without BTF, leg A uses `init_task` and the kallsyms address of `idle_sched_class`. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

Pakunoda records the claim under `layout_types` in the run metadata. Since `_TASK_MEMBER_TYPES`
omits `sched_class`, the emitter does not include this member in the ISF definition of
`task_struct` (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

In v6.12, `init/init_task.c` leaves `sched_class` unset. At boot,
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) assigns
`&idle_sched_class` to
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738). The
macro
[`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/idle.c#L516)
defines this class. Since the idle task retains its scheduling class, the pointer is still
present at capture.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",))`. This
`symbol` rule requires one match, uses the matching word itself (`inner_words = 0`) and has no
release limits (see [anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md) describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain the target name, `idle_sched_class`, and any aliases in
   `required_symbol_aliases` for this port. Look up their addresses in the symbol table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `sched_class`. This
   `EXACT` claim spans one pointer and carries the evidence
   `init_task+0x… == &idle_sched_class`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read init_task window, mask words) --> B{target named?}
    B -->|no| X[declined]
    B -->|yes| C(count words equal to &idle_sched_class)
    C --> D{exactly 1 hit?}
    D -->|no| X
    D -->|yes| E[EXACT claim at that offset]
    E --> F(order witness and merge)
```

The model for [Leg B](../leg-b-code-offsets.md) lists three x86_64 functions and two aarch64
functions that read `task_struct.sched_class` (see
[accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
combines agreeing claims as `anchor+code` and retains tier `EXACT`. If the offsets differ, it
drops both claims.

## Details

The leg A page covers [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). Here we examine when the kernel sets
`sched_class` and why only the pointer to the idle class matches.

### Reading `init_task` and naming the target

**What is read.** Starting at
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65),
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) in pointer-sized words.
The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each non-NULL value, the reader applies the architecture's pointer mask. An unreadable word
ends this sequence of reads.

The pointer
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838) lies
among the scheduling fields near the start of `task_struct`. In v4.18, the kernel already
declared
[`sched_class`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L644) in
this group.

**The check.** The rule
[`AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L167)
specifies one target, `expect = 1` and `inner_words = 0`. It has no `since` or `until` limit. No
architecture defines an alias for `idle_sched_class`.

If kallsyms lacks the name,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports the missing target before counting matches. Since `idle_sched_class` is a data object,
kallsyms includes it only with
[`CONFIG_KALLSYMS_ALL`](../../reference/glossary.md#kallsyms-all). For a text-only table, the
layout leg can derive `init_cred`, `init_files`, `init_mm` and `swapper_pg_dir`. These
derivations do not supply `idle_sched_class`.

**Why this value.** The static initialiser leaves the pointer unset. At boot,
[`sched_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8366) calls
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) for the
boot task. The function `init_idle` sets
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738) to
`&idle_sched_class`. The boot task remains the idle task of CPU 0, so we expect the same value
at capture. This single assignment accounts for the required count of one. No threshold applies.

![The solver compares the words of init_task with symbol addresses. The row for idle_sched_class identifies sched_class.](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares each word in the window with the address of `idle_sched_class`.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It assigns the matching offset to `sched_class`. The `EXACT` claim
spans one pointer and carries the evidence `init_task+0x… == &idle_sched_class`.

With no match, the solver reports *"… found 0 (none)"*. For two or more matches, it lists the
candidate offsets and refuses the assignment.

**The discriminator.** Each scheduling class has its own address. From v5.9 onwards, the linker
places the class objects consecutively, `sizeof(struct sched_class)` bytes apart (see the
[`*_sched_class`](../../no-kallsyms/symbols/sched_classes.md) page and the figure below). Thus,
a pointer to the fair, rt, dl or stop class cannot match `&idle_sched_class`.

**Decoys.** The kernel embeds the scheduling entities `se`, `rt` and `dl` in `task_struct`. None
stores the address of a scheduling class. The static initialiser leaves `sched_class` NULL. If
the boot-time assignment has not occurred and no other word matches, the solver reports zero
matches.

![The scheduling classes laid out back to back by the linker, the idle class at its own address](../../assets/diagrams/sched-class-order.svg)

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
stores `&idle_sched_class` in word 3 of `init_task`. With 8-byte pointers, only the word at
`+0x18` matches. The solver assigns `task_struct.sched_class` an offset of `+0x18`, a width of 8
bytes and tier `EXACT`. The evidence reads `init_task+0x18 == &idle_sched_class`.

If the test sets this word to zero, the solver reports *"task_struct.sched_class: expected 1
symbol hit(s) in init_task, found 0 (none)"*. If the test removes `idle_sched_class` from the
symbol table, the solver reports the missing target before counting matches.

**Pinned by.** The test
[`test_the_counted_finder_resolves_a_named_symbol_rule_to_its_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L776)
checks the single match. The tests
[`test_a_named_target_the_window_lacks_keeps_the_count_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L274)
and
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
distinguish an absent pointer from an absent symbol. For the claim tier, see
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The `EXACT` offset contributes to the
[order witness](../../reference/glossary.md#order-witness). In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`sched_class` comes second, between `stack` and `sched_task_group`. If the listed `EXACT`
offsets contradict the declaration order, the solver withholds the `ORDINAL` claims and skips
the population stage and leg B. It keeps the offset of `sched_class` (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)).

If the order check passes, leg B can also supply this offset. The
[merge](../leg-b-code-offsets.md#merge-with-leg-a) combines agreeing claims into one `EXACT`
claim with source `anchor+code`. If the offsets differ, it drops both claims.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

Only `sched_class` in `task_struct` points to a scheduling class. The fields `se`, `rt` and `dl`
contain the embedded state for their respective classes. During boot, `init_idle` sets
`sched_class` to `&idle_sched_class`. If a second word contains `&idle_sched_class`, the solver
rejects both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of
`sched_class`.

### When it declines

- *"task_struct.sched_class: target(s) idle_sched_class not in kallsyms"* The table lacks the
  target address. This is the usual result with a text-only table (`CONFIG_KALLSYMS_ALL=n`),
  which omits `idle_sched_class`.
- *"task_struct.sched_class: expected 1 symbol hit(s) in init_task, found N (…)"* Either no word
  or several words contain `&idle_sched_class`. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.
- *"task_struct.sched_class: offset disagreement, …; both dropped"* The two legs reported
  different offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
