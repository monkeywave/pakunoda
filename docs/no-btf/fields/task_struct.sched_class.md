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

A pointer to the scheduling class that runs the task. Pakunoda pins its offset from the one word of `init_task` that holds the address of `idle_sched_class`.

The `linux.psscan.PsScan` contract in `core/vol3_contract.py` lists `task_struct.sched_class`. The layout emitter does not write it, so a leg-A profile does not give PsScan this member.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `idle_sched_class` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but the emitter's `_TASK_MEMBER_TYPES` does not list `sched_class`, so the ISF `task_struct` carries no such member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

`init/init_task.c` does not initialise `sched_class` at v6.12. [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) sets it at boot: [`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738) becomes `&idle_sched_class`, the class that [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/idle.c#L516) defines. The idle task keeps that class, so a captured image reads it.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `idle_sched_class` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &idle_sched_class`.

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

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.sched_class`: the accessor model names 3 x86_64 and 2 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The machinery they share with every `symbol` rule is
explained once on the leg A page: [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). This section covers what is specific to
`sched_class`: its declaration, its rule line, and the words that could be mistaken for it.

### Reading `init_task` and naming the target

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65): every
pointer-sized word from its base to the next kallsyms symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes, each passed through the
architecture's pointer mask
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is the pointer
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838), in
the scheduling block near the top of `task_struct`; on 4.18 it sat at
[`sched_class`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L644) in the
same block.

**The check.** The rule line is
[`AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L167):
one target, `expect` 1, no inner words, no `since` or `until`. No architecture adds a spelling for
`idle_sched_class`. When kallsyms does not name it, the rule is refused as unnamed before any word
is counted ([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).
`idle_sched_class` is a data object, so only a table built with
[`CONFIG_KALLSYMS_ALL`](../../reference/glossary.md#kallsyms-all) names it, and none of the names
the leg derives for a text-only table (`init_cred`, `init_files`, `init_mm` and `swapper_pg_dir`) is this
one.

**Why this value.** The value is not written by the static initialiser. At boot
[`sched_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8366) calls
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) on the
boot task, and that sets
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738) to
`&idle_sched_class`. The boot task stays the idle task of CPU 0, so the word holds that address
when the image is captured. The count of 1 is that one store; no threshold is involved.

![init_task's words matched against named symbol addresses; the idle_sched_class row pins sched_class](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The window's words, compared with the address of `idle_sched_class`
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).

**The check.** Exactly one word must equal it
([`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)).
That word becomes an `EXACT` claim, one pointer wide, with evidence
`init_task+0x… == &idle_sched_class`. Zero hits refuse the rule with *"… found 0 (none)"*; two or
more refuse it and list the candidate offsets.

**The discriminator.** Each scheduling class is its own object. From 5.9 the linker places them
back to back, each `sizeof(struct sched_class)` apart (see the
[`*_sched_class`](../../no-kallsyms/symbols/sched_classes.md) page and the figure below), so the
idle class has an address no other class shares. A word that pointed at the fair, rt, dl or stop
class would not equal `&idle_sched_class`.

**Decoys.** The per-class entities `se`, `rt` and `dl` are embedded structs, not pointers to a
class, so none of their words holds a class address. The static initialiser leaves the member
NULL, so a word that never received the boot-time store counts as zero hits, and the rule refuses
rather than choosing another word.

![The scheduling classes laid out back to back by the linker, the idle class at its own address](../../assets/diagrams/sched-class-order.svg)

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
writes `&idle_sched_class` into word 3 of `init_task`. With 8-byte pointers the finder returns
one hit at +0x18 with evidence `init_task+0x18 == &idle_sched_class`, and the solver claims
`task_struct.sched_class` at +0x18, width 8, `EXACT`. Zero that word and the rule is refused as
*"task_struct.sched_class: expected 1 symbol hit(s) in init_task, found 0 (none)"*. Drop
`idle_sched_class` from the symbols instead and it is refused as unnamed, never as a count.

**Pinned by.** [`test_the_counted_finder_resolves_a_named_symbol_rule_to_its_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L776),
[`test_a_named_target_the_window_lacks_keeps_the_count_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L274),
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
and [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The pin joins the [order witness](../../reference/glossary.md#order-witness):
`sched_class` is the second entry of
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
after `stack` and before `sched_task_group`. A contradiction withholds the `ORDINAL` claims and
skips population and leg B, but keeps this pin ([the RANDSTRUCT check](../index.md#the-randstruct-check)). Otherwise leg
B can claim the member as well; the [merge](../leg-b-code-offsets.md#merge-with-leg-a) keeps one
`EXACT` claim with source `anchor+code` when the offsets agree and drops both when they differ.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

`sched_class` is the only `task_struct` member that points at a scheduling class; the
per-class entities (`se`, `rt`, `dl`) are embedded state, not pointers to a class. Because
`init_idle` runs at boot, a captured image holds `&idle_sched_class` there, not a value from the
static initialiser. Exactly one word of the window should equal that address. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.sched_class: target(s) idle_sched_class not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `idle_sched_class`, so this is the usual outcome
  there.
- *"task_struct.sched_class: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.sched_class: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
