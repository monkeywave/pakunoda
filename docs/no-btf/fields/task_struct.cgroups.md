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

The member sits inside [`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1272). At v6.12 `init/init_task.c` does not set it; [`cgroup_init_early`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6120) does, with [`cgroups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6130) becoming `&init_css_set` ([`init_css_set`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L728)). After boot the word is rewritten only by [`cgroup_move_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/psi.c#L1146), called from [`css_set_move_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L870), and v6.12 keeps `init_task` out of both ways a migration picks its tasks. A `cgroup.procs` write is refused: `sched_init` calls [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) on the boot thread, `init_task`; [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) sets [`PF_NO_SETAFFINITY`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7697) on it, and [`cgroup_procs_write_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L2920) rejects any task carrying [`PF_NO_SETAFFINITY`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L2961). A sweep of a whole set walks its `tasks` list, and [`cgroup_post_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6668) links only tasks with a nonzero PID onto that list, while `init_task` is never forked. That is why the word is expected to hold `&init_css_set` at capture.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_css_set` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_css_set`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read init_task window, mask words) --> B{target named?}
    B -->|no| X[declined]
    B -->|yes| C(count words equal to &init_css_set)
    C --> D{exactly 1 hit?}
    D -->|no| X
    D -->|yes| E[EXACT claim at that offset]
    E --> F(order witness and merge)
```

Leg B cannot claim this member: the bundled accessor model names no function that reads it ([accessor members](../reference/accessor-members.md)). The anchor claim is the only source.

## Details

The three steps below follow the chart. The machinery they share with every `symbol` rule is
explained once on the leg A page: [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). This section covers what is specific to
`cgroups`: its declaration, its rule line, and the words that could be mistaken for it.

### Reading `init_task` and naming the target

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65): every
pointer-sized word from its base to the next kallsyms symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes, each passed through the
architecture's pointer mask
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is the RCU pointer
[`cgroups`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1274), present
only under [`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1272),
followed by the list head
[`cg_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1276). It sits far
down the struct, after `signal`, `sighand` and the other pointers the leg pins; on 4.18 it was at
[`cgroups`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L978).

**The check.** The rule line is
[`AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L169):
one target, `expect` 1, no inner words, no `since` or `until`. When kallsyms does not name
`init_css_set`, as on a kernel without `CONFIG_CGROUPS` or a text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)), the rule is refused as
unnamed before any word is counted
([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).
No derived name supplies it.

**Why this value.** The static initialiser does not write it at v6.12.
[`cgroup_init_early`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6120)
does, at boot:
[`init_task.cgroups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6130)
becomes `&init_css_set`, the default set defined at
[`init_css_set`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L728). The
count of 1 is that one store; no threshold is involved.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The window's words, compared with the address of `init_css_set`
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).

**The check.** Exactly one word must equal it
([`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)).
That word becomes an `EXACT` claim, one pointer wide, with evidence
`init_task+0x… == &init_css_set`.

**The discriminator.** `cgroups` stores the *base* of `init_css_set`. Every other reference from
`init_task` into that object lands inside it.

**Decoys.** The neighbouring `cg_list` is a list head. When it is linked, its words point at a
list head inside a `css_set`, such as
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cgroup-defs.h#L266), which
sits after the [`subsys`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cgroup-defs.h#L240)
pointer array and the reference count; when it is not, they point at `cg_list` itself. Neither is
`&init_css_set`, so neither is a hit.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
writes `&init_css_set` into the word after `sighand`, word 45 of `init_task`. With 8-byte pointers
that is +0x168, and the solver claims `task_struct.cgroups` at +0x168, width 8, `EXACT`. The two
words after it point at `init_signals` + 16, a pointer into a different static, and are not hits.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
and [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The pin joins the [order witness](../../reference/glossary.md#order-witness):
`cgroups` is the last entry of
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
so every other `EXACT` pin must sit below it. A contradiction withholds the `ORDINAL` claims and
skips population and leg B, but keeps this pin ([the RANDSTRUCT check](../index.md#the-randstruct-check)). Leg
B never claims `cgroups`, so the merge passes the anchor claim through unchanged.

**Worked example.** The order tests carry a Debian 10 4.19.0-27 layout in
[`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L33)
with `cgroups` at +0x838 (2104), above `stack` at +0x18 and `fs` at +0x6b8 (1720). The pins rise
with declaration order, so the witness passes.

**Pinned by.** [`test_in_order_pins_pass`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L46)
and [`test_anchor_only_claim_is_returned_unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L248).

## Why the answer is unique

`cgroups` is the only member that stores `&init_css_set` itself. `cg_list` is a list head
that points either at itself or at the `tasks` list inside `init_css_set`, never at its start. Exactly one word of the window should equal `&init_css_set`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.cgroups: target(s) init_css_set not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_css_set`, so this is the usual outcome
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
