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

The pointer `cgroups` identifies the task's cgroup membership set (`struct css_set`). The kernel
includes it only with `CONFIG_CGROUPS`. To locate this member, Pakunoda searches `init_task` for
the one word that points to `init_css_set`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.cgroups`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1274) |
| Used when | Without BTF, leg A uses `init_task` and the address of `init_css_set` from kallsyms. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | The member requires `CONFIG_CGROUPS`. The rule has no `since` or `until` limit. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

Pakunoda records the claim under `layout_types` in the run metadata. Since `_TASK_MEMBER_TYPES`
omits `cgroups`, the emitter does not include this member in the ISF definition of `task_struct`
(see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The declaration of `cgroups` requires
[`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1272).
In v6.12, `init/init_task.c` leaves the pointer unset. During boot,
[`cgroup_init_early`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6120)
assigns `&init_css_set` to
[`cgroups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6130) (see
[`init_css_set`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L728)).

After boot, only
[`cgroup_move_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/psi.c#L1146) can
change this pointer. The function
[`css_set_move_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L870)
calls it during migration. In v6.12, neither of the two ways to select tasks for migration
includes `init_task`.

For a write to `cgroup.procs`, the task flags matter. During scheduler initialisation,
`sched_init` calls
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) for the
boot thread, `init_task`. The function
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) sets
[`PF_NO_SETAFFINITY`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7697).
When a task has this flag,
[`cgroup_procs_write_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L2920)
rejects the write (see
[`PF_NO_SETAFFINITY`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L2961)).

To migrate an entire set, the kernel walks its `tasks` list. The function
[`cgroup_post_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6668)
adds only tasks with a non-zero PID to this list. The kernel creates `init_task` statically with
PID 0, so it never enters the list through this path. Thus, we expect the pointer to retain
`&init_css_set` at capture.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",))`. This `symbol`
rule requires one match, uses the matching word itself (`inner_words = 0`) and has no release
limits (see [anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md)
describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain the target name, `init_css_set`, and any aliases in
   `required_symbol_aliases` for this port. Look up their addresses in the symbol table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `cgroups`. This `EXACT`
   claim spans one pointer and carries the evidence `init_task+0x… == &init_css_set`.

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

The bundled accessor model lists no function that reads `task_struct.cgroups` (see
[accessor members](../reference/accessor-members.md)). Thus, leg B cannot supply an offset. Only
the anchor can identify this member.

## Details

The leg A page covers [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). Here we examine where the kernel
declares `cgroups`, how the rule identifies the pointer and which neighbouring words can
resemble it.

### Reading `init_task` and naming the target

**What is read.** Starting at
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65),
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) in pointer-sized words.
The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each non-NULL value, the reader applies the architecture's pointer mask. An unreadable word
ends this sequence of reads.

The kernel declares the RCU pointer
[`cgroups`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1274) only with
[`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1272).
Immediately after this pointer comes the list head
[`cg_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1276). Both lie
well after `signal`, `sighand` and the other pointers that the solver identifies. For the v4.18
declaration, see
[`cgroups`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L978).

**The check.** The rule
[`AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L169)
specifies a single target, `expect = 1` and `inner_words = 0`. It has no `since` or `until`
limit.

Without `CONFIG_CGROUPS`, the kernel lacks `init_css_set`. A text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) also omits the symbol. The
layout leg cannot derive the address, so
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports the missing target before counting matches.

**Why this value.** In v6.12, the static initialiser leaves the pointer unset. During boot,
[`cgroup_init_early`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6120)
points
[`init_task.cgroups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L6130)
to the default set
[`init_css_set`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L728). The
rule expects one match because the kernel writes this address to one member. No threshold
applies.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares the words in the window with the address of `init_css_set`.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It assigns the matching offset to `cgroups`. The `EXACT` claim spans
one pointer and carries the evidence `init_task+0x… == &init_css_set`.

**The discriminator.** The member `cgroups` stores the *base* of `init_css_set`. Other
references from `init_task` to this object point past its first byte.

**Decoys.** The neighbouring `cg_list` is a list head. When linked, its pointers can refer to a
list head inside a `css_set`, e.g.
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cgroup-defs.h#L266), which
follows the
[`subsys`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cgroup-defs.h#L240) array
and the reference count. When detached, both pointers refer to `cg_list` itself. In neither case
do these words contain `&init_css_set`.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
stores `&init_css_set` in word 45 of `init_task`, immediately after `sighand`. With 8-byte
pointers, the solver assigns `task_struct.cgroups` an offset of `+0x168`, a width of 8 bytes and
tier `EXACT`. The next two words refer to a location 16 bytes into `init_signals`. Neither
matches the target.

**Pinned by.** The tests
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
check the offsets for the two pointer widths. For the `EXACT` tier, see
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The `EXACT` offset contributes to the
[order witness](../../reference/glossary.md#order-witness). Since `cgroups` comes last in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
all other `EXACT` offsets in this list must be lower. If this condition fails, the solver
withholds the `ORDINAL` claims and skips the population stage and leg B. It keeps the offset of
`cgroups` (see [the RANDSTRUCT check](../index.md#the-randstruct-check)).

Leg B cannot claim `cgroups`. The merge therefore returns the anchor claim unchanged.

**Worked example.** The Debian 10 layout for kernel 4.19.0-27 in
[`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L33)
places `stack` at `+0x18`, `fs` at `+0x6b8` (1,720) and `cgroups` at `+0x838` (2,104). The
offsets increase in declaration order, so the check passes.

**Pinned by.** [`test_in_order_pins_pass`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L46)
and [`test_anchor_only_claim_is_returned_unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L248).

## Why the answer is unique

Only `cgroups` points to the start of `init_css_set`. The list head `cg_list` can point to
itself or to the `tasks` list inside `init_css_set`. Neither address matches the base. If a
second word contains `&init_css_set`, the solver rejects both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of
`cgroups`.

### When it declines

- *"task_struct.cgroups: target(s) init_css_set not in kallsyms"* The table lacks the target
  address. This is the usual result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), which
  omits `init_css_set`.
- Without `CONFIG_CGROUPS`, the kernel lacks both the member and `init_css_set`. The solver
  reports the missing target.
- *"task_struct.cgroups: expected 1 symbol hit(s) in init_task, found N (…)"* Either no word or
  several words contain `&init_css_set`. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
