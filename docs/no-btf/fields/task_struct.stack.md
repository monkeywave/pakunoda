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

# `task_struct.stack`

The pointer `stack` holds the base address of the task's kernel stack. To recover its offset,
Pakunoda searches `init_task` for the one word that points to `init_stack` or
`init_thread_union` (`rules.STACK_ALIASES`).

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L797) |
| Used when | Without BTF, leg A uses `init_task` and the kallsyms address of `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`). |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | Yes. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The initialiser of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets
[`stack`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L71) to `init_stack`,
which the scheduler header declares as an array
([`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1897)). The
linker script places the labels
[`init_thread_union`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L398)
and
[`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L399)
at the same address.

Earlier kernels use the `thread_info` at the start of `init_thread_union` (see
[`init_thread_info`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L123)
in v2.6.26). Its address is also the base of `init_thread_union`.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES)`. This `symbol` rule
requires one match, uses the matching word itself (`inner_words = 0`) and has no release limits
(see [anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md)
describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain `init_stack` and `init_thread_union` (`rules.STACK_ALIASES`)
   plus any names in `required_symbol_aliases` for this port. Look up their addresses in the
   table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `stack`. The `EXACT`
   claim spans one pointer. If `init_stack` and `init_thread_union` are the only names at the
   matching address, the evidence reads `init_task+0x… == &init_stack/init_thread_union`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read init_task window, mask words) --> B{target named?}
    B -->|no| X[declined]
    B -->|yes| C(count words equal to init_stack or init_thread_union)
    C --> D{exactly 1 hit?}
    D -->|no| X
    D -->|yes| E[EXACT claim at that offset]
    E --> F(order witness and merge)
```

The model for [Leg B](../leg-b-code-offsets.md) lists one x86_64 function and no aarch64
function that reads `task_struct.stack` (see
[accessor members](../reference/accessor-members.md)). Two independent functions must agree. A
single vote gives the refusal *"task_struct.stack: one function (…) -- two independent functions
are required (…)"*. Thus, only the anchor can supply an offset.

## Details

The leg A page covers [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). Here we examine why the stack base can
have two names and how the solver distinguishes it from a saved stack pointer.

### Reading `init_task` and naming the targets

**What is read.** Starting at
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65),
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) in pointer-sized words.
The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each non-NULL value, the reader applies the architecture's pointer mask. An unreadable word
ends this sequence of reads.

The kernel declares the pointer
[`stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L797) immediately
after `randomized_struct_fields_start`. In v2.6.22,
[`stack`](https://elixir.bootlin.com/linux/v2.6.22/source/include/linux/sched.h#L823) replaced
the `thread_info` pointer.

**The check.** The rule
[`AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L166)
specifies two targets, `expect = 1` and `inner_words = 0`. With no `since` or `until` limit, the
rule applies even when the release is unknown.

The tuple
[`STACK_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L127)
contains `("init_stack", "init_thread_union")`. No port supplies an additional name. Only x86_64
defines `required_symbol_aliases`, and its entry applies to `swapper_pg_dir`. The solver looks
up the addresses of the two names and forms a set. If kallsyms contains neither name,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports the missing target before counting matches.

**Why two names.** The linker script assigns the same address to
[`init_thread_union`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L398)
and
[`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L399).
The label
[`__end_init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L403)
lies `THREAD_SIZE` bytes above this address.

The kernel added
[`init_stack`](https://elixir.bootlin.com/linux/v4.16/source/include/asm-generic/vmlinux.lds.h#L281)
to the linker script in v4.16. Earlier releases use only `init_thread_union`. With both names,
one rule covers both layouts. The initialiser sets
[`stack`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L71) once, so the
solver requires a single match. No threshold applies.

![In init_task, stack holds the base address shared by init_thread_union and init_stack. The saved stack pointer refers to a location inside the stack.](../../assets/diagrams/anchor-stack-alias.svg)

### One word, one hit

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares each word in the window with the addresses of the available stack labels.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It assigns the matching offset to `stack`. This `EXACT` claim spans
one pointer, i.e. 8 bytes on x86_64 and aarch64 or 4 bytes on x86_32. The evidence lists every
name at the matching address. For example, `init_task+0x… == &init_stack/init_thread_union`
shows the result for a table with just these two names there.

**The discriminator.** The word contains the *lowest* address of the stack. The kernel stack
grows downwards from a point `THREAD_SIZE` bytes above this base. During normal operation, the
live stack pointer remains above the base.

**Decoys.** Three cases are relevant when comparing the words with the stack base.

- The saved stack pointer in the thread context (`thread.sp` on x86 or the saved `sp` on arm64)
  refers to a location inside the stack, near its top.
- When two labels share an address, a word that contains this address counts once (see
  [decoys](../leg-a-anchors.md#decoys)).
- With a text-only table, the 16 KiB window can extend into static objects after `init_task`. In
  practice, the table lacks both names, so the solver reports the missing target before counting
  matches.

**Worked example.** In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`init_stack` and `init_thread_union` share the address at the image base plus `0x1100000`. Only
word 1 of `init_task` contains this value. With 8-byte pointers, the solver assigns
`task_struct.stack` an offset of `+0x8` and a width of 8 bytes. The evidence ends in
`== &init_stack/init_thread_union`.

When the test removes `init_stack` from the symbol table, `init_thread_union` alone gives the
same offset. The evidence now reads `init_task+0x8 == &init_thread_union`. Removing both names
causes a missing-target refusal.

**Pinned by.** The tests
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
and
[`test_an_alias_set_is_unnamed_only_when_kallsyms_carries_no_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L263)
cover the shared address and missing names. For a rule without an architecture-specific alias,
see
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657).
The test
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
checks the claim tier.

### After the claim

**What happens.** The `EXACT` offset contributes to the
[order witness](../../reference/glossary.md#order-witness). Since `stack` comes first in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
every other `EXACT` offset in this list must be higher
([`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)).

If the order check fails, the solver withholds all `ORDINAL` claims and skips the population
stage and leg B. It keeps the offset of `stack` (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)). Even if leg B runs, it cannot supply
a second claim. The [merge](../leg-b-code-offsets.md#merge-with-leg-a) therefore receives only
the anchor claim.

**Worked example.** The Debian 10 layout for kernel 4.19.0-27 in
[`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L33)
places `stack` at `+0x18` (24) and `cgroups` at `+0x838` (2,104). Between them lie `tasks`,
`mm`, `group_leader`, `comm` and `fs`. The offsets increase in declaration order, so the check
passes.

In a separate test, `stack` lies at `+0x600`, after `tasks` at `+0x3d0`. The refusal identifies
the pair as `stack@0x600 precedes tasks@0x3d0`.

**Pinned by.** [`test_in_order_pins_pass`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L46)
and [`test_only_the_first_inversion_in_declaration_order_is_named`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L73).

## Why the answer is unique

Only `stack` holds the base address of the kernel stack. Saved stack pointers in `thread` refer
to locations above this address. If a second word contains `&init_stack`, the solver rejects
both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of
`stack`.

The solver compares each word with the set of addresses for both names. When both labels exist,
they refer to the same address, so a matching word counts once.

### When it declines

- *"task_struct.stack: target(s) init_stack/init_thread_union not in kallsyms"* The table lacks
  both names. A text-only table (`CONFIG_KALLSYMS_ALL=n`) normally gives this result.
- *"task_struct.stack: expected 1 symbol hit(s) in init_task, found N (…)"* Either no word or
  several words contain the address of the stack base. The diagnostic lists the candidate
  offsets.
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
