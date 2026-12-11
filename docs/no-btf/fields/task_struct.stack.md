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

The base of the task's kernel stack. Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`).

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L797) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`) |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets [`stack`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L71) to `init_stack`, an array the scheduler header declares as [`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1897). The linker script places the label, and [`init_thread_union`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L398) and [`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L399) are defined at the same address. Older kernels point at the thread_info at the start of `init_thread_union` instead, for example [`init_thread_info`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L123) on 2.6.26; that is the `init_thread_union` address too.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES)`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`) to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_stack/init_thread_union`.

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

[Leg B](../leg-b-code-offsets.md) cannot claim `task_struct.stack` on its own: the accessor model names 1 x86_64 function and none on aarch64 that reads it ([accessor members](../reference/accessor-members.md)), and leg B claims a member only when two functions agree. A lone vote is refused (*"task_struct.stack: one function (…) -- two independent functions are required (…)"*), so the anchor claim is the only source.

## Details

The three steps below follow the chart. The machinery they share with every `symbol` rule is
explained once on the leg A page: [how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and [version bounds](../leg-a-anchors.md#version-bounds). This section covers what is specific to
`stack`: its declaration, its two targets, and the words that could be mistaken for it.

### Reading `init_task` and naming the targets

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65): every
pointer-sized word from its base to the next kallsyms symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes, each passed through the
architecture's pointer mask
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is the plain pointer
[`stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L797), declared
right after `randomized_struct_fields_start`. It replaced the `thread_info` pointer in 2.6.22
([`stack`](https://elixir.bootlin.com/linux/v2.6.22/source/include/linux/sched.h#L823)).

**The check.** The rule line is
[`AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L166):
two targets, `expect` 1, no inner words, no `since` or `until`, so it runs on every kernel
whatever the version. [`STACK_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L127)
is `("init_stack", "init_thread_union")`. No architecture adds a spelling: only x86_64 declares
`required_symbol_aliases`, and only for `swapper_pg_dir`. The names resolve to a set of addresses;
when kallsyms names neither, the rule is refused as unnamed before any word is counted
([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).

**Why two names.** Both are labels the linker script places at one address:
[`init_thread_union`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L398)
and [`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L399),
with [`__end_init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L403)
`THREAD_SIZE` above them. The `init_stack` label first appears in the linker script in 4.16
([`init_stack`](https://elixir.bootlin.com/linux/v4.16/source/include/asm-generic/vmlinux.lds.h#L281));
older kernels name only `init_thread_union`. Carrying both names lets one rule cover both eras.
No threshold is involved: the count of 1 is the one designated initialiser
[`stack`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L71).

![Two init_task words: the stack word equals the base that init_thread_union and init_stack both name, the saved stack pointer points inside the stack](../../assets/diagrams/anchor-stack-alias.svg)

### One word, one hit

**What is read.** The window's words, compared with the target addresses
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).

**The check.** Exactly one word must equal the address
([`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)).
That word becomes an `EXACT` claim, one pointer wide (8 bytes on x86_64 and aarch64, 4 on
x86_32), with evidence `init_task+0x… == &init_stack/init_thread_union`: the evidence lists
every name kallsyms carries at the matched address.

**The discriminator.** The word holds the stack's *lowest* address. The kernel stack grows down
from `THREAD_SIZE` above that base, so a live stack pointer never equals the base.

**Decoys.** Three kinds of word come close, and none matches:

- the saved stack pointer in the thread context (`thread.sp` on x86, the saved `sp` on arm64)
  points inside the stack, near its top;
- aliases at one address are one address, so a table that names both labels still yields one
  hit ([decoys](../leg-a-anchors.md#decoys));
- on a text-only table the window can run on to the 16 KiB cap and into the statics after
  `init_task`. In practice that table names neither target, so the rule is refused as unnamed
  before any counting.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
gives `init_stack` and `init_thread_union` the same address, image base + `0x1100000`, and writes
it into word 1 of `init_task`. With 8-byte pointers the solver finds one hit at +0x8 and claims
`task_struct.stack` at +0x8, width 8, with the evidence ending in
`== &init_stack/init_thread_union`. The test then drops `init_stack` from the symbols: the claim
stays, from `init_thread_union` alone. Drop both, and the rule is refused as unnamed.

**Pinned by.** [`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170),
[`test_an_alias_set_is_unnamed_only_when_kallsyms_carries_no_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L263),
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)
and [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

### After the claim

**What happens.** The pin joins the [order witness](../../reference/glossary.md#order-witness).
`stack` is the first entry of
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
so every other `EXACT` pin must sit at a higher offset
([`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)).
A contradiction withholds the `ORDINAL` claims and skips population and leg B, but keeps this pin
([the RANDSTRUCT check](../index.md#the-randstruct-check)). Leg B adds no second claim here (see
above), so the anchor claim is the only one the [merge](../leg-b-code-offsets.md#merge-with-leg-a)
sees.

**Worked example.** The order tests carry a Debian 10 4.19.0-27 layout in
[`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L33):
`stack` at +0x18 (24) and `cgroups` at +0x838 (2104), with `tasks`, `mm`, `group_leader`, `comm`
and `fs` in between. Those pins rise with declaration order, so the witness passes. Move `stack`
to +0x600, past `tasks` at +0x3d0, and the refusal names `stack@0x600 precedes tasks@0x3d0`.

**Pinned by.** [`test_in_order_pins_pass`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L46)
and [`test_only_the_first_inversion_in_declaration_order_is_named`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L73).

## Why the answer is unique

`stack` is the only member that holds the base of the stack. Saved stack pointers in
`thread` point inside the stack, not at its lowest address, so they do not equal the label.
Exactly one word of the window should equal `init_stack`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

The two targets are aliases, so the solver matches the word against the union of their addresses. Where both names exist they are one address, and the word still counts once.

### When it declines

- *"task_struct.stack: target(s) init_stack/init_thread_union not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names neither `init_stack` nor `init_thread_union`, so this is the usual outcome
  there.
- *"task_struct.stack: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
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
