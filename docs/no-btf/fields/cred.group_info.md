---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `cred.group_info`

`group_info` points at the task's list of supplementary groups. Pakunoda pins its offset from the one word of `init_cred` that holds the address of `init_groups`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141) |
| Used when | no BTF; leg A anchors on `init_cred`, and kallsyms names `init_groups` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel with `struct cred`; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types` in the run metadata, but the emitter does not write it as a member of `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141) is declared near the end of
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) and points at a
[`struct group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L26). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`group_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61) to the address of
[`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L39), an empty group list. `init_groups` is a data object that is never exported (and `static` since 5.13), so only a
kallsyms table that carries data symbols names it. The member is already there in 2.6.29
([`group_info`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L140)).

![init_task's words matched against named symbol addresses; init_cred is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("cred", "group_info", "init_cred", "symbol", ("init_groups",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_cred` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP`, and takes every pointer-sized word, each masked by `arch.mask_pointer`.
   On a text-only table the `init_cred` address can come from the layout leg's derivation
   (see [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. `rule_targets` resolves `init_groups` to its addresses in the run's symbol table.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_cred+0x… == &init_groups`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read the init_cred window) --> B{init_groups named?}
    B -->|yes| C(count words equal to init_groups)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

[Leg B](../leg-b-code-offsets.md) does not claim `cred.group_info`: the bundled accessor model names no function that reads it ([accessor members](../reference/accessor-members.md)).

## Details

The two steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where the instance address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the shared
[decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `cred.group_info`.

### Reading `init_cred` and naming `init_groups`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_cred`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The base is the table's `init_cred`, else the one rule C derives from `init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
The member is [`group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141),
a `struct group_info *`, present since `struct cred` appeared in 2.6.29
([`group_info`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L140)). The
initialiser writes [`group_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61)
`= &init_groups`, an empty group list whose only field set is the usage count. The target moved.
In 2.6.29 and 2.6.30 it is a global in `kernel/sys.c`
([`init_groups`](https://elixir.bootlin.com/linux/v2.6.29/source/kernel/sys.c#L1127)), and from
2.6.31 to 4.0 in `kernel/groups.c` ([`init_groups`](https://elixir.bootlin.com/linux/v3.10/source/kernel/groups.c#L12)).
From 4.1 through 5.12 it is a global in `kernel/cred.c` ([`init_groups`](https://elixir.bootlin.com/linux/v5.12/source/kernel/cred.c#L36)),
and from 5.13 a `static` there ([`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L39)).

**The check.** The rule is
[`AnchorRule("cred", "group_info", "init_cred", "symbol", ("init_groups",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L236):
target `init_groups`, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs even when the
kernel version is unknown. When the run's symbol table has no address for the target, the rule
stops with *"cred.group_info: target(s) init_groups not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
`init_groups` was never exported, so the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve
cannot name it, and the leg derives no `init_groups`. A `static` object is still a kallsyms entry
when [`KALLSYMS_ALL`](../../reference/glossary.md#kallsyms-all) is set, so the rule needs that
option and nothing more. On a text-only table it ends in the unnamed refusal whenever `init_cred`
has an address.

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on another member) and
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(no `init_cred`, no `cred` claim).

### One word equals `&init_groups`

**What is read.** Every word of the window, compared with the address of `init_groups`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at the hit's offset, one pointer wide, with the
evidence `init_cred+0x… == &init_groups`. Zero hits or two and more give
*"cred.group_info: expected 1 symbol hit(s) in init_cred, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because the initialiser writes `&init_groups` into one member
and no other ([`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)). The
discriminator is address equality. Its nearest neighbour in the declaration is a different pointer:
from 5.14 [`ucounts`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L140)
sits between `user_ns` and `group_info` and reads `&init_ucounts`, which is never a hit. Because
`struct cred` is `__randomize_layout`, the position of `group_info` among its neighbours is not
assumed anywhere: the pin measures it, and the [order witness](../../reference/glossary.md#order-witness)
does not test `cred` pins. The decoys of every window are on the shared
[decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The figure under *What it is in the kernel*: `init_cred` is read like `init_task`,
one word against one named address.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
on x86_64, `user`, `user_ns` and `group_info` sit at words 16, 17 and 18 of `init_cred`. The word
at +0x90 is the only one equal to `&init_groups`, so the claim is `cred.group_info` at +0x90,
8 bytes, `EXACT`. With no leg B claim to merge, that is the final claim.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(a stray word breaks the count, shown on `task_struct.cred`).

## Why the answer is unique

The kernel writes `&init_groups` into exactly one member of `init_cred`, so exactly one word of the window
equals that address. The rule demands one hit and takes no tie-break: two such words refuse it.
The [order witness](../index.md#the-randstruct-check) checks only `task_struct` pins, so this
`EXACT` claim is not subject to it.

### When it declines

- *"cred.group_info: target(s) init_groups not in kallsyms"*: kallsyms has no address for `init_groups`. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_groups`, and `init_groups` is not
  exported, so this is the outcome there whenever `init_cred` has an address.
- *"cred.group_info: expected 1 symbol hit(s) in init_cred, found N (…)"*: no word, or more than
  one, equals the target. The candidate offsets are listed.
- *"init_cred: not in kallsyms"*: `init_cred` has no address, named or derived, so no `init_cred`
  rule runs. A kernel before 2.6.29 has no `init_cred`.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
