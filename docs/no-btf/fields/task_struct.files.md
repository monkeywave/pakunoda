---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.files`

A pointer to the task's open-file table (`struct files_struct`). Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_files`.

`core/vol3_contract.py` lists `task_struct.files` for `linux.pslist.PsList` and every plugin that builds on its task row, `linux.lsof.Lsof` among them, and for the `LinuxStacker` automagic.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_files` or the derive stage supplies it |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is a static `files_struct`, and [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it through [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126). ([symbol page](../../no-kallsyms/symbols/init_files.md))

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_files` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_files`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_task window) --> B{named or derived?}
    B -->|yes| C(count words equal to init_files)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(order witness and merge)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.files`: the accessor model names 3 x86_64 and 3 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [how far the window reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol) and [counting hits](../leg-a-anchors.md#counting).
This section covers what is specific to `files`.

### Reading `init_task` and naming `init_files`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_task`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is [`files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144), a plain `struct files_struct *`, declared the same way in 3.10 ([`files`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1211)). The initialiser writes [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) `= &init_files`; in 2.6.26 the same line sits in the `INIT_TASK` macro ([`files`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L160)). The target [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is a global in `fs/file.c`.

**The check.** The rule is
[`AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L162): target
`init_files`, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs on every release, even when
the kernel version is unknown. [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290) resolves the target through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235). When the run's symbol table holds no address for it, the rule stops
with *"task_struct.files: target(s) init_files not in kallsyms"* ([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any word is counted. No port lists `init_files` under `required_symbol_aliases`. Unlike the other four targets of this family, `init_files` has a second source: when the table lacks it, the derive stage runs rule E′ ([`derive_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L433)). It keeps the one [image-placed](../../reference/glossary.md#image-placed) pointee of `init_task` whose `fdt` word, at most [`FDT_REACH`](../../reference/thresholds.md#derived-fdt-reach) (64) bytes in, points at the next word, followed by `max_fds == 8 × pointer size` and an `fd` pointer less than [`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach) (2 KiB) past `fdt` ([`_fdtab_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L411)). The leg merges derived names under kallsyms ([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)), and the rule's evidence then reads `== &init_files (derived)`. The [`init_files` symbol page](../../no-kallsyms/symbols/init_files.md#details) walks rule E′ in full.

![The fdt -> fdtab signature of init_files: fdt points at the next word, max_fds equals BITS_PER_LONG, fd points a little further in](../../assets/diagrams/files-struct-fdt-signature.svg)

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253) (the unnamed refusal,
shown on `sched_class`) and [`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657) (shown on `fs`).

### One word equals `&init_files`

**What is read.** Every word of the window, compared with the address of `init_files`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one. One hit is an `EXACT` claim at the hit's offset
(`inner_words` is 0), one pointer wide, with the evidence `init_task+0x… == &init_files`. Zero hits or two
and more give *"task_struct.files: expected 1 symbol hit(s) in init_task, found N (…)"* with the
candidate offsets, and nothing is claimed.

**Why this value.** `expect` is 1 because the initialiser writes `&init_files` into one member and no other.
The discriminator is address equality: a word that points into `init_files` but not at its first byte is
not a hit. The pointers into `init_files`, such as its own [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) (`&init_files.fdtab`) and `fd` (`&init_files.fd_array[0]`), live inside `init_files` and point past its start, so none equals the target. When the target is derived, rule E′ tests each `init_task` word on its own and refuses unless exactly one survives, so two words holding the same address would already have stopped the derivation. The decoys every window shares (words of the next object, tagged pointers,
per-CPU offsets) are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The `files` row of the figure under *What it is in the kernel*: one word, one named
address, one `EXACT` pin.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64, `comm`
sits at +0x130 and the five pointers follow it one word apart: `fs` +0x140, `files` +0x148,
`nsproxy` +0x150, `signal` +0x158, `sighand` +0x160. The `files` word at +0x148 is the only one
equal to `&init_files`, so the claim is `task_struct.files` at +0x148, 8 bytes, `EXACT`.

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111) (`files` is `EXACT`),
[`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137) (the `fs` evidence string
`init_task+0x140 == &init_fs`) and
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241) (a stray word breaks the
count, shown on `cred`). The derivation is pinned by [`test_init_files_is_the_fdt_signature`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L515) and [`test_init_files_decoy_with_wrong_max_fds_is_not_counted`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L541); the `(derived)` marking by [`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822) (shown on `cred.user_ns`).

### Order witness and merge

**What is read.** No memory: the `EXACT` `task_struct` pins of this run.

**The check.** `files` sits between `fs` and `nsproxy` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34). [`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
needs the pinned members at strictly increasing offsets in that order. An inversion is reported
as *"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT suspected"*;
the leg then withholds the `ORDINAL` claims and skips population and leg B, but keeps every
`EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).
Otherwise [leg B](../leg-b-code-offsets.md) may claim `files` too (3 x86_64 and 3 aarch64 accessor
functions, [accessor members](../reference/accessor-members.md)), and the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing claims as `anchor+code` or drops
both on *"task_struct.files: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** The pin itself does not depend on declaration order, so the witness can test
order without trusting it. See the [order witness](../../reference/glossary.md#order-witness).

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). The pins `comm@0x2c0` and `fs@0x1a0` contradict the order, and
the refusal names *"comm@0x2c0 precedes fs@0x1a0"*.

**Pinned by.** [`test_an_inversion_names_the_two_offending_members`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L64)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

`files` is the only `task_struct` member that refers to the open-file table. The pointers
that lead into `init_files` from elsewhere, such as its own `fdt`, live in `init_files`, not in
the `init_task` window. Exactly one word of the window should equal `&init_files`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` is not named. The derive stage then supplies it: `derived.derive_init_files` (rule E') takes the one image-placed pointee of `init_task` that carries the `fdt == &fdtab` signature, with `fdt` at most 64 bytes in (see [Details](#details)). The rule then matches against that derived address, and the evidence marks the name `(derived)`. Without the derivation the rule is refused as unnamed.

### When it declines

- *"task_struct.files: target(s) init_files not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_files`, so this is the outcome there
  when `derive_init_files` also finds no unique pointee.
- *"task_struct.files: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.files: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
