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

# `task_struct.fs`

A pointer to the task's filesystem context (`struct fs_struct`: root and working directory). Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_fs`.

The `linux.proc.Maps` and `linux.malware.malfind.Malfind` contracts in `core/vol3_contract.py` list `task_struct.fs` (the VMA naming walk starts from `fs->root`).

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_fs` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) is a static `fs_struct`, and [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it through [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125). Forked tasks copy or share it in `copy_fs`, so only the idle task is guaranteed to hold `&init_fs`. ([symbol page](../../no-kallsyms/symbols/init_fs.md))

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "fs", "init_task", "symbol", ("init_fs",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips the `KASAN_SW_TAGS` and MTE top-byte tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_fs` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_fs`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_task window) --> B{init_fs named?}
    B -->|yes| C(count words equal to init_fs)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(order witness and merge)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.fs`: the accessor model names 4 x86_64 and 4 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [how far the window reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol) and [counting hits](../leg-a-anchors.md#counting).
This section covers what is specific to `fs`.

### Reading `init_task` and naming `init_fs`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_task`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is [`fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141), a plain `struct fs_struct *`, declared the same way in 3.10 ([`fs`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1209)). The initialiser writes [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) `= &init_fs`; in 2.6.26 the same line sits in the `INIT_TASK` macro ([`fs`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L159)). The target [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) is a global in `fs/fs_struct.c`; in 2.6.26 it was a `static` in the architecture's `init_task.c` ([`init_fs`](https://elixir.bootlin.com/linux/v2.6.26/source/arch/x86/kernel/init_task.c#L13)).

**The check.** The rule is
[`AnchorRule("task_struct", "fs", "init_task", "symbol", ("init_fs",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L161): target
`init_fs`, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs on every release, even when
the kernel version is unknown. [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290) resolves the target through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235). When the run's symbol table holds no address for it, the rule stops
with *"task_struct.fs: target(s) init_fs not in kallsyms"* ([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any word is counted. No port lists `init_fs` under `required_symbol_aliases`, so the rule matches that one name ([`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)). The leg derives no `init_fs`, so on a text-only table the rule always ends in the unnamed refusal.

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253) (the unnamed refusal,
shown on `sched_class`) and [`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657).

### One word equals `&init_fs`

**What is read.** Every word of the window, compared with the address of `init_fs`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one. One hit is an `EXACT` claim at the hit's offset
(`inner_words` is 0), one pointer wide, with the evidence `init_task+0x… == &init_fs`. Zero hits or two
and more give *"task_struct.fs: expected 1 symbol hit(s) in init_task, found N (…)"* with the
candidate offsets, and nothing is claimed.

**Why this value.** `expect` is 1 because the initialiser writes `&init_fs` into one member and no other.
The discriminator is address equality: a word that points into `init_fs` but not at its first byte is
not a hit. Inside `init_fs` itself, [`seq`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L166) holds `&init_fs.lock` when `CONFIG_LOCKDEP` or `CONFIG_PREEMPT_RT` is set ([`__SEQ_LOCK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock_types.h#L57)). That word lies outside the `init_task` window, so the rule never counts it. The decoys every window shares (words of the next object, tagged pointers,
per-CPU offsets) are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The `fs` row of the figure under *What it is in the kernel*: one word, one named
address, one `EXACT` pin.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64, `comm`
sits at +0x130 and the five pointers follow it one word apart: `fs` +0x140, `files` +0x148,
`nsproxy` +0x150, `signal` +0x158, `sighand` +0x160. The `fs` word at +0x140 is the only one
equal to `&init_fs`, so the claim is `task_struct.fs` at +0x140, 8 bytes, `EXACT`.

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111) (`fs` is `EXACT`),
[`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137) (the `fs` evidence string
`init_task+0x140 == &init_fs`) and
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241) (a stray word breaks the
count, shown on `cred`).

### Order witness and merge

**What is read.** No memory: the `EXACT` `task_struct` pins of this run.

**The check.** `fs` sits between `comm` and `files` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34). [`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
needs the pinned members at strictly increasing offsets in that order. An inversion is reported
as *"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT suspected"*;
the leg then withholds the `ORDINAL` claims and skips population and leg B, but keeps every
`EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).
Otherwise [leg B](../leg-b-code-offsets.md) may claim `fs` too (4 x86_64 and 4 aarch64 accessor
functions, [accessor members](../reference/accessor-members.md)), and the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing claims as `anchor+code` or drops
both on *"task_struct.fs: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** The pin itself does not depend on declaration order, so the witness can test
order without trusting it. See the [order witness](../../reference/glossary.md#order-witness).

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). The pins `comm@0x2c0` and `fs@0x1a0` contradict the order, and
the refusal names *"comm@0x2c0 precedes fs@0x1a0"*.

**Pinned by.** [`test_an_inversion_names_the_two_offending_members`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L64)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

`fs` is the only `task_struct` member that refers to the filesystem context, and `init_fs`
is a separate static, so no list head or self-pointer inside `init_task` can read its address.
Exactly one word of the window should equal `&init_fs`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

### When it declines

- *"task_struct.fs: target(s) init_fs not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_fs`, so this is the usual outcome
  there.
- *"task_struct.fs: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.fs: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
