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

The pointer `fs` refers to the task's filesystem context (`struct fs_struct`), which contains
the root and working directory. To recover the offset of `fs`, Pakunoda searches `init_task` for
the one word that points to `init_fs`.

The contracts for `linux.proc.Maps` and `linux.malware.malfind.Malfind` in
`core/vol3_contract.py` list `task_struct.fs`. To determine the name of a virtual memory area
(VMA), these plugins start at `fs->root`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141) |
| Used when | Without BTF, leg A uses `init_task` and the address of `init_fs` from kallsyms. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | Yes. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The kernel defines
[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) as a global
`fs_struct`. The idle task
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) refers to it
through [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125). At fork,
`copy_fs` either copies the context or shares it. Thus, only the idle task is guaranteed to
retain `&init_fs` (see the [symbol page](../../no-kallsyms/symbols/init_fs.md)).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "fs", "init_task", "symbol", ("init_fs",))`. This `symbol` rule
requires one match, uses the matching word itself (`inner_words = 0`) and has no release limits
(see [anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md)
describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain the target name, `init_fs`, and any aliases in
   `required_symbol_aliases` for this port. Look up their addresses in the symbol table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `fs`. This `EXACT`
   claim spans one pointer and carries the evidence `init_task+0x… == &init_fs`.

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

For `task_struct.fs`, the model for [Leg B](../leg-b-code-offsets.md) lists four x86_64
functions and four aarch64 functions (see [accessor members](../reference/accessor-members.md)).
The [merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code` and retains
tier `EXACT`. If the offsets differ, it drops both claims.

## Details

The leg A page explains [how far the window reads](../leg-a-anchors.md#anchor-window), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver counts matches (see
[counting hits](../leg-a-anchors.md#counting)). Here we examine which words identify `fs` and
how the solver checks the resulting offset.

### Reading `init_task` and naming `init_fs`

**What is read.** Starting at `init_task`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The member [`fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141) has
type `struct fs_struct *`. In v3.10, the declaration of
[`fs`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1209) was the same.
The initialiser sets [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125)
to `&init_fs`. In v2.6.26, the `INIT_TASK` macro already set
[`fs`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L159) this way.

The file `fs/fs_struct.c` defines
[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) as a global. In
v2.6.26, the architecture-specific `init_task.c` defined
[`init_fs`](https://elixir.bootlin.com/linux/v2.6.26/source/arch/x86/kernel/init_task.c#L13) as
`static`.

**The check.** The rule
[`AnchorRule("task_struct", "fs", "init_task", "symbol", ("init_fs",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L161)
specifies `init_fs` as the target, with `expect` set to 1 and `inner_words` to 0. Without a
`since` or `until` limit, the rule applies even when the release is unknown.

The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port lists `init_fs` in `required_symbol_aliases`. Thus, the rule uses only the original name
(see
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)).
If the symbol table lacks the target address, the solver reports *"task_struct.fs: target(s)
init_fs not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before counting matches.

The layout leg has no derivation for `init_fs`. With a text-only table, this rule therefore
reports the missing target.

**Why this value.** The initialiser supplies the target, and all anchors share the same window
limit. The rule needs no additional threshold.

**Pinned by.** For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`). The test
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)
covers a rule without an alias (`fs`).

### One word equals `&init_fs`

**What is read.** The solver compares each word in the window with the address of `init_fs`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one. Since `inner_words = 0`, the matching offset gives the position of `fs`.
This `EXACT` claim spans one pointer. The evidence reads `init_task+0x… == &init_fs`.

For any other count, the solver lists the candidate offsets and reports *"task_struct.fs:
expected 1 symbol hit(s) in init_task, found N (…)"*. It makes no claim.

**Why this value.** The initialiser writes `&init_fs` to a single member. Thus, the rule
specifies `expect = 1`. A pointer must refer to the first byte of `init_fs` to match.

In `init_fs` itself, [`seq`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L166)
holds `&init_fs.lock` with `CONFIG_LOCKDEP` or `CONFIG_PREEMPT_RT` enabled
([`__SEQ_LOCK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock_types.h#L57)).
This word lies outside the `init_task` window and cannot contribute to the count. For other
possible matches, including words in the next object, tagged pointers and per-CPU offsets, see
the list of [decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.** In the `fs` row of the figure under *What it is in the kernel*, one word
matches the named address. This gives one `EXACT` claim.

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`comm` starts at `+0x130`. Five consecutive pointers follow it. Their offsets are `+0x140` for
`fs`, `+0x148` for `files`, `+0x150` for `nsproxy`, `+0x158` for `signal` and `+0x160` for
`sighand`.

Only the word at `+0x140` contains `&init_fs`. The solver assigns `task_struct.fs` an offset of
`+0x140`, a width of 8 bytes and tier `EXACT`.

**Pinned by.** The test
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
checks the `EXACT` tier for `fs`, and
[`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137)
verifies the evidence `init_task+0x140 == &init_fs`. In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for `cred`.

### Order witness and merge

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`fs` lies between `comm` and `files`. The function
[`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
requires the `EXACT` offsets to increase strictly in declaration order. If they do not, the
solver reports *"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT
suspected"*. It withholds all `ORDINAL` claims and skips the population stage and leg B. The
solver retains every `EXACT` claim, including `fs`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

If the order check passes, [leg B](../leg-b-code-offsets.md) can also supply this offset. The
model lists four x86_64 functions and four aarch64 functions (see
[accessor members](../reference/accessor-members.md)). When both legs agree, the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) records `anchor+code`. If the offsets differ,
it reports *"task_struct.fs: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** The solver identifies `fs` by its value, independently of the declaration
order. The [order witness](../../reference/glossary.md#order-witness) can therefore use this
offset to check that order.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). The declaration places `comm` before `fs`. With `comm@0x2c0`
and `fs@0x1a0`, the offsets decrease. The refusal identifies the pair as *"comm@0x2c0 precedes
fs@0x1a0"*.

**Pinned by.** [`test_an_inversion_names_the_two_offending_members`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L64)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

Only `fs` in `task_struct` refers to the filesystem context. Since `init_fs` is a separate
static object, neither a list head nor a pointer back into `init_task` can supply its address.
If a second word contains `&init_fs`, the solver rejects both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of `fs`.

### When it declines

- *"task_struct.fs: target(s) init_fs not in kallsyms"* The table lacks the target address. This
  is the usual result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), which omits `init_fs`.
- *"task_struct.fs: expected 1 symbol hit(s) in init_task, found N (…)"* Either no word or
  several words contain `&init_fs`. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.
- *"task_struct.fs: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
