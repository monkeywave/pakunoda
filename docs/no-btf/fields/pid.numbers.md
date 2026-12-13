---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `pid.numbers`

The `numbers` array at the end of `struct pid` contains one entry per PID namespace level. Each
`struct upid` entry holds a PID number and a namespace pointer. To locate the array, Pakunoda
searches `init_struct_pid` for the word that points to `init_pid_ns` and moves back one word.

The contract for `linux.pidhashtable.PIDHashTable` in `core/vol3_contract.py` lists `numbers` as
an optional member of `pid`.

## At a glance

| | |
|---|---|
| Kernel object | [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) in [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55), an array of [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) |
| Used when | Without BTF, leg A needs the addresses of `init_struct_pid` and `init_pid_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer `upid.ns` follows the `int` field `upid.nr` at an offset of one pointer width. On 64-bit ports, 4 bytes of padding separate them. The claim omits the width because the array length is unknown. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `inner_words=1`) |

Pakunoda records the claim with the layout results. The emitter does not write any `pid` members
to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The idle task uses the static `struct pid`
[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49). In the
first entry of [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L57), the
initialiser sets `nr` to 0 and
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) to `&init_pid_ns`. Since
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) declares
[`nr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L51) first and
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) second, the
namespace pointer lies one word from the start of the array.

From v4.19 onwards, the task refers to `init_struct_pid` through
[`task_struct.thread_pid`](task_struct.thread_pid.md). Earlier releases use
[`task_struct.pids`](task_struct.pids.md). The
[`init_pid_ns` symbol page](../../no-kallsyms/symbols/init_pid_ns.md) describes the namespace.

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_struct_pid in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The `symbol` rule
`AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1)`
requires one match and applies to all supported releases (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md#counting)
explains how `inner_words` adjusts the offset.

1. Use `_scan_window` to read the pointer-sized words from `init_struct_pid` up to the next
   symbol in the table or `WINDOW_CAP` (16 KiB). Apply `arch.mask_pointer` to each non-NULL
   value.
2. Collect the words that contain the address of `init_pid_ns` with `_symbol_hits`.
3. Require a single match. The function `_claim` subtracts one pointer width (`inner_words = 1`)
   from the offset of `numbers[0].ns`. This gives the start of `numbers` with tier `EXACT`. The
   evidence `init_struct_pid+0x… == &init_pid_ns` retains the offset of the matching word, one
   word after the start of the array.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read the init_struct_pid window) --> B{init_pid_ns named?}
    B -->|yes| C(count words equal to init_pid_ns)
    C --> D{one hit?}
    D -->|yes| E[EXACT: hit minus one word]
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The accessor model for [Leg B](../leg-b-code-offsets.md) lists one x86_64 function and no
aarch64 function that accesses `pid.numbers` (see
[accessor members](../reference/accessor-members.md)). Two independent functions must agree. A
single vote therefore results in a refusal.

## Details

The leg A page covers
[where the instance address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits and `inner_words`](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and possible
[decoys](../leg-a-anchors.md#decoys). Here we examine why the namespace pointer identifies the
start of `pid.numbers` one word earlier.

### Reading `init_struct_pid` and naming `init_pid_ns`

**What is read.** Starting at `init_struct_pid`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The symbol table is the only source for `init_struct_pid`. Although the layout leg can derive
`init_cred`, it has no derivation for `init_struct_pid`. The kernel does not export the latter
symbol either. With a [text-only table](../../reference/glossary.md#kallsyms-all), the solver
therefore reports *"init_struct_pid: not in kallsyms"* and skips all rules for this instance
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212)).

The array [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68)
contains entries of type
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50). Since
v6.5, it has been a flexible array. Earlier kernels declared
[`numbers`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/pid.h#L70) as
`numbers[1]`. The kernel introduced
[`numbers`](https://elixir.bootlin.com/linux/v2.6.24/source/include/linux/pid.h#L64) with PID
namespaces in v2.6.24. In v2.6.23, `struct pid` still contained a single `int` field,
[`nr`](https://elixir.bootlin.com/linux/v2.6.23/source/include/linux/pid.h#L47).

**The check.** The rule
[`AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L240)
specifies `init_pid_ns` as the target and sets both `expect` and `inner_words` to 1. With no
`since` or `until` limit, the rule also applies when the release is unknown.

If the table lacks the target address, the solver reports *"pid.numbers: target(s) init_pid_ns
not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
The kernel exports
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) through
[`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L94), so the
[`__ksymtab` carve](../../no-kallsyms/index.md#ksymtab-carve) can supply this address. The
solver still needs the address of `init_struct_pid`.

**Why this value.** The initialiser supplies the target, and all anchors share the same window
limit. The rule needs no additional threshold.

**Pinned by.** The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers a missing instance (`init_cred`). All instances use the same check. For a missing target,
see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`task_struct.sched_class`).

### One word equals `&init_pid_ns`, one word in

**What is read.** The solver compares each word in the window with the address of `init_pid_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one. To obtain the `EXACT` offset of `numbers`,
[`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451)
subtracts one pointer width from the matching offset. The rule uses `inner_words` and does not
determine where the array ends. Consequently,
[`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)
returns no width.

With zero or several matches, the solver lists the candidate offsets and reports *"pid.numbers:
expected 1 symbol hit(s) in init_struct_pid, found N (…)"*.

**Why this value.** The layout of
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50)
determines `inner_words = 1`. Its first member,
[`nr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L51), is an `int`. The
pointer [`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) follows at
the next pointer boundary. On a 64-bit port, 4 bytes of padding place the pointer at offset 8.
For x86_32, the offset is 4. Through v4.14, the `hlist_node`
[`pid_chain`](https://elixir.bootlin.com/linux/v4.14/source/include/linux/pid.h#L57) followed
`ns`. This changed the entry size without affecting the offset of `ns`.

The initialiser fills one entry at level 0, where it sets
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) to `&init_pid_ns`. Thus,
`expect = 1`. In v2.6.24, the macro
[`INIT_STRUCT_PID`](https://elixir.bootlin.com/linux/v2.6.24/source/include/linux/init_task.h#L92)
initialised the same entry.

The other pointers belong to the `tasks` hlist heads. They are NULL in v6.12. In v2.6.24, they
pointed to `init_task.pids[type].node` within `init_task`. Neither value can match
`&init_pid_ns`. For other possible matches, see the list of [decoys](../leg-a-anchors.md#decoys)
on the leg A page.

**Illustration.** ![At the end of init_struct_pid, numbers[0].nr occupies one word with padding.
The next word, numbers[0].ns, points to init_pid_ns. The solver moves back one word to the start
of numbers.](../../assets/diagrams/anchor-pid-numbers-upid.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`init_struct_pid` occupies ten mapped words. Only word 8, at `+0x40`, contains `&init_pid_ns`.
Subtracting 8 bytes gives `+0x38`, the offset of `pid.numbers`. This `EXACT` claim has no width.
The evidence still identifies the matching word, `init_struct_pid+0x40 == &init_pid_ns`.

**Pinned by.** [`test_pid_numbers_is_one_word_before_its_namespace_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L231)
and [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104).

## Why the answer is unique

In the reference layout, the initialiser of `init_struct_pid` sets the reference count, the
empty `tasks` hlist heads, the level and one entry in `numbers`. Only that entry contains a
pointer to `init_pid_ns`. The layout of `struct upid` then determines the array offset. If a
second word matches, the solver rejects both candidates.

### When it declines

- *"init_struct_pid: not in kallsyms"* The solver has no address for this instance and skips its
  rules. This occurs with a text-only table (`CONFIG_KALLSYMS_ALL=n`) because the kernel does
  not export `init_struct_pid` and the layout leg cannot derive it.
- *"pid.numbers: target(s) init_pid_ns not in kallsyms"* The table lacks the address of
  `init_pid_ns`.
- *"pid.numbers: expected 1 symbol hit(s) in init_struct_pid, found N (…)"* Either no word or
  several words contain `&init_pid_ns`. The diagnostic lists the candidate offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py) (`_claim`, `inner_words`)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py) (`test_pid_numbers_is_one_word_before_its_namespace_pointer`)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
