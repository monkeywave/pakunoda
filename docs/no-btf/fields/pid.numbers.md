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

The array at the end of `struct pid` that holds the PID number once per namespace level, each
entry a `struct upid` of a number and a namespace pointer. Pakunoda pins its start one word before
the word of `init_struct_pid` that equals the address of `init_pid_ns`.

The `linux.pidhashtable.PIDHashTable` contract in `core/vol3_contract.py` lists
`pid.numbers` among its optional `pid` members.

## At a glance

| | |
|---|---|
| Kernel object | [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) in [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55), an array of [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) |
| Used when | no BTF; leg A anchors on `init_struct_pid`, and kallsyms names `init_pid_ns` |
| Architectures | x86_64, aarch64 and x86_32. `upid.nr` is an `int` and `upid.ns` a pointer aligned after it, so `ns` is one pointer-sized word in on every port (after 4 bytes of padding on 64-bit). The claim carries no width: the array's length is not known. |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `inner_words=1`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `pid` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) is the static `struct pid` of the idle
task. Its initialiser fills the first entry of [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L57)
with `nr = 0` and [`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) `= &init_pid_ns`. In
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50),
[`nr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L51) comes first and
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) second, so the namespace pointer sits one word
into the array. The task points at this object through
[`task_struct.thread_pid`](task_struct.thread_pid.md) (from 4.19) or
[`task_struct.pids`](task_struct.pids.md) (before). The
[`init_pid_ns` symbol page](../../no-kallsyms/symbols/init_pid_ns.md) covers the namespace.

![init_task's words matched against named symbol addresses, each match pinning one member; init_struct_pid is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1)`:
kind `symbol`, expect 1, one inner word, no version window
([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md#counting) explains `inner_words`.

1. `_scan_window` reads `init_struct_pid` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `_symbol_hits` collects every word equal to the address of `init_pid_ns`.
3. Exactly one hit is required. `_claim` moves it back by `inner_words` pointer-sized words, so
   the `EXACT` claim lands on the start of `numbers`, not on `numbers[0].ns`. The evidence
   keeps the matched word, `init_struct_pid+0x… == &init_pid_ns`, which is one word past the
   claimed offset.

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

[Leg B](../leg-b-code-offsets.md) cannot claim `pid.numbers`: the accessor model names
it in 1 x86_64 function and no aarch64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

## Details

The two steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where the instance address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits and `inner_words`](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the shared
[decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `pid.numbers`.

### Reading `init_struct_pid` and naming `init_pid_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_struct_pid`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
Unlike `init_cred`, this instance has one source: the run's symbol table. The leg derives no
`init_struct_pid`, and the kernel does not export it, so on a
[text-only table](../../reference/glossary.md#kallsyms-all) every rule on it stops at
*"init_struct_pid: not in kallsyms"*
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212)).
The member is the array [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68)
of [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50), a
flexible array since 6.5 and `numbers[1]` before
([`numbers`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/pid.h#L70)). It arrived with
PID namespaces in 2.6.24 ([`numbers`](https://elixir.bootlin.com/linux/v2.6.24/source/include/linux/pid.h#L64));
2.6.23 kept a single `int nr` in `struct pid` instead
([`nr`](https://elixir.bootlin.com/linux/v2.6.23/source/include/linux/pid.h#L47)).

**The check.** The rule is
[`AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L240):
target `init_pid_ns`, `expect` 1, `inner_words` 1, no `since` or `until`, so it runs even when the
kernel version is unknown. When the symbol table has no address for the target, the rule stops
with *"pid.numbers: target(s) init_pid_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) is
[`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L94)ed, so the
[`__ksymtab` carve](../../no-kallsyms/index.md#ksymtab-carve) can name it, but without a named
`init_struct_pid` that does not help.

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the array, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(shown on `init_cred`; every instance takes the same path) and
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `task_struct.sched_class`).

### One word equals `&init_pid_ns`, one word in

**What is read.** Every word of the window, compared with the address of `init_pid_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. [`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451)
then places the claim at the hit's offset minus 1 × the pointer size, tier `EXACT`, and
[`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)
gives it no width, because a rule with `inner_words` does not know where the member ends. Zero
hits or two and more give *"pid.numbers: expected 1 symbol hit(s) in init_struct_pid, found N (…)"*
with the candidate offsets.

**Why this value.** `inner_words` is 1 because of the layout of
[`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50):
[`nr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L51), an `int`, comes
first, and [`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) follows
at the next pointer-aligned offset: 8 bytes in on a 64-bit port (4 bytes of padding), 4 bytes in on
x86_32. Up to 4.14 a [`pid_chain`](https://elixir.bootlin.com/linux/v4.14/source/include/linux/pid.h#L57)
`hlist_node` followed `ns`; it changed the entry's size, not where `ns` sits. `expect` is 1 because
the initialiser fills one entry, [`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59)
`= &init_pid_ns`, at level 0. In 2.6.24 the same entry sits in the
[`INIT_STRUCT_PID`](https://elixir.bootlin.com/linux/v2.6.24/source/include/linux/init_task.h#L92)
macro. The other pointers there are the `tasks` hlist heads: NULL in v6.12, and in 2.6.24 the
addresses of `init_task.pids[type].node`, which point into `init_task`, never at `init_pid_ns`.
The decoys of every window are on the shared [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** ![The last words of init_struct_pid: numbers[0].nr padded to a word, then numbers[0].ns equal to the address of init_pid_ns; the claim steps back one word to the start of numbers](../../assets/diagrams/anchor-pid-numbers-upid.svg)

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
on x86_64, `init_struct_pid` maps 10 words and `&init_pid_ns` is written into word 8. The only hit
is at +0x40, so the claim is `pid.numbers` at +0x40 − 8 = +0x38, `EXACT`, with no width, and the
evidence `init_struct_pid+0x40 == &init_pid_ns`.

**Pinned by.** [`test_pid_numbers_is_one_word_before_its_namespace_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L231)
and [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104).

## Why the answer is unique

`init_struct_pid` holds one namespace pointer, in its single `numbers` entry. Its initialiser sets
only the reference count, the empty `tasks` hlist heads, the level and that entry; none of the
other members points at `init_pid_ns`. So exactly one word matches, and the fixed layout of
`struct upid` turns it into one offset. The rule demands one hit and has no tie-break.

### When it declines

- *"init_struct_pid: not in kallsyms"*: the instance has no address, so no `init_struct_pid`
  rule runs. The leg derives no `init_struct_pid` and the kernel does not export it, so this is
  the outcome on a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"pid.numbers: target(s) init_pid_ns not in kallsyms"*: the table does not name
  `init_pid_ns`.
- *"pid.numbers: expected 1 symbol hit(s) in init_struct_pid, found N (…)"*: no word, or more
  than one, equals `&init_pid_ns`. The candidate offsets are listed.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py) (`_claim`, `inner_words`)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py) (`test_pid_numbers_is_one_word_before_its_namespace_pointer`)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
