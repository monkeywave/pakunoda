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

# `task_struct.thread_pid`

`thread_pid` points at the task's `struct pid`, the object that carries its PID numbers in
every namespace. Pakunoda pins it from 4.19 onwards, where it replaced the `pids[]` array.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32. The rule compares pointer-sized words; the width follows the pointer size. |
| Kernel versions | from 4.19 (rule `since=(4, 19)`); before that the same fact pins [`task_struct.pids`](task_struct.pids.md) |
| Tier | EXACT |
| Emitted to the ISF | yes, typed as a pointer to `struct pid` |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

## What it is in the kernel

The member was introduced in 4.19
([`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782)).
The static initialiser of `init_task` sets
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143) to
`&init_struct_pid`, the idle task's statically allocated
[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49).
That object keeps its address for the life of the system, so the word still reads
`&init_struct_pid` in a memory image.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "thread_pid", "init_task", "symbol",
("init_struct_pid",), since=(4, 19))`; see the [anchor rules](../reference/anchor-rules.md)
table and [Leg A: static anchors](../leg-a-anchors.md).

1. **Check the version.** The rule applies only when the kernel release is 4.19 or later.
2. **Resolve the target.** The address of `init_struct_pid` comes from kallsyms.
3. **Read the window.** Every pointer-sized word of `init_task`, up to the next kallsyms
   symbol (or the window cap), is read and passed through the architecture's pointer mask.
4. **Count hits.** Each word equal to `&init_struct_pid` is a hit. Exactly one is required.
5. **Claim.** The hit's offset is `thread_pid`, one pointer wide, tier `EXACT`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{release 4.19+?} -->|unknown| X[declined]
    A -->|no| P[pids rule instead]
    A -->|yes| B(read init_task window, mask words)
    B --> C(look up &init_struct_pid, count equal words)
    C --> D{named, 1 hit?}
    D -->|no| X
    D -->|yes| E[EXACT claim at that offset]
```

Leg B can claim the member too on x86_64 and aarch64: the accessor model names
`task_struct.thread_pid` in several functions per architecture
([accessor members](../reference/accessor-members.md)). When both legs claim it,
the [merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops
the member if they disagree.

## Details

The three steps below follow the chart. The machinery they share with every `symbol` rule is
explained once on the leg A page: [version bounds](../leg-a-anchors.md#version-bounds),
[how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol) and [counting hits](../leg-a-anchors.md#counting).
This section covers what is specific to `thread_pid`: its version split, its rule line, and the
words that could be mistaken for it.

### The 4.19 split

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)).
The member is the pointer
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054). It
first appears in 4.19
([`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782)),
where it replaced the
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) array of
`pid_link` entries.

**The check.** The rule line is
[`AnchorRule("task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L170-L172):
one target, `expect` 1, no inner words, `since` 4.19, no `until`.
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps it when the release is 4.19 or later. Below 4.19 it is skipped without a refusal and the
[`task_struct.pids`](task_struct.pids.md) rule runs instead, against the same target. With no
release at all, both rules are refused as *"… kernel version unknown"*
([`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263)).

**Why this value.** 4.19 is the release where the kernel changed the member, not a tuned bound.
The two rules match the same word value, `&init_struct_pid`, but expect different counts: one
pointer from 4.19, three `pid_link` entries before it. Applying the wrong one would refuse on the
count or pin a member that does not exist, so the version decides.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57)
and [`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Reading `init_task` and naming the target

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65): every
pointer-sized word from its base to the next kallsyms symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes, each passed through the
architecture's pointer mask
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).

**The check.** `init_struct_pid` must be in kallsyms; otherwise the rule is refused as unnamed
before any word is counted
([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).
No architecture adds a spelling for it and no derived name supplies it, so a text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) refuses here.
`init_struct_pid` is also one of the six instances the leg scans, for the
[`pid.numbers`](pid.numbers.md) rule
([instance addresses](../leg-a-anchors.md#instance-addresses)).

**Why this value.** The static initialiser writes it once:
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143) is
`&init_struct_pid`, defined at
[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49). The object
is static, so the address does not change while the system runs. The count of 1 is that one
initialiser; no threshold is involved.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The window's words, compared with the address of `init_struct_pid`
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).

**The check.** Exactly one word must equal it
([`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)).
That word becomes an `EXACT` claim, one pointer wide, with evidence
`init_task+0x… == &init_struct_pid`.

**The discriminator.** `thread_pid` stores the *base* of `init_struct_pid`. The base holds the
reference count [`count`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L57);
the per-type task lists start further in, at
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L63).

**Decoys.** The `pid_links` hash nodes in `task_struct` would, if linked, point at a `tasks` head
inside a `struct pid`, an interior address, not the base. The [`pids`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L39) of `init_signals`
also hold `&init_struct_pid`, but they live in a different static, outside the `init_task`
window. A second hit would mean the window ran into something else, and the rule refuses rather
than picks.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
writes `&init_struct_pid` into word 24 of `init_task`. For a 4.19 or later release with 8-byte
pointers that is +0xc0, and the solver claims `task_struct.thread_pid` at +0xc0, width 8,
`EXACT`. The same builder with `pids_array=True` writes three copies, two words into each
three-word `pid_link`; a 3.10 release then claims `pids` and leaves `thread_pid` unclaimed. The
`EXACT` pin joins the [order witness](../../reference/glossary.md#order-witness) between
`ptrace_entry` and `real_cred`
([`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34)).

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188),
[`test_the_two_pid_spellings_sit_between_ptrace_entry_and_real_cred`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L164)
and [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111).

## Why the answer is unique

`init_task` holds exactly one pointer to `init_struct_pid`. The other references to that
object live in its own `struct pid` and in other statics, not inside `init_task`. A second
hit would mean the window ran into something else, and that is a refusal, not a pick.

### When it declines

- No kernel version: *"task_struct.thread_pid: kernel version unknown"*.
- kallsyms does not name `init_struct_pid`, as on a text-only table (`CONFIG_KALLSYMS_ALL=n`):
  *"task_struct.thread_pid: target(s) init_struct_pid not in kallsyms"*. No derivation fills
  this name in.
- Zero or several hits: *"task_struct.thread_pid: expected 1 symbol hit(s) in init_task,
  found … (…)"*.
- `init_task` itself has no address: *"init_task: not in kallsyms"*.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
