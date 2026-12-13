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

The pointer `thread_pid` refers to the task's `struct pid`, which contains its PID numbers at
each namespace level. In v4.19, the kernel replaced the `pids[]` array. From this release
onwards, the anchor in leg A can recover the offset of `thread_pid`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054) |
| Used when | Without BTF, leg A uses `init_task` as the anchor. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v4.19 (`since=(4, 19)`). On earlier releases, the same target identifies [`task_struct.pids`](task_struct.pids.md). |
| Tier | EXACT |
| Emitted to the ISF | Yes, as a pointer to `struct pid`. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

## What it is in the kernel

The kernel introduced
[`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) in
v4.19. In `init_task`, the static initialiser sets
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143) to
`&init_struct_pid`. The idle task's
[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) retains its
address for the lifetime of the system, so the pointer in a memory image still contains this
value.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is
`AnchorRule("task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19))`.
See the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Check the version.** Apply this anchor rule to v4.19 and later releases.
2. **Read the window.** Read the pointer-sized words in `init_task` up to the next indexed
   symbol or the window limit. Apply the architecture's pointer mask to each non-NULL value.
3. **Resolve the target.** Look up the address of `init_struct_pid` in kallsyms.
4. **Count hits.** Exactly one word must contain `&init_struct_pid`.
5. **Claim.** Assign the matching offset to `thread_pid`. The `EXACT` claim spans one pointer.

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

On x86_64 and aarch64, leg B can run even if the kernel release is unknown. Its model lists
several functions that access `task_struct.thread_pid` (see
[accessor members](../reference/accessor-members.md)). If both legs find the same offset, the
[merge](../index.md#the-merge-rule) retains one claim and records both sources. If the offsets
differ, it drops both claims.

## Details

The leg A page covers [version bounds](../leg-a-anchors.md#version-bounds),
[how far the scan reads](../leg-a-anchors.md#anchor-window),
[`symbol` rules](../leg-a-anchors.md#kind-symbol) and
[counting hits](../leg-a-anchors.md#counting). Here we examine why the rule changes at v4.19 and
which words can resemble `thread_pid`.

### The 4.19 split

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version and returns the release as a `(major, minor)` pair.

The member
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054) is a
pointer. In v4.19, the kernel introduced
[`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) when it
replaced the [`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778)
array of `pid_link` entries.

**The check.** The rule
[`AnchorRule("task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L170-L172)
specifies one target, `expect = 1` and `inner_words = 0`. Its lower limit is `since=(4, 19)`. It
has no `until` limit.

The function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts releases from v4.19 onwards. For earlier kernels, the solver skips this rule without a
refusal and selects the [`task_struct.pids`](task_struct.pids.md) rule, which uses the same
target. If the release is unknown, it refuses both rules with *"… kernel version unknown"*
([`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263)).

**Why this value.** The kernel changed the layout in v4.19. Both rules search for
`&init_struct_pid`, but the expected count depends on the release. Earlier kernels have three
`pid_link` entries. From v4.19 onwards, only one pointer remains. Applying the wrong rule could
give a count refusal or an offset for a member that does not exist.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57)
and [`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Reading `init_task` and naming the target

**What is read.** Starting at
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65),
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) in pointer-sized words.
The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each non-NULL value, the reader applies the architecture's pointer mask. An unreadable word
ends this sequence of reads.

**The check.** If kallsyms lacks `init_struct_pid`,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports the missing target before counting matches. No architecture defines an alias and the
layout leg cannot derive the address. Thus, a text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) leads to a refusal at this
step.

The layout leg also scans `init_struct_pid` as one of its six instances. The
[`pid.numbers`](pid.numbers.md) rule uses this window (see
[instance addresses](../leg-a-anchors.md#instance-addresses)).

**Why this value.** The static initialiser sets
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143) to
`&init_struct_pid`. While the system runs, the address of
[`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) remains
constant. Since the initialiser writes this address only once, the rule expects one match. No
threshold applies.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

### One word, one hit

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares the words in the window with the address of `init_struct_pid`.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It assigns the matching offset to `thread_pid`. The `EXACT` claim
spans one pointer and carries the evidence `init_task+0x… == &init_struct_pid`.

**The discriminator.** The pointer `thread_pid` refers to the *base* of `init_struct_pid`, where
the reference count
[`count`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L57) resides. The
lists for the individual PID types start further into the structure, at
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L63).

**Decoys.** A linked node in `task_struct.pid_links` can refer to a `tasks` head inside a
`struct pid`. Such a pointer contains an interior address and cannot match the base. The array
[`pids`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L39) in `init_signals`
also contains pointers to `init_struct_pid`. These belong to a separate static object outside
the normal `init_task` window. If the window includes a second match, the solver rejects both
candidates.

**Worked example.** The synthetic kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
stores `&init_struct_pid` in word 24 of `init_task`. On v4.19 or later with 8-byte pointers, the
solver assigns `task_struct.thread_pid` an offset of `+0xc0`, a width of 8 bytes and tier
`EXACT`.

With `pids_array=True`, the same builder writes three copies of the address. Each pointer lies
two words into a three-word `pid_link`. For v3.10, the solver then claims `pids` and skips
`thread_pid`.

When available, the `EXACT` offset of `thread_pid` contributes to the
[order witness](../../reference/glossary.md#order-witness). Its position in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34)
lies between `ptrace_entry` and `real_cred`.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
checks the offsets in the synthetic kernel. For the earlier array, see
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188).
The tests
[`test_the_two_pid_spellings_sit_between_ptrace_entry_and_real_cred`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L164)
and
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
cover declaration order and claim tiers, respectively.

## Why the answer is unique

Only `thread_pid` in `init_task` points to the base of `init_struct_pid`. Other references occur
in the `struct pid` object itself or in separate static objects. If the window extends far
enough to include a second match, the solver refuses the assignment.

### When it declines

- *"task_struct.thread_pid: kernel version unknown"* The solver cannot check the lower release
  limit.
- *"task_struct.thread_pid: target(s) init_struct_pid not in kallsyms"* The table lacks
  `init_struct_pid`. This occurs with a text-only table (`CONFIG_KALLSYMS_ALL=n`), and the
  layout leg has no derivation for this target.
- *"task_struct.thread_pid: expected 1 symbol hit(s) in init_task, found … (…)"* Either no word
  or several words contain `&init_struct_pid`.
- *"init_task: not in kallsyms"* The solver has no address for `init_task`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
