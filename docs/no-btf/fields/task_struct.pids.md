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

# `task_struct.pids`

Before v4.19, each task had an array of PID links called `pids`. Each entry contained a pointer
to a `struct pid` for one PID type. Pakunoda recovers the offset of the first entry on these
kernels.

## At a glance

| | |
|---|---|
| Kernel object | The kernel declared [`task_struct.pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) through v4.18. This member is absent in v6.12. |
| Used when | Without BTF, leg A uses `init_task` as the anchor. |
| Architectures | x86_64, aarch64 and x86_32. The solver measures distances in pointer-sized words. |
| Kernel versions | Before v4.19 (`until=(4, 19)`). From v4.19 onwards, the same target identifies [`task_struct.thread_pid`](task_struct.thread_pid.md). |
| Tier | ORDINAL |
| Emitted to the ISF | No. Pakunoda records the claim in the layout results but omits this member from the `task_struct` type in the profile. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=3`, `inner_words=2`) |

## What it is in the kernel

The kernel replaced `pids` with `thread_pid` and `pid_links` in v4.19. In v4.18, the last
release with `pids`, each
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70) starts with
a two-word `hlist_node` (`next` and `pprev`) followed by the `pid` pointer. The array contains
one entry for each of the three PID types, PID, PGID and SID.

The v4.18 initialiser of `init_task` uses
[`INIT_PID_LINK`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/init_task.h#L49)
for all three elements of
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/init/init_task.c#L114). The macro sets
the node pointers to `NULL` and points `pid` to
[`init_struct_pid`](https://elixir.bootlin.com/linux/v4.18/source/kernel/pid.c#L44). Thus, three
words in `init_task` contain `&init_struct_pid`. Each lies two words from the start of its
entry.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is
`AnchorRule("task_struct", "pids", "init_task", "symbol", ("init_struct_pid",), until=(4, 19), expect=3, ordinal=("pids", None, None), inner_words=2)`.
See the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Check the version.** Apply this rule only to releases before v4.19.
2. **Count hits.** Exactly three words in `init_task` must contain `&init_struct_pid`.
3. **Name the first.** Sort the matches by offset and apply the tuple `("pids", None, None)`.
   Only the lowest offset receives a name. The matches for `pids[1].pid` and `pids[2].pid`
   produce no separate claims.
4. **Step back.** Subtract two pointer widths from the offset of `pids[0].pid` to obtain the
   start of the array. This `ORDINAL` claim has no width.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{below 4.19?} -->|yes| B(read the init_task window)
    A -->|4.19 or later| T[thread_pid rule instead]
    A -->|unknown| X[refused]
    B --> C(look up &init_struct_pid, count equal words)
    C --> D{named, three hits?}
    D -->|yes| E(first hit minus two words)
    E --> F[pids, ORDINAL]
    D -->|no| X
```

The accessor model has no entry for `task_struct.pids` (see
[accessor members](../reference/accessor-members.md)). Thus, leg B cannot supply this offset.

## Details

The leg A page covers [`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and
[ordinal sets](../leg-a-anchors.md#ordinal-sets). Here we examine why the solver requires three
matches and how it uses the first one to locate the array.

### Below 4.19 only

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version and returns the release as a `(major, minor)` pair.

The kernel declared
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) in v4.18 and
[`pids`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1157) in v3.10. In
v4.19, it replaced the array with
[`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) and an
array of `hlist_node` entries. The v6.12 declarations of
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054) and
[`pid_links`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1055) retain
this layout.

**The check.** For
[`AnchorRule("task_struct", "pids", "init_task", "symbol", ("init_struct_pid",), until=(4, 19), expect=3, ordinal=("pids", None, None), inner_words=2)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L173-L183),
the function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts only releases before v4.19. From v4.19 onwards, the solver skips this rule without a
refusal and selects the [`thread_pid`](task_struct.thread_pid.md) rule, which specifies
`since=(4, 19)`.

An unknown release causes a refusal for both rules. For this member, the solver reports
*"task_struct.pids: kernel version unknown"* (see
[`VERSION_UNKNOWN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L60)
and
[`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).

**Why this value.** The upper limit follows the change in v4.19. Without the release check, the
solver could assign an offset to `pids` on a kernel that no longer has this member.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57) and
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Three words equal `&init_struct_pid`

**What is read.** The solver compares each word in the `init_task`
[instance window](../../reference/glossary.md#instance-window) with the kallsyms address of
[`init_struct_pid`](https://elixir.bootlin.com/linux/v4.18/source/kernel/pid.c#L44). No port
defines an alias and the layout leg cannot derive the address. If the table lacks the name,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"task_struct.pids: target(s) init_struct_pid not in kallsyms"* before counting matches.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly three. For any other count, the solver lists the offsets and reports
*"task_struct.pids: expected 3 symbol hit(s) in init_task, found N (…)"*. It makes no claim.

**Why this value.** On these kernels,
[`PIDTYPE_MAX`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L12) is 3,
corresponding to PID, PGID and SID. The initialiser uses
[`INIT_PID_LINK`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/init_task.h#L49)
for all three elements of
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/init/init_task.c#L114). Each `pid`
pointer contains `&init_struct_pid`. Thus, the rule specifies `expect = 3`.

In v2.6.26, the node's
[`pprev`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L92)
contained `&init_struct_pid.tasks[type].first`. Since
[`tasks`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/pid.h#L61) follows the
`count` word, the pointer refers to a location inside the structure. Only the address of the
first byte matches. In v4.18, `pprev` is NULL. For other possible matches, see the list of
[decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Pinned by.** For an incorrect count, see
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(`cred`). The test
[`test_ordinal_rules_name_exactly_expect_positions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L31)
checks the number of positions in an ordinal rule.

### Stepping back two words

**What is read.** The solver uses the three matches in ascending order of offset. It reads no
further bytes.

**The check.** The tuple `("pids", None, None)` assigns a name only to the first match. The
function
[`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451)
subtracts two pointer widths (`inner_words = 2`) from its offset. Since `inner_words` is set,
[`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)
returns no width. The `ORDINAL` claim retains the evidence `init_task+0x… == &init_struct_pid`.

**Why this value.** In each
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70), the two
words of the `hlist_node` (`next` and `pprev`) precede the `pid` pointer. Thus, `pids[0].pid`
starts two words into the array. The solver makes no claim about the total width of the three
entries.

Only the array order identifies the first match as `pids[0].pid`. The claim therefore has tier
`ORDINAL`.

**Illustration.**
![Before v4.19, each of the three pid_link entries in init_task.pids has a two-word hlist_node followed by a pointer to init_struct_pid. The array starts two words before the first matching pointer.](../../assets/diagrams/anchor-pids-links.svg)

**Worked example.** In the synthetic x86_64 kernel for v3.10
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
the three matches lie at `+0xd0`, `+0xe8` and `+0x100`. Subtracting two 8-byte words from
`+0xd0` gives `+0xc0`, the offset of `pids`. The `ORDINAL` claim has no width. The solver makes
no claim for `thread_pid`.

**Pinned by.** [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188).

### Order witness

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`pids` follows `ptrace_entry`. If the `EXACT` offsets contradict the declaration order,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim, including `pids`
([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)).
The layout leg also skips the population stage and leg B
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
Leg B cannot claim `pids` in either case.

**Why this value.** The solver assumes the upstream order when it assigns the lowest offset to
the first array entry (see the [order witness](../../reference/glossary.md#order-witness)).

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** The test
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
covers the effect on `real_parent` and `parent`. For the check that skips leg B, see
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

## Why the answer is unique

The initialiser writes three pointers to `init_struct_pid`. The solver requires exactly three
matches and refuses the assignment for two or four. It uses the order of the array entries to
identify the lowest offset as `pids[0].pid`. Thus, the claim has tier `ORDINAL`. If the
[order witness](../index.md#the-randstruct-check) finds that the `EXACT` offsets contradict the
declaration order, the solver withholds the claim.

### When it declines

- *"task_struct.pids: kernel version unknown"* The solver cannot check the upper release limit.
- *"task_struct.pids: target(s) init_struct_pid not in kallsyms"* The table lacks the address of
  `init_struct_pid`.
- *"task_struct.pids: expected 3 symbol hit(s) in init_task, found … (…)"* The number of
  matching words differs from three.
- *"init_task: not in kallsyms"* The solver has no address for `init_task`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
