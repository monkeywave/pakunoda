---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [list walk]
source:
  - src/pakunoda/recovery/layout/derived.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/population.py
tests:
  - tests/unit/recovery/layout/test_derived.py
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_population.py
---

# `kthreadd`

The kernel thread daemon `kthreadd` has PID 2. It creates kernel threads and is their parent.
Without BTF, the layout leg uses its `task_struct` to determine the offsets of
`task_struct.children`, `sibling`, `tasks` and the parent pointers. The address serves only this
internal purpose. Pakunoda omits it from the ISF.

## At a glance

| | |
|---|---|
| Kernel object | the `task_struct` that [`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) points at |
| Used when | The layout leg runs without BTF and the text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) lacks `kthreadd_task`. |
| Architectures | x86_64, aarch64 and x86_32. The rule reads pointer-sized words. No other step depends on the architecture. |
| Kernel versions | Linux 2.6.22 introduced [`kthreadd_task`](https://elixir.bootlin.com/linux/v2.6.22/source/kernel/kthread.c#L20). From this release through v6.12, [`rest_init`](https://elixir.bootlin.com/linux/v2.6.22/source/init/main.c#L426) starts PID 1 before `kthreadd`. |
| Pakunoda function | `recovery.layout.derived.derive_kthreadd` (rule D) |

## What it is in the kernel

The function [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701)
starts the first two tasks after `init_task`. It creates PID 1 with
[`user_mode_thread`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712). The kernel
then starts [`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) as PID
2 and stores its address in
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L727). In the thread
function [`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L739), a
call to [`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744)
sets the name.

For each new thread-group leader, `copy_process` appends an entry to the
[task ring](../../reference/glossary.md#task-ring) (see
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)) and to
the parent's `children` list (see
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571)). Idle
tasks have PID 0 and therefore join neither list (see
[`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)).

Thus, the ring starts with `init_task`, PID 1 and `kthreadd`, in this order. PID 1 and
`kthreadd` are the two children of `init_task`. As the kernel creates `kthreadd` second, its
entry is at the end of `init_task.children`.

The relevant members are
[`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915),
[`task_struct.children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040),
[`task_struct.sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041)
and
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
See the [init_task explainer](../../how-it-works/init-task.md) for the surrounding structure.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

If the table contains `kthreadd_task`, the layout leg reads the pointer at that address and
skips rule D. Otherwise, the rule examines `init_task` without prior knowledge of the layout of
`task_struct`.

1. **[Pin `comm`](../../reference/glossary.md#comm-pinning).** Locate the single occurrence of
   `swapper/0` or `swapper` followed by a NUL in `init_task`. Its offset is the offset of `comm`
   in every task.
2. **Identify possible [live list heads](../../reference/glossary.md#live-list-head).** Look for
   two consecutive words in `init_task` that both contain kernel virtual addresses. Neither
   address may be [image-placed](../../reference/glossary.md#image-placed). Such a pair could
   point to nodes in slab memory.
3. **Follow two links.** For each candidate, follow `next` to the first node, then follow that
   node's `next` pointer to the second.
4. **Check the back-link.** The `prev` pointer of the second node must point to the first.
5. **Read the task name.** Subtract the candidate's offset from the address of the second node.
   At the resulting base plus the offset of `comm`, the bytes must start with `kthreadd\0`.
6. **Count the matches.** Accept the task address only if exactly one candidate passes.

These links lead into slab memory. Following them requires
[Tier B reads](../../reference/glossary.md#tier-a-and-tier-b-reads) through the page tables. If
only Tier A is available, the reader can access the kernel image alone, so the rule cannot
follow the links.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    C(pin idle comm) --> L(live list heads)
    L --> H(two hops, back-link)
    H --> N(reads kthreadd at comm)
    N --> U{one survivor?}
    U -->|yes| R[kthreadd task VA]
    U -->|no| X[declined]
    C -->|0 or 2+ hits| X
```

The static [anchors](../../reference/glossary.md#anchor) use the resulting address as
`*kthreadd_task`. Subtracting this address from exactly one word in `init_task` must give the
offset of a [self-pointing](../../reference/glossary.md#detached-list-head) list in the same
structure. The word is `children.prev`. Since it points to `kthreadd.sibling`, this single match
determines the offsets of both `children` and `sibling`.

If several live lists remain for `tasks`, the anchors require exactly one on which `kthreadd` is
two links from `init_task`.

The population rules identify `kthreadd` independently. It is the third task with a known PID,
in this case 2. If the table contains `kthreadd_task`, the rules use `*kthreadd_task` and check
the sampled task's name. Otherwise, `population._kthreadd_by_comm` requires exactly one task
named `kthreadd` in the sample.

## Details

The following sections explain each step in the chart. See
[Thresholds](../../reference/thresholds.md) for the constants.

### Pinning comm

**What is read.** The [instance window](../../reference/glossary.md#instance-window) starts at
`init_task` and ends at the next symbol in the table or after
[16 KiB](../../reference/thresholds.md#layout-window-cap), whichever comes first (see
[`instance_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L222)).

**The check.** The function
[`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206)
searches for `swapper/0` and `swapper`, each with its terminating NUL (see
[`IDLE_COMM_SPELLINGS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L154)).
A single match determines the offset of `comm` for all tasks. With zero or multiple matches, the
rule reports `KTHREADD_COMM_REFUSAL` (see
[`derived.py#L71`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L71)).

**Why.** The initialiser of `init_task` sets
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to `swapper`. On
SMP kernels from v3.2 onwards, `init_idle` changes this name to `swapper/0` (see
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) in v6.12
and [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) in v3.2).
Including the NUL excludes names such as `swapper_pg_dir` and `swapper/1` (see
[comm pinning](../../reference/glossary.md#comm-pinning)). The entry for the layout leg's window
explains the 16 KiB limit.

![The comm pin: the one NUL-terminated swapper spelling inside init_task's window](../../assets/diagrams/init-task-comm-pin.svg)

**Pinned by.** See `test_comm_pinned_*` in
[`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L259)
and
[`test_kthreadd_refused_without_comm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L411).

### Live list heads

**What is read.** For each pointer-sized word in the window, the rule also examines the next
word.

**The check.** The function
[`_live_list_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L303)
retains an offset if both words contain kernel virtual addresses and neither is image-placed.
The pair could be a [list head](../../reference/glossary.md#list-head) whose `next` and `prev`
point into slab memory. This check requires no member offsets.

**Why.** The kernel allocates the other tasks in slab memory via
[`dup_task_struct`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1101). Thus, a
list that links `init_task` to other tasks has two pointers outside the image. A list head such
as [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) points to
itself. These pointers are [image-placed](../../reference/glossary.md#image-placed), so the
check excludes them. NULLs and counters also fail.

At capture time,
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915) and
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) are
live. Other lists can be live as well. On x86_32, the image window lies within the
[direct map](../../reference/glossary.md#direct-map). A slab pointer within that window counts
as image-placed and is therefore excluded.

**Pinned by.** See
[`test_live_list_offsets_are_tasks_and_children`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L359).

### Two hops and the back-link

**What is read.** The candidate's `next` pointer gives `first`. The Tier B reader follows this
pointer to obtain `second = *first` and then reads `prev` one pointer width after `second`.

**The check.** The function
[`_follow`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L324)
requires `*(second + pointer_size) == first`. It marks the traversal as unreadable if the first
read fails. If the page-table walker failed verification and only
[Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads) is available, none of the
candidates is readable. If at least one candidate exists and all first reads fail, the refusal
ends with *"no candidate hop was readable"* (see
[`UNREADABLE_HINT`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L79)).

**Why.** Since [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701)
creates PID 1 before
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725), the
[task ring](../../reference/glossary.md#task-ring) begins with `init_task`, PID 1 and
`kthreadd`. In a
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193), `prev`
immediately follows `next`. A single additional read therefore suffices to check that the second
node points back to the first. A readable forward pointer alone cannot establish this
relationship.

![Two hops from init_task along tasks reach PID 1's and then kthreadd's tasks node. Along children, the hops reach the sibling nodes, and the base lands two words late](../../assets/diagrams/kthreadd-two-hops.svg)

**Pinned by.** See
[`test_kthreadd_needs_the_back_link`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L383),
[`test_kthreadd_reads_no_comm_when_the_back_link_fails`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L392)
and
[`test_tier_a_only_refuses_kthreadd_as_unreadable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L401).

### The name at comm

**What is read.** The rule requests
[`TASK_COMM_LEN`](../../reference/thresholds.md#task-comm-len) bytes at
`second − offset + comm`.

**The check.** The result must start with `kthreadd\0` (see
[`KTHREADD_COMM`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L54)).
The calculation `second − offset` gives the task base only if the node lies at the same offset
as the candidate in `init_task`.

**Why.** The thread sets its own name with
[`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744).
Following `tasks` leads to `kthreadd.tasks` after two steps. Subtracting the offset of `tasks`
gives the start of the structure.

The `children` list also reaches PID 1 and then `kthreadd`. However, the entries on this list
are the children's `sibling` nodes (see
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571)). Since
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041)
immediately follows `children`, subtraction of the `children` offset gives a base two pointer
widths too high. The subsequent read misses the name.

**Worked example** (illustrative values, 64-bit). As the figure under “Pinning comm” shows,
`comm` lies at `+0x7e8`. The candidates are `tasks` at `+0x4a8` and `children` at `+0x5b0`.

Following `tasks` gives `0xffff8880035a44a8` for the second node. Subtracting `0x4a8` gives the
task base `0xffff8880035a4000`. At offset `+0x7e8`, we read `kthreadd\0`.

Following `children` gives `0xffff8880035a45c0` for `kthreadd.sibling`. Subtracting `0x5b0`
gives `0xffff8880035a4010`. The same read now returns the 16 bytes after `comm`.

**Pinned by.** See
[`test_kthreadd_is_the_third_node_of_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L366).

### One survivor

**What is read.** No further read is necessary.

**The check.** The function
[`derive_kthreadd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L362)
requires a single match. Otherwise, it reports `KTHREADD_REFUSAL` (see
[`derived.py#L75`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L75)).
The anchors use this internal address in
[`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491),
[`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501)
and
[`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544).
It does not appear in the ISF.

**Why.** Without a match, the address is unknown. Several matches leave the choice ambiguous.

**Pinned by.** The test
[`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
uses the `kthreadd_task` entry in the symbol table. When both this entry and the derived address
are missing,
[`test_two_live_lists_without_kthreadd_refuse_the_hop_before_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L476)
checks that the anchors decline. The test
[`test_an_explicit_kthreadd_drives_the_hop_without_kthreadd_task`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L857)
verifies that they can use the derived address alone. No test supplies rule D with two matching
candidates.

## Why the answer is unique

Three conditions must hold together. Both words of the list head must point outside the image.
The second node must point back to the first, and the task at the calculated base must have the
name that `kthreadd` sets for itself.

The terminating NUL in `kthreadd\0` excludes longer names. Rule D accepts the address only if
one list satisfies all three conditions.

Both `tasks` and `children` can reach `kthreadd` in two steps and pass the back-link check. The
name distinguishes them. Only `tasks` reaches a node at the same offset in both tasks. Along
`children`, the second node is `kthreadd.sibling`, so the computed base is two pointer widths
too high and the read at `comm` misses `kthreadd`.

### When it declines

- If the table lacks `init_task`, the rule reports *"kthreadd: kthreadd_task not in kallsyms and
  init_task is not in kallsyms to derive it from"*.
- If the rule cannot locate `comm` uniquely, the message reads *"… expected 1 NUL-terminated
  idle comm ("swapper/0", "swapper") in init_task, found …"*.
- For zero or multiple matches, the reason is *"… expected 1 live list_head in init_task whose
  second hop reads "kthreadd" with a verified back-link, found … live list_head(s)"*. If
  candidates exist but none is readable, as with Tier A alone, the message ends with *"no
  candidate hop was readable"*.
- If the anchors cannot obtain the address of `kthreadd`, they report *"kthreadd_task unreadable
  or not in kallsyms"* for `children`, `sibling`, `tasks`, `ptraced` and `ptrace_entry`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The section on [Leg A: static anchors](../../no-btf/leg-a-anchors.md) describes the members that
depend on `kthreadd`, and the [symbol index](index.md) lists the other names.

## Source and tests

- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
