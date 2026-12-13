---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [list walk]
source:
  - src/pakunoda/recovery/sched_classes.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/symbol_synthesis/symbol_sets.py
tests:
  - tests/unit/recovery/test_sched_classes.py
  - tests/unit/recovery/test_sched_classes_r249.py
  - tests/unit/test_r242_wiring.py
---

# `*_sched_class`

Each task stores the address of its scheduling class in `task_struct.sched_class`. The kernel
defines up to six constant tables of function pointers, namely `stop_sched_class`,
`dl_sched_class`, `rt_sched_class`, `fair_sched_class`, `ext_sched_class` and
`idle_sched_class`.

Volatility's `linux.psscan` searches memory for the addresses of all symbols whose names contain
`_sched_class`. If the symbol table contains none of these names, the plugin returns no rows
(see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `const struct sched_class <name>_sched_class`, each declared by [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499) |
| Used when | The symbol table omits one or more classes. With `CONFIG_KALLSYMS_ALL=n`, kallsyms omits these data symbols (`D`). With `CONFIG_KALLSYMS=n`, there is no table. Pakunoda requires BTF or the research table that `--research` provides. |
| Architectures | x86_64 and aarch64. The method uses the offsets from the type table and has no architecture-specific steps. |
| Kernel versions | All releases with the required type information. Before v5.9, `next` links the classes. From v5.9 onwards, the distance between adjacent classes is constant. The `ext` class requires sched_ext (v6.12 or later). |
| Pakunoda function | `recovery.sched_classes.recover_sched_classes` |

## What it is in the kernel

Each
[`struct sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2378)
contains pointers to functions such as `enqueue_task` and `pick_task`. On v6.12, the
[`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499)
macro assigns a separate section to each class. In the linker script,
[`SCHED_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L129)
places these sections next to each other between
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L131)
and
[`__sched_class_lowest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L138).
From the addresses, the kernel can determine which class has higher priority. The following
table lists the classes in decreasing order of priority.

| Class | Defined in | Runs |
|---|---|---|
| `stop` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/stop_task.c#L97) | Per-CPU stopper threads with the [`thread_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/stop_machine.c#L562) pattern `migration/%u` |
| `dl` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/deadline.c#L3123) | `SCHED_DEADLINE` |
| `rt` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/rt.c#L2630) | `SCHED_FIFO`, `SCHED_RR` |
| `fair` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/fair.c#L13570) | `SCHED_NORMAL`, `SCHED_BATCH`, `SCHED_IDLE` |
| `ext` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/ext.c#L3966) | `SCHED_EXT` tasks and, if configured, all fair tasks |
| `idle` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/idle.c#L516) | Idle tasks, including `init_task`, to which [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675-L7738) assigns this class |

The policy numbers range from
[`SCHED_NORMAL`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L114)
to [`SCHED_EXT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L121).
With v6.12, the kernel introduced the
[`__ext_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L136)
section between `fair` and `idle`. In v6.11,
[`__idle_sched_class`](https://elixir.bootlin.com/linux/v6.11/source/include/asm-generic/vmlinux.lds.h#L136)
still follows `fair` directly.

The order in memory changed twice. Before v5.9,
[`next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1742) links separate
objects in the order `stop`, `dl`, `rt`, `fair` and `idle`. The kernel dropped this member in
v5.9 and placed the objects in reverse order, with `idle` at
[`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L129).
This layout remained in use through v5.18. From v5.19 onwards, the class with the highest
priority has the lowest address.

The module docstring gives v5.10 and v5.15 as examples of the order with `idle` first. When the
classes are contiguous and `ext` is absent, Pakunoda tests both directions, irrespective of the
release number.

To identify the class of a task, Pakunoda reads
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838),
[`policy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L875),
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915) and
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) from
`task_struct`. The presence of
[`scx`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L836) indicates that
the kernel includes `ext`.

## How Pakunoda finds it

Pakunoda obtains the class pointers directly from the tasks. This method requires no instruction
decoder.

1. **Read the layouts from BTF.** Obtain the offsets of `task_struct.tasks`, `sched_class`,
   `policy` and `comm`, and the length of `comm`. Determine the size of `struct sched_class` and
   the offsets of its function pointers. Include `ext` if `task_struct` contains `scx`.
2. **Walk the task ring.** Start at the [recovered `init_task`](init_task.md) and follow
   `tasks.next` for up to 65,536 tasks, including `init_task`. If the ring fails the check,
   start again in each direction. Combine the two partial lists and keep the result only if it
   contains at least eight distinct tasks.
3. **Assign a label to each usable pointer.** Label `init_task` as `idle` and tasks whose `comm`
   starts with `migration/` as `stop`. For the other tasks, policies 0, 3 and 5 indicate `fair`,
   1 and 2 indicate `rt`, 6 indicates `dl` and 7 indicates `ext`. Accept a pointer only if at
   least 90 % of the samples for that label agree on its value.
4. **Locate the remaining classes.** If `struct sched_class` contains `next`, follow the chain
   from each accepted pointer to its NULL terminator. Otherwise, calculate each address as
   `anchor + (rank difference) × sizeof(struct sched_class)`. Use `fair` as the anchor if its
   pointer is known.
5. **Check the function pointers.** Each must be readable and either NULL or an address in
   kernel text. At least one must point to code.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(BTF layouts, walk init_task.tasks) --> C(check 90% agreement per label)
    C --> E{sched_class.next?}
    E -->|no: 5.9 and later| G(place at stride)
    E -->|yes: before 5.9| F(follow the next chain)
    G --> H(NULL or text, at least one in text)
    F --> H
    H --> P[class symbols named]
    B -->|no layout, walk over limit or fewer than 8 after a break| X[refused or withheld]
    C -->|no resolved label| X
    G -->|no unique order or stop unproven| X
    F -->|broken or unreached| X
    H -->|fails| X
```

By default, the static-object step of symbol synthesis retains results only for missing class
names. With `--force-recovery synthesis`, it also checks names that are already present. If the
run has no `synthesized_symbols` record, the
[post-merge](../../reference/glossary.md#post-merge-tier) static-object tier can recover missing
names (see
[`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L272)).

## Details

The offsets come from BTF or, with `--research`, the research table. Without either table,
recovery cannot start. The constants below link to the corresponding entries in
[Thresholds](../../reference/thresholds.md).

![From v5.19, consecutive classes have decreasing priority and lie one structure size apart, 0xe0 bytes in the v6.8 example. With sched_ext, ext lies between fair and idle. From v5.9 to v5.18, idle comes first. Earlier kernels link the classes by next. The task address, migration thread name and policy identify the class pointers.](../../assets/diagrams/sched-class-order.svg)

### Task and class layouts in BTF {#btf-the-task-and-class-layouts}

**What is read.** From BTF,
[`_task_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L287)
obtains the offsets of
[`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915),
[`task_struct.sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838),
[`task_struct.policy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L875)
and
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128),
the number of elements in `comm` and the offsets of `list_head.next` and `list_head.prev`.

For
[`struct sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2378),
the function
[`_class_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L312)
determines the structure size and the byte offset of each function pointer. It considers a
member only if its type resolves to a pointer to a function prototype and the member is not a
bit field. The structure size gives the stride between adjacent classes. The function
[`_class_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L276)
uses `task_struct.scx` to select the class order.

**The check.** The `comm` array must contain at least one element. Pakunoda also requires a
positive size for `struct sched_class` and at least one function pointer. If a check fails or
BTF lacks a required offset, Pakunoda reports `SCHED_CLASSES_NO_BTF_WARNING` for all classes.

**Why.** Three optional members distinguish the layouts. The presence of `sched_class.next`
identifies the linked list. The kernel includes
[`scx`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L836) only with
`CONFIG_SCHED_CLASS_EXT`, the same option that enables `ext.c`
([`ext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_policy.c#L63)) and its
scheduling class. Without `scx`, Pakunoda considers five class names. With it, the order
includes a sixth class, `ext`.

The kernel declares
[`wake_cpu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L822) inside a
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L807) block.
As it also compiles `stop_task.c` only with
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_utility.c#L85)
([`stop_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_utility.c#L87)),
`wake_cpu` tells us that the build includes `stop`. The family uses `task_struct.scx` as a
[config witness](../../reference/glossary.md#config-witness) for `ext_sched_class` alone. If
this member is absent, Pakunoda does not expect that symbol (see
[`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L226)).

**Pinned by.** `test_missing_btf_member_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L254),
and `test_the_ext_class_needs_task_struct_scx` in
[`TestConfigApplicability`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L176).

### Walking the task ring

**What is read.** The [task ring](../../reference/glossary.md#task-ring) starts at the runtime
address `init_task + offsetof(task_struct, tasks)`. The diagram in
[task-ring.svg](../../assets/diagrams/task-ring.svg) shows how the links connect the tasks.

**The check.** In
[`_task_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L342),
Pakunoda first allows for [smear](../../reference/glossary.md#smear) as it does for
[`super_blocks`](super_blocks.md#strays-a-smear-explains). The function
[`walk_ring_tolerant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L464)
accepts up to [`MAX_TASKS`](../../reference/thresholds.md#sched-class-max-tasks) (65,536) tasks,
including `init_task`. An intact ring can contain fewer than eight tasks.

If this check fails,
[`_walk_one_way`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L378)
follows `next` and `prev` in separate walks from the same head. Each walk stops at a NULL or
unreadable link, a node it has already visited or a node that fails
[`_is_task_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L399).
For each new node, `comm` must start with a non-empty, NUL-terminated string of printable ASCII
characters. At least one neighbour must link back to the node through `next.prev` or
`prev.next`.

If either walk reaches a 65,537th task, Pakunoda rejects all classes with
`SCHED_CLASSES_RING_BROKEN_WARNING`. Otherwise it combines the two lists and counts each node
once, including the head. Fewer than
[`MIN_HARVESTED_TASKS`](../../reference/thresholds.md#sched-class-min-harvested) (8) distinct
tasks result in `SCHED_CLASSES_TOO_FEW_TASKS_WARNING` for all classes.

**Why these values.** Both limits are heuristics. A typical host has far fewer than 65,536
tasks, but a smaller limit could exclude a busy system. The minimum of eight reduces the risk
that a few tasks determine the layout after a break. Raising it would exclude small systems more
often. A break can reduce the sample size, as it prevents the walk from reaching some tasks.
Each remaining task still supplies its own class pointer.

**Pinned by.** `test_ring_whose_next_walk_cycles_past_init_task_is_harvested_both_ways`,
`test_unreadable_link_is_bridged_by_the_prev_walk`, `test_smeared_link_into_a_non_task_stops_that_walk_only`,
`test_broken_ring_with_too_few_tasks_is_refused` and `test_ring_longer_than_the_limit_is_refused` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L289).

### How Pakunoda assigns a class to a pointer {#labelling-each-task-and-the-90-majority}

**What is read.** Each task supplies a `sched_class` pointer. Depending on the task, Pakunoda
also reads `comm` and the 32-bit `policy`.

**The check.** The function
[`_task_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L430)
skips a task if its class pointer is NULL or unreadable. It identifies `init_task` by its
address and assigns it the label `idle`. A name that starts with `migration/` identifies a
`stop` task. In all other cases, including an unreadable `comm`,
[`_POLICY_LABELS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L66)
maps the policy to a label. If the policy is unknown or unreadable, the task contributes no
sample.

Pakunoda counts the pointers separately for each expected label. The most frequent value must
account for at least [`_MAJORITY_FRACTION`](../../reference/thresholds.md#sched-class-majority)
(0.9) of the samples for that label (see
[`_resolve_labels`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L450)).
Below this threshold, the class is [withheld](../../reference/glossary.md#withheld) with
`SCHED_CLASSES_AMBIGUOUS_WARNING`. If no label yields a reliable pointer, all classes receive
`SCHED_CLASSES_NO_LABELS_WARNING`.

**Why these labels.** The function
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) assigns
[`idle_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738) to
the boot task. For each CPU,
[`sched_set_stop_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L3553)
assigns
[`stop_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L3570) to
the stopper thread. Its name follows the pattern `migration/%u` from
[`thread_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/stop_machine.c#L562).

For the remaining tasks,
[`__setscheduler_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7031)
first checks whether the priority requires the deadline or real-time class. It then selects
`ext` if sched_ext takes the task and `fair` otherwise. An active sched_ext scheduler can take
tasks with policy `SCHED_EXT` or take over all fair tasks (see
[`task_should_scx`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/ext.c#L4278)). In
the latter case, the tasks labelled `fair` point to `ext`. If Pakunoda also observes `idle`, the
distance between the two pointers is one stride, although the layout requires two. It therefore
rejects all classes.

The policy values are
[`SCHED_NORMAL`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L114)
(0),
[`SCHED_FIFO`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L115)
(1), [`SCHED_RR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L116)
(2),
[`SCHED_BATCH`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L117)
(3),
[`SCHED_IDLE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L119)
(5),
[`SCHED_DEADLINE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L120)
(6) and
[`SCHED_EXT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L121)
(7). In particular, policy 5 gives the label `fair`. The label `idle` is reserved for
`init_task`.

**Why 90 %.** Consider a fair task with policy 0 that holds a contended lock. The function
[`rt_mutex_setprio`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7086)
can raise its priority to real time and change its class to
[`next_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7190) without
changing its policy. We would then read an `rt` pointer for a task labelled `fair`.

For ten tasks with the same label, nine identical pointers suffice. Eight do not. The threshold
is a heuristic. A higher value could exclude `fair` after a single priority boost on a small
system. With a sufficiently low threshold, a minority of the samples could determine the class
pointer.

**Pinned by.** `test_priority_boosted_outlier_is_tolerated`, `test_task_with_unknown_policy_or_null_class_is_skipped`,
`test_ambiguous_label_is_refused_individually` and `test_no_labelled_task_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L198).

### Locating classes by their spacing (v5.9 and later) {#placing-the-unseen-classes-at-the-stride-59-and-later}

**What is read.** The accepted pointers and the size of `struct sched_class` suffice. This step
requires no further memory reads.

**The check.** In
[`_place_by_stride`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L491),
Pakunoda uses `fair` as the anchor if it has resolved its pointer. Otherwise, it takes the first
resolved label in the default class order (see
[`_place`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L510)).
For each candidate order, rank 0 denotes the lowest address. The address of a class is
`anchor + (rank(class) - rank(anchor)) × stride`.

The first order is `stop, dl, rt, fair, [ext,] idle`. On kernels without `ext`,
[`_candidate_orders`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L505)
also returns the reverse order. A layout fits only if every observed pointer agrees with the
calculated address for its label. If no order fits, Pakunoda reports
`SCHED_CLASSES_NOT_CONTIGUOUS_WARNING`. With just one resolved label and no `ext`, both
directions fit. In this case the warning is `SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING`. Both
failures affect all classes.

**Why.** The macro
[`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499)
aligns each section as required by `struct sched_class`. The linker script uses
[`SCHED_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L129)
to place the sections consecutively from
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L131).
As the kernel compares class addresses to determine priority
([`sched_class_above`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2555)),
the build fixes the order. The stride is exactly the size of the structure in this build.

In v5.9,
[`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L129)
marks the start of the block, with
[`__idle_sched_class`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L130)
at the lowest address. Kernel v5.18 still uses
[`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.18/source/include/asm-generic/vmlinux.lds.h#L129).
From v5.19 onwards,
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v5.19/source/include/asm-generic/vmlinux.lds.h#L129)
marks the start of the block. Distributions can backport the change, which is why the release
number alone cannot determine the direction. Since sched_ext appeared after the reversal, only
the order of decreasing priority applies when `ext` is present. One resolved label then
suffices.

**Worked example.** The test fixture models a v6.8 kernel with a stride of `0xe0` bytes. Its
addresses before relocation are `0xffffffff829951e0` for `stop`, `0xffffffff829952c0` for `dl`,
`0xffffffff829953a0` for `rt`, `0xffffffff82995480` for `fair` and `0xffffffff82995560` for
`idle`.

Suppose we observe all classes except `dl`. In order of decreasing priority, `fair` has rank 3
and `dl` has rank 1. Subtracting two strides from the anchor gives
`0xffffffff82995480 - 2 × 0xe0 = 0xffffffff829952c0` for `dl`. The observed `idle` pointer lies
one stride above `fair`, as expected. Reversing the order would put `idle` one stride below
`fair` at `0xffffffff829953a0`, where we found `rt`. Only the first order fits.

**Pinned by.** `test_full_population_with_unseen_dl_fills_dl_from_layout`,
`test_anchor_falls_back_when_no_fair_task_is_seen`, `test_non_contiguous_observed_pointer_refuses_everything`
and `test_scx_inserts_ext_between_fair_and_idle` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L180),
and `test_ascending_layout_is_placed`, `test_single_observed_label_is_undecidable` and
`test_scx_single_label_is_still_placed_descending_only` in
[`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py#L82).

### Following the `next` chain (before 5.9)

**What is read.** Starting at each resolved class pointer, Pakunoda reads the `next` member of
each successive class.

**The check.** In
[`_place_by_chain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L547),
every walk must reach a NULL link. An unreadable link or a chain with more nodes than the number
of classes invalidates the walk
([`_walk_chain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L575)).
Each sequence of addresses must be a suffix of the longest one.

Pakunoda counts from the last node. The distances for `idle`, `fair`, `rt`, `dl` and `stop` are
0, 1, 2, 3 and 4, respectively. Every observed pointer must occur at the distance for its label.
If any check fails, Pakunoda reports `SCHED_CLASSES_LINKED_WARNING` for all classes. On a valid
chain, `SCHED_CLASSES_CHAIN_UNREACHED_WARNING` applies only to classes that no walk reached.

**Why.** Before v5.9, the kernel links separate constant objects through
[`next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1742). For example,
[`stop`'s `next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/stop_task.c#L119)
points to `dl_sched_class` and
[`fair`'s `next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/fair.c#L11122)
points to `idle_sched_class`, whose `next` is NULL. The chain starts at
[`sched_class_highest`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1814).
On an SMP build, this is `stop`. On a uniprocessor build with a deadline class and no `stop`, it
is [`dl_sched_class`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1816).
The linker need not place the objects next to each other.

Consider two chains of four nodes. A kernel from before v3.14 can lack `dl`, whereas a
uniprocessor kernel can lack `stop`. Both chains end in `rt`, `fair` and `idle`. The difference
becomes apparent only when a task points to the head, as the walks follow `next` towards the
tail. At distance 3, `dl` fits and `stop` does not. If no task points to the head, the walks
cannot reach it.

**Pinned by.** [`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py#L132):
`test_five_node_chain_supplies_unobserved_dl`, `test_four_node_chain_with_stop_observed_refuses`,
`test_four_node_chain_without_stop_observed_never_labels_stop_as_dl`,
`test_uniprocessor_four_node_chain_labels_an_observed_dl_head`, `test_non_terminating_chain_refuses`
and `test_unreadable_next_refuses`.

### Checking for `stop` and validating the function pointers {#stop-only-on-smp-and-the-text-check}

**What is read.** For each class still under consideration, Pakunoda reads one word at the
offset of each function pointer.

**The check.** The function
[`_withhold_unproven_stop`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L529)
accepts `stop` for validation if the `migration/` tasks resolve its pointer or BTF describes
`task_struct.wake_cpu`. Without either indication, Pakunoda withholds a `stop` address inferred
from the stride and reports `SCHED_CLASSES_STOP_UNPROVEN_WARNING`.

Next,
[`_looks_like_class`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L633)
checks that all function pointers are readable. Each must be NULL or point into kernel text, and
at least one must point into text. When the symbols give valid bounds, the range is
`[_stext, _etext)` or `[_text, _etext)`. Otherwise, the address must lie within both the
architecture's text range and the
[kernel-image window](../../reference/glossary.md#kernel-image-window) (see
[`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)).

If a class inferred from the layout fails this check, only that class receives
`SCHED_CLASSES_NOT_TEXT_WARNING`. A failure at an observed address casts doubt on the sample
itself. In this case,
[`_validate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L597)
withholds every class with `SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING`.

**Why.** On a uniprocessor build without `stop`, the calculation still gives an address next to
`dl`. This address lies outside the class block and can refer to an unrelated object. A valid
`struct sched_class` contains pointers to kernel code, although optional methods can be NULL.
The check requires no numerical threshold.

**Pinned by.** `test_uniprocessor_layout_does_not_place_a_stop_class`,
`test_observed_stop_task_is_published_without_the_smp_witness`,
`test_placed_class_with_non_text_pointer_is_refused_alone`,
`test_placed_class_with_only_null_pointers_is_refused_alone` and
`test_observed_class_failing_validation_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L260).

### What Volatility needs

The plugin
[`linux.psscan.PsScan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1419)
enumerates all symbols whose names contain `_sched_class`. It searches memory for their
addresses and uses the offset of `task_struct.sched_class` to locate the corresponding tasks.
Even a partial set of symbols is useful. A missing class prevents the plugin from finding tasks
through that class pointer.

The constant `SCHED_CLASS_SYMBOLS` in
[`symbol_sets.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L66)
lists the six names. They belong to the optional `static_objects` set, which covers objects that
`CONFIG_KALLSYMS_ALL=n` leaves unnamed. Each serves an optional plugin. Consequently, a missing
scheduling class alone cannot open the [demand gate](../../reference/glossary.md#demand-gate).

By default, the post-merge static-object tier looks for missing names if synthesis did not run.
It requires a `BTFTypeTable`, which can come from the kernel's `.BTF` section or the research
table under `--research`.

If BTF lacks `task_struct.scx`, Pakunoda does not expect `ext_sched_class`. Recovery supplies
only class names. It never adds the linker symbols `__sched_class_highest` and
`__sched_class_lowest`.

**Pinned by.** `test_the_family_is_optional_and_never_demanded` in
[`TestTheSets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L131)
and `test_never_emits_linker_bounds` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L211).

## Why the answer is unique

Each task supplies the address of its class. The 90 % check determines which of the pointers for
a given label Pakunoda can use to reconstruct the layout. For contiguous classes, exactly one
candidate order must account for every resolved pointer. Without `ext`, a single label leaves
the direction undecided.

For linked classes, all walks must agree on the part of the chain they share. Each pointer must
occur at the distance from the tail that its label implies. Thus, even on a kernel from before
v3.14 without `dl`, Pakunoda cannot mistake an observed `stop` for `dl`. Finally, the function
pointers at each candidate address must satisfy the checks for a method table.

### When it declines

- If BTF lacks a required member, all classes receive the warning *"BTF does not describe
  task_struct.tasks, sched_class, policy and a comm array, list_head.prev and a sized 'struct
  sched_class'"*.
- If the initial walk fails and either partial walk exceeds 65,536 tasks, the warning starts
  with *"the init_task.tasks ring did not close …"*.
- When the combined walks yield fewer than eight distinct tasks, the message includes *"…
  reached only … task-shaped nodes, fewer than the 8 required."*
- If no label yields a reliable pointer, Pakunoda reports *"no task in the init_task.tasks ring
  yielded a labelled sched_class pointer to anchor the layout on."*
- When the most frequent pointer accounts for less than 90 % of a label's samples, the
  corresponding class is *"withheld, not merely absent"*.
- A contiguous layout must fit in exactly one direction. If no order fits
  (`SCHED_CLASSES_NOT_CONTIGUOUS_WARNING`) or both fit
  (`SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING`), Pakunoda publishes no class symbols.
- A broken or inconsistent `next` chain invalidates all classes
  (`SCHED_CLASSES_LINKED_WARNING`). An otherwise valid chain can leave individual classes out of
  reach (`SCHED_CLASSES_CHAIN_UNREACHED_WARNING`).
- If neither a resolved `migration/` pointer nor `task_struct.wake_cpu` confirms that the kernel
  includes `stop`, Pakunoda withholds only the `stop_sched_class` address inferred from the
  stride (`SCHED_CLASSES_STOP_UNPROVEN_WARNING`). A `!CONFIG_SMP` build can omit this class.
- If the function pointers fail the text check at an inferred address, Pakunoda withholds that
  class alone. Failure at an observed address invalidates all classes.

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`symbol_synthesis/symbol_sets.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py)
- [`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py)
- [`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py)
- [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
