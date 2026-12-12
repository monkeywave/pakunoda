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

The scheduling classes `stop_sched_class`, `dl_sched_class`, `rt_sched_class`,
`fair_sched_class`, `ext_sched_class` and `idle_sched_class` are the constant
method tables every task points at through `task_struct.sched_class`. Volatility's
`linux.psscan` builds its search needles from every symbol whose name contains
`_sched_class`, so with none of them it returns no rows (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `const struct sched_class <name>_sched_class`, each declared by [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499) |
| Used when | kallsyms does not name them: they are data (`D`), so a `CONFIG_KALLSYMS_ALL=n` table drops them, and a `CONFIG_KALLSYMS=n` kernel has no table. BTF, or the research table under `--research`, must be present. |
| Architectures | x86_64 and aarch64. The code has no architecture-specific step, but it reads every offset from BTF. |
| Kernel versions | All with BTF. From 5.9 the classes are laid out at a fixed stride; before that they are chained by `next`. `ext` exists only with sched_ext (6.12 and later). |
| Pakunoda function | `recovery.sched_classes.recover_sched_classes` |

## What it is in the kernel

Each class is a [`struct sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2378):
a table of function pointers such as `enqueue_task` and `pick_task`. The
[`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499)
macro places each instance in its own section. The linker script's
[`SCHED_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L129)
lays those sections out back to back, from
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L131)
to [`__sched_class_lowest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L138).
The kernel ranks the classes by comparing their addresses, so the layout order is the priority order:

| Class | Defined in | Runs |
|---|---|---|
| `stop` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/stop_task.c#L97) | the per-CPU stopper threads, whose [`thread_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/stop_machine.c#L562) is `migration/%u` |
| `dl` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/deadline.c#L3123) | `SCHED_DEADLINE` |
| `rt` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/rt.c#L2630) | `SCHED_FIFO`, `SCHED_RR` |
| `fair` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/fair.c#L13570) | `SCHED_NORMAL`, `SCHED_BATCH`, `SCHED_IDLE` |
| `ext` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/ext.c#L3966) | `SCHED_EXT` (sched_ext only) |
| `idle` | [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/idle.c#L516) | the idle tasks; [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675-L7738) sets `init_task`'s class to it |

The policy numbers come from
[`SCHED_NORMAL`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L114)
through [`SCHED_EXT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L121).
The `ext` section first appears in the
[`__ext_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L136)
line at v6.12; in v6.11,
[`__idle_sched_class`](https://elixir.bootlin.com/linux/v6.11/source/include/asm-generic/vmlinux.lds.h#L136)
follows `fair` directly.

The layout has changed twice. Before 5.9 the classes are separate objects chained by
[`next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1742)
in the order stop, dl, rt, fair, idle. Kernel 5.9 drops `next` and lays them out the other way
round, from [`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L129)
with idle first; 5.18 still does. From 5.19 the order is the descending one shown above. The
module docstring records 5.10 and 5.15 as ascending. The code does not key on the version: it
tries both directions.

Pakunoda reads four `task_struct` members:
[`sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838),
[`policy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L875),
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915)
and [`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
It decides whether `ext` exists from the
[`scx`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L836) member.

## How Pakunoda finds it

There is no code route. Every task names its class, so the task population labels the pointers.

1. **Read the layout from BTF.** The offsets of `task_struct.tasks`, `sched_class`,
   `policy` and `comm`, the length of `comm`, and `struct sched_class`'s size and
   function-pointer members. When BTF has `task_struct.scx`, the class order includes `ext`.
2. **Walk the task ring.** The `init_task.tasks` ring is walked from the
   [recovered `init_task`](init_task.md), up to 65,536 tasks. When that walk fails,
   Pakunoda walks it from `init_task` by `next` and by `prev` separately. It takes the union when
   the union holds at least 8 task-shaped nodes.
3. **Label each pointer and take the majority.** `init_task` is `idle`. A task whose comm starts
   with `migration/` is `stop`. Every other task is labelled by its policy: 0, 3 and 5 are `fair`,
   1 and 2 `rt`, 6 `dl`, 7 `ext`. A label is trusted only when 90 % or more of its tasks agree on
   one pointer.
4. **Place the classes no task ran.** With no `next` member in BTF, each class sits at
   `anchor + (rank difference) × sizeof(struct sched_class)`, anchored on `fair` when it was seen.
   With a `next` member, the chain is followed from every observed pointer to its NULL end.
5. **Check each class.** Every function-pointer member must be NULL or in kernel text, and at
   least one must be non-NULL.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(BTF layouts, walk init_task.tasks) --> C(label tasks, 90% majority)
    C --> E{sched_class.next?}
    E -->|no: 5.9 and later| G(place at stride)
    E -->|yes: before 5.9| F(follow the next chain)
    G --> H(function pointers NULL or text)
    F --> H
    H --> P[class symbols named]
    B -->|no BTF, broken, under 8 tasks| X[refused or withheld]
    C -->|no label| X
    G -->|fits neither or both, stop unproven| X
    F -->|broken or unreached| X
    H -->|fails| X
```

The recovery runs in the static-object step of the synthesis, only for class names the table
lacks. The [post-merge](../../reference/glossary.md#post-merge-tier) static-object tier runs it instead when the synthesis did not run
([`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L272)).

## Details

Six subsections follow the chart, and a seventh says what Volatility needs. Every offset comes from BTF,
or from the research table under `--research`; without either, the recovery does not run.
Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![The classes in memory: from 5.19 stop, dl, rt, fair, ext (sched_ext only) and idle back to back, one sizeof(struct sched_class) apart (0xe0 in the 6.8 example); from 5.9 to 5.18 the same layout reversed; before 5.9 separate objects chained by next and labelled from the NULL tail; and the labels a task's pointer gets from init_task, the migration comm and the policy](../../assets/diagrams/sched-class-order.svg)

### BTF: the task and class layouts

**What is read.** The offsets of
[`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915),
[`task_struct.sched_class`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L838),
[`task_struct.policy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L875) and
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128), the
element count of `comm`, and `list_head.next` and `.prev`
([`_task_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L287)).
From [`struct sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2378),
Pakunoda reads the size, which is the stride, and the byte offset of every function-pointer member
([`_class_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L312)).
A function-pointer member is a non-bitfield member whose type is a pointer to a function prototype.
Three presence tests on BTF shape the rest: `sched_class.next` (the chain), `task_struct.scx`
(the `ext` class, [`_class_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L276))
and `task_struct.wake_cpu` (an SMP build).

**The check.** Any missing piece refuses every class with `SCHED_CLASSES_NO_BTF_WARNING`. A
`sched_class` with no function-pointer member counts as missing.

**Why.** [`scx`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L836) exists
only under `CONFIG_SCHED_CLASS_EXT`, the same option that compiles
`ext.c` ([`ext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_policy.c#L63)) and its
class. So its presence decides whether the order has six classes or five.
[`wake_cpu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L822) sits inside a
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L807) block, and
`stop_task.c` is built only under
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_utility.c#L85)
([`stop_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/build_utility.c#L87)), so
`wake_cpu` witnesses that a `stop` class exists. `task_struct.scx` is also the family's
[config witness](../../reference/glossary.md#config-witness), for `ext_sched_class` only: a kernel
whose BTF lacks it does not expect `ext_sched_class` at all
([`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L226)).

**Pinned by.** `test_missing_btf_member_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L254),
and `test_the_ext_class_needs_task_struct_scx` in
[`TestConfigApplicability`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L176).

### Walking the task ring

**What is read.** The [task ring](../../reference/glossary.md#task-ring) from
`init_task + offsetof(task_struct, tasks)`, read by runtime address. See
[task-ring.svg](../../assets/diagrams/task-ring.svg) for its shape.

**The check** ([`_task_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L342)).
First the [smear](../../reference/glossary.md#smear)-tolerant ring walk shared with [`super_blocks`](super_blocks.md#strays-a-smear-explains)
([`walk_ring_tolerant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L464)),
capped at [`MAX_TASKS`](../../reference/thresholds.md#sched-class-max-tasks) (65,536). When that
walk refuses the ring, two one-way walks start from the head, one by `next` and one by `prev`
([`_walk_one_way`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L378)).
Each stops at a NULL or unreadable link, a revisit, or a node that is not task-shaped. A task is
task-shaped when its `comm` reads as printable text and a neighbour links back to its `tasks` node
([`_is_task_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L399)).
A one-way walk still running at 65,536 refuses everything with
`SCHED_CLASSES_RING_BROKEN_WARNING`. A union of fewer than
[`MIN_HARVESTED_TASKS`](../../reference/thresholds.md#sched-class-min-harvested) (8) nodes refuses
everything with `SCHED_CLASSES_TOO_FEW_TASKS_WARNING`.

**Why these values.** Both are heuristic bounds, not calibrated. 65,536 is far above a typical process
count, so Pakunoda treats a walk that reaches it as no task list. Smaller, and a busy host's ring is refused. The
floor of 8 keeps a handful of tasks from deciding the layout; higher, and a broken ring on a small
system is refused. A broken ring costs tasks, not correctness, because each task's pointer is
read from the task itself.

**Pinned by.** `test_ring_whose_next_walk_cycles_past_init_task_is_harvested_both_ways`,
`test_unreadable_link_is_bridged_by_the_prev_walk`, `test_smeared_link_into_a_non_task_stops_that_walk_only`,
`test_broken_ring_with_too_few_tasks_is_refused` and `test_ring_longer_than_the_limit_is_refused` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L289).

### Labelling each task, and the 90 % majority

**What is read.** For each task: `sched_class`, `comm` and the 32-bit `policy`.

**The check** ([`_task_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L430)).
A NULL or unreadable pointer skips the task. The task at `init_task`'s own address is `idle`, and a
`comm` starting with `migration/` is `stop`. Otherwise the policy decides through
[`_POLICY_LABELS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L66);
an unknown policy skips the task. Then, per label, the most common pointer must hold at least
[`_MAJORITY_FRACTION`](../../reference/thresholds.md#sched-class-majority) (0.9) of that label's
samples ([`_resolve_labels`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L450)).
Otherwise that one class is [withheld](../../reference/glossary.md#withheld) with
`SCHED_CLASSES_AMBIGUOUS_WARNING`. No label at all refuses every class with
`SCHED_CLASSES_NO_LABELS_WARNING`.

**Why these labels.** [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675)
gives the boot task the
[`idle_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7738).
[`sched_set_stop_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L3553)
gives each CPU's stopper the
[`stop_sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L3570), and
the stopper threads are named from
[`thread_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/stop_machine.c#L562),
`migration/%u`. Every other task gets its class from
[`__setscheduler_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7031):
deadline or real-time by priority, then `ext` when sched_ext takes the task, else fair.
The sched_ext test passes when a scheduler is loaded and the policy is `SCHED_EXT`, or when that
scheduler switches all tasks
([`task_should_scx`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/ext.c#L4278)).
In that switch-all case the `fair` label holds the `ext` pointer, so the observed `idle` pointer
fits no stride placement and Pakunoda refuses every class. The policy numbers are
[`SCHED_NORMAL`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L114) (0),
[`SCHED_FIFO`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L115) (1),
[`SCHED_RR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L116) (2),
[`SCHED_BATCH`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L117) (3),
[`SCHED_IDLE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L119) (5),
[`SCHED_DEADLINE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L120) (6) and
[`SCHED_EXT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/sched.h#L121) (7).

**Why 90 %.** The policy and the class can disagree.
[`rt_mutex_setprio`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7086)
boosts a fair task that holds a contended lock to real-time priority and
switches its class to
[`next_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7190) while its
policy stays 0. Such a task carries the `fair` label and the `rt` pointer. The 0.9 is a
heuristic, not calibrated. Higher, and one boosted task on a small host withholds `fair`. Lower,
and a minority pointer could be trusted; for a label with ten tasks, one stray is tolerated and
two are not.

**Pinned by.** `test_priority_boosted_outlier_is_tolerated`, `test_task_with_unknown_policy_or_null_class_is_skipped`,
`test_ambiguous_label_is_refused_individually` and `test_no_labelled_task_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L198).

### Placing the unseen classes at the stride (5.9 and later)

**What is read.** Only the resolved pointers and the stride; no memory.

**The check** ([`_place_by_stride`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L491)).
The anchor is `fair` when it was observed, else the first observed label in class order
([`_place`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L510)).
For an order (lowest address first), every class is placed at
`anchor + (rank(class) - rank(anchor)) × stride`. The order fits only if every observed pointer
lands on its own label. Two orders are tried: `stop, dl, rt, fair, [ext,] idle` and, without
`ext`, its reverse
([`_candidate_orders`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L505)).
No fit refuses every class with `SCHED_CLASSES_NOT_CONTIGUOUS_WARNING`; two fits, which happens
when fewer than two distinct labels were observed, refuse every class with
`SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING`.

**Why.** [`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499)
puts each class in its own section, aligned to the struct, and
[`SCHED_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L129)
lays the sections out back to back from
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L131).
The kernel ranks classes by address
([`sched_class_above`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2555)),
so the order is fixed by the build, not by chance. It has run both ways. v5.9 introduced the
layout ascending from
[`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L129),
with [`__idle_sched_class`](https://elixir.bootlin.com/linux/v5.9/source/include/asm-generic/vmlinux.lds.h#L130)
lowest; v5.18 still starts from
[`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.18/source/include/asm-generic/vmlinux.lds.h#L129),
and v5.19 starts from
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v5.19/source/include/asm-generic/vmlinux.lds.h#L129).
A distribution kernel can carry the change on an older version, so the code tests both
directions rather than keying on the version. sched_ext
arrived after the reversal, so with `ext` only the descending order is tried. No threshold is
involved: the stride is the build's own `sizeof`.

**Worked example.** The unit-test fixture models a 6.8 build with stride `0xe0`. Its
unslid addresses are stop `0xffffffff829951e0`, dl `0xffffffff829952c0`, rt `0xffffffff829953a0`,
fair `0xffffffff82995480` and idle `0xffffffff82995560`. Suppose the tasks give fair, rt, idle and
stop, but no deadline task runs. Anchored on fair (rank 3 of 5), dl is
`0xffffffff82995480 - 2 × 0xe0 = 0xffffffff829952c0`. The descending order puts idle at
`+0xe0`, which matches the observed pointer. The reversed order would put idle at fair minus
`0xe0`, `0xffffffff829953a0`, the observed rt pointer, so only the descending order fits and dl
is placed.

**Pinned by.** `test_full_population_with_unseen_dl_fills_dl_from_layout`,
`test_anchor_falls_back_when_no_fair_task_is_seen`, `test_non_contiguous_observed_pointer_refuses_everything`
and `test_scx_inserts_ext_between_fair_and_idle` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L180),
and `test_ascending_layout_is_placed`, `test_single_observed_label_is_undecidable` and
`test_scx_single_label_is_still_placed_descending_only` in
[`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py#L82).

### Following the `next` chain (before 5.9)

**What is read.** From each observed pointer, the `next` word of each class in turn.

**The check** ([`_place_by_chain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L547)).
Each walk runs until `next` is NULL, and fails if a link does not read or the chain is longer than
the class order
([`_walk_chain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L575)).
Every walk must succeed and be a suffix of the longest one. The longest is then labelled from its
tail: idle at distance 0, fair 1, rt 2, dl 3, stop 4. Every observed pointer must sit at its own
label. A failure refuses every class with `SCHED_CLASSES_LINKED_WARNING`; a class the walks never
reached is refused alone with `SCHED_CLASSES_CHAIN_UNREACHED_WARNING`.

**Why.** Before 5.9 each class is an ordinary const object linked by
[`next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1742):
[`stop`'s `next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/stop_task.c#L119) is
`dl_sched_class`, and so on down to
[`fair`'s `next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/fair.c#L11122),
`idle_sched_class`, whose `next` is NULL. The list starts at
[`sched_class_highest`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1814),
which is `stop` only on SMP and
[`dl_sched_class`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1816) otherwise. The
objects are not adjacent, so a stride says nothing.

Labelling from the tail rather than the head keeps a shorter chain honest. A 4-node chain from a
kernel with no `dl` class, or from a uniprocessor kernel with no `stop`, has the same tail. Walks
run tailward only from observed pointers. So a walk reaches the head only when a task was seen on
it, and then the head's label must match.

**Pinned by.** [`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py#L132):
`test_five_node_chain_supplies_unobserved_dl`, `test_four_node_chain_with_stop_observed_refuses`,
`test_four_node_chain_without_stop_observed_never_labels_stop_as_dl`,
`test_uniprocessor_four_node_chain_labels_an_observed_dl_head`, `test_non_terminating_chain_refuses`
and `test_unreadable_next_refuses`.

### `stop` only on SMP, and the text check

**What is read.** For every placed class, each function-pointer member's word.

**The check.** First,
[`_withhold_unproven_stop`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L529)
withholds a `stop` class that the stride placed, with `SCHED_CLASSES_STOP_UNPROVEN_WARNING`. It keeps
the class when a `migration/` task was seen on it or BTF has `task_struct.wake_cpu`. Then
[`_looks_like_class`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L633):
every function-pointer word must read, be NULL or lie in kernel text, and at least one must be
non-NULL. Kernel text is `[_stext, _etext)` (or `[_text, _etext)`) when the table names those
symbols, else the architecture's text range inside the
[kernel-image window](../../reference/glossary.md#kernel-image-window)
([`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)).
A placed class that fails is withheld alone with `SCHED_CLASSES_NOT_TEXT_WARNING`. An observed
class that fails withholds every class with `SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING`, because
then the harvest itself is suspect
([`_validate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py#L597)).

**Why.** A `!CONFIG_SMP` kernel compiles no stop class. The stride still names a slot next to
`dl`, outside the class block, and that slot holds whatever the linker put there. A `struct sched_class` is a table of
methods, so a real one holds code addresses; an unset optional method is NULL. No threshold is
involved.

**Pinned by.** `test_uniprocessor_layout_does_not_place_a_stop_class`,
`test_observed_stop_task_is_published_without_the_smp_witness`,
`test_placed_class_with_non_text_pointer_is_refused_alone`,
`test_placed_class_with_only_null_pointers_is_refused_alone` and
`test_observed_class_failing_validation_refuses_everything` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L260).

### What Volatility needs

[`linux.psscan.PsScan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1419)
reads `task_struct.sched_class` and builds its needles from every symbol whose name contains
`_sched_class`, enumerated at run time rather than by fixed name. So any subset helps, and a
missing class only hides the tasks that run it.

`SCHED_CLASS_SYMBOLS` in
[`symbol_sets.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L66)
is the family's six names. The family sits in the optional `static_objects` set: statics that a
`CONFIG_KALLSYMS_ALL=n` kernel leaves unnamed, each serving one optional plugin. The classes
therefore never open the [demand gate](../../reference/glossary.md#demand-gate). The post-merge
static-object tier looks for them only when the synthesis did not run and the table lacks them.
The tier needs a `BTFTypeTable`: the real `.BTF` one, or the research table under `--research`.

`ext_sched_class` is not expected on a kernel whose BTF has no `task_struct.scx`. Only class names
are emitted, never the `__sched_class_highest` and `__sched_class_lowest` linker bounds.

**Pinned by.** `test_the_family_is_optional_and_never_demanded` in
[`TestTheSets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L131)
and `test_never_emits_linker_bounds` in
[`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py#L211).

## Why the answer is unique

The pointers are read, not guessed. A task that runs a class holds that class's exact
address, and the 90 % majority keeps one stray value from deciding a label. A placed class
is accepted only when every observed pointer sits where the chosen layout direction puts its
label. When both directions fit, which happens when fewer than two distinct labels were seen,
nothing is published.

On a `next` chain every walk must be a suffix of the longest one. Every observed pointer must
also sit at its own label's distance from the tail. So a pre-3.14 chain with no `dl` class
refuses rather than naming `stop` as `dl`. The text check rejects an address that does not hold
a method table. Only class names are emitted, never the `__sched_class_highest` and
`__sched_class_lowest` linker bounds.

### When it declines

- BTF lacks a member the walk needs: *"BTF does not describe task_struct.tasks, sched_class,
  policy and a comm array, list_head.prev and a sized 'struct sched_class'"*. Every class is refused.
- The ring walk fails and a one-way walk still runs after 65,536 tasks: *"the init_task.tasks ring did not close …"*.
- The partial walks reach fewer than 8 tasks: *"… reached only … task-shaped nodes, fewer than the 8 required."*
- No task yields a labelled pointer: *"no task in the init_task.tasks ring yielded a labelled
  sched_class pointer to anchor the layout on."*
- A label's tasks disagree: the class is *"withheld, not merely absent"* when its most common
  pointer holds less than 90 %.
- The observed pointers fit neither stride direction (`SCHED_CLASSES_NOT_CONTIGUOUS_WARNING`),
  or fit both (`SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING`). Every class is refused.
- The `next` chain is broken or inconsistent (`SCHED_CLASSES_LINKED_WARNING`), or does not
  reach a class (`SCHED_CLASSES_CHAIN_UNREACHED_WARNING`).
- `stop_sched_class` is placed by stride, but nothing proves the kernel has one. No
  `migration/` thread points at it, and BTF gives `task_struct` no `wake_cpu` (an SMP-only
  member). So the build can be `!CONFIG_SMP`, which compiles no stop class
  (`SCHED_CLASSES_STOP_UNPROVEN_WARNING`). Only `stop` is withheld.
- A placed class fails the text check: that class alone is withheld. When an observed class
  fails it, the harvest itself is suspect and every class is withheld.

See [regimes](../../how-it-works/regimes.md) for when this runs, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sched_classes.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`symbol_synthesis/symbol_sets.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py)
- [`test_sched_classes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes.py)
- [`test_sched_classes_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sched_classes_r249.py)
- [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
