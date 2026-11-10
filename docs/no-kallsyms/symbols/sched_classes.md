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
| Used when | kallsyms does not name them: they are data (`D`), so a `CONFIG_KALLSYMS_ALL=n` table drops them, and a `CONFIG_KALLSYMS=n` kernel has no table. BTF must be present. |
| Architectures | x86_64 and aarch64. The code has no architecture-specific step, but it reads every offset from BTF, and the x86_32 kernels Pakunoda has met ship without BTF. |
| Kernel versions | All with BTF. From 5.9 the classes are laid out at a fixed stride; before that they are chained by `next`. `ext` exists only with sched_ext (6.12 and later). |
| Pakunoda function | `recovery.sched_classes.recover_sched_classes` |

## What it is in the kernel

Each class is a [`struct sched_class`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2378):
a table of function pointers such as `enqueue_task` and `pick_task`. The
[`DEFINE_SCHED_CLASS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/sched.h#L2499)
macro places each instance in its own section, and the linker script's
[`SCHED_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L129)
lays those sections out back to back, from
[`__sched_class_highest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L131)
to [`__sched_class_lowest`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L138).
The kernel compares class addresses to rank priorities, so the order is part of the ABI:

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
line at v6.12; v6.11 ends at
[`__idle_sched_class`](https://elixir.bootlin.com/linux/v6.11/source/include/asm-generic/vmlinux.lds.h#L136).

The layout has changed twice. Before 5.9 the classes are chained by
[`next`](https://elixir.bootlin.com/linux/v5.8/source/kernel/sched/sched.h#L1742)
in the order stop, dl, rt, fair, idle. Kernel 5.10 lays them out the other way
round, from [`__begin_sched_classes`](https://elixir.bootlin.com/linux/v5.10/source/include/asm-generic/vmlinux.lds.h#L130)
with idle first. The module docstring records 5.10 and 5.15 as ascending, and
RHEL 9's 5.14 and every measured 6.x kernel as descending.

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
   [recovered `init_task`](init_task.md), up to 65,536 tasks (`MAX_TASKS`). When the ring
   does not close, Pakunoda walks it from `init_task` by `next` and by `prev` separately and
   takes the union, if it holds at least 8 task-shaped nodes (`MIN_HARVESTED_TASKS`).
3. **Label each pointer.** `init_task` is `idle`. A task whose comm starts with `migration/`
   is `stop`. Every other task is labelled by its policy: 0, 3 and 5 are `fair`, 1 and 2 `rt`,
   6 `dl`, 7 `ext`.
4. **Take the majority per label.** A label is trusted only when 90% or more of its tasks
   agree on one pointer (`_MAJORITY_FRACTION`). This tolerates a fair task caught
   priority-boosted onto the rt class.
5. **Place the classes no task ran.** With no `next` member in BTF, each class sits at
   `anchor + (rank difference) × sizeof(struct sched_class)`, anchored on `fair` when it was
   seen. Both directions are tried, except with `ext`, which is tried descending only. With a
   `next` member, the chain is followed from every observed pointer to its NULL end, and each
   node is labelled by its distance from `idle`.
6. **Check each class.** Every function-pointer member must be NULL or in kernel text, and at
   least one must be non-NULL.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

```mermaid
flowchart TD
    A[BTF: task and sched_class layout] --> B[walk init_task.tasks]
    B --> C{ring closes?}
    C -->|no| D{next and prev walks reach 8 tasks?}
    D -->|no| X[all classes refused]
    C -->|yes| E[label by identity and policy]
    D -->|yes| E
    E --> F{90% majority per label?}
    F -->|no| Y[that class withheld]
    F -->|yes| G{BTF has sched_class.next?}
    G -->|yes| H[follow the next chain]
    G -->|no| I[place at stride, both directions]
    H --> J{function pointers NULL or text?}
    I --> J
    J -->|yes| R[class symbols named]
    J -->|no| Y
```

The recovery runs in the static-object step of the synthesis and again in the post-merge
static-object tier, only for class names the table lacks.

## Why the answer is unique

The pointers are read, not guessed. A task that runs a class holds that class's exact
address, and the 90% majority keeps one stray value from deciding a label. A placed class
is accepted only when every observed pointer sits where the chosen layout direction puts its
label. When both directions fit, which happens when fewer than two distinct labels were seen,
nothing is published. On a `next` chain every walk must be a suffix of the longest one, and
every observed pointer must sit at its own label's distance from the tail, so a pre-3.14
chain with no `dl` class refuses rather than naming `stop` as `dl`. The text check rejects
an address that does not hold a method table. Only class names are emitted, never the
`__sched_class_highest` and `__sched_class_lowest` linker bounds.

### When it declines

- BTF lacks a member the walk needs: *"BTF does not describe task_struct.tasks, sched_class,
  policy and a comm array, list_head.prev and a sized 'struct sched_class'"*. Every class is refused.
- The ring does not close within 65,536 tasks: *"the init_task.tasks ring did not close …"*.
- The partial walks reach fewer than 8 tasks: *"… reached only … task-shaped nodes, fewer than the 8 required."*
- No task yields a labelled pointer: *"no task in the init_task.tasks ring yielded a labelled
  sched_class pointer to anchor the layout on."*
- A label's tasks disagree: the class is *"withheld, not merely absent"* when its most common
  pointer holds less than 90%.
- The observed pointers fit neither stride direction (`SCHED_CLASSES_NOT_CONTIGUOUS_WARNING`),
  or fit both (`SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING`). Every class is refused.
- The `next` chain is broken or inconsistent (`SCHED_CLASSES_LINKED_WARNING`), or does not
  reach a class (`SCHED_CLASSES_CHAIN_UNREACHED_WARNING`).
- `stop_sched_class` is placed by stride but nothing proves the kernel has one: no
  `migration/` thread points at it and BTF gives `task_struct` no `wake_cpu` (an SMP-only
  member), so the build may be `!CONFIG_SMP`, which compiles no stop class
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
