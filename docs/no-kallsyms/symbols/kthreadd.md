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

`kthreadd` is the kernel-thread daemon, PID 2, the parent of every kernel thread. The
no-BTF layout leg needs its `task_struct` to pin `task_struct.children`, `sibling`, `tasks`
and the parent pointers. Pakunoda uses the address internally and does not write it into
the ISF.

## At a glance

| | |
|---|---|
| Kernel object | the `task_struct` that [`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) points at |
| Used when | the no-BTF layout leg runs on a text-only table (`CONFIG_KALLSYMS_ALL=n`), which names neither `kthreadd_task` nor any other data symbol |
| Architectures | x86_64, aarch64 and x86_32. The rule reads pointer-sized words and has no architecture-specific step. |
| Kernel versions | all; the module docstring records the rule as unique on 2.6.26, 4.19 and 6.8 |
| Pakunoda function | `recovery.layout.derived.derive_kthreadd` (rule D) |

## What it is in the kernel

[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts the
first two tasks after `init_task`. It creates PID 1 with
[`user_mode_thread`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712), then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) as PID 2, and
stores the new task in
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L727).
The thread body [`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L739)
names itself with [`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744).

Because the two tasks are created in that order, the `init_task.tasks` ring reads
`init_task`, PID 1, `kthreadd`. Both are children of `init_task`, so `kthreadd`, the younger,
is the last entry on `init_task.children`.

Pakunoda relies on
[`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915),
[`task_struct.children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040),
[`task_struct.sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041)
and [`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
The [init_task explainer](../../how-it-works/init-task.md) covers the struct around them.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

When the table names `kthreadd_task`, the leg dereferences it and no derivation runs.
Otherwise rule D reads `init_task`'s own words, with no `task_struct` layout in hand.

1. **Pin `comm`.** The one offset in `init_task` that reads an idle comm (`swapper/0` or bare
   `swapper`) NUL-terminated is `comm`. The same offset is `comm` in every task.
2. **List live list heads.** Every word in `init_task` whose value and next word are both
   kernel virtual addresses outside the kernel image is a candidate: a list head pointing at slab.
3. **Hop twice.** From each candidate, follow `next` to the first node and `next` again to the
   second node.
4. **Check the back-link.** The second node's `prev` must equal the first node.
5. **Check the name.** The task at `second − offset` must read `kthreadd\0` at the pinned
   `comm` offset.
6. **Require one survivor.** Exactly one candidate must pass.

The hops read slab memory, so they need Tier B reads through the page tables. Through
Tier A, which reads only the kernel image, every hop is unreadable and the rule refuses.

```mermaid
flowchart TD
    A[init_task window] --> B{exactly one idle comm hit?}
    B -->|no| X[refused]
    B -->|yes| C[list heads whose words both point at slab]
    C --> D[two hops along next]
    D --> E{second node's prev is the first?}
    E -->|no| F[next candidate]
    E -->|yes| G{task reads kthreadd at comm?}
    G -->|no| F
    G -->|yes| H{exactly one survivor?}
    H -->|yes| R[kthreadd task VA]
    H -->|no| X
```

The address then feeds the static anchors, which use it as `*kthreadd_task`: the one word
`children.prev − kthreadd` that lands on a self-pointing list in `init_task` fixes `children`
and `sibling` together. When several live lists remain for `tasks`, the anchors keep the one
`kthreadd` sits two hops along, and refuse unless exactly one does. The derived address is
not handed to the population rules. They take `kthreadd`, the third fixed task with `pid` 2,
from `*kthreadd_task` when the table names it, and otherwise from the one sampled ring task
whose comm reads `kthreadd` (`population._kthreadd_by_comm`).

## Why the answer is unique

The rule combines three independent facts. The list head must be live, both words pointing
off-image. The ring must close one step back, with the second node's `prev` naming the first.
And the task two nodes along must carry the comm `kthreadd` sets for itself. Only
`init_task.tasks` puts `kthreadd` exactly two hops from `init_task`. The NUL in
`kthreadd\0` stops a longer name from matching. A count other than one is a refusal, never a pick.

### When it declines

- `init_task` is not in the table: *"kthreadd: kthreadd_task not in kallsyms and init_task is
  not in kallsyms to derive it from"*.
- `comm` is not pinned: *"… expected 1 NUL-terminated idle comm ("swapper/0", "swapper") in
  init_task, found …"*.
- No candidate or more than one survives: *"… expected 1 live list_head in init_task whose
  second hop reads "kthreadd" with a verified back-link, found … live list_head(s)"*. When no
  hop was readable at all, the reason ends *"no candidate hop was readable"*, the Tier A case.
- In the anchors, an unreadable or missing `kthreadd` refuses `children`, `sibling`, `tasks`,
  `ptraced` and `ptrace_entry` with *"kthreadd_task unreadable or not in kallsyms"*.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs,
[Leg A: static anchors](../../no-btf/leg-a-anchors.md) for the members `kthreadd` pins, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
