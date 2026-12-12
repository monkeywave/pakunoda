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
| Used when | the no-BTF layout leg runs on a text-only table (`CONFIG_KALLSYMS_ALL=n`), which does not name `kthreadd_task` |
| Architectures | x86_64, aarch64 and x86_32. The rule reads pointer-sized words and has no architecture-specific step. |
| Kernel versions | from 2.6.22, the first release with [`kthreadd_task`](https://elixir.bootlin.com/linux/v2.6.22/source/kernel/kthread.c#L20); from then to v6.12, [`rest_init`](https://elixir.bootlin.com/linux/v2.6.22/source/init/main.c#L426) starts PID 1 before `kthreadd` |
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

`copy_process` adds each new thread-group leader at the tail of the
[task ring](../../reference/glossary.md#task-ring)
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)) and of
its parent's `children` list
([`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571)). Idle
tasks have pid 0 and join neither list
([`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)). The
`init_task.tasks` ring therefore reads `init_task`, PID 1, `kthreadd`. Both are children of
`init_task`, so `kthreadd`, the younger, is the last entry on `init_task.children`.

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

1. **[Pin `comm`](../../reference/glossary.md#comm-pinning).** The one offset in `init_task` that reads an idle comm (`swapper/0` or bare
   `swapper`) NUL-terminated is `comm`. The same offset is `comm` in every task.
2. **List [live list heads](../../reference/glossary.md#live-list-head).** Every word in `init_task` whose value and next word are both
   kernel virtual addresses, but not [image-placed](../../reference/glossary.md#image-placed), is a candidate. It is a list head pointing at
   slab.
3. **Hop twice.** From each candidate, follow `next` to the first node and `next` again to the
   second node.
4. **Check the back-link.** The second node's `prev` must equal the first node.
5. **Check the name.** The task at `second − offset` must read `kthreadd\0` at the pinned
   `comm` offset.
6. **Require one survivor.** Exactly one candidate must pass.

The hops read slab memory, so they need
[Tier B reads](../../reference/glossary.md#tier-a-and-tier-b-reads) through the page tables. Through
Tier A, which reads only the kernel image, every hop is unreadable and the rule refuses.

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

The address then feeds the static [anchors](../../reference/glossary.md#anchor), which use it
as `*kthreadd_task`. They need exactly one word of `init_task` whose value minus `kthreadd` is the
offset of a [self-pointing](../../reference/glossary.md#detached-list-head) list in `init_task`.
That word is `children.prev`, which points at `kthreadd.sibling`, and it fixes `children` and
`sibling` together. When several live lists remain for `tasks`,
the anchors keep the one `kthreadd` sits two hops along, and refuse unless exactly one does.

The population rules do not use the derived address. They take `kthreadd`, the third fixed task
with `pid` 2, from `*kthreadd_task` when the table names it. Otherwise they take the one sampled
ring task whose comm reads `kthreadd` (`population._kthreadd_by_comm`).

## Details

Each subsection is one box of the chart. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### Pinning comm

**What is read.** `init_task`'s [instance window](../../reference/glossary.md#instance-window):
from its address to the next symbol in the run's symbol table, at most
[16 KiB](../../reference/thresholds.md#layout-window-cap)
([`instance_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L222)).

**The check.** [`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206) looks for the idle
spellings `swapper/0` and `swapper`, each with its NUL
([`IDLE_COMM_SPELLINGS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L154)), and needs exactly one
offset. That offset is `comm` in every task. Zero or several hits refuse with
`KTHREADD_COMM_REFUSAL` ([`derived.py#L71`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L71)).

**Why.** The static initialiser of `init_task` sets
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to `swapper`. On an SMP
kernel from v3.2, `init_idle` renames it `swapper/0`
([`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741);
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) at v3.2). The
NUL keeps `swapper_pg_dir` or `swapper/1` from matching
([comm pinning](../../reference/glossary.md#comm-pinning)). The 16 KiB cap is the layout leg's
window bound; its row gives the reason.

![The comm pin: the one NUL-terminated swapper spelling inside init_task's window](../../assets/diagrams/init-task-comm-pin.svg)

**Pinned by.** `test_comm_pinned_*` in
[`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L259) and
[`test_kthreadd_refused_without_comm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L411).

### Live list heads

**What is read.** Every pointer-sized word in the window, and the word after it.

**The check.** [`_live_list_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L303) keeps an
offset when both words are kernel virtual addresses and neither is image-placed. Such an offset
holds a [list head](../../reference/glossary.md#list-head) whose `next` and `prev` both point at
slab. No `task_struct` layout is used.

**Why.** Every other task is allocated by
[`dup_task_struct`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1101) in the slab,
so a list that links `init_task` to other tasks holds two off-image words. Self-pointing heads,
such as [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114), point
into the image, are
[image-placed](../../reference/glossary.md#image-placed) and drop out; so do NULLs and counters.
At capture both
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915) and
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) are live,
and other list heads can be live too. On x86_32 the image window lies inside the
[direct map](../../reference/glossary.md#direct-map), so
a slab word inside that window counts as image-placed and drops out as well.

**Pinned by.** [`test_live_list_offsets_are_tasks_and_children`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L359).

### Two hops and the back-link

**What is read.** Through Tier B, the word at the candidate's `next` (`second = *first`) and the
word after `second` (its `prev`).

**The check.** [`_follow`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L324) needs
`*(second + pointer_size) == first`: the second node's `prev` names the first node. A hop whose
first read fails is unreadable. In the [Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads)
case, where the walker did not prove itself, every hop is unreadable. The refusal then ends with
*"no candidate hop was readable"* ([`UNREADABLE_HINT`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L79)).

**Why.** [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) creates
PID 1 first and then [`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725),
so the [task ring](../../reference/glossary.md#task-ring) reads `init_task`, PID 1, `kthreadd`. A
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) has `next`
then `prev`, so `prev` sits one pointer after the node. The back-link
costs one more word read, at the second node. It rules out a pointer that merely happens to lead
somewhere readable.

![Two hops from init_task along tasks reach PID 1's and then kthreadd's tasks node. Along children, the hops reach the sibling nodes, and the base lands two words late](../../assets/diagrams/kthreadd-two-hops.svg)

**Pinned by.** [`test_kthreadd_needs_the_back_link`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L383),
[`test_kthreadd_reads_no_comm_when_the_back_link_fails`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L392)
and [`test_tier_a_only_refuses_kthreadd_as_unreadable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L401).

### The name at comm

**What is read.** [`TASK_COMM_LEN`](../../reference/thresholds.md#task-comm-len) bytes at
`second − offset + comm`.

**The check.** The bytes must start with `kthreadd\0`
([`KTHREADD_COMM`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L54)). The task base is
`second − offset`, where `offset` is the candidate's own offset in `init_task`. That base is right
only when the candidate is the same member in both tasks.

**Why.** The thread names itself with
[`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744). Along
`tasks`, the second node is `kthreadd.tasks`, and subtracting the `tasks` offset gives its base.
Along `children`, the hops land on PID 1's and then `kthreadd`'s `sibling` node, because a
`children` list links the children's `sibling` nodes
([`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571)).
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041) directly
follows `children` in the struct, so subtracting the `children` offset leaves the base two
pointers late. The `comm` read then misses the name.

**Worked example** (illustrative values, 64-bit). `comm` is pinned at `+0x7e8`, as in the comm-pin figure. Candidates sit at
`+0x4a8` (`tasks`) and `+0x5b0` (`children`). Along `+0x4a8` the second node is
`0xffff8880035a44a8`, so the task is `0xffff8880035a4000` and `+0x7e8` reads `kthreadd\0`. Along
`+0x5b0` the second node is `kthreadd.sibling`, `0xffff8880035a45c0`; the computed base is
`0xffff8880035a4010`, so the read at `+0x7e8` gets the 16 bytes after `comm`.

**Pinned by.** [`test_kthreadd_is_the_third_node_of_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L366).

### One survivor

**What is read.** Nothing more.

**The check.** [`derive_kthreadd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L362) accepts only
when exactly one candidate survives; otherwise it files `KTHREADD_REFUSAL`
([`derived.py#L75`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L75)). The result is an internal
address: the anchors use it ([`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491),
[`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501),
[`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544)), and the ISF never carries it.

**Why.** A count other than one is a refusal, never a pick.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
uses the table's `kthreadd_task`.
[`test_two_live_lists_without_kthreadd_refuse_the_hop_before_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L476)
pins the refusal when the anchors have neither `kthreadd_task` nor a derived address.
[`test_an_explicit_kthreadd_drives_the_hop_without_kthreadd_task`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L857)
pins the anchors' use of a derived address. No test plants two survivors for rule D.

## Why the answer is unique

The rule combines three independent facts. The list head must be live, both words pointing
off-image. The ring must close one step back, with the second node's `prev` naming the first.
The task two nodes along must carry the comm `kthreadd` sets for itself.

Only `init_task.tasks` puts `kthreadd` exactly two hops from `init_task`. The NUL in
`kthreadd\0` stops a longer name from matching. A count other than one is a refusal, never a pick.

`children` is the one other live list that reaches `kthreadd` in two hops, and the back-link holds
there too. It fails on the name. The second node is `kthreadd.sibling`, not a node at the
`children` offset. The computed base is therefore two pointers off, and `comm` does not read
`kthreadd`.

### When it declines

- `init_task` is not in the table: *"kthreadd: kthreadd_task not in kallsyms and init_task is
  not in kallsyms to derive it from"*.
- `comm` is not pinned: *"… expected 1 NUL-terminated idle comm ("swapper/0", "swapper") in
  init_task, found …"*.
- No candidate or more than one survives: *"… expected 1 live list_head in init_task whose
  second hop reads "kthreadd" with a verified back-link, found … live list_head(s)"*. When
  candidates existed and none was readable, the reason ends *"no candidate hop was readable"*,
  the Tier A case.
- In the anchors, an unreadable or missing `kthreadd` refuses `children`, `sibling`, `tasks`,
  `ptraced` and `ptrace_entry` with *"kthreadd_task unreadable or not in kallsyms"*.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs.
[Leg A: static anchors](../../no-btf/leg-a-anchors.md) covers the members `kthreadd` pins, and the
[symbol index](index.md) lists the other recovered names.

## Source and tests

- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
