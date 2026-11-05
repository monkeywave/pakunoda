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

`pids` is the array of PID links a task carried before 4.19, one per PID type, each holding a
pointer to the task's `struct pid`. Pakunoda pins the start of the array on those kernels.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) (v4.18; the member does not exist at v6.12) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32. The offsets step in pointer-sized words. |
| Kernel versions | before 4.19 (rule `until=(4, 19)`); from 4.19 the same fact pins [`task_struct.thread_pid`](task_struct.thread_pid.md) |
| Tier | ORDINAL |
| Emitted to the ISF | run metadata only: the claim is recorded in the run's layout result but is not written as a `task_struct` member of the profile |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=3`, `inner_words=2`) |

## What it is in the kernel

4.19 replaced the array with `thread_pid` and `pid_links`, so the last version that has it is
v4.18. There, each element is a
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70): an
`hlist_node` of two words (`next`, `pprev`) followed by the `pid` pointer. The array has one
element per PID type: PID, PGID and SID.

`init_task` fills all three with
[`INIT_PID_LINK`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/init_task.h#L49)
([`pids`](https://elixir.bootlin.com/linux/v4.18/source/init/init_task.c#L114)), which sets the
node to `NULL` and `pid` to
[`init_struct_pid`](https://elixir.bootlin.com/linux/v4.18/source/kernel/pid.c#L44). So
`init_task` holds three words equal to `&init_struct_pid`, each two words into its element.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "pids", "init_task", "symbol", ("init_struct_pid",),
until=(4, 19), expect=3, ordinal=("pids", None, None), inner_words=2)`; see the
[anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Check the version.** The rule applies only below 4.19.
2. **Count hits.** Every word of `init_task` equal to `&init_struct_pid` is a hit. Exactly
   three are required.
3. **Name the first.** In offset order the ordinal set is `("pids", None, None)`: only the
   first hit is named. The other two are `pids[1].pid` and `pids[2].pid` and claim nothing.
4. **Step back.** The first hit is `pids[0].pid`, two words into the array, so the claim is the
   hit offset minus two pointer widths. It is `ORDINAL` and carries no width.

```mermaid
flowchart TD
    A[kernel release] --> B{below 4.19?}
    B -->|unknown| V[refused: version unknown]
    B -->|no| T[thread_pid rule applies instead]
    B -->|yes| C{init_struct_pid in kallsyms?}
    C -->|no| U[refused: target not in kallsyms]
    C -->|yes| D[words of init_task equal to &init_struct_pid]
    D --> E{exactly three hits?}
    E -->|no| X[refused: count mismatch]
    E -->|yes| F[first hit minus two words]
    F --> R[pids, ORDINAL]
```

Leg B does not claim this member: the accessor model names no `task_struct.pids`
([accessor members](../reference/accessor-members.md)).

## Why the answer is unique

The rule asks for the full set the initialiser writes, three pointers to `init_struct_pid`,
and nothing more. Two hits or four are refusals. Declaration order then makes the lowest hit
`pids[0].pid`. Because the claim rests on that order, it is `ORDINAL`: when the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins out of declaration
order, the leg withholds it.

### When it declines

- No kernel version: *"task_struct.pids: kernel version unknown"*.
- kallsyms does not name `init_struct_pid`: *"task_struct.pids: target(s) init_struct_pid not in
  kallsyms"*.
- A hit count other than three: *"task_struct.pids: expected 3 symbol hit(s) in init_task,
  found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
