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
flowchart TD
    A[kernel release] --> B{4.19 or later?}
    B -->|unknown| V[refused: version unknown]
    B -->|no| P[pids rule applies instead]
    B -->|yes| C{init_struct_pid in kallsyms?}
    C -->|no| U[refused: target not in kallsyms]
    C -->|yes| D[words of init_task equal to &init_struct_pid]
    D --> E{exactly one hit?}
    E -->|yes| R[thread_pid at that offset, EXACT]
    E -->|no| X[refused: count mismatch]
```

Leg B can claim the member too on x86_64 and aarch64: the accessor model names
`task_struct.thread_pid` in several functions per architecture
([accessor members](../reference/accessor-members.md)). When both legs claim it,
the [merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops
the member if they disagree.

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
