---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/population.py
  - src/pakunoda/recovery/layout/leg.py
  - src/pakunoda/recovery/layout/merge.py
tests:
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/recovery/layout/test_merge.py
---

# `task_struct.pid`

`pid` holds the task's own ID, the number `ps` shows as the thread ID. Pakunoda pins it together with [`tgid`](task_struct.tgid.md), as one pair, from the
whole task ring. `linux.pslist.PsList` and the other process-listing plugins read both.

## At a glance

| | |
|---|---|
| Kernel object | [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) in `struct task_struct` |
| Used when | no BTF; leg A population, which needs the Tier B page-table walk |
| Architectures | x86_64, aarch64 and x86_32; the slot is a 4-byte `pid_t` on every port |
| Kernel versions | every supported kernel (no population rule is version-gated) |
| Tier | POPULATION |
| Emitted to the ISF | yes, typed as `int` |
| Pakunoda function | `recovery.layout.population._pin_pid_tgid` |

## What it is in the kernel

`struct task_struct` declares [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) and then
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019), two adjacent `pid_t` words. The static initialiser of
`init_task` sets neither, so both read 0. At fork,
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) writes [`pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2440) from the
allocated `struct pid`. A new process gets [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446) equal to its own
`pid`, and a new thread inherits [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443) from its creator.
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts [`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second, so they are PID 1 and PID 2 on every boot.

## How Pakunoda finds it

The rule is the `pid`/`tgid` invariant of [Leg A: population](../leg-a-population.md#the-pins);
it is not an anchor rule. The ring walk, the sampling and the identification of `init_task`,
PID 1 and kthreadd are described there.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Enumerate.** Every 4-aligned offset in the sampled window where 8 unclaimed bytes fit is a
   candidate for the pair: `pid` at the offset, `tgid` 4 bytes later.
2. **Test the three known tasks.** Both words must read 0 on `init_task`, 1 on PID 1 and 2 on
   kthreadd.
3. **Test the population.** The `pid` words must be pairwise distinct over the ring and all
   below `PID_MAX_LIMIT` (4,194,304), and every `tgid` must be one of the ring's PIDs.
4. **Test the leaders.** When the anchors pinned [`group_leader`](task_struct.group_leader.md),
   `tgid == pid` must hold exactly on the tasks that lead their own group, forgiving
   `EPSILON` (1 %, at least one task).
5. **Decide.** Exactly one surviving offset is pinned: `pid` there and `tgid` 4 bytes on, both
   `POPULATION`, witnessed by every ring task. The bytes are then claimed, so the later
   `mm` and `flags` rules never offer them.

```mermaid
flowchart TD
    A["4-aligned slot, 8 free bytes"] --> T{"0/1/2 on init, PID 1, kthreadd?"}
    T -->|no| D[drop slot]
    T -->|yes| U{"PIDs distinct, below PID_MAX_LIMIT, tgids are PIDs?"}
    U -->|no| D
    U -->|yes| G{group_leader anchored?}
    G -->|no| S[survivor]
    G -->|yes| L{"tgid == pid iff leader is self?"}
    L -->|no| D
    L -->|yes| S
    S --> N{exactly one survivor?}
    N -->|yes| P["pin pid, tgid = pid + 4"]
    N -->|no| R[refused]
```

`pid` is the lower of the two words. Its evidence line reads *"pid: 0/1/2 on init/pid1/kthreadd, <n> distinct over <n> tasks"*, with *", tgid==pid iff group_leader==self"* appended when the leader test ran.

Leg B can claim `pid` too on x86_64 and aarch64; the accessor model names it in 4 x86_64 and 3 aarch64 functions
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

## Why the answer is unique

The trio test alone is a strong filter: an unrelated pair of words rarely reads exactly 0, 1 and
2 on the three tasks that are PIDs 0, 1 and 2. The population test then demands what only a PID
column has: one distinct value per task, all inside the PID range, with every `tgid` naming a
task on the ring. With `group_leader` anchored, the pair must also agree with the leaders task
by task. The rule pins only when exactly one offset passes; it never prefers one survivor over
another.

### When it declines

- Two or more offsets survive: *"'pid' was withheld: <n> slots survive its population
  invariant (…)."*, naming every surviving offset.
- No offset survives: *"'pid' was not recovered: no slot satisfies its population invariant
  over <n> tasks."*
- A known size bound below the pair clips it out of the sampled window, and the rule finds no
  survivor.
- The population leg did not run at all, for a ring-level reason (no Tier B walk, no `tasks`
  or `comm` anchor, a broken or short ring, an unproven kthreadd); see
  [its refusals](../leg-a-population.md#when-it-declines).

Both refusals name `pid` only, but `tgid` is never pinned without it. Without `pid` the
emitter declines the profile: *"load-bearing layout not pinned: …"* lists `task_struct.pid`.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
