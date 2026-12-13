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

# `task_struct.tgid`

The member `tgid` holds the ID of the thread group. User space refers to this value as the
process ID. Pakunoda locates `tgid` and [`pid`](task_struct.pid.md) together by examining the
tasks sampled from the ring. The plugin `linux.pslist.PsList` and other process-listing plugins
read both members.

## At a glance

| | |
|---|---|
| Kernel object | [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) in `struct task_struct` |
| Used when | Without BTF, the population stage of leg A requires a Tier B page-table walk. |
| Architectures | On x86_64, aarch64 and x86_32, `pid_t` occupies 4 bytes. |
| Kernel versions | All supported releases. The population rules have no version limits. |
| Tier | POPULATION |
| Emitted to the ISF | Yes, as an `int`. |
| Pakunoda function | `recovery.layout.population._pin_pid_tgid` |

## What it is in the kernel

In `struct task_struct`, the two `pid_t` members
[`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) and
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) are
adjacent. The static initialiser of `init_task` leaves both at zero.

At fork, [`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118)
takes [`pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2440) from the
allocated `struct pid`. A new process uses its own `pid` as its
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446). A new thread
inherits [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443) from its
creator. During boot,
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second. They
receive PIDs 1 and 2, respectively.

## How Pakunoda finds it

The population stage uses the values in the sample to locate the pair. Neither member has its
own static anchor rule. The page [Leg A: population](../leg-a-population.md#pin-pid-tgid)
explains how the solver walks the ring, samples the tasks and identifies `init_task`, PID 1 and
kthreadd.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Find candidate pairs.** At each 4-byte-aligned offset `o` in the sample window, check that
   eight consecutive bytes are free. The first four could hold `pid` and the next four `tgid`.
2. **Check the three known tasks.** Both values must be 0 in `init_task`, 1 in PID 1 and 2 in
   kthreadd.
3. **Check the sample.** All PIDs must be distinct and below `PID_MAX_LIMIT` (4,194,304). Each
   `tgid` must occur among these PIDs.
4. **Check the group leaders.** If the anchors supply the offset of
   [`group_leader`](task_struct.group_leader.md), compare `tgid == pid` with the condition that
   the task leads its own group. The two conditions must agree within the tolerance of `EPSILON`
   (1 % of the sample, rounded up to at least one task).
5. **Require one pair.** If exactly one offset passes, assign `pid` to `o` and `tgid` to
   `o + 4`. Each `POPULATION` claim has one witness per sampled task. The solver reserves all
   eight bytes, so the subsequent `mm` and `flags` rules cannot use them.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A("eight free bytes at a 4-byte boundary") --> B(0/1/2 on init, PID 1, kthreadd)
    B --> C("distinct PIDs below PID_MAX_LIMIT, every tgid a PID")
    C --> L{group_leader?}
    L -->|anchored| G("check leaders, allow 1 % of tasks rounded up")
    L -->|not anchored| N{one survivor?}
    G --> N
    N -->|yes| P[pin pid, tgid at +4]
    N -->|0 or 2+| X[declined]
```

The declaration places `tgid` four bytes after `pid`. The solver uses the same evidence for both
claims and replaces the initial `pid:` with `tgid:` for the second member.

Leg B can also locate `tgid`. The accessor model lists two functions on each of x86_64 and
aarch64 (see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) records both sources and retains tier `POPULATION`. A
disagreement removes the member.

## Details

The solver examines `tgid` as the second word of each candidate pair. For the sample window and
the tolerance, see [walking and sampling the ring](../leg-a-population.md#ring-walk). The
section on [`pid` and `tgid`](../leg-a-population.md#pin-pid-tgid) describes the complete rule.
Here we examine which candidates the second word can exclude.

### The word four bytes past `pid`

**What is read.** For each candidate `pid` offset `o`, the solver reads a `u32` at `o + 4`. The
kernel declares
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) immediately
after [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018). The
same order occurs in v2.6.26 (see
[`tgid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1096)).

**The check.** The function
[`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451)
uses `ring.slots(4, 8)` to select positions where both words fit within the window and all eight
bytes are free. On `init_task`, PID 1 and kthreadd,
[`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426)
requires `tgid` to match `pid` at 0, 1 and 2, respectively.

**Why this value.** The declaration places `tgid` four bytes after `pid` on all supported
architectures and releases. The idle task, `kernel_init` and kthreadd each lead their own thread
group, so their two IDs coincide.

**Pinned by.** The test
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
checks the offset `pid + 4` on four architectures. The population tests do not isolate the check
on the three `tgid` values. They still pass if `_pid_trio_matches` checks only `pid`.

### Every `tgid` names a sampled task

**What is read.** The solver compares the `tgid` of each sampled task with the set of PIDs in
the sample.

**The check.** The function
[`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)
requires `set(tgids) <= set(pids)`. A single `tgid` absent from the set of sampled PIDs rules
out the pair.

**Why this value.** A new thread inherits its creator's
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443). A group leader uses
its own `pid` as its
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446). Since only group
leaders join `init_task.tasks`
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)), each
task on the process ring has `tgid == pid`.

**Discriminator and decoys.** Consider a PID followed by an unrelated small integer. Even if
this integer happens to equal 0, 1 and 2 on the three known tasks, its value in every other task
must also occur among the sampled PIDs.

**Pinned by.** In
[`test_a_tgid_that_is_no_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L871),
a single `tgid` of 999,999 invalidates the pair.

### Leaders read `tgid == pid`

**What is read.** For each sampled task, the solver reads both IDs and, if the anchors located
[`group_leader`](task_struct.group_leader.md), the pointer to the group leader.

**The check.** Without the anchor, the solver skips this comparison. Otherwise
[`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)
counts the tasks for which `(pid == tgid) != (group_leader == task)`. The count must not exceed
`ceil(n × EPSILON)`, where `n` is the sample size.

**Why this value.** The two IDs coincide exactly when the task leads its own group. Pakunoda
uses [`EPSILON`](../../reference/thresholds.md#population-epsilon) as a heuristic tolerance
without empirical calibration. The population page explains its effect.

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../../assets/diagrams/population-pid-slots.svg)

**Worked example.** In the synthetic kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
`pid` lies at `0x4e0` and `tgid` at `0x4e4`. The thread with PID 5 has `tgid` 4 and its
`group_leader` points to task 4. Both comparisons are false, so they agree. The solver counts no
mismatch.

The fixture includes threads that do not lead their group. The diagram also uses a hypothetical
non-leader (`744|731`). Only group leaders appear on the actual process ring. The evidence for
the second word begins with *"tgid: 0/1/2 on init/pid1/kthreadd, …"*.

**Pinned by.** Both
[`test_the_healthy_ring_holds_with_and_without_group_leader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L854)
and
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292)
use an intact ring. No population test makes the group-leader check reject a candidate.

## Why the answer is unique

Few pairs of unrelated integers take the values `0|0`, `1|1` and `2|2` on the three known tasks.
Across the sample, the first word must also contain a distinct PID within range, and each second
word must match a sampled PID. If the anchors supply `group_leader`, the solver checks whether
the tasks with equal IDs are the group leaders. It allows up to `ceil(n × EPSILON)` exceptions.

The solver accepts the result only if a single offset passes all applicable checks.

### When it declines

- Several offsets can pass. The solver names each one in
  `'pid' was withheld: <n> slots survive its population invariant (…).`
- If no offset passes, the solver reports
  `'pid' was not recovered: no slot satisfies its population invariant over <n> tasks.`
- A size bound can exclude part or all of the pair from the window. The solver cannot examine
  such a pair.
- With no valid page-table walk or a contradiction reported by the
  [order witness](../../reference/glossary.md#order-witness), the solver skips the population
  checks. See [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population stage stops if it lacks an anchor for `tasks` or `comm`, if the ring is broken
  or too short, or if it cannot identify kthreadd. See
  [its refusals](../leg-a-population.md#when-it-declines).

Both diagnostics name `pid`. The population stage always accepts or refuses the pair together.
If the merged layout lacks `pid`, the layout stage declines to emit the profile and lists
`task_struct.pid` in *"load-bearing layout not pinned: …"*.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
