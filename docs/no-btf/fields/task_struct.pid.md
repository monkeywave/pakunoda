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

The member `pid` holds the ID of the individual task. This is the thread ID that `ps` displays.
Pakunoda locates `pid` and [`tgid`](task_struct.tgid.md) together by examining the tasks sampled
from the ring. The plugin `linux.pslist.PsList` and other process-listing plugins read both
members.

## At a glance

| | |
|---|---|
| Kernel object | [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) in `struct task_struct` |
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

The lower offset belongs to `pid`. Its evidence reads
`pid: 0/1/2 on init/pid1/kthreadd, <n> distinct over <n> tasks`. If the solver checked the group
leaders, it appends `, tgid==pid iff group_leader==self`.

Leg B can also locate `pid`. The accessor model lists four x86_64 and three aarch64 functions
(see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) records both sources and retains tier `POPULATION`. A
disagreement removes the member.

## Details

For the sample window and the tolerance, see
[walking and sampling the ring](../leg-a-population.md#ring-walk). The section on
[`pid` and `tgid`](../leg-a-population.md#pin-pid-tgid) describes the complete rule. Here we
follow the diagram and examine which properties of a PID distinguish the first word from other
integers in `task_struct`.

### The candidate slots

**What is read.** For each sampled task, the solver examines two `u32` values at the
4-byte-aligned offset `o` and at `o + 4`. The kernel declares
[`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) and
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) as adjacent
`pid_t` members. In v2.6.26, the offsets differ, but
[`pid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1095) and
[`tgid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1096) occur in
the same order. The rule therefore needs no release limit.

**The check.** In
[`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451),
`ring.slots(4, 8)` returns `o` only if all eight bytes in `[o, o + 8)` lie within the sample
window and are free. This is the first population rule, so only the anchors have reserved any
bytes.

**Why this value.** On each supported architecture, `pid_t` is an `int`. It occupies 4 bytes,
which gives the step size. The window extends up to
[`SLOT_WINDOW_PAST_ANCHORS`](../../reference/thresholds.md#population-slot-window) beyond the
last anchor. A known upper bound for `sizeof(task_struct)` can shorten it. The additional
distance is a heuristic bound, not calibrated. The population page explains the effect of
changing it.

**Pinned by.** In
[`test_a_size_bound_below_pid_withholds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L524),
the offset of `pid` and the upper bound are both `0x700`. The pair lies outside the window, so
no candidate survives. The test
[`test_the_chain_calls_pins_in_declared_order_after_their_dependencies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1084)
checks that this rule runs first.

### 0, 1 and 2 on the three known tasks

**What is read.** The solver reads both words in each of the three tasks identified during the
ring walk.

**The check.** The function
[`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426)
requires both IDs to be 0 in `init_task`, 1 in PID 1 and 2 in kthreadd. A single mismatch
excludes the candidate.

**Why this value.** The static initialiser of `init_task` leaves both words at zero. During
boot, [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second. They
receive PIDs 1 and 2 and each leads its own group. Consequently, `tgid` repeats `pid`.

**Discriminator and decoys.** Moving the candidate four bytes forward gives `tgid` followed by
the next member. This member would also have to contain 0, 1 and 2 in the three known tasks. A
small counter can take these values by chance. We therefore check the other sampled tasks as
well.

**Pinned by.** The test
[`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463)
copies the pair to a second offset. Both pass every check, so the solver lists the two offsets
and withholds both members. The population tests do not isolate the three-task check. They still
pass if `_pid_trio_matches` accepts every candidate.

### One PID per task, and the leaders

**What is read.** The solver reads both IDs in every sampled task. If the anchors located
[`group_leader`](task_struct.group_leader.md), it also reads this pointer.

**The check.** The function
[`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)
requires distinct PIDs below `PID_MAX_LIMIT`. Each `tgid` must occur among the sampled PIDs.
Neither condition permits an exception.

If the offset of `group_leader` is known, the solver counts tasks for which
`(pid == tgid) != (group_leader == task)`. The count must not exceed `ceil(n × EPSILON)` for a
sample of `n` tasks.

**Why this value.** Pakunoda sets [`PID_MAX_LIMIT`](../../reference/thresholds.md#pid-max-limit)
to 4,194,304, the kernel's
[`PID_MAX_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L34) on
64-bit builds. A valid PID is smaller than this limit. On 32-bit builds, the kernel imposes a
lower limit, so the same comparison is less restrictive.

When [`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) creates
a process, the new leader takes its own PID as its
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446). A thread inherits
its creator's [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443). Only
group leaders join `init_task.tasks`
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)), so
each task on the process ring has `pid == tgid`. The tolerance
[`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not
calibrated. See the population page for its effect.

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../../assets/diagrams/population-pid-slots.svg)

**Worked example.** The synthetic x86_64 kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py))
has 35 tasks with `pid` at `0x4e0`. Of the tasks added after kthreadd, every third one is a
thread whose `tgid` equals the preceding task's PID. Its `group_leader` points to that task. The
diagram also includes a hypothetical non-leader (`744|731`). A real process ring contains only
group leaders.

The pair at `0x4e0` passes all checks. The evidence reads *"pid: 0/1/2 on init/pid1/kthreadd, 35
distinct over 35 tasks, tgid==pid iff group_leader==self"*.

**Pinned by.** The tests
[`test_a_duplicate_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L860),
[`test_a_pid_at_the_limit_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L865)
and
[`test_a_tgid_that_is_no_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L871)
cover a duplicate PID, a PID at the limit and a `tgid` outside the set of PIDs. The test
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292)
checks the evidence. No population test makes the group-leader check reject a candidate.

### Exactly one survivor

**The check.** The function
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
requires exactly one candidate. If several pass, the solver lists each offset and both members
are [withheld](../../reference/glossary.md#withheld). If none pass, it reports that no offset
satisfies the rule.

For a unique pair, the solver assigns `pid` to `o` and `tgid` to `o + 4`. Each claim spans 4
bytes, has tier `POPULATION` and counts one witness per sampled task. The function
[`_claim_all`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1076)
reserves these bytes before the `mm` and `flags` checks.

**Why this value.** The [population invariant](../../reference/glossary.md#population-invariant)
must identify a single pair. The solver assigns no weights to the candidates and has no rule for
breaking ties.

**Pinned by.** The test
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
covers x86_64, aarch64, x86_32 and a 32-bit big-endian MIPS port. The test
[`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463)
checks that the solver withholds two surviving pairs. No population test directly checks the
4-byte claim widths or the bytes reserved for this pair.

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
