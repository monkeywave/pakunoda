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

The rule is the `pid`/`tgid` invariant of [Leg A: population](../leg-a-population.md#pin-pid-tgid);
it is not an anchor rule. The ring walk, the sampling and the identification of `init_task`,
PID 1 and kthreadd are described there.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Enumerate.** Every 4-aligned offset in the sampled window where 8 unclaimed bytes fit is a
   candidate for the pair: `pid` at the offset, `tgid` 4 bytes later.
2. **Test the three known tasks.** Both words must read 0 on `init_task`, 1 on PID 1 and 2 on
   kthreadd.
3. **Test the population.** The `pid` words must be pairwise distinct over the sampled tasks and
   all below `PID_MAX_LIMIT` (4,194,304), and every `tgid` must be one of the sampled PIDs.
4. **Test the leaders.** When the anchors pinned [`group_leader`](task_struct.group_leader.md),
   `tgid == pid` must hold exactly on the tasks that lead their own group, forgiving
   `EPSILON` (1 %, at least one task).
5. **Decide.** Exactly one surviving offset is pinned: `pid` there and `tgid` 4 bytes on, both
   `POPULATION`, witnessed by every sampled task. The bytes are then claimed, so the later
   `mm` and `flags` rules never offer them.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(4-aligned free 8-byte slot) --> B(0/1/2 on init, PID 1, kthreadd)
    B --> C(distinct PIDs, every tgid a PID)
    C --> L{group_leader?}
    L -->|anchored| G(tgid == pid iff leader is self)
    L -->|not anchored| N{one survivor?}
    G --> N
    N -->|yes| P[pin pid, tgid at +4]
    N -->|0 or 2+| X[declined]
```

`pid` is the lower of the two words. Its evidence line reads *"pid: 0/1/2 on init/pid1/kthreadd, <n> distinct over <n> tasks"*, with *", tgid==pid iff group_leader==self"* appended when the leader test ran.

Leg B can claim `pid` too on x86_64 and aarch64; the accessor model names it in 4 x86_64 and 3 aarch64 functions
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

## Details

Each subsection walks one step of the chart. The ring walk, the sample window and the tolerance are shared by every population rule and are explained once on the leg page, under [walking and sampling the ring](../leg-a-population.md#ring-walk). The pair rule itself is
[`pid` and `tgid`](../leg-a-population.md#pin-pid-tgid) there; what follows is specific to `pid`.

### The candidate slots

**What is read.** One `u32` at every 4-aligned offset `o` of each sampled task, with the `u32`
at `o + 4`. In the kernel these are [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) and
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019), two adjacent `pid_t` members. 2.6.26
declares the same pair in the same order ([`pid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1095),
[`tgid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1096)), only at another offset, so the rule
carries no version gate.

**The check.** `ring.slots(4, 8)` offers `o` only when all eight bytes `[o, o + 8)` lie inside
the sampled window and no anchor claims any of them
([`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451)). This rule runs first among the pins, so only the anchors' bytes
are claimed when it runs.

**Why this value.** `pid_t` is an `int` on every port: 4 bytes, 4-byte steps. The window reaches
[`SLOT_WINDOW_PAST_ANCHORS`](../../reference/thresholds.md#population-slot-window) past the last anchored member, a
heuristic bound, not calibrated (the leg page says what breaks either way), and a known
`sizeof(task_struct)` bound clips it.

**Pinned by.** [`test_a_size_bound_below_pid_withholds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L524): with `pid` at `0x700` and
a bound of `0x700`, the pair is outside the window and the rule refuses with no survivor.
[`test_the_chain_calls_pins_in_declared_order_after_their_dependencies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1084)
pins that this rule runs first.

### 0, 1 and 2 on the three known tasks

**What is read.** Both words on `init_task`, PID 1 and kthreadd, the three tasks the ring walk
identifies.

**The check.** [`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426): `pid` and `tgid` both read 0 on `init_task`,
1 on PID 1 and 2 on kthreadd. The test is exact; it forgives no task.

**Why this value.** Kernel facts, not tuned numbers. The `init_task` initialiser writes neither
word, so both read 0. [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second, so they are PIDs 1 and 2, and each leads
its own thread group, so `tgid` repeats the `pid`.

**Discriminator and decoys.** The pair shifted by 4 bytes reads `tgid` and the member after it,
which would have to read 0, 1 and 2 on exactly these tasks. A small counter elsewhere in
`task_struct` can read 0, 1 and 2 by chance; the population test below is what removes it.

**Pinned by.** [`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463): a copy of the
column at a second offset passes every test, and the rule refuses, naming both. No test pins
the trio itself: the suite still passes when `_pid_trio_matches` accepts every slot.

### One PID per task, and the leaders

**What is read.** The pair on every sampled task and, when the anchors pinned
[`group_leader`](task_struct.group_leader.md), that pointer.

**The check.** [`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434): the `pid` words are pairwise distinct and all
below `PID_MAX_LIMIT`, and every `tgid` word is one of the sampled `pid` words. Neither test
forgives a task, so one task whose `tgid` names no sampled `pid` refuses the slot. With
`group_leader` anchored, `(pid == tgid) != (group_leader == task)` can hold on at most the
tolerance, `ceil(n × EPSILON)` tasks.

**Why this value.** [`PID_MAX_LIMIT`](../../reference/thresholds.md#pid-max-limit) is the kernel's
[`PID_MAX_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L34), 4,194,304 on 64-bit builds and
lower on 32-bit ones, so no live PID reaches it. A task leads its group exactly when
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) gave it its own
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446); a thread takes its creator's
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443). Only a leader joins
`init_task.tasks` ([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)),
so every task on a real ring reads `pid == tgid`. [`EPSILON`](../../reference/thresholds.md#population-epsilon) is a
heuristic bound, not calibrated, discussed on the leg page.

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../../assets/diagrams/population-pid-slots.svg)

**Worked example.** The synthetic kernel of the unit tests
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)) lays 35 tasks on x86_64 with `pid` at `0x4e0`. Every third added
task is a thread whose `tgid` is the previous task's PID and whose `group_leader` points at that
task. A real ring holds no such thread. The pair at `0x4e0` passes every test, and the claim's
evidence reads *"pid: 0/1/2 on init/pid1/kthreadd, 35 distinct over 35 tasks, tgid==pid iff
group_leader==self"*.

**Pinned by.** [`test_a_duplicate_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L860),
[`test_a_pid_at_the_limit_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L865),
[`test_a_tgid_that_is_no_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L871) and
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292).
No test makes the `group_leader` clause refuse a slot.

### Exactly one survivor

**The check.** [`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390) pins only a single survivor: `pid` at `o` and `tgid` at
`o + 4`, 4 bytes each, tier `POPULATION`, with the number of sampled tasks as witnesses. Two or
more survivors are [withheld](../../reference/glossary.md#withheld) by name; none is refused. The pair's bytes are then
claimed ([`_claim_all`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1076)), so the `mm` and `flags` rules never offer them.

**Why this value.** No weights and no tie-breaks: the [population invariant](../../reference/glossary.md#population-invariant)
either singles out one slot or the rule says it could not.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284) (x86_64,
aarch64, x86_32 and a 32-bit big-endian MIPS port) and
[`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463)
(two survivors withheld). No test pins the 4-byte widths or the claimed bytes.

## Why the answer is unique

The trio test alone is a strong filter: an unrelated pair of words rarely reads exactly 0, 1 and
2 on the three tasks that are PIDs 0, 1 and 2. The population test then demands what only a PID
column has: one distinct value per task, all inside the PID range, with every `tgid` naming a
sampled task. With `group_leader` anchored, the pair must also agree with the leaders task
by task. The rule pins only when exactly one offset passes; it never prefers one survivor over
another.

### When it declines

- Two or more offsets survive: *"'pid' was withheld: <n> slots survive its population
  invariant (…)."*, naming every surviving offset.
- No offset survives: *"'pid' was not recovered: no slot satisfies its population invariant
  over <n> tasks."*
- A known size bound below the pair clips it out of the sampled window, and the rule finds no
  survivor.
- The population leg did not run: the page-table walk declined, or the
  [order witness](../../reference/glossary.md#order-witness) fired. See
  [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population leg stopped for a ring-level reason (no `tasks` or `comm` anchor, a broken or
  short ring, an unproven kthreadd); see [its refusals](../leg-a-population.md#when-it-declines).

Both refusals name `pid` only, but the population leg never pins `tgid` without it. When the
merged layout has no `pid`, the layout stage declines the profile: *"load-bearing layout not
pinned: …"* lists `task_struct.pid`.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
