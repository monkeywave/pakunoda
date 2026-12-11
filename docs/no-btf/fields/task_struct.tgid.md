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

`tgid` holds the ID of the task's thread group, the number user space calls the process ID. Pakunoda pins it together with [`pid`](task_struct.pid.md), as one pair, from the
whole task ring. `linux.pslist.PsList` and the other process-listing plugins read both.

## At a glance

| | |
|---|---|
| Kernel object | [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) in `struct task_struct` |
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

`tgid` is not searched for on its own. It is the word 4 bytes past `pid`, as declared, and it carries the same evidence line with `tgid:` in place of `pid:`.

Leg B can claim `tgid` too on x86_64 and aarch64; the accessor model names it in 2 functions on each
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

## Details

`tgid` has no search of its own: it is the second word of the `pid` pair, so every step of the
chart reads it too. The ring walk, the sample window and the tolerance are shared by every population rule and are explained once on the leg page, under [walking and sampling the ring](../leg-a-population.md#ring-walk). The pair rule is [`pid` and `tgid`](../leg-a-population.md#pin-pid-tgid); the
subsections below cover the tests in which `tgid` itself is the discriminator.

### The word four bytes past `pid`

**What is read.** The `u32` at `o + 4` for every candidate `pid` offset `o`. In the kernel this is
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019), declared right after
[`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018); 2.6.26 has the same order
([`tgid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1096)).

**The check.** `ring.slots(4, 8)` offers `o` only when the eight bytes of both words are free
([`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451)), and [`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426) needs `tgid` to read 0, 1
and 2 on `init_task`, PID 1 and kthreadd, the same as `pid`.

**Why this value.** The declaration puts `tgid` 4 bytes after `pid` on every port and every
supported kernel. The idle task, `kernel_init` and kthreadd each lead their own group, so their
`tgid` equals their `pid`.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284) checks
`tgid` at `pid + 4` on four ports. No test pins the trio on `tgid`: the suite still passes when
`_pid_trio_matches` skips that word.

### Every `tgid` names a sampled task

**What is read.** The `tgid` word of every sampled task, against the set of sampled `pid` words.

**The check.** In [`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434), `set(tgids) <= set(pids)`, with no
tolerance. One task whose `tgid` names no sampled `pid` is therefore enough to refuse the slot.

**Why this value.** A thread inherits its creator's
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443), and a leader takes its own `pid` as its [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446).
Only a leader joins `init_task.tasks`
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)), so on a
real ring every `tgid` is the task's own `pid`.

**Discriminator and decoys.** This is what separates the true pair from a `pid` column followed
by any other small integer: such a word reads 0, 1 and 2 on the trio only by chance, and then
still has to name a sampled PID on every task.

**Pinned by.** [`test_a_tgid_that_is_no_pid_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L871) (a `tgid` of 999,999 on one
task refuses the slot).

### Leaders read `tgid == pid`

**What is read.** The pair and, when the anchors pinned [`group_leader`](task_struct.group_leader.md),
that pointer on every sampled task.

**The check.** `(pid == tgid) != (group_leader == task)` can hold on at most `ceil(n × EPSILON)`
tasks ([`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)). Without the anchor the test is skipped.

**Why this value.** A task leads its thread group exactly when its `tgid` is its own `pid`.
[`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not calibrated; see the leg page.

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../../assets/diagrams/population-pid-slots.svg)

**Worked example.** In the synthetic kernel of the unit tests ([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
`pid` sits at `0x4e0` and `tgid` at `0x4e4`. A thread with PID 5 reads `tgid` 4, and its
`group_leader` points at task 4, so `pid != tgid` is expected and counts as no mismatch. A real
ring holds no such thread; the synthetic ring adds threads. The
`tgid` claim carries the `pid` evidence with `tgid:` in front: *"tgid: 0/1/2 on init/pid1/kthreadd, …"*.

**Pinned by.** [`test_the_healthy_ring_holds_with_and_without_group_leader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L854) and
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292).
Both run a healthy ring; no test makes this clause refuse a slot.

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
