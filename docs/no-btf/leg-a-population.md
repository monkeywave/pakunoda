# Leg A: population

Fields pinned by invariants that hold across the live task ring.

The [static anchors](leg-a-anchors.md) read one instance, `init_task`, and pin the members whose
value there is a named address. Some members carry no such value. `init_task`'s
[`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) is 0, its
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) is NULL, and its
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) are just
bits. One instance cannot name their slots. But every task on the `init_task.tasks` ring is an
instance of the same layout, and over many tasks a typed slot has a signature no other slot
shares. The code is `recover_population_layout` in
[`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

Each rule enumerates every candidate slot that no earlier claim occupies and evaluates its
invariant over the population, some tests with a small tolerance. It pins only when exactly one
slot survives. Two or more survivors are a refusal that names them; none is a refusal that says
so. There are no weights. The one tie-break picks the `cred` slot to follow when the anchors did
not pin it: the upper of two slots ([the cred ids](#pin-cred-ids)).

## Why it needs Tier B

The tasks other than `init_task` are slab objects. They live in the kernel's direct map, not in
the image, so the image-only Tier A reader refuses every address on the ring. The population leg
reads only through Tier B, the page-table walker that has reproduced `init_task`'s mapping (see
[two tiers of reads](index.md#two-tiers-of-reads)). Without it, the leg does not run and the
layout leg records *"population leg skipped: the page-table walk declined, and the task ring
lives outside the kernel image"*. The leg is also skipped when the
[order witness](index.md#the-randstruct-check) fired, because every invariant below assumes
upstream declaration order. That check comes first, so then only the order witness's refusal is
recorded, even when the walk declined too.

## Walking the ring

The walk needs two anchored members, `task_struct.tasks` and `task_struct.comm`, and the
`init_task` address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    W("follow tasks.next from init_task") --> N{"16+ tasks, closed?"}
    N -->|no| X[declined]
    N -->|yes| K{"three tasks found?"}
    K -->|no| X
    K -->|yes| P("pin pid/tgid, then mm/active_mm")
    P --> F("pin flags once mm is pinned, then the cred ids")
    F --> Z("promote parent pointers, claim the stride")
```

1. **Follow the ring.** From `init_task.tasks`, the walk follows `next` until it returns to the
   head. A chain that re-enters another node or passes `MAX_TASKS` (65,536) is no task list. When
   one `next` link is torn, the walk follows `prev` instead and reverses it.
2. **Require a population.** A ring of fewer than `MIN_TASKS` (16) tasks is refused: the
   invariants mean nothing over a handful. The count is of ring nodes, taken before sampling.
3. **Sample.** Each task's first bytes are read whole, from its base up to `0x1000` past the last
   anchored member, clipped to a known size bound but never below the anchors' own end, and never
   above 64 KiB. A task whose bytes do not read is left out of the sample. When `init_task` or
   PID 1 is left out, the ring counts as broken.
4. **Identify three tasks.** The ring's first node is `init_task` and its second is PID 1.
   kthreadd is the task `kthreadd_task` points at, and it must be a sampled task and read
   `kthreadd` at `comm`. Without `kthreadd_task` (a text-only table), it is the one sampled task
   whose `comm` reads `kthreadd`; more than one is ambiguous and refused.

The tolerance is `EPSILON`, 1 % of the sampled tasks rounded up, so at least one. It forgives the
one or two tasks a live capture catches mid-exit. Not every test uses it: the `pid`/`tgid` trio
and distinctness tests, for example, are exact. [Details](#details) says which tests forgive.

## The pins

The anchored members' bytes count as claimed from the start. The `pid`/`tgid` and `mm`/`active_mm`
pins mark their bytes as claimed too, so a later rule never offers those slots again.

| Member | Invariant | Tier |
|---|---|---|
| [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018), [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) | the one 4-aligned u32 pair reading 0/1/2 (both words) on `init_task`, PID 1 and kthreadd; PIDs pairwise distinct and below `PID_MAX_LIMIT`; every `tgid` is a PID; with `group_leader` anchored, `tgid == pid` exactly when the task leads its group, within the tolerance | `POPULATION` |
| [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921), [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) | the one pointer pair NULL in its first word on `init_task` and kthreadd, a kernel pointer on PID 1 that the second word repeats; at least two distinct `mm` objects; `active_mm == mm` wherever `mm` is set, within the tolerance; no word pointing inside its own task; with `mm_struct.pgd` anchored, each pointee's `pgd` a page-aligned, readable kernel address, within the tolerance | `POPULATION` |
| [`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) | [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682) set exactly when `mm` is NULL and [`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665) on every `kworker/` and only on kernel threads, each within the tolerance; [`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693) set on at most `EPSILON` of the tasks; kthreadd carries `PF_KTHREAD` and PID 1 does not; not part of a pointer word | `POPULATION` |
| [`cred.uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113), [`cred.gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) | the one 4-aligned octet in each task's `cred` with `uid == suid == euid == fsuid` and `gid == sgid == egid == fsgid`, all below 2^31, on at least 90 % of the creds and of the non-root creds (one inconsistent cred is forgiven when there are at least two); `init_cred` reads uid 0; at least two distinct uids | `POPULATION` |
| `cred.suid` … `cred.fsgid` | the six slots after `gid` in the verified octet, named by declaration order | `ORDINAL` |

Some details the table compresses:

- **`mm`.** A pair whose second word is NULL or differs on PID 1 is not the slot; the code names
  `splice_pipe`/`task_frag.page` as such a pair. The no-self-pointer test exists because a saved
  register area on some x86_64 kernels reads an address inside the task and passes every other
  test.
- **`flags`.** One kernel-thread-correlated bit is too thin a signature on its own. Half of a
  pointer can carry bit 21 in step with the kernel threads, and so can an all-ones word. Both carry the
  top bit on more tasks than the tolerance allows. The real `flags` word carries it on one task at
  most, so the top-bit test rejects both. The containing-word test runs before it and rejects a slot that is plainly part of a
  pointer. `flags` is only tried once `mm` is pinned, because the kernel-thread rule reads it.
- **`cred`.** The slot comes from the anchors' `task_struct.cred`. Without it, the population
  looks for the slots that read `&init_cred` on `init_task`, hold kernel pointers on every task
  and take at least two values, and takes the upper of one or two such slots; any other count is refused.
  Each distinct `cred` object reads `0x80` bytes. When the anchors pinned `cred.user`, the octet
  must end before it, because
  [`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) follows the
  eight ids.

The octet rule proves the eight slots as a set, in the
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) order
that has held since 2.6.29. Which of the equal-valued ids is which follows declaration order,
which is why the six after `gid` are `ORDINAL`.

## Promoting the anchors' parent pointers

The anchors pin `group_leader` and the `real_parent`/`parent` pair from `init_task` and two
children. Without that hop, they count `init_task`'s three self-pointers and name all three
`ORDINAL` by declaration order. The ring tests them on every sampled task, with no tolerance:
`group_leader` must name a sampled task and be idempotent (the leader's leader is the leader), and
each parent pointer must name a sampled task. A pointer that passes is re-emitted with source
`anchor+population`, `group_leader` as `EXACT` and the parents as `ORDINAL`. The
[merge](index.md#the-merge-rule) folds it into the anchor claim, so the witnesses add up. The
merge keeps the stronger tier. So the promotion raises `group_leader` to `EXACT` only after the
counted fallback; after the hop, it is `EXACT` already.

## The size of `task_struct`

`task_struct`s come from one slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052), whose
object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1023),
rounded up to the cache's alignment. Two tasks in one slab sit a whole number of objects apart.
So the least gap between the sampled tasks, sorted by address, is taken as the allocation size
([details](#size-stride)). When the anchors gave no size bound, the population
claims that stride as `sizeof(task_struct)`, tier `POPULATION`, with evidence beginning
`allocation stride`.

The stride is the runtime allocation size, not the static `sizeof`. The code's docstring explains
why they differ: on x86 since 4.2 the declared register area of `thread.fpu` is replaced by the
CPU's real XSAVE size. Slab alignment can also pad the object. The stride still reaches the end of
every member outside that area, which is all `pslist` needs.

## Details

The subsections follow the chart: the walk, then each pin in the order
[`recover_population_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1000)
calls them, then the promotion and the stride. Each says what is read, the exact check, where
every number comes from, and which test pins it. Constants link to their rows in
[Thresholds](../reference/thresholds.md). Each rule pins only when exactly one candidate survives
([`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390));
two or more are [withheld](../reference/glossary.md#withheld) by name, and none is refused. The six
`ORDINAL` cred ids are not a separate rule: they follow from the one `cred.uid` slot by
declaration order.

### Walking and sampling the ring {#ring-walk}

**What is read.** The [task ring](../reference/glossary.md#task-ring): each task's
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915) `list_head`,
whose `next` and `prev` point at the neighbour's embedded node, and then each task's leading bytes
through the Tier B reader ([Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)).
The anchors must have pinned `task_struct.tasks` and `task_struct.comm`, and kallsyms must name
`init_task`.

**The check.**
[`_follow`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L200)
starts at `init_task + tasks` and reads one pointer per node. It stops with no ring when a word
is NULL or unreadable, when a node repeats before the head comes back, or after `MAX_TASKS` hops.
[`_ring_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L221)
walks `next` first and falls back to `prev`, reversed, so one torn `next` link is bridged. A ring
of fewer than `MIN_TASKS` nodes is refused, counted before sampling
([`_build_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L328)).
[`_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L258)
sets how many bytes of each task are read: the end of the last anchored member plus
`SLOT_WINDOW_PAST_ANCHORS`, clipped to the anchors' `sizeof(task_struct)` bound when there is one
but never below the anchors' end, and capped at `MAX_RAW_BYTES`. The anchored members count as
claimed bytes: `comm` is `TASK_COMM_LEN` wide, `tasks` two pointers and every other anchor one
pointer
([`_anchor_widths`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L238)).
A task whose bytes do not read in full is left out of the sample
([`_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L271)).
The first node is `init_task` and the second PID 1; if either is missing from the sample, the
ring counts as broken.
[`_kthreadd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L291)
reads `*kthreadd_task`. The pointee must be a sampled task, and its `comm` must read `kthreadd`.
Without the symbol, exactly one sampled task must read that `comm`
([`_kthreadd_by_comm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L315)).
A test afterwards that forgives exceptions forgives `ceil(n × EPSILON)` tasks, where `n` is the
number of sampled tasks
([`tolerance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L164)).
Each subsection below says which of its tests forgive. The cred octet counts creds instead, against
its own floor.

**Why these values.** PID 1 is the second node because
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) starts
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second, and new
tasks join the ring at its tail. [`MIN_TASKS`](../reference/thresholds.md#population-min-tasks),
[`MAX_TASKS`](../reference/thresholds.md#population-max-tasks),
[`EPSILON`](../reference/thresholds.md#population-epsilon) and
[`SLOT_WINDOW_PAST_ANCHORS`](../reference/thresholds.md#population-slot-window) are heuristic
bounds, not calibrated. A `MIN_TASKS` set too high refuses small systems, and one set too low lets
a short wrong ring pass by chance. An `EPSILON` that is too small refuses live captures with
exiting tasks, and one too large lets a wrong slot survive. A smaller slot window leaves late
members unplaced, and a larger one adds coincidences. [`MAX_RAW_BYTES`](../reference/thresholds.md#layout-max-raw-bytes)
(64 KiB) is the reader's own cap. The largest `task_struct` in the corpus is 14,016 bytes
(`task_struct_size` in `measurements.json`, 27 kernels), so the cap never cuts a real task short.
[`TASK_COMM_LEN`](../reference/thresholds.md#task-comm-len) is the kernel's
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**Worked example** (illustrative offsets). The anchors pinned `tasks` at `0x4a8` and `comm` at
`0xbe0`, and gave no size bound. The anchors end at `0xbe0 + 16 = 0xbf0`, so each task is read for
`0xbf0 + 0x1000 = 0x1bf0` bytes. The walk closes after 212 nodes. All 212 read, so the tolerance
is `ceil(212 × 0.01) = 3` tasks.

**Pinned by.**
[`TestTolerance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L386)
(torn and smeared links, exiting tasks),
[`TestHelpers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L757)
(`_follow`, `MAX_TASKS`, the sample limit),
[`TestKthreaddByComm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L974)
and [`TestDeclines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L456).

### `pid` and `tgid` {#pin-pid-tgid}

**What is read.** One 4-aligned pair of `u32` words, at `o` and `o + 4`, on every sampled task.
In the kernel these are [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018)
and [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019), two
adjacent `pid_t` members. When the anchors pinned `group_leader`, that pointer is read too.

**The check.** Every 4-aligned offset whose eight bytes are unclaimed is a candidate
([`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451)).
[`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426)
requires both words to read 0 on `init_task`, 1 on PID 1 and 2 on kthreadd, exactly.
[`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)
then requires, with no tolerance, that the first words are pairwise distinct and all below
`PID_MAX_LIMIT`, and that every second word is one of the first words. With `group_leader`
anchored, `pid == tgid` must hold exactly where `group_leader` points at the task itself, with
at most the tolerance of mismatches. The survivor is claimed as `pid` at `o` and `tgid` at
`o + 4`, both 4 bytes, tier `POPULATION`, with the number of sampled tasks as witnesses.

**Why these values.** 0, 1 and 2 are the PIDs the boot path hands out in that order: the idle
task, then `kernel_init`, then `kthreadd` (see the walk above).
[`PID_MAX_LIMIT`](../reference/thresholds.md#pid-max-limit) is the kernel's
[`PID_MAX_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L34),
4,194,304 on 64-bit builds, so no live PID reaches it. On 32-bit builds the kernel's limit is
lower, so the bound is looser there but still true. `tgid == pid` for a group leader is how
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) sets up a
new thread group: a new thread takes its creator's
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443), and a new process
takes its own [`pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446).

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../assets/diagrams/population-pid-slots.svg)

**Worked example** (illustrative offsets). The pair at `0x5c0` reads `0|0`, `1|1` and `2|2` on the
three named tasks. Across 212 tasks the PIDs are distinct and the largest is 2,804. Every task on
the ring leads its thread group, because only a leader joins `init_task.tasks`
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)). A
thread goes on its group's `thread_node` list instead. So each task reads `pid == tgid`, and its
`group_leader` points at itself. The pair at `0x5c4` reads `1|0` on PID 1 and fails the trio. The
result is `task_struct.pid` at `0x5c0` and `tgid` at `0x5c4`.

**Pinned by.**
[`TestPidRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L851)
and
[`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463).

### `mm` and `active_mm` {#pin-mm}

**What is read.** One pointer-aligned pair of pointer words at `p` and `p + pointer size` on every
sampled task: in the kernel,
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922). When the
anchors pinned `mm_struct.pgd`, the leg also reads the
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) word of each
distinct pointee and the first word of the page it names. Pointers are masked with the
architecture's tag mask before any comparison.

**The check.** The candidates are pointer-aligned offsets with two pointers' worth of unclaimed
bytes ([`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)).
By now the anchored members' bytes are claimed, and so are the `pid`/`tgid` bytes when those were
pinned.
Four tests apply in order:

1. [`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482):
   the first word is NULL on `init_task` and on kthreadd. `init_task`'s second word is NULL or a
   kernel address. On PID 1 the first word is a kernel address, and the second word repeats it.
2. [`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500):
   on no task does either word land inside that task's own sampled bytes. There is no tolerance
   here.
3. [`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554):
   the first words name at least two distinct objects, all kernel addresses. Where the first word
   is NULL, the second is NULL or a kernel address. Where the first word is set, the second equals
   it, with at most the tolerance of exceptions.
4. [`_mm_pgd_shape_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L533)
   (only with `mm_struct.pgd` anchored): each distinct pointee's `pgd` word must be a non-NULL
   kernel address aligned to the architecture's page size, and its first word must read. At most
   the tolerance of pointees may fail.

The survivor is claimed as `mm` at `p` and `active_mm` at `p + pointer size`, tier `POPULATION`.

**Why these values.** No threshold is tuned here; the tests are kernel facts. Kernel threads own
no address space, so their `mm` is NULL, and `init_task` is statically initialised with
[`.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) NULL. PID 1 is a user
process, so its `active_mm` is its own `mm`. A kernel thread borrows an `active_mm` only while it
runs. [`context_switch`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5272)
clears it again as the thread is switched out
([`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301)), so a
captured kernel thread may read NULL or a borrowed pointer there. An `mm_struct` is never embedded
in a `task_struct`, which is why a self-pointer rules a slot out. Without that test, the saved
XSAVE area on 5.15 x86_64 kernels survives, because it reads `task + slot` on most of the ring.
The two-distinct-objects test keeps out a pair that is NULL on every task but PID 1. The `pgd`
shape is what every live `mm_struct` has and a decoy pointee, such as a pipe or a page, almost
never has. The tolerance is [`EPSILON`](../reference/thresholds.md#population-epsilon).

![Three candidate pointer pairs on five tasks: the true mm/active_mm pair, a two-pointer decoy that is NULL on PID 1, and a saved register area that points into its own task; below, the pgd shape check](../assets/diagrams/population-mm-pair.svg)

**Worked example** (illustrative addresses). At `0x7e8`, `init_task` reads `NULL` and `&init_mm`,
kthreadd reads `NULL` and `NULL`, and PID 1 reads `0xffff888103a1c000` twice. Across the ring there
are 41 distinct `mm` objects. On one task the second word differs from a set first word, within
the tolerance of 3. With `mm_struct.pgd` anchored at `0x48`, all 41 pointees hold a
page-aligned `pgd` that reads. The candidate at `0x810` reads `NULL` on PID 1 and fails the trio.
The result is `mm` at `0x7e8` and `active_mm` at `0x7f0`.

**Pinned by.**
[`TestMmRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L570),
[`TestMmPopulation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L877),
[`TestMmPgdShape`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L620)
and
[`TestTaggedPointers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L687).

### `flags` {#pin-flags}

**What is read.** One 4-aligned `u32` on every sampled task, in the kernel
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800); the pinned
`mm` word of every task; each task's `comm`; and the pointer-sized word that contains the
candidate.

**The check.** The rule runs only when `mm` was pinned. Its candidates skip the claimed bytes:
the anchored members, `pid` and `tgid` when pinned, and `mm` and `active_mm`
([`_pin_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L708)).
[`_flags_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L665)
rejects a slot at the first failed test:

1. kthreadd's word has `PF_KTHREAD` set, and PID 1's word does not (exact).
2. The pointer-aligned word that contains the slot reads as a kernel address on at most the
   tolerance of tasks
   ([`_inside_a_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L701)).
3. `PF_SUSPEND_TASK` is set on at most the tolerance of tasks.
4. [`_flags_bit_mismatches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L691)
   counts two kinds of mismatch, and each count must stay within the tolerance. The first kind is a
   task where `PF_KTHREAD` is set but `mm` is not NULL, or the reverse. The second kind is a task
   whose `comm` starts with `kworker/` but lacks `PF_WQ_WORKER`, or a task that has
   `PF_WQ_WORKER` without `PF_KTHREAD`.

The survivor is claimed as `flags`, 4 bytes, tier `POPULATION`. Its evidence line gives, for each
of the two bit rules, the tasks that agree with it, such as `on 211/212 tasks`.

**Why these values.** The bits are the kernel's.
[`PF_KTHREAD`](../reference/thresholds.md#pf-kthread) is
[`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682)
(`0x00200000`), set on every kernel thread since 2.6.27, and a kernel thread has no `mm`.
[`PF_WQ_WORKER`](../reference/thresholds.md#pf-wq-worker) is
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665)
(`0x00000020`), set since 2.6.36 on every workqueue worker. The workers name themselves
`kworker/…` in
[`format_worker_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L2736).
The code's own comment adds that rescuer threads carry the bit under their workqueue's name on
the kernels it was written against, which is why the bit is required on `kworker/` tasks but not
limited to them.
[`PF_SUSPEND_TASK`](../reference/thresholds.md#pf-suspend-task) is
[`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693)
(`0x80000000`), set only on the task that called `freeze_processes()`. The top-bit and
containing-word tests are there because one kernel-thread bit is a thin signature. The upper half
of `thread.sp0` and the lower half of `files` (every kernel thread shares `init_files`) both carry
bit 21 in step with the kernel threads, and so does an all-ones word such as `addr_limit` under
`KERNEL_DS`. A kernel address and an all-ones word both carry bit 31. The tolerance is
[`EPSILON`](../reference/thresholds.md#population-epsilon).

![A flags word with bits 31, 21 and 5 marked, and five tasks showing the true flags slot beside the lower half of files and an all-ones word, both refused for bit 31](../assets/diagrams/population-flags-bits.svg)

**Worked example** (illustrative values). At `0x2c`, kthreadd reads `0x00208040` (bit 21 set) and
PID 1 reads `0x00400100` (clear). Of 212 tasks, 118 have a NULL `mm`, and all 118 carry bit 21.
The 37 `kworker/` tasks all carry bit 5. No task carries bit 31. The containing word at `0x28`
reads as a kernel address on no task. The slot at `0x6f0` is the lower half of `files`, and it
tracks bit 21 the same way. The containing-word test refuses it first: the word at `0x6f0` is the
whole `files` pointer, a kernel address on all 212 tasks. Its kernel-thread values would also fail
the top-bit test, with bit 31 on 118 tasks against a tolerance of 3. The result is `flags` at
`0x2c`.

**Pinned by.**
[`TestFlagsRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L428),
[`TestFlagsSweep`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L941)
and, for the `PF_KTHREAD`/`mm` count and its tolerance,
[`TestTolerance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L386).

### The cred ids {#pin-cred-ids}

**What is read.** The `task_struct.cred` pointer of every sampled task, then the first
`CRED_WINDOW` bytes of each distinct
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) it names.
Inside it, eight consecutive 4-byte ids:
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113),
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114),
[`suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115),
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116),
[`euid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L117),
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118),
[`fsuid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L119) and
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120). They have
stood in this order since `struct cred` appeared in 2.6.29, where they were plain
[`uid_t`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) words.

**The check.** kallsyms (or a derived name) must give `init_cred`.
[`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729)
takes the anchors' `task_struct.cred`. Without it, the rule looks for pointer slots that read
`&init_cred` on `init_task`, hold kernel addresses on every task and take at least two values. It
takes the upper slot when there are one or two, because
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) follows
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111). Any other
count is refused.
[`_cred_objects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L757)
reads each distinct cred and keeps those that read in full; `init_cred` must be among them. Each 4-aligned
offset `u` whose eight words end by the window end is a candidate
([`_uid_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L840)).
The window end is `CRED_WINDOW`, or the anchors' `cred.user` offset when that is smaller
([`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)).
An octet is consistent when every word is below 2^31, words 0, 2, 4 and 6 are equal, and words 1,
3, 5 and 7 are equal
([`_octet_consistent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L774)).
[`_uid_slot_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L783)
keeps `u` when `init_cred` reads uid 0, at least two distinct uids appear, and enough octets are
consistent, both over all creds and over the non-root creds. "Enough" is
`max(1, min(count − 1, ceil(count × CRED_CONSISTENT_FRACTION)))`
([`_consistency_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L804)),
so one inconsistent cred is forgiven whenever there are at least two; a single cred must be consistent.

**How the eight are claimed.** The one survivor gives `uid` at `u` and `gid` at `u + 4`, tier
`POPULATION`, witnessed by the number of creds read. The other six are named by position in the
proven octet: `suid` at `u + 8`, `sgid` at `u + 12`, `euid` at `u + 16`, `egid` at `u + 20`,
`fsuid` at `u + 24` and `fsgid` at `u + 28`, all tier `ORDINAL`
([`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)).
The split follows from the data. The rule proves where the octet lies and that it splits into a
uid group and a gid group, but on a normal cred `uid`, `suid`, `euid` and `fsuid` hold the same
value. The data cannot tell those apart, so their names come from declaration order
([`CRED_ID_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L66)),
which is what `ORDINAL` means ([layout tier](../reference/glossary.md#layout-tier)). `uid` and
`gid` are the anchors of each group, so they carry `POPULATION`. When `cred.uid` is not pinned,
for any reason, none of the eight is claimed, and the one refusal names `cred.uid`.

**Why these values.** [`CRED_WINDOW`](../reference/thresholds.md#population-cred-window) (128
bytes) and [`CRED_CONSISTENT_FRACTION`](../reference/thresholds.md#population-cred-fraction) (0.9)
are heuristic bounds, not calibrated. A smaller window could miss the octet on a build with a
larger header before it, and a larger one lets other words imitate it. A higher fraction refuses
rings with many setuid processes, whose `uid` and `euid` legitimately differ; a lower one lets a
shifted slot pass. The non-root clause matters because a root cred is all zeros, so the octet
shifted by four bytes is consistent there too. On a host where most tasks run as root, that
shifted slot would otherwise survive beside the real one. The code gives no derivation for the 2^31
ceiling. Its effect is to reject any word that reads as a negative 32-bit value, such as
[`INVALID_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L50) (`-1`)
or the upper half of a kernel pointer. `init_cred` holds the root ids by its static initialiser.

![The head of struct cred with the eight ids for init_cred, a root daemon, a user shell and a sudo process; the true octet is consistent except on sudo, and the octet shifted by four bytes fails on the user shell](../assets/diagrams/population-cred-octet.svg)

**Worked example** (illustrative values). The anchors gave `cred` at `0x8d8` and `cred.user` at
`0x88`. The 212 tasks name 64 distinct creds, all of which read. At `u = 0x8`, 63 of the 64
octets are consistent: the one exception is a `sudo` cred with uid 1000 and euid 0, and the floor
is `min(63, ceil(57.6)) = 58`. The 19 non-root creds give 18 of 19 against a floor of 18. At
`u = 0xc` the root creds still pass, but the non-root creds fail on `securebits`. The result is
`uid` at `0x8` and `gid` at `0xc` (`POPULATION`), and the other six at `0x10` to `0x24`
(`ORDINAL`).

**Pinned by.**
[`TestCredRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L702),
[`TestCredOctet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L359),
[`TestWithoutOptionalAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L340)
and
[`TestCredUnreadable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L964).

### Promoting the parent pointers {#promote-parents}

**What is read.** The anchors' `group_leader`, `real_parent` and `parent` words on every sampled
task.

**The check.**
[`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
re-emits `group_leader` as `EXACT` when, on every task with no tolerance, it names a sampled task
whose own `group_leader` names itself
([`_leader_idempotent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L915)).
It re-emits `real_parent` and `parent` as `ORDINAL` when each names a sampled task on every task.
The source is `anchor+population`; the [merge rule](index.md#the-merge-rule) folds it into the
anchor claim. A task whose parent was not sampled fails the test, because the target must be in
the sample, not merely on the ring.

**Why these values.** None are tuned. A thread group has one leader, and the leader leads itself.

The ring diagram above shows the tasks the pointers must name.

**Pinned by.**
[`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306).

### The allocation stride {#size-stride}

**What is read.** Nothing new: the virtual addresses of the sampled tasks.

**The check.**
[`_ring_stride_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1042)
sorts the distinct addresses of the sampled tasks and takes the least gap between neighbours. It
claims that gap as `sizeof(task_struct)`, the `size` the ISF carries, with tier `POPULATION`. The
field pages write it [`task_struct.__size`](fields/task_struct.__size.md). The evidence starts
`allocation stride`, and the witnesses are the task count. It claims nothing when the
anchors gave a size bound. The code also skips a zero gap, but that cannot occur: `init_task` and
PID 1 are always among the sampled tasks.

**Why this value.** Tasks are allocated from one slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052), whose
object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1023),
rounded up to the cache's alignment. Two tasks in the same slab sit a whole number of objects apart, so
when two sampled tasks occupy neighbouring objects the least gap is the object size. The code
does not check that every gap is a multiple of the least one. On a ring where no two sampled
tasks are neighbours, the stride over-estimates the size. The stride is the runtime size, not the static `sizeof`. On x86 since 4.2,
[`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149)
replaces the declared size of `thread.fpu`'s register area with the CPU's XSAVE size. The stride
still reaches the end of every member outside that area, which is all `linux.pslist` needs. The
[merge](index.md#the-merge-rule) drops a member claim that would not fit inside the size.

![Ten slab objects of the task_struct cache, six holding sampled tasks; the gaps between neighbours are one, three, two, one and two objects, so the least gap is one object](../assets/diagrams/population-task-stride.svg)

**Worked example** (illustrative addresses). The sampled tasks begin at `0xffff888100a2c000`,
`0xffff888100a2ec40`, `0xffff888100a37100` and so on, one and three objects apart. The least gap is
`0x2c40` (11,328 bytes), so the claim's evidence begins
`allocation stride of 212 ring task_structs = 0x2c40`.

**Pinned by.**
[`TestRingStrideSize`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1029).

## When it declines

The ring-level refusals stop the whole leg. The per-member ones, and the missing `init_cred`, drop
only their own members. An `mm` refusal also drops `flags`, which is never tried without `mm` and
gets no refusal of its own.

| Refusal | Meaning |
|---|---|
| *"population rules were not run: the anchor leg pinned no task_struct.<member>, …"* | `tasks` or `comm` is not anchored |
| *"population rules were not run: kallsyms has no 'init_task'."* | no ring head; the same sentence names `kthreadd_task` when no task reads `kthreadd` either, and `init_cred` when only the cred pins are skipped |
| *"… the init_task.tasks ring closed neither by next nor by prev within 65536 tasks."* | the ring is broken, or the first two nodes did not read |
| *"… the init_task.tasks ring holds <n> tasks, fewer than the 16 the invariants need."* | too small a population |
| *"… *kthreadd_task = <va> reads comm <comm> and is <on/not on> the ring, …"* | kthreadd is unproven |
| *"… kallsyms has no 'kthreadd_task' and <n> sampled ring tasks read comm 'kthreadd', …"* | kthreadd is ambiguous |
| *"'<member>' was withheld: <n> slots survive its population invariant (…)."* | more than one slot survives |
| *"'<member>' was not recovered: no slot satisfies its population invariant over <n> tasks."* | none survives |
| *"'cred.uid' was not recovered: <n> task_struct pointer slots read &init_cred …"* | no single `cred` slot to follow: none, or more than two |
| *"'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."* | `init_cred` did not read |

All refusals are recorded under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: static anchors](leg-a-anchors.md)
- [Recovered fields](fields/index.md)
- [Page tables](../how-it-works/page-tables.md), for the Tier B self-test
- [Kernel regimes](../how-it-works/regimes.md)
