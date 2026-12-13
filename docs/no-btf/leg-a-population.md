# Leg A: population

A comparison of the tasks on the live process list can identify fields that a single task leaves
ambiguous.

The [static anchors](leg-a-anchors.md) use known addresses to identify members of `init_task`.
For other members, the values in this object alone give little information about their position.
For example, [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018)
is 0, [`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) is NULL and
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) contains a
set of bits.

All tasks on the `init_task.tasks` ring have the same layout. A property that holds at a
particular offset across these tasks can therefore distinguish that offset from other
candidates. Pakunoda implements this comparison in `recover_population_layout`
([`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

Each rule examines the available slots of the required type and excludes reserved bytes. Some
checks allow a small number of exceptions. The rule assigns a member only if exactly one slot
remains. A refusal lists the surviving candidates or reports that none qualified.

The rules use no weights. One preliminary step chooses between two slots. If the anchors could
not identify `cred` and two pointers qualify, the solver follows the one at the higher offset
(see [the cred ids](#pin-cred-ids)).

## Why it needs Tier B

Apart from `init_task`, the tasks on the ring are slab objects in the direct map. Tier A can
read only the kernel image. To follow the list into the slab, the population stage needs the
Tier B page-table walker, which has already reproduced the mapping of `init_task` (see
[two tiers of reads](index.md#two-tiers-of-reads)).

If Tier B is unavailable, the layout leg reports *"population leg skipped: the page-table walk
declined, and the task ring lives outside the kernel image"*. A contradiction in the
[order witness](index.md#the-randstruct-check) also prevents the analysis because the rules
assume the upstream declaration order. The order check comes first. If it fails, the population
stage records no additional refusal even if the walk also failed.

## Walking the ring

The walk requires the address of `init_task` and two offsets from the anchors,
`task_struct.tasks` and `task_struct.comm`.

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

1. **Follow the ring.** Start at `init_task.tasks` and follow `next` back to the head. Returning
   to any other visited node or exceeding 65,536 steps (`MAX_TASKS`) invalidates this direction.
   If the forward walk fails, e.g. because of a torn `next` link, follow `prev` and reverse the
   sequence of nodes after the head.
2. **Count the nodes.** A ring must contain at least 16 tasks (`MIN_TASKS`). With fewer tasks, a
   slot could satisfy an invariant by chance. This count precedes sampling.
3. **Sample the tasks.** Read from each base to `0x1000` bytes past the last anchored member. If
   a size bound is known, limit the read to this size, but always include the anchored members.
   Then apply the overall limit of 64 KiB. Exclude tasks for which the full read fails. If the
   sample lacks `init_task` or PID 1, treat the ring as broken.
4. **Identify three tasks.** The first node is `init_task` and the second is PID 1. The pointer
   in `kthreadd_task` must identify a sampled task whose `comm` reads `kthreadd`. If the symbol
   is missing, e.g. with a text-only table, exactly one sampled task must have this name.
   Several matches cause a refusal.

The tolerance is 1 % of the sample (`EPSILON`), rounded up to the next integer and therefore at
least one task. It accounts for tasks that were exiting during a live capture. Some checks,
including the three known `pid`/`tgid` pairs and the uniqueness of PIDs, allow no exceptions.
The [Details](#details) section specifies where the tolerance applies.

## The pins

The solver initially reserves the bytes of all anchored members. After it identifies
`pid`/`tgid` or `mm`/`active_mm`, it also reserves those bytes. Subsequent rules exclude these
positions.

| Member | Invariant | Tier |
|---|---|---|
| [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018), [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) | A unique pair of 4-byte-aligned u32 values reads 0/0, 1/1 and 2/2 on `init_task`, PID 1 and kthreadd. The PIDs are distinct and below `PID_MAX_LIMIT`. Each `tgid` occurs as a PID. If `group_leader` is known, `tgid == pid` must correspond to leadership of the group, within the tolerance. | `POPULATION` |
| [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921), [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) | The first pointer is NULL on `init_task` and kthreadd. Both pointers on PID 1 contain the same kernel address. At least two distinct `mm` objects must occur. Neither pointer may refer to its own task. Where `mm` is set, `active_mm == mm` must hold within the tolerance. If `mm_struct.pgd` is known, the same allowance applies to the check for readable, page-aligned `pgd` addresses. | `POPULATION` |
| [`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) | Within the tolerance, [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682) corresponds to a NULL `mm` and [`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665) occurs on all `kworker/` tasks and only on kernel threads. The count for [`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693) and the number of containing words that resemble kernel pointers must each stay within the tolerance. The `PF_KTHREAD` bit must be set on kthreadd and clear on PID 1. | `POPULATION` |
| [`cred.uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113), [`cred.gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) | In a unique 4-byte-aligned sequence of eight IDs, `uid == suid == euid == fsuid` and `gid == sgid == egid == fsgid`, with all values below 2^31. The 90 % consistency check applies separately to all readable credentials and to those with a non-zero UID. For a group of at least two, the check always allows one exception. The UID in `init_cred` is 0 and at least two distinct UIDs occur. | `POPULATION` |
| `cred.suid` … `cred.fsgid` | Declaration order identifies the six slots after `gid` in the verified sequence. | `ORDINAL` |

Three properties help exclude other fields with similar values.

- **`mm`.** On PID 1, a NULL second word or a different address excludes the pair. The code
  gives `splice_pipe` and `task_frag.page` as an example. On some x86_64 kernels, a saved
  register area satisfies the other checks but points into its own task.
- **`flags`.** A single bit that correlates with kernel threads is insufficient. Half of a
  pointer or a word with all bits set can reproduce the pattern of bit 21. In these examples,
  the top bit occurs on too many tasks. For the actual `flags` field, at most one task normally
  has this bit set. An earlier check also rejects a slot whose containing word repeatedly looks
  like a kernel pointer. The rule requires a known `mm` offset to test the kernel-thread bit.
- **`cred`.** If the anchors supply `task_struct.cred`, the solver follows this pointer.
  Otherwise, a candidate must contain `&init_cred` in `init_task`, point to a kernel address in
  every sampled task and have at least two distinct values. The solver accepts a single slot or
  the higher of two slots. Any other count causes a refusal. It requests `0x80` bytes from each
  distinct `cred` object. When the offset of `cred.user` is known, the eight IDs must fit before
  it because [`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138)
  follows them in the structure.

The rule identifies the eight IDs as a set. Their declaration order in
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) has
remained unchanged since v2.6.29. Equal values alone cannot distinguish the individual IDs, so
the six members after `gid` receive the `ORDINAL` tier.

## Promoting the anchors' parent pointers

The anchors can locate `group_leader`, `real_parent` and `parent` from `init_task` and its
children. Without the link to kthreadd, the fallback rule counts three self-pointers in
`init_task` and assigns all three names in declaration order as `ORDINAL`.

The population stage checks each pointer on every sampled task without allowing exceptions. Each
parent must belong to the sample. The leader must also be a sampled task, and its own
`group_leader` must point back to itself. For each member that passes, the solver records the
source `anchor+population`. The leader receives `EXACT` and the two parents retain `ORDINAL`.

The [merge](index.md#the-merge-rule) adds the witnesses and keeps the stronger tier. Thus, only
the counting fallback can result in a promotion for `group_leader`. The check against the
children already gives this member the `EXACT` tier.

## The size of `task_struct`

The kernel allocates `task_struct` objects from a common slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052). Each
object occupies
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1023)
rounded up to the cache alignment. Within a slab, the distance between two tasks is a multiple
of this allocation size.

Pakunoda sorts the sampled addresses and uses the smallest gap to estimate the allocation stride
(see [details](#size-stride)). If the anchors supplied no size bound, the population stage
records this value for `sizeof(task_struct)` with the `POPULATION` tier. The evidence starts
with `allocation stride`.

The allocation stride at runtime can differ from the static `sizeof`. As the docstring explains,
since v4.2 the x86 kernel has used the CPU's XSAVE size in place of the declared register area
in `thread.fpu`. Slab alignment can add padding. The stride still covers all members outside
this area, including those that `pslist` reads.

## Details

The following sections describe the walk, the individual rules in the order used by
[`recover_population_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1000),
the additional checks on the parent and leader pointers, and the stride calculation. The limits
link to their entries in [Thresholds](../reference/thresholds.md).

For each rule,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
requires exactly one candidate. If several remain, the result is
[withheld](../reference/glossary.md#withheld) and the refusal lists the candidates. If none
remain, the refusal gives that reason. The six `ORDINAL` credential IDs follow from the offset
of `cred.uid` and the declaration order. They require no separate search.

### Walking and sampling the ring {#ring-walk}

**What is read.** On the [task ring](../reference/glossary.md#task-ring), each task contains a
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915) `list_head`.
Its `next` and `prev` pointers refer to the embedded nodes of neighbouring tasks. The solver
reads these nodes and the first part of each task through Tier B (see
[Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)). It needs the
address of `init_task` in the symbol table and the offsets of `task_struct.tasks` and
`task_struct.comm` from the anchors.

**The check.** Starting at `init_task + tasks`,
[`_follow`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L200)
reads one pointer per node. A NULL or unreadable pointer, a repeated node other than the head,
or failure to return to the head within `MAX_TASKS` steps ends the attempt. The function
[`_ring_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L221)
first follows `next`. If this fails, it follows `prev` and reverses the order after the head.
This can recover a ring with a torn forward link. Before sampling,
[`_build_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L328)
requires at least `MIN_TASKS` nodes.

The function
[`_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L258)
sets the number of bytes to read from each base. It adds `SLOT_WINDOW_PAST_ANCHORS` to the end
of the last anchored member. If a bound for `sizeof(task_struct)` is available, the function
reduces the requested length to this bound where necessary, but keeps at least the bytes up to
the end of the last anchor. It then applies the overall limit of `MAX_RAW_BYTES`. The reserved
widths are `TASK_COMM_LEN` for `comm`, two pointers for `tasks` and one pointer for each
remaining anchor
([`_anchor_widths`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L238)).

The function
[`_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L271)
retains only complete reads. The sample must include the first two nodes, `init_task` and PID 1.
Otherwise, the ring counts as broken. To identify kthreadd,
[`_kthreadd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L291)
reads `*kthreadd_task`. This pointer must identify a sampled task with `kthreadd` in `comm`. If
the symbol is missing,
[`_kthreadd_by_comm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L315)
requires exactly one sampled task with that name.

Where a rule permits exceptions,
[`tolerance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L164)
allows `ceil(n × EPSILON)` tasks out of `n` sampled tasks. The credential rule uses a separate
threshold based on the number of distinct readable credentials.

**Why these values.** During boot,
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) first creates
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725). Since new
processes join the tail of the ring, the second node belongs to PID 1.

The limits [`MIN_TASKS`](../reference/thresholds.md#population-min-tasks),
[`MAX_TASKS`](../reference/thresholds.md#population-max-tasks),
[`EPSILON`](../reference/thresholds.md#population-epsilon) and
[`SLOT_WINDOW_PAST_ANCHORS`](../reference/thresholds.md#population-slot-window) are heuristics
without empirical calibration. A high `MIN_TASKS` could exclude small systems. A low minimum
could admit a short, unrelated ring. Too small an `EPSILON` could exclude a live capture with
exiting tasks, while a large value could admit the wrong slot. A smaller window could miss
members near the end. A larger one would increase the number of coincidental matches.

The limit of 64 KiB comes from the reader
([`MAX_RAW_BYTES`](../reference/thresholds.md#layout-max-raw-bytes)). Across 27 measured
kernels, the largest `task_struct` occupied 14,016 bytes (`task_struct_size` in
`measurements.json`). The cap therefore covers every task in this sample. The length of `comm`
is [16 bytes](../reference/thresholds.md#task-comm-len), as specified by
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**Worked example** (illustrative offsets). The anchors identify `tasks` at `0x4a8` and `comm` at
`0xbe0` without supplying a size bound. The last anchored member ends at `0xbe0 + 16 = 0xbf0`.
Each read therefore covers `0xbf0 + 0x1000 = 0x1bf0` bytes. The ring closes after 212 nodes, and
all 212 reads succeed. The tolerance is `ceil(212 × 0.01) = 3` tasks.

**Pinned by.**
[`TestTolerance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L386)
(torn and smeared links, exiting tasks),
[`TestHelpers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L757)
(`_follow`, `MAX_TASKS`, the sample limit),
[`TestKthreaddByComm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L974)
and [`TestDeclines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L456).

### `pid` and `tgid` {#pin-pid-tgid}

**What is read.** For each candidate, the solver reads two aligned `u32` values at offsets `o`
and `o + 4` in every sampled task. The corresponding kernel members,
[`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018) and
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019), are
adjacent `pid_t` values. If the anchors identified `group_leader`, the solver also reads this
pointer.

**The check.** The function
[`_pin_pid_tgid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L451)
examines each 4-byte-aligned position with eight unclaimed bytes. On `init_task`, PID 1 and
kthreadd,
[`_pid_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L426)
requires both words to contain 0, 1 and 2, respectively. No exceptions are permitted.

Next,
[`_pid_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L434)
checks that the first words contain distinct values below `PID_MAX_LIMIT`. Each second word must
occur among the first words. Both checks are exact. If `group_leader` is known, `pid == tgid`
must hold precisely when the task points to itself as leader, subject to the tolerance.

A unique pair gives `pid` at `o` and `tgid` at `o + 4`. Each claim has a width of 4 bytes, the
`POPULATION` tier and one witness per sampled task.

**Why these values.** The idle task has PID 0. During boot, the kernel then creates
`kernel_init` with PID 1 and `kthreadd` with PID 2. Pakunoda uses the limit of
[4,194,304](../reference/thresholds.md#pid-max-limit) that the kernel specifies in
[`PID_MAX_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L34) on
64-bit builds. A PID must be below this limit. On 32-bit builds, the kernel enforces a lower
limit, so the same test is less restrictive.

When [`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) creates
a thread, the thread inherits its creator's
[`tgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2443). A new process uses
its own [`pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2446) as the thread
group ID. This explains why `tgid == pid` for a group leader.

![Five candidate u32 pairs on init_task, PID 1, kthreadd and two ring tasks: only the pair reading 0|0, 1|1, 2|2 with distinct PIDs and every tgid a PID is pinned](../assets/diagrams/population-pid-slots.svg)

**Worked example** (illustrative offsets). The pair at `0x5c0` gives `0|0`, `1|1` and `2|2` on
the three known tasks. All 212 PIDs are distinct and the largest is 2,804. Only group leaders
join `init_task.tasks`
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)).
Other threads join the `thread_node` list of their group. Consequently, every sampled task in
this example has `pid == tgid` and a `group_leader` pointer to itself. The diagram includes a
hypothetical non-leader (`744|731`) to illustrate the membership test for `tgid`. Such a thread
cannot occur on the process ring.

At `0x5c4`, the pair for PID 1 reads `1|0` and fails the first check. The surviving pair
identifies `task_struct.pid` at `0x5c0` and `tgid` at `0x5c4`.

**Pinned by.**
[`TestPidRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L851)
and
[`test_two_surviving_pid_slots_refuse_naming_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L463).

### `mm` and `active_mm` {#pin-mm}

**What is read.** For every sampled task, the solver reads two aligned pointers at `p` and
`p + pointer size`. These are the possible positions of
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922). With a
known offset for `mm_struct.pgd`, the solver also reads
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) in each
distinct object identified by the first pointer and the first word of the referenced page. It
applies the architecture's tag mask before comparing pointers.

**The check.** The function
[`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)
requires two consecutive pointer-sized words at an aligned offset. Neither may overlap the
anchored members or the bytes of `pid` and `tgid` if the previous rule identified them. Four
checks follow.

1. The function
   [`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482)
   requires a NULL first word in `init_task` and kthreadd. The second word in `init_task` must
   be NULL or a kernel address. For PID 1, both words must contain the same kernel address.
2. For every sampled task,
   [`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500)
   excludes a pair if either address lies within the bytes read from that task. This check
   allows no exceptions.
3. Across the sample,
   [`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554)
   requires at least two distinct non-NULL first pointers. All such values must be kernel
   addresses. Where the first word is NULL, the second must be NULL or a kernel address. Where
   the first word is set, the second must equal it, subject to the tolerance.
4. With a known `mm_struct.pgd` offset,
   [`_mm_pgd_shape_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L533)
   checks each distinct non-NULL target. Its `pgd` must be a non-NULL kernel address aligned to
   the architecture's page size. The first word at this address must be readable. The number of
   failing targets may not exceed the task tolerance.

If exactly one pair remains, it identifies `mm` at `p` and `active_mm` at `p + pointer size`.
Both claims have the `POPULATION` tier.

**Why these values.** A kernel thread has no address space of its own. Its `mm` is NULL, as is
[`.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) in the static
initialiser of `init_task`. PID 1 is a user process and uses its own `mm` as `active_mm`. A
kernel thread can borrow an `active_mm` while it runs. The function
[`context_switch`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5272)
clears the pointer when the thread is switched out (see
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301)). Both
NULL and a borrowed address can therefore occur in a capture.

An `mm_struct` cannot lie inside its own `task_struct`. This check excludes the saved XSAVE area
on x86_64 kernels such as v5.15, where most tasks can contain `task + slot` at the same offset
and satisfy the other checks. Requiring two distinct objects excludes a pair that is NULL
everywhere except on PID 1.

A live `mm_struct` has a readable, aligned `pgd`. Objects such as a pipe or a page rarely
satisfy this condition. The tests follow from these kernel properties. Where exceptions are
allowed, they use [`EPSILON`](../reference/thresholds.md#population-epsilon).

![Three pointer pairs across five tasks show mm and active_mm, an alternative with a NULL pointer on PID 1 and a saved register area pointing into its own task. The lower part illustrates the pgd check.](../assets/diagrams/population-mm-pair.svg)

**Worked example** (illustrative addresses). At `0x7e8`, the two words of `init_task` contain
`NULL` and `&init_mm`. In kthreadd both are `NULL`. In PID 1 both contain `0xffff888103a1c000`.
The sample references 41 distinct `mm` objects. On one task the second word differs from the
non-NULL first word, within the tolerance of 3.

The anchors place `mm_struct.pgd` at `0x48`. All 41 objects contain a page-aligned `pgd` whose
first word is readable. Another candidate at `0x810` has a `NULL` first word on PID 1 and fails
the initial check. The result is `mm` at `0x7e8` and `active_mm` at `0x7f0`.

**Pinned by.**
[`TestMmRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L570),
[`TestMmPopulation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L877),
[`TestMmPgdShape`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L620)
and
[`TestTaggedPointers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L687).

### `flags` {#pin-flags}

**What is read.** In each task, the solver reads a 4-byte-aligned `u32` that could contain
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800). It also
examines the pointer-sized word containing this position, the known `mm` pointer and the task
name in `comm`.

**The check.** The search requires an offset for `mm`.
[`_pin_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L708)
skips the bytes of the anchored members, `mm` and `active_mm`, and those of `pid` and `tgid`
when available. The function
[`_flags_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L665)
stops at the first failed condition.

1. The `PF_KTHREAD` bit must be set on kthreadd and clear on PID 1. Both conditions are exact.
2. Count the tasks for which the aligned word containing the field is a kernel address
   ([`_inside_a_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L701)).
   The count must stay within the tolerance.
3. The number of tasks with `PF_SUSPEND_TASK` set must also stay within the tolerance.
4. The function
   [`_flags_bit_mismatches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L691)
   counts two types of mismatch separately. A mismatch in the first group occurs if `PF_KTHREAD`
   is set with a non-NULL `mm` or clear with a NULL `mm`. The second group includes a `kworker/`
   name in `comm` without `PF_WQ_WORKER`, or a task with `PF_WQ_WORKER` but without
   `PF_KTHREAD`. Neither count may exceed the tolerance.

A unique candidate gives a 4-byte `flags` claim at the `POPULATION` tier. For each of the two
bit checks, the evidence gives the number of tasks that agree, e.g. `on 211/212 tasks`.

**Why these values.** Since v2.6.27,
[`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682)
([`0x00200000`](../reference/thresholds.md#pf-kthread)) has marked kernel threads. These threads
have no `mm` of their own. Workqueue workers have carried
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665)
([`0x00000020`](../reference/thresholds.md#pf-wq-worker)) since v2.6.36. Their names begin
with `kworker/…` (see
[`format_worker_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L2736)).

The code also describes rescuer threads that carried the same bit under their workqueue's name
on the kernels examined. Consequently, a `kworker/` task must have the bit, but other kernel
threads can also have it. Only the task that called `freeze_processes()` sets
[`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693)
([`0x80000000`](../reference/thresholds.md#pf-suspend-task)).

Bit 21 alone can also identify the upper half of `thread.sp0`, the lower half of `files` when
kernel threads share `init_files`, or a word with all bits set, e.g. `addr_limit` under
`KERNEL_DS`. Checking the entire pointer-sized word and the frequency of bit 31 excludes these
cases. A kernel address can set this bit, as does a word of all ones. The tolerance follows from
[`EPSILON`](../reference/thresholds.md#population-epsilon).

![The figure marks bits 31, 21 and 5 in flags. For the five tasks shown, both alternative columns have bit 31 set too often.](../assets/diagrams/population-flags-bits.svg)

The figure illustrates the frequency of bit 31. An earlier check can already exclude a
candidate. For example, the last column contains `0xfffff000` in PID 1. This value has bit 21
set. The solver rejects the candidate because this bit must be clear in PID 1.

**Worked example** (illustrative values). At `0x2c`, kthreadd contains `0x00208040` with bit 21
set. PID 1 contains `0x00400100` with the bit clear. Of 212 tasks, 118 have a NULL `mm` and all
118 have bit 21 set. All 37 `kworker/` tasks have bit 5 set. Bit 31 is clear on every task. The
word at `0x28` never reads as a kernel address.

In this example, the anchors did not identify `files`. Its lower half at `0x6f0` has the same
pattern for bit 21. However, the word at `0x6f0` contains a kernel pointer on all 212 tasks.
This is the first check that excludes the slot after the two known tasks pass. Bit 31 would also
disqualify it, with 118 occurrences among kernel threads against a tolerance of 3. The only
remaining offset for `flags` is `0x2c`.

**Pinned by.**
[`TestFlagsRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L428),
[`TestFlagsSweep`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L941)
and, for the `PF_KTHREAD`/`mm` count and its tolerance,
[`TestTolerance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L386).

### The cred ids {#pin-cred-ids}

**What is read.** The solver follows `task_struct.cred` in each sampled task and reads the first
`CRED_WINDOW` bytes of each distinct
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). It
looks for eight consecutive 4-byte IDs in the order
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113),
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114),
[`suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115),
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116),
[`euid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L117),
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118),
[`fsuid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L119) and
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120). This order
dates back to the introduction of `struct cred` in v2.6.29, when the kernel used plain
[`uid_t`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) words.

**The check.** The symbol table or a derivation must supply `init_cred`. The function
[`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729)
uses the anchored offset of `task_struct.cred` if available. Otherwise, each candidate slot must
contain `&init_cred` in `init_task`, hold a kernel address in every sampled task and have at
least two distinct values across the sample.

A single qualifying slot suffices. If two qualify, the solver uses the higher offset because
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) follows
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111). Any
other count causes a refusal. The function
[`_cred_objects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L757)
keeps only complete reads of distinct credential objects. These must include `init_cred`.

For each 4-byte-aligned offset `u`,
[`_uid_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L840)
checks whether all eight words fit in the window. The window ends at `CRED_WINDOW` or at
`cred.user` if the anchors place this member earlier
([`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)).
A sequence is consistent if all eight values are below 2^31, words 0, 2, 4 and 6 agree, and
words 1, 3, 5 and 7 agree
([`_octet_consistent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L774)).

The function
[`_uid_slot_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L783)
requires UID 0 in `init_cred` and at least two distinct UIDs across the sample. It evaluates
consistency separately for all credentials and for those with a non-zero candidate UID. For each
group,
[`_consistency_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L804)
requires at least `max(1, min(count − 1, ceil(count × CRED_CONSISTENT_FRACTION)))` consistent
sequences. A single credential must pass. If a group has at least two credentials, the formula
permits at least one exception.

**How the eight are claimed.** A unique offset identifies `uid` at `u` and `gid` at `u + 4`.
Both receive the `POPULATION` tier, with one witness per credential read. The function
[`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)
assigns the remaining offsets in order, `suid` at `u + 8`, `sgid` at `u + 12`, `euid` at
`u + 16`, `egid` at `u + 20`, `fsuid` at `u + 24` and `fsgid` at `u + 28`. These six claims
receive `ORDINAL`.

The checks locate the entire sequence and distinguish the UID and GID groups. Within a group,
however, several values are usually identical. For example, `uid`, `suid`, `euid` and `fsuid`
can all contain the same UID. Only the declaration order in
[`CRED_ID_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L66)
identifies the remaining names (see [layout tier](../reference/glossary.md#layout-tier)). A
failed search withholds all eight IDs and produces one refusal for `cred.uid`. If `init_cred` is
missing, the solver skips this search and reports the missing symbol.

**Why these values.** The 128-byte window
([`CRED_WINDOW`](../reference/thresholds.md#population-cred-window)) and the fraction of 0.9
([`CRED_CONSISTENT_FRACTION`](../reference/thresholds.md#population-cred-fraction)) are
heuristics without empirical calibration. A smaller window could miss the IDs after a large
header. A larger one could include unrelated words with the same pattern.

A higher fraction could exclude systems with many setuid processes, where `uid` and `euid` can
legitimately differ. A lower fraction could admit a sequence displaced by four bytes. In a root
credential, both the correct sequence and the displaced one can contain only zeros. Testing
non-root credentials separately helps distinguish these two cases when most tasks run as root.

The code gives no derivation for the limit of 2^31. It excludes values that would be negative as
signed 32-bit integers, e.g.
[`INVALID_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L50) (`-1`)
or the upper half of a kernel pointer. The static initialiser of `init_cred` sets the root IDs.

![The eight IDs at the start of struct cred are shown for init_cred, a root daemon, a user shell and a sudo process. The correct sequence is consistent except for sudo. A sequence displaced by four bytes fails on the user shell.](../assets/diagrams/population-cred-octet.svg)

**Worked example** (illustrative values). The anchors place `cred` at `0x8d8` and `cred.user` at
`0x88`. The 212 tasks refer to 64 distinct credentials, all readable. At `u = 0x8`, 63 of the 64
sequences are consistent. The exception belongs to a `sudo` process with UID 1000 and effective
UID 0. The minimum is `min(63, ceil(57.6)) = 58`. Among the 19 non-root credentials, 18 are
consistent, exactly the required number.

At `u = 0xc`, root credentials still pass. For the non-root credentials, `securebits` breaks the
pattern. The solver therefore assigns `uid` to `0x8` and `gid` to `0xc` at the `POPULATION`
tier. The other six fields occupy offsets `0x10` through `0x24` and receive `ORDINAL`.

**Pinned by.**
[`TestCredRule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L702),
[`TestCredOctet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L359),
[`TestWithoutOptionalAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L340)
and
[`TestCredUnreadable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L964).

### Promoting the parent pointers {#promote-parents}

**What is read.** At the offsets supplied by the anchors, the solver reads `group_leader`,
`real_parent` and `parent` for every sampled task.

**The check.** The function
[`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
assigns `group_leader` the `EXACT` tier if every pointer identifies a sampled task whose own
`group_leader` points to itself
([`_leader_idempotent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L915)).
It checks `real_parent` and `parent` independently. Each receives `ORDINAL` if its pointer
refers to a sampled task in every case.

No exceptions are allowed. A parent that belongs to the ring but is absent from the sample fails
this check. The [merge rule](index.md#the-merge-rule) combines each successful
`anchor+population` claim with the corresponding anchor claim.

**Why these values.** Each thread group has one leader. Looking up the leader of that task must
yield the same task again. This relationship needs no numerical threshold.

The ring diagram above shows the tasks that the pointers must identify.

**Pinned by.**
[`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306).

### The allocation stride {#size-stride}

**What is read.** The solver reuses the virtual addresses of the sampled tasks.

**The check.** The function
[`_ring_stride_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1042)
sorts the distinct task addresses and calculates the smallest distance between neighbours.
Without a size bound from the anchors, it records this distance as `sizeof(task_struct)`, the
`size` in the ISF. The field reference calls it
[`task_struct.__size`](fields/task_struct.__size.md). The claim has the `POPULATION` tier, its
evidence starts with `allocation stride` and its witness count equals the number of distinct
tasks.

A zero stride produces no claim. The sample must already contain two distinct tasks, `init_task`
and PID 1, so a valid sample provides at least one positive distance.

**Why this value.** The kernel allocates tasks from
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052). The
object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1023)
rounded up to the cache alignment. Two tasks in one slab lie a whole number of objects apart.
When two sampled tasks occupy adjacent objects, the smallest such gap gives the allocation size.
The implementation does not verify that all gaps are multiples of this distance. If no sampled
objects are adjacent, the estimate can exceed the actual size.

The stride describes the runtime allocation. On x86 since v4.2,
[`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149)
substitutes the CPU's XSAVE size for the declared size of the register area in `thread.fpu`. The
stride can therefore differ from the static `sizeof` but still covers the members outside this
area that `linux.pslist` needs. The [merge](index.md#the-merge-rule) discards any member claim
that exceeds the available size.

![Six of ten slab objects in the task_struct cache contain sampled tasks. Consecutive samples lie one, three, two, one and two objects apart. The smallest gap spans one object.](../assets/diagrams/population-task-stride.svg)

**Worked example** (illustrative addresses). Three successive addresses in the sorted sample are
`0xffff888100a2c000`, `0xffff888100a2ec40` and `0xffff888100a37100`. The gaps correspond to one
and three objects. The smallest gap is `0x2c40` (11,328 bytes), so the evidence begins with
`allocation stride of 212 ring task_structs = 0x2c40`.

**Pinned by.**
[`TestRingStrideSize`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1029).

## When it declines

A refusal during the ring checks stops the population stage. A failure for one member affects
only the associated claims. For example, missing `init_cred` prevents recovery of the eight IDs.
A failure to identify `mm` also prevents the `flags` check. As the check never runs, it produces
no separate refusal.

| Refusal | Meaning |
|---|---|
| *"population rules were not run: the anchor leg pinned no task_struct.`<member>`, …"* | The anchors did not identify `tasks` or `comm`. |
| *"population rules were not run: kallsyms has no 'init_task'."* | The ring head is missing. The same message names `kthreadd_task` if no sample identifies `kthreadd`, or `init_cred` when only the credential assignments are skipped. |
| *"… the init_task.tasks ring closed neither by next nor by prev within 65536 tasks."* | The ring did not close or one of the first two tasks could not be read. |
| *"… the init_task.tasks ring holds `<n>` tasks, fewer than the 16 the invariants need."* | The ring contains too few nodes. |
| *"… `*kthreadd_task` = `<va>` reads comm `<comm>` and is `<on/not on>` the ring, …"* | The pointer and task name do not establish the identity of kthreadd. |
| *"… kallsyms has no 'kthreadd_task' and `<n>` sampled ring tasks read comm 'kthreadd', …"* | Several sampled tasks have the name kthreadd. |
| *"'`<member>`' was withheld: `<n>` slots survive its population invariant (…)."* | More than one slot satisfies the rule. |
| *"'`<member>`' was not recovered: no slot satisfies its population invariant over `<n>` tasks."* | No slot satisfies the rule. |
| *"'cred.uid' was not recovered: `<n>` task_struct pointer slots read &init_cred …"* | No slot or more than two slots qualify as the `cred` pointer. |
| *"'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."* | The solver could not read `init_cred` through the selected pointer. |

The run records all refusals under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: static anchors](leg-a-anchors.md)
- [Recovered fields](fields/index.md)
- [Page tables](../how-it-works/page-tables.md) describes the Tier B self-test.
- [Kernel regimes](../how-it-works/regimes.md)
