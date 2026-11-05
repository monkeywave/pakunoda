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

Each rule enumerates every candidate slot that no earlier claim occupies, evaluates its invariant
over the population with a small tolerance, and pins only when exactly one slot survives. Two
survivors are a refusal that names both; none is a refusal that says so. There are no weights and
no tie-breaks.

## Why it needs Tier B

The tasks other than `init_task` are slab objects. They live in the kernel's direct map, not in
the image, so the image-only Tier A reader refuses every address on the ring. The population leg
reads only through Tier B, the page-table walker that has reproduced `init_task`'s mapping (see
[two tiers of reads](index.md#two-tiers-of-reads)). Without it, the leg does not run and the
layout leg records *"population leg skipped: the page-table walk declined, and the task ring
lives outside the kernel image"*. The leg is also skipped when the
[order witness](index.md#the-randstruct-check) fired, because every invariant below assumes
upstream declaration order.

## Walking the ring

The walk needs two anchored members, `task_struct.tasks` and `task_struct.comm`, and the
`init_task` address.

```mermaid
flowchart TD
    A["anchors: tasks, comm"] --> W["follow tasks.next from init_task"]
    W -->|torn next| P["walk prev instead, reversed"]
    W --> N{"closes, at least 16 tasks?"}
    P --> N
    N -->|no| R[refuse]
    N -->|yes| S["read each task's first bytes"]
    S --> K["identify init_task, PID 1 and kthreadd"]
    K --> PT["pin pid/tgid"]
    PT --> MM["pin mm/active_mm"]
    MM --> F["pin flags"]
    F --> C["pin cred ids"]
    C --> Z["promote parent pointers, claim the stride"]
```

1. **Follow the ring.** From `init_task.tasks`, the walk follows `next` until it returns to the
   head. A chain that re-enters another node or passes `MAX_TASKS` (65,536) is no task list. When
   one `next` link is torn, the walk follows `prev` instead and reverses it.
2. **Require a population.** A ring of fewer than `MIN_TASKS` (16) tasks is refused: the
   invariants mean nothing over a handful.
3. **Sample.** Each task's first bytes are read whole, from its base up to `0x1000` past the last
   anchored member, clipped to a known size bound but never below the anchors' own end. A task
   whose bytes do not read is left out of the sample.
4. **Identify three tasks.** The ring's first node is `init_task` and its second is PID 1.
   kthreadd is the task `kthreadd_task` points at, and it must be on the ring and read `kthreadd`
   at `comm`. Without `kthreadd_task` (a text-only table), it is the one sampled task whose
   `comm` reads `kthreadd`; more than one is ambiguous and refused.

The tolerance is `EPSILON`, 1 % of the sampled tasks rounded up, so at least one. It forgives the
one or two tasks a live capture catches mid-exit.

## The pins

Each pin marks its bytes as claimed, so a later rule never offers a slot an earlier one took.

| Member | Invariant | Tier |
|---|---|---|
| [`pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018), [`tgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1019) | the one 4-aligned u32 pair reading 0/1/2 (both words) on `init_task`, PID 1 and kthreadd; PIDs pairwise distinct and below `PID_MAX_LIMIT`; every `tgid` is a PID; with `group_leader` anchored, `tgid == pid` exactly when the task leads its group | `POPULATION` |
| [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921), [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) | the one pointer pair NULL in its first word on `init_task` and kthreadd, a kernel pointer on PID 1 that the second word repeats; `active_mm == mm` wherever `mm` is set; no word pointing inside its own task; with `mm_struct.pgd` anchored, each pointee's `pgd` a page-aligned, readable kernel address | `POPULATION` |
| [`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) | [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682) set exactly when `mm` is NULL; [`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665) on every `kworker/` and only on kernel threads; [`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693) clear; not part of a pointer word | `POPULATION` |
| [`cred.uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113), [`cred.gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) | the one 4-aligned octet in each task's `cred` with `uid == suid == euid == fsuid` and `gid == sgid == egid == fsgid`, all below 2^31, on at least 90 % of the creds and of the non-root creds; `init_cred` reads uid 0; at least two distinct uids | `POPULATION` |
| `cred.suid` … `cred.fsgid` | the six slots after `gid` in the verified octet, named by declaration order | `ORDINAL` |

Some details the table compresses:

- **`mm`.** A pair whose second word is NULL or differs on PID 1 is not the slot; the code names
  `splice_pipe`/`task_frag.page` as such a pair. The no-self-pointer test exists because a saved
  register area on some x86_64 kernels reads an address inside the task and passes every other
  test.
- **`flags`.** One kernel-thread-correlated bit is too thin a signature on its own. Half of a
  pointer can carry bit 21 in step with the kernel threads, and so can an all-ones word. The clear
  top bit rejects both, and the containing-word test rejects a slot that is plainly part of a
  pointer. `flags` is only tried once `mm` is pinned, because the kernel-thread rule reads it.
- **`cred`.** The slot comes from the anchors' `task_struct.cred`. Without it, the population
  looks for the slots that read `&init_cred` on `init_task`, hold kernel pointers on every task
  and take at least two values, and takes the upper of one or two such slots; more is refused.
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
children. The ring tests them on every task: `group_leader` must name a task on the ring and be
idempotent (the leader's leader is the leader), and each parent pointer must name a task on the
ring. A pointer that passes is re-emitted with source `anchor+population`, `group_leader` as
`EXACT` and the parents as `ORDINAL`. The [merge](index.md#the-merge-rule) folds it into the
anchor claim, so the witnesses add up.

## The size of `task_struct`

`task_struct`s come from one slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052), whose
object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1023). Every
gap between two ring tasks is a multiple of the cache stride, so the least gap is the allocation
size. When the anchors gave no size bound and the ring has two distinct tasks, the population
claims that stride as `sizeof(task_struct)`, tier `POPULATION`, with evidence beginning
`allocation stride`.

The stride is the runtime allocation size, not the static `sizeof`. The code's docstring explains
why they differ: on x86 since 4.2 the declared register area of `thread.fpu` is replaced by the
CPU's real XSAVE size. The stride still reaches the end of every member outside that area, which
is all `pslist` needs.

## When it declines

The ring-level refusals stop the whole leg. The per-member ones, and the missing `init_cred`, drop
only their own members.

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
| *"'cred.uid' was not recovered: <n> task_struct pointer slots read &init_cred …"* | no `cred` slot to follow |
| *"'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."* | `init_cred` did not read |

All refusals are recorded under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: static anchors](leg-a-anchors.md)
- [Recovered fields](fields/index.md)
- [Page tables](../how-it-works/page-tables.md), for the Tier B self-test
- [Kernel regimes](../how-it-works/regimes.md)
