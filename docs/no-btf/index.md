# Layouts without BTF

How Pakunoda recovers struct layouts when the kernel carries no BTF.

Volatility 3 reads a process list by walking
[`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778)
member by member. It needs the byte offset of `tasks` to follow the ring, of `pid` and `comm` to
print a row, of `mm` and `cred` to say who owns it. With BTF
([`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)), the
kernel carries those offsets itself (see [BTF](../how-it-works/btf.md)). Without it, nothing in
the image states them, and the offsets change with every kernel version, configuration and
compiler. A profile without them loads no plugin that touches a task.

This section explains how Pakunoda reads those offsets out of the image anyway, which evidence
each answer rests on, and when it refuses to answer.

## The approach

The member offsets come from three independent evidence legs, each of which pins a member only
when exactly one candidate survives its checks.

| Leg | Evidence | Page |
|---|---|---|
| A, static anchors | the words of `init_task`, `init_mm` and other statics, matched against named addresses | [Leg A: static anchors](leg-a-anchors.md) |
| A, population | invariants that hold over every task on the live task ring | [Leg A: population](leg-a-population.md) |
| B, code offsets | displacement immediates in named kernel functions that access a member | [Leg B: code-derived offsets](leg-b-code-offsets.md) |
| C, CRC donors | a donor profile whose modversions CRC proves its struct identical to the target's | [Leg C: CRC-certified donors](leg-c-crc-donors.md) |

Legs A and B run together in the layout-recovery leg
([`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)).
Leg C is part of donor selection, the rung below it. Where the legs sit among the other no-BTF
answers is described in [Kernel regimes](../how-it-works/regimes.md) and the
[donor ladder](donor-ladder.md). The layout-recovery leg runs after the vmcoreinfo types leg
and before the donor, because its facts are this build's own while a donor's are a neighbour's.

```mermaid
flowchart TD
    G{gate: layout leg enabled, arch known,<br/>init_task named, no RANDSTRUCT in IKCONFIG} -->|declines| D[donor rung, leg C]
    G -->|passes| P[place init_task physically<br/>Tier A reads, self-tested]
    P --> W[page-table walk from the root<br/>Tier B reads, self-tested]
    W --> V[derive init_cred, kthreadd,<br/>init_files, init_mm when unnamed]
    V --> A[leg A: static anchors]
    A --> O{EXACT pins in<br/>declaration order?}
    O -->|yes| Q[leg A: population, Tier B only]
    O -->|no: RANDSTRUCT suspected| M
    Q --> B[leg B: code offsets, Tier A]
    B --> M[merge: agree or drop]
    M --> E[emit minimal ISF, probe pslist]
    E -->|refused| D
```

Every stage is timed, and everything it decided lands in the run metadata under `layout_types`
(printed by `pakunoda extract --json`): the merged claims with their evidence, every refusal, both
read reports, the derived instances and the per-stage timings.

## Tiers

Every recovered fact is a `LayoutClaim`: a struct, a member (or none, for a size), an offset, a
width, a tier, the leg that made it, replayable evidence strings such as
`init_task+0x9b8 == &init_mm`, and a witness count. The tier says how the claim was established.
`LayoutTier` in
[`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py)
defines seven, from strongest to weakest:

| Tier | Established by | Example |
|---|---|---|
| `EXACT` | a unique anchor, an interior pointer, or a ring-consistency check pinned one possibility | the one word of `init_task` equal to `&init_fs` is `fs` |
| `ORDINAL` | the candidate set is exact, but names are assigned within it by declaration order | the two words equal to `&init_cred` are `real_cred`, then `cred` |
| `POPULATION` | a typed-slot invariant held over at least `MIN_TASKS` instances and exactly one slot survived | the `pid`/`tgid` pair across the task ring |
| `CODE` | a displacement immediate read from a named kernel function | leg B |
| `CRC_CERTIFIED` | a donor struct whose modversions CRC equals the target's | leg C |
| `UPSTREAM_CONSTANT` | a layout upstream fixed from a known version on | `TASK_COMM_LEN` |
| `BOUND` | a size upper bound from kallsyms adjacency, never an offset and never an exact size | the distance from `init_task` to the next symbol |

A `BOUND` claim with a member is rejected at construction. A `RecoveredLayout` refuses two claims
for one member at different offsets, and an exact size above a bound for the same struct. It does
not resolve conflicts; the merge must have done that already.

## The RANDSTRUCT check

[`RANDSTRUCT`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L368)
shuffles the members of every struct marked
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L378),
and of the part of `task_struct` between
[`randomized_struct_fields_start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L795)
and
[`randomized_struct_fields_end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1599).
The GCC plugin's
[`full_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L225)
permutes the whole member list, seeded per build;
[`RANDSTRUCT_PERFORMANCE`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L356)
limits the shuffle to cache-line groups
([`performance_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L188)).
Either way the layout is unique to one build, so no rule that assumes upstream order can hold.

Pakunoda checks for it twice.

**The IKCONFIG gate.** When the image holds an in-kernel config blob
([`IKCONFIG`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L709)) that states
`CONFIG_RANDSTRUCT`, the leg does not run. It declines with *"CONFIG_RANDSTRUCT is enabled: struct
layouts are randomised per build, so the anchor and population legs cannot pin them; a BTF-less
RANDSTRUCT kernel needs its own build's debug info"*. Most images carry no such blob, and a run
without one proceeds.

**The order witness.** A unique symbol anchor pins a member's true offset on this build whether
or not the layout was shuffled. The `ORDINAL` rules and the `POPULATION` invariants do not: they
assume upstream declaration order. So `check_declaration_order`
([`recovery/layout/order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py))
sorts the `EXACT` `task_struct` pins by `TASK_STRUCT_DECLARATION_ORDER`, a list that runs from
`stack` to `cgroups`, and requires strictly increasing offsets. `ORDINAL` claims never testify,
because they are what the witness protects. On a violation the refusal names the first inverted
pair (*"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT suspected
-- ORDINAL and POPULATION tiers refused"*). The leg then withholds every `ORDINAL` anchor claim,
naming the withheld members struct by struct, and skips the population leg and leg B. The `EXACT` pins and `BOUND`
sizes stay.

## The merge rule

`merge_layout_claims`
([`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py))
combines the anchor, population and code claims. Its rule is deliberately small:

- Claims that agree on a member become one claim. The sources are joined
  (`anchor+population`), the witnesses summed and the evidence concatenated. The tier is the
  strongest among the non-`CODE` claims: a `CODE` claim that agrees never promotes an `ORDINAL`
  or `POPULATION` claim, and a member only leg B claimed stays `CODE`.
- Claims that disagree on the offset or the width drop *every* claim for that member. The
  refusal names both sides: *"…: offset disagreement, …; both dropped"*. Two independent solvers
  that place a member differently mean one of them mis-pinned it, and nothing here can tell which.
- Per struct, an exact size wins over bounds; with no exact size, the tightest bound stands; an
  exact size above a bound drops both.
- A member claim that does not fit inside its struct's known size is dropped.

Nothing is averaged and nothing is tie-broken.

## What reaches the ISF

The merged claims are emitted through `build_layout_type_store`
([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)),
the same minimal-ISF builder the vmcoreinfo leg uses. It writes only what `linux.pslist` needs:

- `task_struct`, with each member of `_TASK_MEMBER_TYPES` that has a claimed offset, typed as the
  emitter fixes it (`comm` as a 16-byte char array, `tasks` as a `list_head`, `mm` as a pointer
  to `mm_struct`, and so on). Members the leg pins but the emitter does not list, such as
  `children` or `cgroups`, stay in the run metadata.
- `cred`, with `uid` and every other id the layout pins, when `uid` is pinned.
- `list_head`, and name-only stubs for every other type Volatility's loader requires.

Every other claim, `mm_struct.pgd` or `nsproxy.net_ns` for example, is recorded in the run
metadata only. The [recovered fields](fields/index.md) table says which is which for every field.

`sizeof(task_struct)` is the exact size when one was measured. Otherwise `BoundedSizeOracle`
lets the tightest kallsyms bound stand in for it, and the run records that it did. `pslist` never
reads the size; it walks `tasks` and reads members at their offsets.

The emitter declines when a load-bearing fact is missing: *"load-bearing layout not pinned: …"*
names each of `task_struct.comm`, `task_struct.pid`, `task_struct.tasks` and
`sizeof(task_struct)` that the layout lacks, and adds why Tier B declined when it did. A profile
that is emitted still has to pass the structural probe for `linux.pslist.PsList`; a refusal there
is the leg's decline too. In every decline case the claims stay on the result for the donor rung
below.

## Two tiers of reads

Every solver reads memory through one of two readers in
[`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py).
Both return `None` for every failure and pass every pointer through the architecture's mask.

**Tier A, `ImageReads`**, serves kernel-*image* virtual addresses only, through one constant:
`phys = va - delta`. The delta is `init_task`'s kallsyms address minus its physical placement. It
needs no page tables. A self-test guards it: the bytes at `linux_banner` must open with
`Linux version `, and on aarch64 the word at `kimage_voffset` must equal the delta. An address
outside the image window, a slab object or the linear map, is refused rather than translated
through a delta that does not apply to it.

**Tier B, `WalkerReads`**, serves any kernel virtual address by walking the page tables from the
root (`swapper_pg_dir`, or x86_64's `init_top_pgt` or `init_level4_pgt`). It is handed out only
after the walk has reproduced `init_task`'s mapping, which Tier A knows independently (see
[Page tables](../how-it-works/page-tables.md)). With no root named but `init_mm` named, the root is
derived from `init_mm`'s page-aligned words, and only a unique word that passes the self-test is
believed. When more than one address width is plausible (LA57 on x86_64, `VA_BITS` on aarch64),
each is tried in turn, and the first walk that passes its self-test is used.

The distinction matters because the tasks live in slab, outside the image. The anchors can read
the named statics through Tier A alone and run on Tier B when it stands. The population leg
cannot: without Tier B it refuses with *"population leg skipped: the page-table walk declined,
and the task ring lives outside the kernel image"*. That is what happens on x86_32 PAE images,
where the modelled walk does not reproduce `init_task`'s mapping.

## When the leg declines

The gate (`_layout_leg_gate` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py))
and the placement step decline with these reasons, recorded under `layout_types.declined`:

| Condition | Reason |
|---|---|
| `--no-layout-leg` | *"disabled for this run (--no-layout-leg)"* |
| no architecture | *"no architecture resolved"* |
| no kallsyms table at all | *"no kallsyms table (CONFIG_KALLSYMS=n or undecoded): the layout leg anchors on kallsyms' init_task"* |
| a text-only table with no `init_task` from any source | *"kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not named, …"*, with the measured census and what the `__ksymtab` carve did |
| a full table that names no `init_task` | *"kallsyms names no init_task"* |
| `RANDSTRUCT` in an IKCONFIG blob | the RANDSTRUCT decline above |
| no candidate delta reads the idle task's `comm` in a self-tested window | *"init_task could not be placed physically: …"*, naming each delta tried |
| Tier A reads missing or failing a self-test | *"leg failed: layout legs need verified image reads (…)"* |

A text-only table is not a decline by itself. `init_task` is exported, so the
[`__ksymtab` carve](../no-kallsyms/index.md) or the [init_task finder](../how-it-works/init-task.md)
usually names it, and the leg then derives the other instances it needs from `init_task`'s own
words.

## Related pages

- [Leg A: static anchors](leg-a-anchors.md) and [Leg A: population](leg-a-population.md)
- [Leg B: code-derived offsets](leg-b-code-offsets.md) and [Leg C: CRC-certified donors](leg-c-crc-donors.md)
- [Donor ladder](donor-ladder.md)
- [Recovered fields](fields/index.md), and the generated [anchor rules](reference/anchor-rules.md)
  and [accessor members](reference/accessor-members.md) tables
- [Kernel regimes](../how-it-works/regimes.md), [init_task](../how-it-works/init-task.md) and
  [ISF output](../how-it-works/isf-output.md)
