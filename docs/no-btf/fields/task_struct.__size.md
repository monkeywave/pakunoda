---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/sizes.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/population.py
  - src/pakunoda/recovery/layout/leg.py
  - src/pakunoda/recovery/layout/merge.py
  - src/pakunoda/pipeline_stages/layout_leg.py
tests:
  - tests/unit/recovery/layout/test_sizes.py
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/recovery/layout/test_merge.py
  - tests/unit/test_pipeline_layout_leg.py
---

# `task_struct.__size`

Pakunoda uses `task_struct.__size` for the size of `struct task_struct` in the ISF. The type
declaration requires this value. The plugin `linux.pslist.PsList` follows `tasks` and reads each
member at its offset. Volatility's
[`task_struct.is_valid`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L459)
checks whether it can read `size` bytes from the start of each task.

## At a glance

| | |
|---|---|
| Kernel object | [`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778), allocated from [`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052) |
| Used when | Without BTF, leg A first looks for a bound in the symbol table. If none is available, the population stage estimates the allocation stride. |
| Architectures | x86_64, aarch64 and x86_32. |
| Kernel versions | All supported releases. |
| Tier | BOUND for the distance to the next symbol or POPULATION for the allocation stride. A bound suppresses the stride claim. |
| Emitted to the ISF | Yes, as the `size` of `task_struct`. |
| Pakunoda function | `recovery.layout.sizes.size_bound_claim`, or `recovery.layout.population._ring_stride_claims` |

## What it is in the kernel

The linker places
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) in the kernel
image as a static object. The next named object must start at or beyond its end. For the other
tasks, the kernel allocates the structures from one slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L177). The
function [`fork_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1041)
creates this cache with an object size of
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1053) and
an alignment ([`align`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1047)) of
at least `L1_CACHE_BYTES`.

On most architectures,
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/task.h#L188)
equals `sizeof(struct task_struct)`. On x86, the kernel selects
[`ARCH_WANTS_DYNAMIC_TASK_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L137)
and calculates the size at boot. The function
[`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149)
subtracts the declared FPU register area from the static size and adds the XSAVE size reported
by the CPU. It stores the result in
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L176).

We already find this calculation in v4.2 (see
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/kernel/fpu/init.c#L180)).
On x86, the resulting allocation is usually smaller than the static `sizeof`.

## How Pakunoda finds it

Pakunoda checks two sources in sequence. See
[Leg A: static anchors](../leg-a-anchors.md#anchor-window) for the bound and
[Leg A: population](../leg-a-population.md#size-stride) for the allocation stride.

1. **Find the upper bound.** The solver indexes symbols with kernel virtual addresses in
   `KallsymsIndex`. For the `init_task` window, `next_after` returns the first indexed address
   above `init_task`. If the distance is at most `WINDOW_CAP` (16 KiB), the solver records it as
   a `BOUND` claim. The evidence has the form
   `init_task+<distance> == &<names> (next kallsyms symbol)`.
2. **Limit the sample.** The layout leg passes the tightest bound to the population stage. This
   limits the number of bytes read per task. The bound cannot shorten the sample below the end
   of the bytes reserved for the anchors.
3. **Estimate the allocation stride.** If the anchors supply no bound, the population stage
   sorts the sampled tasks by address. It uses the smallest gap between consecutive addresses as
   the size. The claim has tier `POPULATION`, and its evidence starts with
   `allocation stride of <n> ring task_structs = …`.
4. **Select the size.** The [merge](../index.md#the-merge-rule) gives a consistent size claim
   precedence over an upper bound. If only bounds are available, it selects the smallest one.
   The emitter can then use this value through `BoundedSizeOracle`. The run records that the
   size came from a bound.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_task window) --> N{symbol within cap?}
    N -->|yes| B[BOUND = distance]
    B --> C(clip the ring sample)
    N -->|no| R{valid ring sample?}
    R -->|yes| S[POPULATION = least gap]
    R -->|no| X[declined]
    C --> E(merge, BoundedSizeOracle)
    S --> E
```

The stride estimates the space occupied by an allocation at runtime. On x86, this depends on the
dynamic size described above. On the other supported architectures, the cache alignment can
increase the allocation beyond `sizeof`. The docstring of `_ring_stride_claims` dates the x86
change to v4.2, consistent with the kernel source.

The allocation still covers all members outside the FPU area, including those that `pslist`
needs. Leg B makes no claims about structure sizes.

## Details

The sections below follow the diagram. For the general procedure, see
[how far the anchor scan reads](../leg-a-anchors.md#anchor-window) and
[the allocation stride](../leg-a-population.md#size-stride). Here we examine what each source
tells us about the size of a task.

### The kallsyms bound

**What is read.** The solver needs two addresses, that of `init_task` and the next higher kernel
address in the index
([`next_after`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L62)).
It reads no bytes from the structure. The kernel declares
[`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778)
in the same header as in v2.6.26 (see
[`task_struct`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1026)).

**The check.** If the distance between these addresses is at most `WINDOW_CAP`,
[`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82)
issues a `BOUND` claim with evidence of the form
`init_task+<distance> == &<names> (next kallsyms symbol)`. If the next symbol is further away or
absent, the function makes no claim.

**Why this value.** The static object `init_task` cannot extend into the next named object.
Padding or an unnamed object can occupy the space between them, so the distance gives only an
upper bound.

The window must accommodate a complete `task_struct`. Across 27 kernels, the largest structure
we measured occupied 14,016 bytes (`task_struct_size` in `docs/_tools/measurements.json`). The
limit [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) is 16 KiB.

**Discriminator and decoys.** The bound depends on which symbols the table contains. A text-only
table ([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) includes text
symbols and, from v6.10, the section markers
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_`. It omits the static data objects that follow `init_task`.

The next entry in the table for this run can be a marker, a name added by an earlier stage or a
derived name. In each case, the solver uses the first higher address and applies the same 16 KiB
limit.

![With a full table, the distance to the next kallsyms symbol gives a BOUND claim. In the text-only example, the window extends beyond the structure to the 16 KiB limit.](../../assets/diagrams/anchor-window-bound.svg)

**Pinned by.** In
[`test_size_bound_claim_from_the_next_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L54),
the evidence reads *"init_task+0x2000 == &init_mm (next kallsyms symbol)"*. For `init_mm`,
[`test_size_bound_claim_declines_beyond_the_cap_or_without_a_neighbour`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L63)
covers both a distant symbol and a missing neighbour.

### The bound clips the ring sample

**What is read.** The function
[`size_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L155)
supplies the smallest upper bound from the anchors.

**The check.** The function `_anchor_widths` reserves 16 bytes for `comm`, two pointers for
`tasks` and one pointer for each other anchored member of `task_struct`. The function
[`_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L258)
adds `SLOT_WINDOW_PAST_ANCHORS` to the end of the last reserved range.

A bound can shorten this window, but only to the end of that range. The solver then applies the
absolute limit `MAX_RAW_BYTES`. A bound also suppresses the stride claim.

**Why this value.** A member cannot extend beyond the object. If a proposed offset lies past the
upper bound, the bytes there belong to something else.

**Pinned by.** The test
[`test_a_size_bound_below_pid_withholds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L524)
checks the effect on `pid`. The test
[`test_anchor_widths_and_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L776)
covers the lower limit at the end of the anchored members, and
[`test_a_bound_suppresses_the_stride`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1044)
verifies that a bound suppresses the stride. None of these tests exercises the `MAX_RAW_BYTES`
limit in `_sample_limit`.

### The allocation stride

**What is read.** The solver reuses the virtual addresses of the sampled tasks on the ring.

**The check.** The function
[`_ring_stride_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1042)
sorts the distinct addresses, including that of `init_task`, and calculates the smallest gap
between neighbours. Without a bound, it records this gap as the size with tier `POPULATION`. The
witness count equals the number of distinct addresses. The evidence starts with
`allocation stride of <n> ring task_structs = …`.

A single address gives a stride of zero and no claim. In a normal run,
[`_assemble_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L351)
already requires the sample to include both `init_task` and PID 1. The solver does not check
whether the other gaps are multiples of the smallest one.

**Why this value.** The kernel allocates the other task structures from
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052). Their
object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1053)
rounded up to a cache alignment of at least `L1_CACHE_BYTES`. In v2.6.26, the kernel used the
static `sizeof` when it created this cache (see
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v2.6.26/source/kernel/fork.c#L151)).

The objects cannot overlap. If two sampled tasks occupy adjacent objects, the smallest gap
between these slab allocations gives the size of one object. If no two are adjacent, the
estimate can be too large. The calculation also includes the static object `init_task`. A gap to
this object affects the result only if it is the smallest.

On x86 since v4.2,
[`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149)
replaces the declared size of the FPU register area with the CPU's XSAVE size. The
[allocation stride](../../reference/glossary.md#allocation-stride) can therefore differ from the
static `sizeof`. It still covers every member outside this area.

![Six of ten slab objects in the task_struct cache contain sampled tasks. Consecutive samples lie one, three, two, one and two objects apart. The smallest gap spans one object.](../../assets/diagrams/population-task-stride.svg)

**Worked example.** In the synthetic kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
35 tasks including `init_task` lie `0x2000` bytes apart. Without a bound, the solver records
`sizeof(task_struct)` as `0x2000`. The claim has tier `POPULATION` and 35 witnesses.

**Pinned by.** The test
[`test_the_size_is_the_least_consecutive_task_distance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1030)
checks the size. Only
[`test_a_single_task_gives_no_size`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1039)
constructs a ring with one task. The test
[`test_it_is_emitted_only_when_the_anchors_gave_no_bound`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1047)
verifies the condition for a stride claim. Since all gaps in the synthetic ring are `0x2000`
bytes, these tests cannot distinguish the minimum from any other gap.

### Merge and the size the ISF gets

**What is read.** The merge collects the size claims from all legs.

**The check.** The function
[`_settle_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L155)
first selects the tightest available bound. If the claims with a tier other than `BOUND` agree
on a size, this size takes precedence unless it exceeds the bound. In that case, the solver
drops both. If the size claims disagree or only bounds are available, the tightest bound stands.
The merge drops members that would extend beyond the selected size
([`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).

If no other size is available,
[`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249)
can answer `struct_size` with the bound. The run records the value, tier and evidence
([`_task_struct_size_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L345)).
If neither source supplies a size, the layout stage declines to emit the profile and lists
`sizeof(task_struct)` in *"load-bearing layout not pinned: …"*
([`_unwalkable_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L313)).

**Why this value.** Volatility needs a size to declare `task_struct`. The plugin `linux.pslist`
uses the size only through
[`task_struct.is_valid`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L459),
which checks that `size` bytes from each task are readable. An upper bound can pass this check
if the additional bytes are mapped and readable. The run still identifies the value as a bound.

**Pinned by.** The tests
[`test_bound_is_kept_when_no_exact_size_exists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L385)
and
[`test_tightest_of_several_bounds_is_kept`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L392)
cover the selection of a bound. For sizes within or above this limit, see
[`test_exact_size_drops_the_bounds_for_that_struct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L400)
and
[`test_exact_size_above_a_bound_drops_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L424).
A member that extends beyond the bound fails the check in
[`test_member_beyond_bound_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L333).
The tests
[`test_bound_answers_when_no_exact_size_exists_and_says_so`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L488)
and
[`test_size_record_for_an_allocation_stride_names_the_population_tier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1165)
cover the recorded size and its origin. When only the size is missing,
[`test_unwalkable_reason_lists_only_the_size_when_members_are_pinned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1188)
checks the refusal.

## Why the answer is unique

The first higher symbol address gives one distance. The structure must fit within that distance,
but padding or an unnamed object can follow `init_task`. We therefore treat this value as an
upper bound.

Without a bound, the solver uses the smallest gap in the sorted sample. Task structures from the
same cache occupy at least one object each. Adjacent sampled allocations give the object size. A
sparse sample can overestimate it.

A bound suppresses the stride claim, so these two values never compete. In the general merge, a
member must fit within the selected size, and a size claim that exceeds a bound invalidates
both.

### When it declines

- If no symbol follows `init_task` within 16 KiB, the anchors supply no bound. This can occur
  with a text-only table (`CONFIG_KALLSYMS_ALL=n`).
- If the population stage cannot obtain a sample, it supplies no stride. See
  [Leg A: population](../leg-a-population.md#when-it-declines) for the ring checks and their
  refusals.
- Without either value, the layout stage declines to emit a profile. The message *"load-bearing
  layout not pinned: …"* lists `sizeof(task_struct)`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`test_sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
- [`test_pipeline_layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py)
