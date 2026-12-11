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

`task_struct.__size` is the size Pakunoda writes for `struct task_struct`. The ISF needs one to
declare the struct. `linux.pslist.PsList` walks `tasks` and reads members at their offsets, and
Volatility's
[`task_struct.is_valid`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L459)
checks that `size` bytes from each task are readable.

## At a glance

| | |
|---|---|
| Kernel object | [`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778), allocated from [`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052) |
| Used when | no BTF; the anchor leg's kallsyms bound, or else the population leg's allocation stride |
| Architectures | x86_64, aarch64 and x86_32 |
| Kernel versions | every supported kernel |
| Tier | BOUND (kallsyms adjacency) or POPULATION (allocation stride); never both |
| Emitted to the ISF | yes, as the `size` of `task_struct` |
| Pakunoda function | `recovery.layout.sizes.size_bound_claim`, or `recovery.layout.population._ring_stride_claims` |

## What it is in the kernel

`init_task` is a static object ([`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)), so the linker places
the next named object after it. Every other task comes from one slab cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L177), which [`fork_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1041)
creates with an object size of [`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1053) and an
[`align`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1047) of at least `L1_CACHE_BYTES`.

On most ports [`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/task.h#L188) is just
`sizeof(struct task_struct)`. x86 selects
[`ARCH_WANTS_DYNAMIC_TASK_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L137), and there
[`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149) computes it at boot: the
static `sizeof`, minus the declared FPU register area, plus the XSAVE size the CPU reports. It
stores the result in [`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L176). The
computation is already present in
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/kernel/fpu/init.c#L180)
at v4.2. The x86 allocation is therefore usually smaller than the static `sizeof`.

## How Pakunoda finds it

Two sources, tried in order. The long explanations are on
[Leg A: static anchors](../leg-a-anchors.md#anchor-window) and
[Leg A: population](../leg-a-population.md#size-stride).

1. **The kallsyms bound.** `KallsymsIndex` indexes the kernel-address symbols by address. When
   it reads `init_task`'s window, the anchor leg asks `next_after` for the first symbol above
   `init_task`. If that symbol lies within `WINDOW_CAP` (16 KiB), the distance is claimed as a
   `BOUND`, with evidence *"init_task+<distance> == &<names> (next kallsyms symbol)"*.
2. **The bound clips the ring sample.** The layout leg hands the tightest bound to the
   population leg, which reads no task bytes past it (never below the anchored members' own
   end).
3. **The allocation stride.** Only when the anchors gave no bound, the population leg sorts the
   sampled ring tasks by address and claims the least
   gap between two of them as the size, tier `POPULATION`, with evidence opening
   *"allocation stride of <n> ring task_structs = …"*.
4. **Settle.** The [merge](../index.md#the-merge-rule) keeps an exact size over any bound, and
   with no exact size the tightest bound stands. `BoundedSizeOracle` then lets that bound stand
   in for the size when the profile is written, and the run records that it did.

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
    N -->|no| R{population ran?}
    R -->|yes| S[POPULATION = least gap]
    R -->|no| X[declined]
    C --> E(merge, BoundedSizeOracle)
    S --> E
```

The stride is the runtime allocation size, not the static `sizeof`. On x86 it is the
dynamically sized object described above; elsewhere it is `sizeof` rounded up to the cache
alignment. The docstring of `_ring_stride_claims` dates the x86 difference to 4.2, which matches
the kernel computation above. The stride still reaches the end of every member outside the FPU
area, which is all `pslist` needs. Leg B claims no struct sizes.

## Details

Each subsection walks one step of the chart. The shared mechanism is on the leg pages:
[how far the anchor scan reads](../leg-a-anchors.md#anchor-window) for the bound and
[the allocation stride](../leg-a-population.md#size-stride) for the stride. What follows is specific to the size.

### The kallsyms bound

**What is read.** No struct bytes: the address of `init_task` and the next kernel-address symbol
above it in the table ([`next_after`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L62)). The kernel object is
[`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778); 2.6.26 declares it in the same
header ([`task_struct`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1026)).

**The check.** [`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82) claims the distance as a `BOUND` when it is at most
`WINDOW_CAP`, with the evidence *"init_task+&lt;distance&gt; == &&lt;names&gt; (next kallsyms
symbol)"*. A next symbol further away, or none, gives no claim.

**Why this value.** `init_task` is a static object, so it ends before the next named object. The
distance is only an upper limit, since padding or an unnamed object can sit between.
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) must hold a whole `task_struct`: the largest
measured is 14,016 bytes across 27 kernels (`task_struct_size` in `docs/_tools/measurements.json`).

**Discriminator and decoys.** The bound is only as tight as the table is full. A text-only table
([`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) holds text symbols and, from
v6.10, the [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers, but not the statics after `init_task`. The next entry is whatever the
run's symbol table holds above it: a marker, a name that an earlier step added, or a derived name.
The code takes that entry as it is and claims a bound only when it lies within the cap.

![Two address lines: with a full table the window stops at the next kallsyms symbol and that distance is a BOUND claim; with a text-only table the window runs to the 16 KiB cap past the struct](../../assets/diagrams/anchor-window-bound.svg)

**Pinned by.** [`test_size_bound_claim_from_the_next_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L54) (evidence
*"init_task+0x2000 == &init_mm (next kallsyms symbol)"*) and
[`test_size_bound_claim_declines_beyond_the_cap_or_without_a_neighbour`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L63)
(shown on `init_mm`).

### The bound clips the ring sample

**What is read.** The tightest `BOUND` the anchors claimed ([`size_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L155)).

**The check.** [`_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L258) reads each task to `min(anchors' end +
SLOT_WINDOW_PAST_ANCHORS, bound)`, never below the anchors' end, and at most `MAX_RAW_BYTES`. The
same bound suppresses the stride.

**Why this value.** No member can lie past the end of the object, so a slot beyond the bound is a
neighbour's bytes.

**Pinned by.** [`test_a_size_bound_below_pid_withholds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L524)
(shown on `pid`),
[`test_anchor_widths_and_sample_limit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L776)
(the floor at the anchors' end) and
[`test_a_bound_suppresses_the_stride`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1044).
No test reaches `MAX_RAW_BYTES`.

### The allocation stride

**What is read.** The virtual addresses of the sampled ring tasks.

**The check.** [`_ring_stride_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1042) sorts the distinct addresses, `init_task`'s
included, and takes the least gap between neighbours as the size, tier `POPULATION`, witnesses the
number of addresses, evidence opening *"allocation stride of &lt;n&gt; ring task_structs = …"*. It
claims nothing when the anchors gave a bound. One address would give a gap of 0 and no claim, but
a ring always holds `init_task` and PID 1, or
[`_assemble_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L351)
refuses it. The code does not check that the other gaps are multiples of the least one.

**Why this value.** Tasks other than `init_task` are objects of one cache,
[`task_struct_cachep`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1052), whose object size is
[`arch_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1053) aligned to at least
`L1_CACHE_BYTES`; 2.6.26 creates the same cache with the static `sizeof`
([`task_struct_cachep`](https://elixir.bootlin.com/linux/v2.6.26/source/kernel/fork.c#L151)). Objects never overlap, so no
gap is smaller than one object, and the least gap equals it as soon as two sampled tasks are
neighbours. When none are, the stride over-estimates. `init_task` is a static object, not a slab
object, but it is sorted with the others and its gap counts only if it is the least. On x86 since
4.2 [`fpu__init_task_struct_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/fpu/init.c#L149) replaces the
declared FPU register area with the CPU's XSAVE size, so the stride is the runtime size and usually
differs from the static `sizeof`; it still reaches every member outside that area.
The [allocation stride](../../reference/glossary.md#allocation-stride) is this least gap.

![Ten slab objects of the task_struct cache, six holding sampled tasks; the gaps between neighbours are one, three, two, one and two objects, so the least gap is one object](../../assets/diagrams/population-task-stride.svg)

**Worked example.** The synthetic kernel of the unit tests ([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)) lays 35
tasks `0x2000` apart, `init_task` among them, so with no bound the claim is
`sizeof(task_struct)` = `0x2000`, tier `POPULATION`, 35 witnesses.

**Pinned by.** [`test_the_size_is_the_least_consecutive_task_distance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1030),
[`test_a_single_task_gives_no_size`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1039)
(a one-task ring that only the test builds) and
[`test_it_is_emitted_only_when_the_anchors_gave_no_bound`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L1047).
Every gap in the synthetic ring is `0x2000`, so no test tells the least gap from another gap.

### Merge and the size the ISF gets

**What is read.** The size claims of every leg.

**The check.** [`_settle_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L155) keeps a non-`BOUND` size over any bound, the tightest
bound when there is no other size, and drops both when that size exceeds the bound. A member claim
that would end past the settled size is dropped ([`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).
[`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249) lets the bound answer `struct_size` when nothing else does, and
the run records the size with its tier and evidence ([`_task_struct_size_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L345)).
With no size at all, the layout stage declines: *"load-bearing layout not pinned: …"* names
`sizeof(task_struct)` ([`_unwalkable_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L313)).

**Why this value.** Volatility needs a struct size to declare `task_struct`. `linux.pslist` reads
the size only through
[`task_struct.is_valid`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L459),
which needs `size` bytes from each task to be readable. An upper limit passes that check wherever
the bytes after the object are mapped, and the run records it as a bound.

**Pinned by.** [`test_bound_is_kept_when_no_exact_size_exists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L385),
[`test_tightest_of_several_bounds_is_kept`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L392),
[`test_exact_size_drops_the_bounds_for_that_struct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L400),
[`test_exact_size_above_a_bound_drops_both`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L424),
[`test_member_beyond_bound_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L333),
[`test_bound_answers_when_no_exact_size_exists_and_says_so`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L488),
[`test_size_record_for_an_allocation_stride_names_the_population_tier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1165) and
[`test_unwalkable_reason_lists_only_the_size_when_members_are_pinned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1188).

## Why the answer is unique

Neither source chooses between candidates. The bound is a single distance: `init_task` cannot
extend past the next named object. It is only an upper limit, because the next symbol can sit
after padding or after an object the run's symbol table does not name. So it is never called
exact.

The stride follows from the slab. Sampled tasks other than `init_task` are objects of one cache,
so any two lie at least one object apart. The least gap is the object size when two sampled
tasks are neighbours, and larger otherwise. A bound suppresses the
stride, so the two never compete. A member claim that does not fit inside the settled size is
dropped by the merge, and an exact size above a bound drops both.

### When it declines

- `init_task` has no following symbol within 16 KiB: no bound is claimed. A text-only table
  (`CONFIG_KALLSYMS_ALL=n`) can leave no symbol within that distance.
- The population leg did not run: no stride is claimed. The ring-level refusals are listed on
  [Leg A: population](../leg-a-population.md#when-it-declines).
- With neither, the layout stage declines the profile: *"load-bearing layout not pinned: …"* names
  `sizeof(task_struct)`.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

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
