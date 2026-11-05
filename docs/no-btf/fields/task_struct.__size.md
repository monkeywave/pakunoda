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
tests:
  - tests/unit/recovery/layout/test_sizes.py
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/recovery/layout/test_merge.py
---

# `task_struct.__size`

`task_struct.__size` is the size Pakunoda writes for `struct task_struct`. The ISF needs one to
declare the struct, although `linux.pslist.PsList` never reads it: it walks `tasks` and reads
members at their offsets.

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
[Leg A: static anchors](../leg-a-anchors.md#reading-one-instance) and
[Leg A: population](../leg-a-population.md#the-size-of-task_struct).

1. **The kallsyms bound.** `KallsymsIndex` indexes the kernel-address symbols by address. When
   it reads `init_task`'s window, the anchor leg asks `next_after` for the first symbol above
   `init_task`. If that symbol lies within `WINDOW_CAP` (16 KiB), the distance is claimed as a
   `BOUND`, with evidence *"init_task+<distance> == &<names> (next kallsyms symbol)"*.
2. **The bound clips the ring sample.** The layout leg hands the tightest bound to the
   population leg, which reads no task bytes past it (never below the anchored members' own
   end).
3. **The allocation stride.** Only when the anchors gave no bound, and the ring holds at least
   two distinct tasks, the population leg sorts the ring tasks by address and claims the least
   gap between two of them as the size, tier `POPULATION`, with evidence opening
   *"allocation stride of <n> ring task_structs = …"*.
4. **Settle.** The [merge](../index.md#the-merge-rule) keeps an exact size over any bound, and
   with no exact size the tightest bound stands. `BoundedSizeOracle` then lets that bound stand
   in for the size when the profile is written, and the run records that it did.

```mermaid
flowchart TD
    A["init_task window"] --> N{"next kallsyms symbol within 16 KiB?"}
    N -->|yes| B["BOUND = distance"]
    B --> C["clip the ring sample at the bound"]
    N -->|no| R{"population ran, 2+ distinct tasks?"}
    R -->|yes| S["POPULATION = least gap between ring tasks"]
    R -->|no| X[no size]
    C --> E["BoundedSizeOracle: size for the ISF"]
    S --> E
    X --> D["emitter declines: sizeof(task_struct) not pinned"]
```

The stride is the runtime allocation size, not the static `sizeof`. On x86 it is the
dynamically sized object described above; elsewhere it is `sizeof` rounded up to the cache
alignment. Pakunoda's docstring for `_ring_stride_claims` dates the x86 difference to 4.14,
although the kernel computation is older (see above). The same docstring records measured
examples, among them a Debian 10 4.19 i686 stride of 2752 bytes, equal to 6016 − 4096 + 832,
and a 2.6.26 stride of 1056 bytes against a `sizeof` of 1052 from slab alignment. The stride
still reaches the end of every member outside the FPU area, which is all `pslist` needs. Leg B
claims no struct sizes.

## Why the answer is unique

Neither source chooses between candidates. The bound is a single distance: `init_task` cannot
extend past the next named object. It is only an upper limit, because the next symbol may sit
after padding, or after an object kallsyms does not name, so it is never called exact. The
stride follows from the slab: the ring's tasks are objects of one cache, so every gap between
two of them is at least one object, and the least gap is the object size. A bound suppresses the
stride, so the two never compete. A member claim that does not fit inside the settled size is
dropped by the merge, and an exact size above a bound drops both.

### When it declines

- `init_task` has no following symbol within 16 KiB: no bound is claimed. A text-only table
  (`CONFIG_KALLSYMS_ALL=n`) names no data object after `init_task` and so bounds no window, as
  the anchor module's docstring notes.
- The population leg did not run, or the ring has fewer than two distinct tasks: no stride is
  claimed. The ring-level refusals are listed on
  [Leg A: population](../leg-a-population.md#when-it-declines).
- With neither, the emitter declines the profile: *"load-bearing layout not pinned: …"* names
  `sizeof(task_struct)`.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
