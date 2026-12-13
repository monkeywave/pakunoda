---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [anchor]
source:
  - src/pakunoda/init_task.py
  - src/pakunoda/pipeline_stages/synthesis.py
  - src/pakunoda/donor_data_symbols.py
tests:
  - tests/unit/test_init_task_self_reference.py
  - tests/unit/test_pipeline_validate_init_task.py
  - tests/unit/test_init_task_page_mapping_delta.py
  - tests/unit/test_donor_data_symbols.py
---

# `init_task`

The kernel allocates the idle task `init_task` (PID 0) statically. Its `tasks` list is the
starting point for walks of the process list. Volatility 3's `LinuxStacker` needs the address of
this task. Most process plugins, including `linux.pslist`, `linux.pstree`, `linux.psaux`,
`linux.lsof` and `linux.kthreads`, start their walks here (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct task_struct init_task` defined in [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) |
| Used when | Kallsyms omits `init_task`. With `CONFIG_KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | x86_64, aarch64 and x86_32. Each method reads words of the architecture's pointer width. The tests for self-references cover x86_64, x86_32 and 32-bit MIPS. |
| Kernel versions | All releases. From v3.2 onwards, SMP kernels rename the boot CPU's idle task to `swapper/0`. Builds with `CONFIG_SMP=n` and older kernels, e.g. 2.6.26, keep the name `swapper`. |
| Pakunoda function | `init_task.synthesize_init_task_va`, `init_task.find_init_task_blind` |

## What it is in the kernel

The initialiser defines
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) at compile
time. This is the one
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) that
the kernel does not allocate dynamically. The kernel exports the symbol with
[`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223). Three
properties of the initialiser help us identify the task in memory.

- The name in [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) is
  initially
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
  (`"swapper"`). During boot, SMP kernels from v3.2 onwards change it to `swapper/0` (see
  [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) in
  v6.12 and [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) in
  v3.2).
- Several list heads point to themselves, e.g.
  [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
  [`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115). Before
  v2.6.27, the corresponding members were
  [`ptrace_children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L143)
  and
  [`ptrace_list`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L144).
  From v2.6.35 through v6.6, the initialiser also set
  [`thread_group`](https://elixir.bootlin.com/linux/v6.1/source/init/init_task.c#L135) to point
  to itself. These lists remain empty because PID 0 has a single thread and no tracer.
- The pointers
  [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
  [`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
  [`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) all
  contain `&init_task`.

Pakunoda also uses
[`task_struct.pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018),
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128)
and
[`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915).
The [init_task explainer](../../how-it-works/init-task.md) describes the surrounding structure.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

If [kallsyms](../../reference/glossary.md#kallsyms) or a preceding carve has supplied
`init_task`, the symbol table retains this address. Pakunoda can still derive an anchor for
other recovery steps, verification or a forced run. It records the result in the run metadata.

When the symbol is missing, `synthesize_init_task_va` derives the address from memory and
`absorb_init_task_anchor` adds it to the table. The pipeline runs these steps on the
[BTF](../../reference/glossary.md#btf) path, which also accepts a structural type table under
`--research`. See [Details](#details) for the checks and the
[init_task explainer](../../how-it-works/init-task.md#details) for the procedures shared with
other methods.

1. **Find the idle task's name.** Scan physical memory for `swapper/0\0` first, then
   `swapper\0\0`. Keep at most 256 matches per spelling.
2. **Validate each match and determine the [image delta](../../reference/glossary.md#image-delta).**
   Before `comm`, `validate_init_task_at` looks for a zero 32-bit word as a proxy for `pid`. A
   pointer-aligned pair of kernel virtual addresses must follow it before the name. Each nearby
   list head that points to itself gives a value for `VA − PA`. The most frequent value must
   have at least two votes and be a multiple of the page size.
3. **Determine the base.** If BTF gives the offset of `comm`, compute `comm_phys − offset` and
   require 64-byte alignment. Otherwise, count each
   [self-pointer](../../reference/glossary.md#self-pointer) and each external reference to the
   candidate bases. These are the pointer-aligned addresses from 64 to 4096 bytes before the
   match. The same base must lead in both counts. If neither method gives a result, Pakunoda
   tries weaker methods and marks any resulting base as unverified. These methods can also run
   for a single failed `comm` calculation before Pakunoda considers the next match.
4. **Check the distance from `_stext`.** The [de-shifted](../../reference/glossary.md#de-shift)
   address must be a kernel virtual address. When the start of kernel text is known, the
   candidate must lie within 128 MiB at or above it. Use `_stext`, then `_text`, then the x86_64
   IDT [hardware anchor](../../reference/glossary.md#hardware-anchor), in order of availability.
   The limit is 2.5 times the largest measured `init_task − _stext` in the ground-truth profiles
   (51.2 MiB).
5. **Publish the address.** Add the base in the
   [link frame](../../reference/glossary.md#link-frame) only if the symbol table still lacks
   `init_task`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H(swapper comm hits) --> V(validate, vote delta)
    V --> K{BTF comm offset?}
    K -->|yes| A(base = comm - offset)
    K -->|no| S(self-pointer vote)
    A -->|aligned, in _stext bound| R[init_task published]
    S -->|unique copy, in bound| R
    A -->|else, same hit| W(field vote, heuristic)
    S -->|else, per hit| W
    W -->|in bound| R
    W -->|no hit passes| X[declined]
```

The `InitTaskResult` records the `source`, e.g. `btf_comm`, `self_reference` or `heuristic`. The
field `verified` indicates whether the method verified the base.

If the pipeline takes the no-BTF path, e.g. for an [x86_32](../../reference/glossary.md#x86-32)
kernel built without `CONFIG_DEBUG_INFO_BTF`, it skips this synthesis. The
[donor](../../reference/glossary.md#donor) leg (`donor_data_symbols.py`) can supply `init_task`.
It checks the first nine bytes of `comm` at the proposed address, stopping at the first NUL. The
resulting name must be `swapper/0` or `swapper`.

## Details

The [init_task explainer](../../how-it-works/init-task.md#details) describes the validator's
windows, the vote on the image delta and the counts of self-pointers. Here, we examine how these
steps determine which address Pakunoda publishes. The links to
[Thresholds](../../reference/thresholds.md) give the constants and their derivations.

### The comm hits

**What is read.** Pakunoda searches physical memory for the name in
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128). The array
holds
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306)
bytes (16).

**The check.** The common patterns are `"swapper/0\0"` and `"swapper\0"` (see
[`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46)).
For a scan of the entire image, Pakunoda appends another NUL to the shorter pattern, giving
`"swapper\0\0"` (see
[`SWAPPER_COMM_HIT_PATTERNS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1524)).
The pipeline scans once for each pattern it needs and retains at most
[256 hits of each](../../reference/thresholds.md#swapper-comm-pattern-hits) (see
[`_swapper_comm_hit_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1569)).

The order matters. On an SMP kernel from v3.2 onwards, the search examines matches for
`swapper/0`, the name of the boot CPU's idle task, before any match for the bare name.

**Why these values.** The initialiser sets
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
(`"swapper"`). During boot,
[`sched_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8366) calls
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) for the
boot task. The latter uses
[`sprintf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742) with the
format `"%s/%d"` to append the CPU number. This operation requires
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) and
first appears in v3.2 (see
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116)). Thus, the
idle task on CPU 0 has the name `swapper/0`.

A build with `CONFIG_SMP=n`, an older kernel such as 2.6.26 or an image that never booted
retains `swapper`. Including the NUL prevents the shorter pattern from matching `swapper/0`,
`swapper/1` or `swapper_pg_dir` (see [comm pinning](../../reference/glossary.md#comm-pinning)).

The limit of 256 matches is a heuristic bound, not calibrated. At a lower limit, copies of the
string in the page cache or in logs could exhaust the allowance before the scan reaches the idle
task. A higher limit increases the number of candidates to validate.

**Pinned by.** The tests in
[`TestSwapperCommHitPatterns`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_shared_predicates.py#L62)
check the patterns and their order. No test checks the pipeline's limit of 256 matches per
pattern or the order in which the pipeline visits the matches. The probes use a separate
single-pass scan, `scan_swapper_comm_hits`, which
[`TestSingleScanAndCap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L259)
covers.

### Validating a hit and voting the delta

**What is read.** The validator reads the bytes before the match. The vote uses a window around
it.

**The check.** The function
[`validate_init_task_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1044)
returns the address of the first 4-byte-aligned zero word followed by two pointer-aligned kernel
virtual addresses before `comm`. This word serves as a proxy for `pid`.

For each pair with `next == prev` and a non-zero kernel virtual address,
[`_vote_on_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1445)
calculates `VA − PA` and counts the votes for that value. At least two pairs must exist, and at
least two must agree on the most frequent value. In a tie, the first value encountered wins. The
selected value must also be a multiple of the page size (see
[`is_page_mapping_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1158)).
It then serves as the [image delta](../../reference/glossary.md#image-delta).

**Why these values.** PID 0 has one thread and no tracer. Thus,
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115) remain
empty and point to themselves. A virtual address and its physical counterpart have the same
offset within a page. If a copy of the task starts at a different offset, the resulting delta
fails the page-size check. A copy at the same offset, e.g. a copy of an entire page, passes. See
[Voting the image delta](../../how-it-works/init-task.md#voting-the-image-delta) for the two
window sizes and their origin.

**Pinned by.** The tests in
[`TestIsPageMappingDelta`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py#L44)
and
[`TestStaleInitTaskCopies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py#L160)
check the page-size condition. No test covers a tie in this vote or a maximum of one vote among
two or more pairs.

### Placing the base

**What is read.** The function
[`_known_comm_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1291)
looks up the offset of `task_struct.comm` in BTF. If this offset is unknown, the self-reference
method examines the words around up to
[8 hits](../../reference/thresholds.md#init-task-comm-hits).

**The check.** The order in which
[`synthesize_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1169)
tries the methods depends on the availability of the `comm` offset.

1. **Known `comm` offset.** Skip the self-pointer vote. For each match, compute
   `comm_phys − offset`. The result must be
   [64-byte aligned](../../reference/thresholds.md#init-task-base-alignment) and pass the
   `_stext` check (see
   [`_resolve_by_comm_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2218)).
   On success, the source is `btf_comm` and `verified` is true.
2. **Unknown `comm` offset.** Start with the first 8 distinct matches for which the vote yields
   a delta (see
   [`_synthesize_by_self_reference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1935)).
   For each match, one base must have both the highest number of self-pointers (at least
   [3](../../reference/thresholds.md#self-base-min-self-pointers)) and the highest number of
   external references (at least
   [1](../../reference/thresholds.md#self-base-min-external-refs)). Neither count may tie. The
   base must also pass the `_stext` check. If several copies qualify,
   [`_pick_among_copies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1924)
   selects the one with the most external references, provided this maximum is unique. The
   source is `self_reference` and `verified` is true.
3. **No decision.** For each remaining match,
   [`_resolve_by_btf_vote`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2291)
   uses the offsets of the self-referential members that BTF describes, i.e. `ptraced`,
   `ptrace_entry` and `thread_group`. At least two fields must agree on a single winning base.
   If the vote cannot decide,
   [`_resolve_by_heuristic`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2346)
   scores 64-byte-aligned bases at distances from 200 bytes up to, but excluding,
   [3200](../../reference/thresholds.md#init-task-heuristic-reach) bytes before the `pid` proxy.
   Both methods set the source to `heuristic` and leave `verified` false.

If the base derived from `comm` is misaligned or implausible, Pakunoda proceeds directly to step
3 for this match. The self-pointer vote in step 2 requires an unknown `comm` offset. Thus, an
unverified base can precede a later match that would have given a verified `btf_comm` result.

The function `synthesize_init_task_va` can also use the `comm` offset from a donor layout
(source `donor_layout`). The pipeline passes no donor layout to this function (see
[`_sweep_for_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L95)).

**Why these values.** Since v5.9, the kernel declares
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) with
`__aligned(L1_CACHE_BYTES)`. The initialiser stores `&init_task` in
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120). These are
the three [self-pointers](../../reference/glossary.md#self-pointer).

On x86_64 and arm64, `L1_CACHE_BYTES` is 64 or 128. Both values are multiples of 64. On x86, the
CPU type determines
[`X86_L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig.cpu#L318).
From v4.4 through v4.17, arm64 used a 128-byte cache line (see
[`L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v4.17/source/arch/arm64/include/asm/cache.h#L36)).

The layout of `task_struct` also contributes to alignment on kernels with BTF. Upstream kernels
support `CONFIG_DEBUG_INFO_BTF` from v5.2 onwards. RHEL 8 backported this option to v4.18. From
v4.2 through v6.15, x86 embedded the FPU state
([`struct fpu`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/include/asm/processor.h#L420))
with its 64-byte-aligned
[`xregs_state`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/include/asm/fpu/types.h#L174-L178).
On SMP kernels from v4.17 onwards, the structure also contains the cache-line-aligned
[`struct sched_avg`](https://elixir.bootlin.com/linux/v4.17/source/include/linux/sched.h#L397-L407).
All arm64 builds from v4.18 onwards enable
[`SMP`](https://elixir.bootlin.com/linux/v4.18/source/arch/arm64/Kconfig#L243).

On x86_32, older CPU types can have a 16- or 32-byte cache line. Although the embedded FPU state
requires 64-byte alignment, the explicit alignment of `init_task` can be smaller. From v6.16
onwards, the FPU state resides outside `task_struct` and the type itself is
[64-byte aligned](https://elixir.bootlin.com/linux/v6.16/source/include/linux/sched.h#L1661).

The `comm` calculation, the field vote and the scoring heuristic all require 64-byte alignment.
If the base fails this test, none of the three accepts it. The separate self-pointer search
considers pointer-aligned bases. See
[Base from a known comm offset](../../how-it-works/init-task.md#base-from-a-known-comm-offset)
and [Base from self-pointers](../../how-it-works/init-task.md#base-from-self-pointers) for the
origins of the values 64, 3 and 1.

The limit of 8 matches is a heuristic bound, not calibrated. A smaller sample could exclude the
running copy. A larger one would require Pakunoda to score more copies. The lower limit of 200
bytes for the scoring heuristic is also uncalibrated.

![Physical words around a swapper/0 hit, with three candidate bases. Inside the struct, real_parent, parent and group_leader name the true base, and one word outside it does too](../../assets/diagrams/init-task-self-base.svg)

**Worked example** (illustrative values). BTF places `comm` at `+0xbc0`. Subtracting this offset
from the physical address of a `swapper/0` match, `0x11a0cd00`, gives `0x11a0c140`. The base is
64-byte aligned. Adding the delta `0xffffffff71000000` gives the runtime address
`0xffffffff82a0c140`. With a [slide](../../reference/glossary.md#slide) of `0x1600000`, the link
address is `0xffffffff8140c140`.

**Pinned by.** See `test_btf_comm_offset_is_verified_and_skips_self_reference` in
[`TestSynthesizeProvenance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L398),
as well as
[`TestSynthesizeSelfReference`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336)
and
[`TestResolveInitTaskBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_init_task_characterization.py#L80).

### The `_stext` bound

**What is read.** The function
[`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)
looks for `_stext` in the symbol table, then for `_text`. If neither is available, it uses the
start of kernel text derived from the x86_64 IDT, where available.

**The check.** Every method requires the de-shifted value to be a kernel virtual address. Given
a text base,
[`_is_plausible_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2055)
also requires `0 <= va − text <= MAX_STEXT_TO_INIT_TASK`. Without one, only the address check
applies.

Only the method based on `comm` logs the reason for exceeding the limit. For example,
[`_distance_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2106)
reports *"it follows _stext (…) by … MiB, beyond the 128 MiB bound (2.5 times the largest gap in
the ground-truth profiles)"*. The other methods reject such a candidate silently.

**Why this value.** The linker places `.data` after `.text`. Since `init_task` lies in `.data`,
its distance from the start of kernel text cannot be negative. We set
[`MAX_STEXT_TO_INIT_TASK`](../../reference/thresholds.md#stext-to-init-task) to 128 MiB, i.e.
2.5 times the largest `init_task − _stext` measured in the ground-truth profiles of 32 kernels.
The maximum was 51.2 MiB (53,648,000 bytes on arm64 6.8.0-106-generic). On x86_64, the largest
distance was 38.1 MiB (39,915,392 bytes). See `stext_to_init_task` in
`docs/_tools/measurements.json` for both measurements.

The margin comes from link-time profiles. We did not measure this distance in memory images. A
smaller limit could exclude `init_task` on a large build, whereas a larger one could admit a
candidate from another copy of the kernel.

![A link-frame address line from _stext, with the 128 MiB accepted window and the measured maxima at 38.1 and 51.2 MiB. Rejected candidates lie before _stext and beyond the bound](../../assets/diagrams/init-task-stext-bound.svg)

**Pinned by.** See
[`TestPlausibilityGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1130),
[`TestImplausibilityReason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1188)
and
[`TestPlausibilityWithoutKallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1220).

### Publishing

**What is read.** The publication step uses the existing result and reads no further bytes.

**The check.** The function
[`absorb_init_task_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L346)
records the anchor's `va`, `phys` and `va_to_pa_delta` in the run metadata. If the table already
contains `init_task`, the anchor serves only to locate other objects. Otherwise, the function
adds the de-shifted address to the table. If neither source yields an address, Pakunoda reports
*"init_task absent from kallsyms and VA synthesis failed. Vol3 will lack process listing."*

The stage runs when `init_task` or another symbol that Pakunoda can synthesise is missing.
Verification and `--force-recovery` for `synthesis`, `hardware` or all tiers also trigger the
stage (see
[`_init_task_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L60)
and
[`_forces_synthesis`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L215)).

The donor leg uses the donor's link address. Once the available self-references agree on a
slide, Pakunoda uses the banner to locate the object and reads nine bytes of `comm`. The bytes
up to the first NUL must equal `swapper/0` or `swapper` (see
[`_idle_comm_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L298)).
A longer name starting with `swapper/0` also passes, as the read ends after the ninth byte.

**Why.** Volatility's `LinuxStacker` expects [ISF](../../reference/glossary.md#isf) symbols in
the [link frame](../../reference/glossary.md#link-frame) and adds the shift that it measures. If
the ISF contained a runtime address, Volatility would apply the shift a second time (see
[de-shift](../../reference/glossary.md#de-shift)).

![init_task's pointer chains: active_mm to init_mm to swapper_pg_dir, and tasks to PID 1 and kthreadd](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** The tests in
[`TestVerifyLiftsBothGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_verify_recovery.py#L309)
verify that Pakunoda still computes the anchor when kallsyms supplies the address. For the donor
method, see `test_a_wrong_comm_refuses_only_init_task` in
[`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L368).

## Why the answer is unique

The idle tasks of the other CPUs most closely resemble `init_task`. The kernel creates them with
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) and allocates
them in slab memory. Since v3.2, `init_idle` on SMP kernels gives them names such as `swapper/1`
and `swapper/2`. The string `swapper/1\0` matches neither `swapper/0\0` nor `swapper\0\0`. The
donor check also excludes `swapper/1`.

Before v3.2, [`init_idle`](https://elixir.bootlin.com/linux/v3.1/source/kernel/sched.c#L5915)
leaves the name unchanged. The task retains the `comm` value that
[`fork_idle`](https://elixir.bootlin.com/linux/v3.1/source/kernel/fork.c#L1450) copied from the
caller, which can be `swapper`. The PID also equals 0 (see
[`init_struct_pid`](https://elixir.bootlin.com/linux/v3.1/source/kernel/fork.c#L1456)). Thus,
`find_init_task_blind` can validate such a task as well as `init_task`. The rules under
[When it declines](#when-it-declines) determine which candidate it selects.

A byte-for-byte copy of the running task retains the virtual addresses in its list heads. If the
copy starts at a different offset within the page, the resulting delta fails the page-size
check. A whole-page copy preserves the offset and passes.

A kernel image that never booted can have its own consistent delta. Its task name is `swapper`.
On SMP kernels from v3.2 onwards, the scan tries every retained `swapper/0` match before this
name. On older kernels or builds with `CONFIG_SMP=n`, both copies can contain `swapper`. The
search order then provides no distinction.

The self-reference method counts external references within
[4 MiB](../../reference/thresholds.md#self-base-external-span) of each match. It assumes that no
word in this range points to the copy that never booted. As the code puts it, *"A copy of the
kernel nobody points at is a never-booted image, not the running one."*

The `btf_comm` method counts no external references. For an otherwise valid copy, only the
[`_stext` bound](#the-_stext-bound) can exclude the address (see
[`MAX_STEXT_TO_INIT_TASK`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L46-L56)).
If the copy passes this check and occurs first, Pakunoda can select it.

To verify a base by self-reference, the same candidate must have the unique maximum for both
counts. It needs at least three self-pointers (`SELF_BASE_MIN_SELF_POINTERS`) and one external
reference (`SELF_BASE_MIN_EXTERNAL_REFS`). The initialiser supplies the self-pointers through
`real_parent`, `parent` and `group_leader`.

### When it declines

- Pakunoda rejects a match if validation fails, no delta receives at least two votes or the
  selected delta is not a multiple of the page size. Synthesis fails only if no match yields a
  plausible base. If the table also lacks `init_task`, Pakunoda reports *"init_task absent from
  kallsyms and VA synthesis failed. Vol3 will lack process listing."*
- For a base derived from `comm`, the log identifies the source of the text address and explains
  any distance outside the bounds. For example, *"it follows _stext (…) by … MiB, beyond the 128
  MiB bound (2.5 times the largest gap in the ground-truth profiles)"*. The largest measured
  `init_task − _stext` was 51.2 MiB.
- If several copies tie for the highest number of external references, the self-reference method
  returns no address. The search continues with the unverified methods for each match.
- Given several validated candidates, `find_init_task_blind` always selects one. A single
  candidate in the anchor's `task_struct` window wins. If several lie in the window, the
  function selects the lowest physical address among them. With no anchor or no candidate in the
  window, it selects the lowest address overall. When it uses the lowest address, it logs a
  warning and adds it to the run result if one exists. Without an anchor, the result records
  this warning only once per run, e.g. *"Multiple init_task candidates detected (…); no kallsyms
  anchor available; selected lowest-physical candidate …"*.

See [regimes](../../how-it-works/regimes.md) for the conditions under which each method runs.
The [symbol index](index.md) lists the other names.

## Source and tests

- [`init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py)
- [`pipeline_stages/synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`pipeline_stages/synthesis_stage.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py)
- [`test_init_task_self_reference.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py)
- [`test_pipeline_validate_init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py)
- [`test_init_task_page_mapping_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
